use super::*;
use crate::definition::{CvssSystemScope, TaintLabel};
use crate::finding_identity::{AnalysisEventRef, AnalysisFindingId, StableSemanticIdentity};
use crate::future_evidence::{
    TaintFindingAnchor, TaintPolicyProjectionFacts, TaintSourceProjectionFact,
};
use crate::projection::{TaintOriginProjection, TaintPairProjection, TaintProjectedFinding};
use crate::registry::PolicyRegistry;
use crate::{CvssMetricValueToken, EvidenceRef};
use brokk_bifrost_analysis::analyzer::Language;
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus;
use brokk_bifrost_analysis::analyzer::{ProjectFile, TestProject};
use brokk_bifrost_js_ts_analysis::TypescriptAnalyzer;
use brokk_bifrost_rql::structural::search::execute_code_query_detailed;
use brokk_bifrost_rql_api::query::{CodeQuery, CodeQueryResultDetail};
use brokk_bifrost_rql_api::structural::results::{
    CodeQueryCallSite, CodeQueryDeclaration, CodeQueryStableOwnerCandidate,
    DetailedCodeQueryEvidence, DetailedCodeQueryIdentityCandidate,
    DetailedCodeQueryProvenanceEvidence, DetailedCodeQueryProvenanceIdentities,
    DetailedCodeQueryProvenanceRefEvidence,
};
use brokk_bifrost_test_macros::hardwon;
use serde_json::json;

mod activated_flow_assertion;
mod visible_policy_run;

pub(super) fn projected_binding_rows() -> (Vec<UnitRowItem>, Vec<UnitRowEvidence>) {
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemProvenance;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemProvenanceStep;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemRef;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemRefValue;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowProvenanceRef;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowProvenanceStep;
    let range = CodeQueryRange {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 2,
    };
    let key = DetailedCodeQueryKey::Binding {
        id: "binder-1".to_owned(),
        ast_id: Some("binder-ast".to_owned()),
        name: "x".to_owned(),
    };
    let rows = (0..2)
        .map(|index| {
            let item = UnitRowItem {
                domain: DetailedCodeQueryDomain::Binding,
                path: "main.rs".into(),
                range: Some(range),
                evidence: None,
                coverage: None,
                fields: Vec::new(), // reached_from_ast_id was projected away
                projected_field_names: vec!["name".into()],
                unknown_fields: Vec::new(),
                terminal: Some(UnitRowItemTerminal::Binding {
                    id: "binder-1".into(),
                    ast_id: Some("binder-ast".into()),
                    name: "x".into(),
                    kind: "pattern_binder".into(),
                }),
                provenance: vec![UnitRowItemProvenance {
                    branch: Vec::new(),
                    seed: UnitRowItemRef {
                        kind: "occurrence".into(),
                        path: "main.rs".into(),
                        value: UnitRowItemRefValue::Occurrence {
                            id: format!("ref-{index}").into(),
                            ast_id: format!("ref-ast-{index}").into(),
                            class: "reference".into(),
                            role: "value_reference".into(),
                            namespace: "value".into(),
                            range,
                        },
                    },
                    steps: vec![UnitRowItemProvenanceStep {
                        op: "binding-of".into(),
                        result: UnitRowItemRef {
                            kind: "binding".into(),
                            path: "main.rs".into(),
                            value: UnitRowItemRefValue::Binding {
                                id: "binder-1".into(),
                                ast_id: Some("binder-ast".into()),
                                name: "x".into(),
                                kind: "pattern_binder".into(),
                                range,
                            },
                        },
                        via: None,
                    }],
                }],
                provenance_truncated: false,
            };
            let reference = UnitRowProvenanceRef {
                domain: DetailedCodeQueryDomain::Occurrence,
                key: DetailedCodeQueryKey::Occurrence {
                    id: format!("ref-{index}"),
                    ast_id: format!("ref-ast-{index}"),
                    role: "value_reference".to_owned(),
                },
                rel_path: "main.rs".into(),
                byte_span: Some(index..index + 1),
                display_range: Some(range),
                identities: UnitRowIdentities::None,
                source_slice_sha256: Some([1; 32]),
            };
            let binding = UnitRowProvenanceRef {
                domain: DetailedCodeQueryDomain::Binding,
                key: key.clone(),
                rel_path: "main.rs".into(),
                byte_span: Some(index..index + 1),
                display_range: Some(range),
                identities: UnitRowIdentities::None,
                source_slice_sha256: Some([1; 32]),
            };
            let evidence = UnitRowEvidence {
                call_path_evidence: None,
                domain: DetailedCodeQueryDomain::Binding,
                key: key.clone(),
                rel_path: "main.rs".into(),
                nonportable_native_path: false,
                byte_span: Some(index..index + 1),
                stable_owner_candidate: None,
                identities: UnitRowIdentities::None,
                source_slice_sha256: Some([1; 32]),
                provenance: vec![UnitRowProvenance {
                    branch: Vec::new(),
                    seed: reference.clone(),
                    steps: vec![UnitRowProvenanceStep {
                        op: "binding-of".to_owned(),
                        result: binding,
                        via: None,
                    }],
                }],
                source_occurrence: None,
            };
            (item, evidence)
        })
        .collect::<Vec<_>>();
    rows.into_iter().unzip()
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10389: projected binding-of rows keep distinct reference findings"
)]
fn projected_binding_of_rows_are_not_deduplicated_as_direct_binders() {
    let policy_id = PolicyId::new("test.binding-of-projection").unwrap();
    let (items, evidence) = projected_binding_rows();
    let adapted = adapt_match_candidates(
        &policy_id,
        BindingOutputClass::BindingOfOnly,
        items,
        evidence,
        &[],
    );
    assert!(!adapted.conversion_failed, "{adapted:#?}");
    assert_eq!(adapted.candidates.len(), 2, "{adapted:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10389: mixed selector with absent provenance preserves reference answers"
)]
fn mixed_binding_output_keeps_rows_without_provenance() {
    let policy_id = PolicyId::new("test.binding-mixed").unwrap();
    let (mut items, mut evidence) = projected_binding_rows();
    for (item, detailed) in items.iter_mut().zip(&mut evidence) {
        item.provenance.clear();
        detailed.provenance.clear();
    }
    let adapted =
        adapt_match_candidates(&policy_id, BindingOutputClass::Mixed, items, evidence, &[]);
    assert!(!adapted.conversion_failed, "{adapted:#?}");
    assert_eq!(adapted.candidates.len(), 2, "{adapted:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10389: duplicate binder rows are validated before deduplication"
)]
fn malformed_duplicate_binding_row_marks_match_incomplete() {
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemRefValue;
    let policy_id = PolicyId::new("test.binding-invalid-duplicate").unwrap();
    let (mut items, evidence) = projected_binding_rows();
    let UnitRowItemRefValue::Binding { range, .. } =
        &mut items[1].provenance[0].steps[0].result.value
    else {
        unreachable!()
    };
    range.start_line += 1;
    let adapted = adapt_match_candidates(
        &policy_id,
        BindingOutputClass::DirectOnly,
        items,
        evidence,
        &[],
    );
    assert!(adapted.conversion_failed, "{adapted:#?}");
    assert_eq!(adapted.candidates.len(), 1, "{adapted:#?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10389: a duplicate or-pattern binder cannot shift a later binding's finding ordinal"
)]
fn duplicate_binding_does_not_advance_later_finding_ordinal() {
    let policy_id = PolicyId::new("test.binding-ordinal").unwrap();
    let (mut items, mut evidence) = projected_binding_rows();
    for (item, detailed) in items.iter_mut().zip(&mut evidence) {
        item.provenance.clear();
        detailed.provenance.clear();
    }
    let mut later_item = items[0].clone();
    let mut later_evidence = evidence[0].clone();
    let Some(UnitRowItemTerminal::Binding { id, .. }) = later_item.terminal.as_mut() else {
        unreachable!()
    };
    *id = "binder-2".into();
    let DetailedCodeQueryKey::Binding { id, .. } = &mut later_evidence.key else {
        unreachable!()
    };
    *id = "binder-2".to_owned();
    later_evidence.byte_span = Some(2..3);
    let without_duplicate = adapt_match_candidates(
        &policy_id,
        BindingOutputClass::DirectOnly,
        vec![items[0].clone(), later_item.clone()],
        vec![evidence[0].clone(), later_evidence.clone()],
        &[],
    );
    let with_duplicate = adapt_match_candidates(
        &policy_id,
        BindingOutputClass::DirectOnly,
        vec![items[0].clone(), items[1].clone(), later_item],
        vec![evidence[0].clone(), evidence[1].clone(), later_evidence],
        &[],
    );
    assert!(
        !without_duplicate.conversion_failed,
        "{without_duplicate:#?}"
    );
    assert!(!with_duplicate.conversion_failed, "{with_duplicate:#?}");
    assert_eq!(with_duplicate.candidates.len(), 2, "{with_duplicate:#?}");
    assert_eq!(
        with_duplicate.candidates[1].id,
        without_duplicate.candidates[1].id
    );
    assert_eq!(
        with_duplicate.candidates[1].evidence.anchor(),
        without_duplicate.candidates[1].evidence.anchor()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10389: compiled selector output paths govern binder deduplication"
)]
fn binding_output_class_follows_only_row_producing_operands() {
    let direct = CodeQuery::from_source(
        "(except (bindings :name \"x\") (binding-of (occurrences :class reference)))",
    )
    .unwrap();
    assert_eq!(
        binding_output_class(&direct.plan),
        BindingOutputClass::DirectOnly
    );
    let binding_of = CodeQuery::from_source("(binding-of (occurrences :class reference))").unwrap();
    assert_eq!(
        binding_output_class(&binding_of.plan),
        BindingOutputClass::BindingOfOnly
    );
    let mixed = CodeQuery::from_source(
        "(union (bindings :name \"x\") (binding-of (occurrences :class reference)))",
    )
    .unwrap();
    assert_eq!(binding_output_class(&mixed.plan), BindingOutputClass::Mixed);
}

fn risk(rating: &str, refs: &[&str]) -> OrganizationalRiskAssessment {
    OrganizationalRiskAssessment::try_new(
        "test-risk".to_string(),
        rating.to_string(),
        format!("{rating} rationale"),
        refs.iter()
            .map(|value| EvidenceRef::try_new("risk", value).unwrap())
            .collect(),
        None,
    )
    .unwrap()
}

const CLASSIFIED_MATCH_POLICY: &str = r#"(policy
          :id "test.classified-retention"
          :name "Classified retention"
          :message "Matched alpha"
          :severity warning
          :analysis (analysis
            :type match
            :selector (rql (language typescript (call :callee (name "alpha")))))
          :classification (classification
            :fallback (classification-id :taxonomy "Test" :id "BROAD")
            :refinements [
              (refinement
                :when (analysis-type :is match)
                :add [(classification-id :taxonomy "CWE" :id "CWE-1")])]))"#;

fn classified_match_run(source: &str, budget: PolicyBudget) -> PolicyRun {
    classified_match_run_with_policy(source, budget, CLASSIFIED_MATCH_POLICY)
}

fn classified_match_run_with_policy(
    source: &str,
    budget: PolicyBudget,
    policy_source: &str,
) -> PolicyRun {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "app.ts")
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let registry = policy_registry("test:classified-retention", policy_source);
    let policy = registry.policies().next().unwrap();
    let context = PolicyEvaluationContext {
        acceptance_hint: None,
        analyzer: &analyzer,
        workspace: None,
        flow_state: &brokk_bifrost_flow::FlowWorkspaceState::new(),
        root_memo: None,
        cancellation: None,
        cvss_overlays: &[],
        organizational_risk: &[],
        incremental: None,
        identifier_typos: None,
    };
    let mut budget = budget;
    DefaultPolicyEvaluator::new()
        .evaluate(policy, &context, &mut budget)
        .unwrap()
}

#[test]
fn declared_certainty_preserves_identity_proof_and_failed_findings() {
    let declared = CLASSIFIED_MATCH_POLICY.replace(
        ":analysis",
        ":certainty (possible :reason \"review the match\") :analysis",
    );
    let baseline = classified_match_run("alpha();", PolicyBudget::default());
    let run = classified_match_run_with_policy("alpha();", PolicyBudget::default(), &declared);
    let original = &baseline.findings()[0];
    let finding = &run.findings()[0];
    assert_eq!(finding.id(), original.id());
    assert_eq!(finding.proof(), original.proof());
    assert_eq!(finding.completeness(), original.completeness());
    assert_eq!(
        finding.certainty().reasons(),
        &[crate::CertaintyReason::PolicyDeclared {
            reason: "review the match".into()
        }]
    );
    let registry = policy_registry("test:classified-retention", &declared);
    let policy = registry.policies().next().unwrap();
    let mut uncapped = serde_json::to_value(finding).unwrap();
    uncapped["certainty"] = serde_json::json!({"type": "definite"});
    let uncapped = serde::de::DeserializeSeed::deserialize(
        crate::finding::PolicyFindingSeed::new(&PolicyBudget::default()),
        uncapped,
    )
    .unwrap();
    let failed = failed_policy_run_with_findings(
        policy,
        PolicyAnalysisType::Match,
        vec![uncapped.clone()],
        "failure after discovery",
        PolicyWorkReport::default(),
        &PolicyBudget::default(),
        None,
    )
    .unwrap();
    assert!(matches!(
        failed.completion(),
        PolicyRunCompletion::Failed { .. }
    ));
    assert_eq!(failed.findings()[0].certainty(), finding.certainty());
    let error = PolicyRun::try_new(
        Some("review the match"),
        policy.definition().metadata.id.clone(),
        policy.semantic_hash(),
        PolicyAnalysisType::Match,
        PolicyRunCompletion::Complete,
        vec![uncapped],
        Vec::new(),
        false,
        PolicyWorkReport::default(),
        &PolicyBudget::default(),
    )
    .unwrap_err();
    assert!(matches!(error, PolicyRunError::DeclaredCertaintyMismatch));
}

#[test]
fn approximate_family_backstop_marks_every_match_finding_without_changing_identity() {
    let budget = PolicyBudget::default();
    let exact = classified_match_run("alpha();\nalpha();\n", budget);
    assert!(!exact.findings().is_empty());
    assert!(
        exact
            .findings()
            .iter()
            .all(|finding| finding.model_attribution().is_none())
    );
    let exact_bytes = serde_json::to_vec(&exact).unwrap();
    assert_eq!(
        serde_json::to_vec(
            &mark_approximate_family_run(exact.clone(), Vec::new(), &budget, None,).unwrap()
        )
        .unwrap(),
        exact_bytes,
    );
    let contributor = ModelAttributionContributor {
        role: ModelAttributionRole::ReadDependency,
        pack_digest: "a".repeat(64),
        record_id: "active-pack".to_owned(),
        built_from: "0.8.1".to_owned(),
        resolved: "0.8.2".to_owned(),
        direction: "older_artifact".to_owned(),
        mismatch_kinds: vec!["version_nearby".to_owned()],
        selection_rule_id: "cargo-compatible-nearest".to_owned(),
        selection_rule_version: 1,
    };
    let marked =
        mark_approximate_family_run(exact.clone(), vec![contributor.clone()], &budget, None)
            .expect("the interim backstop fits its normal report budget");
    assert_eq!(marked.completion(), exact.completion());
    assert_eq!(marked.findings().len(), exact.findings().len());
    for (marked, exact) in marked.findings().iter().zip(exact.findings()) {
        assert_eq!(marked.id(), exact.id());
        assert_eq!(
            marked.model_attribution().unwrap().contributors,
            vec![contributor.clone()]
        );
    }
    let middle_budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(marked.retained_size().saturating_sub(1))
        .unwrap()
        .build()
        .unwrap();
    let detail_trimmed = mark_approximate_family_run(
        exact.clone(),
        vec![contributor.clone()],
        &middle_budget,
        None,
    )
    .expect("zero-detail attribution fits with every finding retained");
    assert_eq!(detail_trimmed.findings().len(), exact.findings().len());
    assert_eq!(detail_trimmed.completion(), exact.completion());
    assert!(detail_trimmed.retained_size() <= middle_budget.max_retained_report_bytes());
    for finding in detail_trimmed.findings() {
        let attribution = finding.model_attribution().unwrap();
        assert!(attribution.approximate);
        assert!(attribution.contributors.is_empty());
        assert!(!attribution.contributors_complete);
        assert_eq!(attribution.omitted_at_least, 1);
    }
    // Cap-zero contributor detail must still be one byte too large, or the
    // ordinary detail-trimming path can retain every finding and never test
    // the incomplete-report fallback.
    let mut zero_detail = exact.clone();
    let zero_attribution = ModelAttribution::from_full(vec![contributor.clone()], 0);
    let zero_findings = zero_detail
        .take_findings()
        .into_iter()
        .map(|finding| {
            finding
                .with_model_attribution(Some(zero_attribution.clone()), &budget)
                .unwrap()
        })
        .collect();
    zero_detail.replace_findings(zero_findings);
    let tight_budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(zero_detail.retained_size().saturating_sub(1))
        .unwrap()
        .build()
        .unwrap();
    let fitting = mark_approximate_family_run(
        exact.clone(),
        vec![contributor.clone()],
        &tight_budget,
        None,
    )
    .expect("retention keeps fitting marked findings");
    assert!(!fitting.findings().is_empty());
    assert!(fitting.findings().len() < exact.findings().len());
    assert!(fitting.work().omitted_findings_lower_bound() > 0);
    assert!(
        fitting
            .findings()
            .iter()
            .all(|finding| finding.model_attribution().is_some())
    );
    assert!(!fitting.completion().is_reliable());
    assert!(fitting.retained_size() <= tight_budget.max_retained_report_bytes());
    for finding in fitting.findings() {
        let attribution = finding.model_attribution().unwrap();
        assert!(attribution.approximate);
        assert!(attribution.contributors.is_empty());
        assert!(!attribution.contributors_complete);
        assert_eq!(attribution.omitted_at_least, 1);
    }
    let marked_twice =
        mark_approximate_family_run(exact, vec![contributor], &budget, None).unwrap();
    assert_eq!(
        serde_json::to_vec(&marked).unwrap(),
        serde_json::to_vec(&marked_twice).unwrap()
    );
    let mut causal = marked_twice.findings()[0]
        .model_attribution()
        .unwrap()
        .contributors[0]
        .clone();
    causal.role = ModelAttributionRole::Declaration;
    causal.record_id = "selected-declaration".to_owned();
    let existing =
        mark_approximate_family_run(marked_twice, vec![causal.clone()], &budget, None).unwrap();
    assert!(existing.findings().iter().all(|finding| {
        let contributors = &finding.model_attribution().unwrap().contributors;
        contributors
            .iter()
            .any(|item| item.role == ModelAttributionRole::ReadDependency)
            && contributors.contains(&causal)
    }));
}

fn read_dependency_contributor() -> ModelAttributionContributor {
    ModelAttributionContributor {
        role: ModelAttributionRole::ReadDependency,
        pack_digest: "a".repeat(64),
        record_id: "active-pack".to_owned(),
        built_from: "0.8.1".to_owned(),
        resolved: "0.8.2".to_owned(),
        direction: "older_artifact".to_owned(),
        mismatch_kinds: vec!["version_nearby".to_owned()],
        selection_rule_id: "cargo-compatible-nearest".to_owned(),
        selection_rule_version: 1,
    }
}

/// The retention fallback as it was written before the prefix search: pop one
/// finding at a time and revalidate the whole run.
fn pop_until_the_marked_run_fits(
    mut run: PolicyRun,
    contributor: &ModelAttributionContributor,
    budget: &PolicyBudget,
) -> Result<PolicyRun, PolicyRunError> {
    let attribution = ModelAttribution::from_full(vec![contributor.clone()], 0);
    let mut retained = Vec::new();
    let mut omitted = 0usize;
    for finding in run.take_findings() {
        match finding.with_model_attribution(Some(attribution.clone()), budget) {
            Ok(marked) => retained.push(marked),
            Err(_) => omitted += 1,
        }
    }
    // Independent slow oracle: try every finding with its marker first,
    // then remove optional detail before the one-at-a-time drop loop.
    run.replace_findings(retained.clone());
    if run.validate_against_budget(budget).is_err() {
        run.omit_optional_detail();
        retained = run.take_findings();
    }
    // Both prefix strategies clone the fixed shell before admitting a candidate;
    // normalize its vector capacities so retained-byte accounting is comparable.
    run = run.clone();
    for _ in 0..omitted {
        run.add_retention_omitted_findings(1);
    }
    // #12413: an unhinted attribution cut now keeps an ID-ordered prefix.
    retained.sort_by_key(PolicyFinding::id);
    loop {
        run.replace_findings(retained.clone());
        if omitted > 0 {
            run.mark_inconclusive(PolicyIncompleteReason::ReportRetentionBudget);
        }
        if run.validate_against_budget(budget).is_ok() {
            return Ok(run);
        }
        if retained.pop().is_none() {
            return Err(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            });
        }
        omitted += 1;
        run.add_retention_omitted_findings(1);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12105: aggregate retention dropped findings before optional detail and obscured loss class"
)]
fn retention_fallback_keeps_the_longest_fitting_prefix_of_many_findings() {
    let source = "alpha();\n".repeat(120);
    let budget = PolicyBudget::default();
    let mut exact = classified_match_run(&source, budget);
    assert_eq!(exact.findings().len(), 120);
    // Exercise actual optional report detail, not only the mandatory match
    // anchor. Round-trip through the strict reader to keep the fixture valid.
    use serde::de::DeserializeSeed;
    let detailed = exact
        .take_findings()
        .into_iter()
        .map(|finding| {
            let related = RelatedPolicyLocation::try_new(
                PolicyLocationRelationship::Evidence,
                finding.primary().clone(),
                Vec::new(),
            )
            .unwrap()
            .with_label("additional source context ".repeat(20))
            .unwrap();
            let mut wire = serde_json::to_value(&finding).unwrap();
            wire["related"] = json!([related]);
            crate::finding::PolicyFindingSeed::new(&budget)
                .deserialize(wire)
                .unwrap()
        })
        .collect();
    exact.replace_findings(detailed);
    let contributor = read_dependency_contributor();
    let mut zero_detail = exact.clone();
    let zero_attribution = ModelAttribution::from_full(vec![contributor.clone()], 0);
    let marked = zero_detail
        .take_findings()
        .into_iter()
        .map(|finding| {
            finding
                .with_model_attribution(Some(zero_attribution.clone()), &budget)
                .unwrap()
        })
        .collect();
    zero_detail.replace_findings(marked);
    let full_size = zero_detail.retained_size();
    let exact_ids = exact
        .findings()
        .iter()
        .map(PolicyFinding::id)
        .collect::<Vec<_>>();
    // Budgets from "one byte short of every finding" down to "about a third
    // of them" each need a different cut, and the cut must match the
    // one-at-a-time reference exactly.
    let mut observed_detail_only = false;
    let mut observed_finding_loss = false;
    for shortfall in [1, 7, full_size / 20, full_size / 3, full_size * 2 / 3] {
        let tight = PolicyBudget::builder()
            .with_max_retained_report_bytes(full_size - shortfall)
            .unwrap()
            .build()
            .unwrap();
        let fitted =
            mark_approximate_family_run(exact.clone(), vec![contributor.clone()], &tight, None);
        let reference = pop_until_the_marked_run_fits(exact.clone(), &contributor, &tight);
        assert_eq!(fitted, reference, "shortfall {shortfall}");
        let fitted = fitted.unwrap();
        assert!(fitted.findings().len() <= exact.findings().len());
        let causes = serde_json::to_value(fitted.diagnostic_causes()).unwrap();
        let expected_cause = if fitted.work().omitted_findings_lower_bound() == 0 {
            observed_detail_only = true;
            assert_eq!(
                serde_json::to_vec(
                    &fitted
                        .findings()
                        .iter()
                        .map(PolicyFinding::id)
                        .collect::<Vec<_>>()
                )
                .unwrap(),
                serde_json::to_vec(&exact_ids).unwrap(),
                "detail truncation preserves every identity byte"
            );
            "detail_retention"
        } else {
            observed_finding_loss = true;
            "finding_retention"
        };
        assert!(
            causes
                .as_array()
                .unwrap()
                .iter()
                .any(|cause| cause["code"] == "report_retention_budget"
                    && cause["execution_cause"] == expected_cause),
            "{causes}"
        );
        assert_eq!(
            fitted.work().omitted_findings_lower_bound(),
            (exact.findings().len() - fitted.findings().len()) as u64,
        );
        // #12413: cut selection is ID-ordered; report rendering remains location-ordered.
        let mut selected_ids = fitted
            .findings()
            .iter()
            .map(PolicyFinding::id)
            .collect::<Vec<_>>();
        selected_ids.sort();
        let mut ordered_ids = exact_ids.clone();
        ordered_ids.sort();
        assert_eq!(selected_ids, ordered_ids[..fitted.findings().len()]);
        assert!(fitted.retained_size() <= tight.max_retained_report_bytes());
    }
    assert!(
        observed_detail_only,
        "a small shortfall must shed detail before findings"
    );
    assert!(
        observed_finding_loss,
        "a forced small budget must report finding loss"
    );
}

#[test]
fn invalid_model_attribution_propagates_instead_of_dropping_findings() {
    let budget = PolicyBudget::default();
    let exact = classified_match_run("alpha();\n", budget);
    assert!(!exact.findings().is_empty());
    let mut invalid = read_dependency_contributor();
    invalid.selection_rule_id = "unknown-rule".to_owned();
    let error = mark_approximate_family_run(exact, vec![invalid], &budget, None).unwrap_err();
    assert!(
        matches!(&error, PolicyRunError::ModelAttributionRejected(message)
            if message.contains("InvalidModelAttribution")),
        "{error:?}"
    );
}

#[test]
fn active_close_match_shard_marks_all_match_findings_and_keeps_completion() {
    let budget = PolicyBudget::default();
    let exact = classified_match_run("alpha();\nalpha();\n", budget);
    let exact_pack = crate::test_support::exact_rust_dependency_snapshot();
    let unchanged =
        apply_approximate_family_backstop(exact.clone(), Some(exact_pack.as_ref()), &budget, None)
            .unwrap();
    assert_eq!(
        serde_json::to_vec(&unchanged).unwrap(),
        serde_json::to_vec(&exact).unwrap(),
        "loading an exact pack must not change finding bytes"
    );
    let snapshot = crate::test_support::close_match_snapshot();
    let marked =
        apply_approximate_family_backstop(exact.clone(), Some(snapshot.as_ref()), &budget, None)
            .unwrap();
    assert_eq!(marked.completion(), exact.completion());
    assert_eq!(marked.findings().len(), exact.findings().len());
    for (before, after) in exact.findings().iter().zip(marked.findings()) {
        assert_eq!(before.id(), after.id());
        let attribution = after
            .model_attribution()
            .expect("active shard marks finding");
        assert_eq!(
            attribution.contributors[0].role,
            ModelAttributionRole::ReadDependency
        );
        assert_eq!(attribution.contributors[0].record_id, "active-pack");
    }
    let multi_y = crate::test_support::close_match_snapshot_with_versions(&["0.4.24", "0.4.25"]);
    let marked_multi_y =
        apply_approximate_family_backstop(exact, Some(multi_y.as_ref()), &budget, None).unwrap();
    for finding in marked_multi_y.findings() {
        let attribution = finding.model_attribution().unwrap();
        assert_eq!(attribution.contributors.len(), 2);
        assert_eq!(attribution.contributors[0].resolved, "0.4.24");
        assert_eq!(attribution.contributors[1].resolved, "0.4.25");
    }
}

fn policy_registry(identity: &str, source: &str) -> PolicyRegistry {
    crate::test_support::registry_with_policy(identity, source, "valid policy")
}

#[test]
#[hardwon("#21117: occurrence-target incompleteness must identify its source sites")]
fn occurrence_target_gap_sites_reach_policy_report() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::AnalyzerConfig;

    let source = r#"(policy :id "test.occurrence-target-sites" :name "Occurrence sites"
      :message "Occurrence" :severity warning :analysis (analysis :type match
        :selector (rql (occurrence-target (occurrences-in :class reference :role member_position
          (language python (assignment :left (field_access :object (identifier (name "self"))))))))))"#;
    let registry = policy_registry("test:occurrence-target-sites", source);
    let policy = registry.policies().next().unwrap();
    // #21178/#21307: nested writes are not admitted receiver writes, so the
    // annotation-only fields stay runtime-unbound and occurrence targets stay
    // undecided.
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "class Box:\n    first: object\n    second: object\n    def __init__(self):\n        def assign():\n            self.first = None\n            self.second = None\n        assign()\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let context = PolicyEvaluationContext {
        acceptance_hint: None,
        analyzer: workspace.analyzer(),
        workspace: Some(&workspace),
        flow_state: &flow,
        root_memo: None,
        cancellation: None,
        cvss_overlays: &[],
        organizational_risk: &[],
        incremental: None,
        identifier_typos: None,
    };
    let run = DefaultPolicyEvaluator::new()
        .evaluate(policy, &context, &mut PolicyBudget::default())
        .unwrap();
    assert!(
        matches!(run.completion(), PolicyRunCompletion::Inconclusive { reasons, .. } if reasons.contains(&PolicyIncompleteReason::PartialDiscovery)),
        "{run:#?}"
    );
    let diagnostic = run
        .diagnostics()
        .iter()
        .find(|diagnostic| {
            diagnostic
                .message()
                .contains("occurrence target resolution is")
        })
        .expect("occurrence diagnostic");
    let primary = diagnostic.primary().expect("primary occurrence");
    assert_eq!(primary.path(), "main.py");
    assert_eq!(primary.region().unwrap().start_line(), 6);
    assert!(diagnostic.related().is_empty());
    assert_eq!(
        diagnostic.omitted_related_locations_lower_bound(),
        crate::RelatedLocationOmissions::Known(0)
    );
    assert!(diagnostic.message().contains("first"));
    assert!(diagnostic.message().contains("2 observations"));
    let completion = serde_json::to_value(run.completion()).unwrap();
    let sites = completion["gap_sites"]["items"].as_array().unwrap();
    assert_eq!(completion["gap_sites"]["omitted_count"], 0, "{completion}");
    assert_eq!(sites.len(), 2, "{completion}");
    for (line, name) in [(6, "first"), (7, "second")] {
        assert!(
            sites.iter().any(|site| site["file"] == "main.py"
                && site["location"]["start_line"] == line
                && site["occurrences"] == 1
                && site["cause"]
                    .as_str()
                    .is_some_and(|cause| cause.contains(name))),
            "{completion}"
        );
    }
    let long_name = format!("field_{}", "x".repeat(5_000));
    let long_source = format!(
        "class Box:\n    {long_name}: object\n    def __init__(self):\n        def assign():\n            self.{long_name} = None\n        assign()\n"
    );
    let long_project = InlineTestProject::with_language(Language::Python)
        .file("long.py", &long_source)
        .build();
    let long_workspace = long_project.workspace_analyzer(AnalyzerConfig::default());
    let long_context = PolicyEvaluationContext {
        analyzer: long_workspace.analyzer(),
        workspace: Some(&long_workspace),
        ..context
    };
    let long_run = DefaultPolicyEvaluator::new()
        .evaluate(policy, &long_context, &mut PolicyBudget::default())
        .unwrap();
    assert!(
        matches!(
            long_run.completion(),
            PolicyRunCompletion::Inconclusive { .. }
        ),
        "{long_run:#?}"
    );
    let long_diagnostic = long_run
        .diagnostics()
        .iter()
        .find(|diagnostic| {
            diagnostic
                .message()
                .contains("occurrence target resolution is")
        })
        .expect("long occurrence diagnostic");
    assert!(long_diagnostic.primary().is_some());
    assert!(long_diagnostic.related().is_empty());
    assert!(long_diagnostic.message().len() <= 4096);
}

fn assembly_analyzer() -> (tempfile::TempDir, TypescriptAnalyzer) {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "app.ts")
        .write("export function run() {}\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    (temp, analyzer)
}

struct SizedEvidence(usize);

impl RetainedSize for SizedEvidence {
    fn retained_size(&self) -> usize {
        self.0
    }
}

fn taint_policy_source() -> &'static str {
    r#"(policy
          :id "test.taint-assembly"
          :name "Taint assembly"
          :message (generated-message :relation can-reach)
          :severity warning
          :analysis (analysis
            :type taint
            :mode may
            :sources (endpoint-set :entries [
              (source :id alpha :display-name "user input" :categories [input.user]
                :selector (rql (name "alpha")) :bind return-value :labels [untrusted])])
            :sinks (endpoint-set :entries [
              (sink :id store :display-name "sensitive store" :categories [data.sensitive]
                :selector (rql (name "store")) :dangerous-operand matched-value
                :accepts [untrusted])]))
          :classification (classification
            :fallback (classification-id :taxonomy "Test" :id "TAINT")
            :cvss (cvss
              :version "4.0"
              :emit when-base-complete
              :metric-rules [
                (metric :name AV :value N
                  :when (analysis-type :is taint)
                  :basis policy-assertion
                  :scope vulnerable-system
                  :evidence-refs [policy:self]
                  :rationale "The sink is reachable over the network")])))"#
}

fn raw_taint_projection(
    spec: &ResolvedTaintPolicySpec,
    sink_key: &str,
    scenarios: Vec<SourceScenarioId>,
    origins_truncated: bool,
) -> TaintProjectedFinding {
    let source = &spec.sources[0];
    let sink = &spec.sinks[0];
    let evidence_ref = EvidenceRef::try_new("test", "source-alpha").unwrap();
    let source_fact = TaintSourceProjectionFact::try_new(
        source.identity.clone(),
        source.semantic_hash,
        source.analysis_projection_hash,
        source.definition.display_name.clone(),
        source.definition.categories.clone(),
        TaintLabel::new("untrusted").unwrap(),
        source.definition.evidence.clone(),
        scenarios.clone(),
        evidence_ref.clone(),
    )
    .unwrap();
    let facts = TaintPolicyProjectionFacts::try_new(
        sink.identity.clone(),
        sink.semantic_hash,
        sink.analysis_projection_hash,
        sink.definition.display_name.clone(),
        sink.definition.categories.clone(),
        sink.definition.tags.clone(),
        sink.definition.impacts.clone(),
        vec![TaintLabel::new("untrusted").unwrap()],
        vec![source_fact.clone()],
        &PolicyBudget::default(),
    )
    .unwrap();
    let scenario_hash =
        super::super::cvss::SourceScenarioSetHash::try_from_scenarios(scenarios.clone()).unwrap();
    let sink_identity = StableSemanticIdentity::analyzer_declaration_id(
        "typescript",
        WorkspaceRelativePath::new("app.ts").unwrap(),
        format!(
            "decl:v1:{}",
            brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
                &sha2::Sha256::digest(sink_key.as_bytes()).into()
            )
        ),
    )
    .unwrap();
    let anchor = TaintFindingAnchor::strong(
        sink_identity,
        0,
        source.analysis_projection_hash,
        sink.analysis_projection_hash,
        scenario_hash,
    )
    .unwrap();
    let origins = if origins_truncated {
        Vec::new()
    } else {
        scenarios
            .into_iter()
            .map(|scenario_id| TaintOriginProjection {
                source_endpoint: source.identity.clone(),
                source_label: TaintLabel::new("untrusted").unwrap(),
                source_threat_model: source.definition.threat_model,
                source_evidence: source.definition.evidence.clone(),
                primary: crate::test_support::policy_test_location("app.ts", 0, 1, 1),
                scenario_id,
                evidence_refs: vec![evidence_ref.clone()],
                certainty: crate::FindingCertainty::Definite,
            })
            .collect()
    };
    let pair = TaintPairProjection {
        source_endpoint: source.identity.clone(),
        analysis_finding_id: AnalysisFindingId::try_new("test", sink_key).unwrap(),
        anchor,
        sink: AnalysisEventRef::try_new("test", sink_key).unwrap(),
        reached_labels: facts.reached_source_labels.clone(),
        origins,
        origins_truncated,
        witness_refs: Vec::new(),
        witness_refs_truncated: false,
        model_attribution: None,
        report: crate::test_support::projected_finding_report(
            crate::test_support::policy_test_location("app.ts", 0, 1, 1),
            ProofReason::DataflowWitness,
        ),
    };
    TaintProjectedFinding {
        facts,
        pairs: vec![pair],
    }
}

struct FakeTaintAdapter {
    sink_key: &'static str,
    scenarios: Vec<SourceScenarioId>,
    origins_truncated: bool,
    completion: PolicyRunCompletion,
    engine: Option<crate::taint_policy::TaintEngine>,
}

impl FakeTaintAdapter {
    fn complete(
        sink_key: &'static str,
        scenarios: Vec<SourceScenarioId>,
        origins_truncated: bool,
    ) -> Self {
        Self {
            sink_key,
            scenarios,
            origins_truncated,
            completion: PolicyRunCompletion::Complete,
            engine: None,
        }
    }

    fn with_engine(mut self, engine: crate::taint_policy::TaintEngine) -> Self {
        self.engine = Some(engine);
        self
    }
}

impl crate::projection::sealed::TaintAdapter for FakeTaintAdapter {}

impl TaintPolicyEvaluator for FakeTaintAdapter {
    fn evaluate_taint(
        &self,
        _authority: &TaintProjectionAuthority,
        _policy: &LoadedPolicy,
        spec: &ResolvedTaintPolicySpec,
        _context: &PolicyEvaluationContext<'_>,
        _budget: &PolicyBudget,
    ) -> TaintProjectionPayload {
        TaintProjectionPayload {
            gap_sites: Default::default(),
            engine: self.engine.clone(),
            scope: None,
            projections: vec![raw_taint_projection(
                spec,
                self.sink_key,
                self.scenarios.clone(),
                self.origins_truncated,
            )],
            completion: self.completion.clone(),
            diagnostics: Vec::new().into(),
            diagnostics_truncated: false,
            work: PolicyWorkReport::default(),
            authored_arm_closures: Vec::new(),
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11829: direct evaluator and explanation dispatch bypassed policy-owned store failures"
)]
fn public_evaluator_owns_store_failure_and_recovers_in_a_new_evaluation() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::PolicyCompletionOwner;
    use brokk_bifrost_analysis::analyzer::store::StoreError;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FailingAdapter {
        payload: FakeTaintAdapter,
        fail_once: AtomicBool,
        owners: Mutex<Vec<Option<Arc<PolicyCompletionOwner>>>>,
    }
    impl crate::projection::sealed::TaintAdapter for FailingAdapter {}
    impl TaintPolicyEvaluator for FailingAdapter {
        fn evaluate_taint(
            &self,
            authority: &TaintProjectionAuthority,
            policy: &LoadedPolicy,
            spec: &ResolvedTaintPolicySpec,
            context: &PolicyEvaluationContext<'_>,
            budget: &PolicyBudget,
        ) -> TaintProjectionPayload {
            self.owners
                .lock()
                .unwrap()
                .push(PolicyCompletionOwner::current());
            if self.fail_once.swap(false, Ordering::Relaxed) {
                context
                    .analyzer
                    .record_query_failure(StoreError::new("first direct read"));
                context
                    .analyzer
                    .record_query_failure(StoreError::new("second direct read"));
            }
            self.payload
                .evaluate_taint(authority, policy, spec, context, budget)
        }
    }
    let (_temp, analyzer) = assembly_analyzer();
    let _request = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&analyzer);
    assert!(PolicyCompletionOwner::current().is_none());
    let registry = policy_registry("test:public-store-completion", taint_policy_source());
    let policy = registry.policies().next().unwrap();
    let flow_state = brokk_bifrost_flow::FlowWorkspaceState::new();
    let context = PolicyEvaluationContext {
        acceptance_hint: None,
        analyzer: &analyzer,
        workspace: None,
        flow_state: &flow_state,
        root_memo: None,
        cancellation: None,
        cvss_overlays: &[],
        organizational_risk: &[],
        incremental: None,
        identifier_typos: None,
    };
    let payload = FakeTaintAdapter::complete(
        "sink-direct-store",
        vec![SourceScenarioId::try_new("test", "direct").unwrap()],
        false,
    );
    let baseline = DefaultPolicyEvaluator::new()
        .with_taint(&payload)
        .evaluate(policy, &context, &mut PolicyBudget::default())
        .unwrap();
    assert!(baseline.completion().is_complete());
    assert_eq!(baseline.findings().len(), 1);
    let failing = FailingAdapter {
        payload,
        fail_once: AtomicBool::new(true),
        owners: Mutex::default(),
    };
    let evaluator = DefaultPolicyEvaluator::new().with_taint(&failing);
    let (failed, installations) = brokk_bifrost_analysis::analyzer::i_analyzer::with_policy_completion_install_counter_for_test(|| {
        evaluator.evaluate(policy, &context, &mut PolicyBudget::default()).unwrap()
    });
    assert_eq!(installations, 1, "one owner for a direct evaluation");
    assert!(matches!(
        failed.completion(),
        PolicyRunCompletion::Failed { .. }
    ));
    assert!(failed.findings().is_empty());
    assert_eq!(failed.diagnostics().len(), 1);
    assert!(
        matches!(failed.diagnostics()[0].code(), PolicyDiagnosticCode::InternalError {
        cause: crate::finding::PolicyInternalErrorCause::StoreRead, error, ..
    } if error.contains("first direct read") && error.contains("second direct read"))
    );
    assert!(PolicyCompletionOwner::current().is_none());
    let recovered = evaluator
        .evaluate(policy, &context, &mut PolicyBudget::default())
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&recovered).unwrap(),
        serde_json::to_vec(&baseline).unwrap()
    );
    let owners = failing.owners.lock().unwrap();
    assert_eq!(owners.len(), 2);
    let first = owners[0]
        .as_ref()
        .expect("the public entry owns the failed evaluation");
    let second = owners[1]
        .as_ref()
        .expect("the public entry owns the healthy evaluation");
    assert!(!Arc::ptr_eq(first, second));
    assert_eq!(first.errors().len(), 2);
    assert!(second.errors().is_empty());
    drop(owners);
    _request.record_store_error_for_test(StoreError::new("shared preparation before evaluation"));
    for _ in 0..2 {
        let failed = evaluator
            .evaluate(policy, &context, &mut PolicyBudget::default())
            .unwrap();
        assert!(matches!(
            failed.completion(),
            PolicyRunCompletion::Failed { .. }
        ));
        assert!(failed.findings().is_empty());
        assert!(
            matches!(failed.diagnostics()[0].code(), PolicyDiagnosticCode::InternalError {
            cause: crate::finding::PolicyInternalErrorCause::StoreRead, error, ..
        } if error.contains("shared preparation before evaluation"))
        );
    }
}

#[test]
fn composed_taint_marks_all_findings_without_downgrading_complete_result() {
    let (_temp, analyzer) = assembly_analyzer();
    let registry = policy_registry("test:taint-compose-backstop", taint_policy_source());
    let policy = registry.policies().next().unwrap();
    let flow_state = brokk_bifrost_flow::FlowWorkspaceState::new();
    let context = PolicyEvaluationContext {
        acceptance_hint: None,
        analyzer: &analyzer,
        workspace: None,
        flow_state: &flow_state,
        root_memo: None,
        cancellation: None,
        cvss_overlays: &[],
        organizational_risk: &[],
        incremental: None,
        identifier_typos: None,
    };
    let scenarios = vec![SourceScenarioId::try_new("test", "composed").unwrap()];
    let composed = FakeTaintAdapter::complete("sink-compose", scenarios.clone(), false)
        .with_engine(crate::taint_policy::TaintEngine::Composition);
    let exact = DefaultPolicyEvaluator::new()
        .with_taint(&composed)
        .evaluate(policy, &context, &mut PolicyBudget::default())
        .unwrap();
    assert_eq!(exact.completion(), &PolicyRunCompletion::Complete);
    assert_eq!(exact.findings().len(), 1);
    let marked = DefaultPolicyEvaluator::new()
        .with_taint(&composed)
        .with_semantic_model_input(SemanticModelInput::Activation(
            SemanticModelActivationRead::for_test(
                Some(crate::test_support::close_match_snapshot()),
                SemanticModelOverlayStatus::Ready,
            ),
        ))
        .evaluate(policy, &context, &mut PolicyBudget::default())
        .unwrap();
    assert_eq!(marked.completion(), exact.completion());
    assert_eq!(marked.findings()[0].id(), exact.findings()[0].id());
    assert_eq!(
        marked.findings()[0]
            .model_attribution()
            .unwrap()
            .contributors[0]
            .role,
        ModelAttributionRole::ReadDependency,
    );

    // The IDE path is causal: loading an approximate pack without a selected
    // approximate record does not mark this exact projected finding.
    let icfg = FakeTaintAdapter::complete("sink-compose", scenarios, false).with_engine(
        crate::taint_policy::TaintEngine::Icfg {
            reason: "test fixture".into(),
        },
    );
    let unmarked = DefaultPolicyEvaluator::new()
        .with_taint(&icfg)
        .with_semantic_model_input(SemanticModelInput::Activation(
            SemanticModelActivationRead::for_test(
                Some(crate::test_support::close_match_snapshot()),
                SemanticModelOverlayStatus::Ready,
            ),
        ))
        .evaluate(policy, &context, &mut PolicyBudget::default())
        .unwrap();
    assert_eq!(unmarked.completion(), exact.completion());
    assert!(unmarked.findings()[0].model_attribution().is_none());
}

struct FailedBeforeProjectionTaintAdapter;

impl crate::projection::sealed::TaintAdapter for FailedBeforeProjectionTaintAdapter {}

impl TaintPolicyEvaluator for FailedBeforeProjectionTaintAdapter {
    fn evaluate_taint(
        &self,
        _authority: &TaintProjectionAuthority,
        _policy: &LoadedPolicy,
        _spec: &ResolvedTaintPolicySpec,
        _context: &PolicyEvaluationContext<'_>,
        _budget: &PolicyBudget,
    ) -> TaintProjectionPayload {
        TaintProjectionPayload {
            gap_sites: Default::default(),
            engine: None,
            scope: None,
            projections: Vec::new(),
            completion: PolicyRunCompletion::Failed {
                reasons: vec![PolicyFailureReason::InternalInvariant],
            },
            diagnostics: vec![internal_failure_diagnostic("taint evaluation stopped")].into(),
            diagnostics_truncated: false,
            work: PolicyWorkReport::default(),
            authored_arm_closures: Vec::new(),
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10047: a declared subset turned a failed policy run into an evaluator error"
)]
fn declared_subset_keeps_failed_match_and_taint_diagnostics() {
    let match_registry = policy_registry(
        "test:failed-declared-match",
        r#"(policy :id "test.failed-declared-match" :name "Failed match"
            :message "Match" :severity warning
            :coverage (proven-subset :reason "Only direct calls")
            :analysis (analysis :type match :selector
                (rql (language typescript (call :callee (name "alpha"))))))"#,
    );
    let match_policy = match_registry.policies().next().unwrap();
    let match_run = assemble_match_run(
        match_policy,
        failed_before_execution(
            PolicyFailureReason::InternalInvariant,
            "match query stopped before execution",
            &PolicyBudget::default(),
        ),
        &[],
        &[],
        &PolicyBudget::default(),
        None,
    )
    .unwrap();
    assert!(matches!(
        match_run.completion(),
        PolicyRunCompletion::Failed { .. }
    ));
    assert_eq!(match_run.diagnostics().len(), 1);
    assert_eq!(
        match_run.diagnostics()[0].code(),
        &PolicyDiagnosticCode::EvaluationFailure
    );

    let (_temp, analyzer) = assembly_analyzer();
    let source = taint_policy_source().replace(
        ":analysis (analysis",
        ":coverage (proven-subset :reason \"Only modeled sources\")\n          :analysis (analysis",
    );
    let taint_registry = policy_registry("test:failed-declared-taint", &source);
    let taint_policy = taint_registry.policies().next().unwrap();
    let flow_state = brokk_bifrost_flow::FlowWorkspaceState::new();
    let context = PolicyEvaluationContext {
        acceptance_hint: None,
        analyzer: &analyzer,
        workspace: None,
        flow_state: &flow_state,
        root_memo: None,
        cancellation: None,
        cvss_overlays: &[],
        organizational_risk: &[],
        incremental: None,
        identifier_typos: None,
    };
    let taint_run = DefaultPolicyEvaluator::new()
        .with_taint(&FailedBeforeProjectionTaintAdapter)
        .evaluate(taint_policy, &context, &mut PolicyBudget::default())
        .unwrap();
    assert!(matches!(
        taint_run.completion(),
        PolicyRunCompletion::Failed { .. }
    ));
    assert_eq!(taint_run.diagnostics().len(), 1);
    assert_eq!(
        taint_run.diagnostics()[0].code(),
        &PolicyDiagnosticCode::EvaluationFailure
    );
}

struct IncompleteTypestateAdapter;

impl crate::projection::sealed::TypestateAdapter for IncompleteTypestateAdapter {}

impl TypestatePolicyEvaluator for IncompleteTypestateAdapter {
    fn compilation_hashes(
        &self,
        _policy: &LoadedPolicy,
        _spec: &ResolvedTypestatePolicySpec,
        _context: &PolicyEvaluationContext<'_>,
        _subject_scope: brokk_bifrost_rql_api::structural::search::scope::CodeQueryExecutionScope<
            '_,
        >,
        _budget: &PolicyBudget,
    ) -> Result<TypestateCompilationHashes, TypestateCompilationFailure> {
        Err(TypestateCompilationFailure::incomplete_many_with_work(
            vec![
                PolicyIncompleteReason::PartialDiscovery,
                PolicyIncompleteReason::Cancelled,
                PolicyIncompleteReason::PartialDiscovery,
            ],
            "typestate selector execution was cancelled",
            PolicyWorkReport::try_new(7, 11, 13, 17, 19, 0, 0, 0, Vec::new())
                .expect("valid compilation work report"),
        ))
    }

    fn evaluate_typestate(
        &self,
        _authority: &TypestateProjectionAuthority,
        _policy: &LoadedPolicy,
        _spec: &ResolvedTypestatePolicySpec,
        _context: &PolicyEvaluationContext<'_>,
        _budget: &PolicyBudget,
    ) -> TypestateProjectionPayload {
        unreachable!("incomplete compilation must stop before evaluation")
    }
}

#[test]
fn typestate_compilation_incompleteness_remains_typed_and_non_clean() {
    let (_temp, analyzer) = assembly_analyzer();
    let typestate_source = crate::test_support::typestate_policy_source(
        "test.typestate-assembly",
        "Typestate assembly",
    );
    let registry = policy_registry("test:typestate-incomplete", &typestate_source);
    let policy = registry.policies().next().unwrap();
    let adapter = IncompleteTypestateAdapter;
    let run = DefaultPolicyEvaluator::new()
        .with_typestate(&adapter)
        .evaluate(
            policy,
            &PolicyEvaluationContext {
                acceptance_hint: None,
                analyzer: &analyzer,
                workspace: None,
                flow_state: &brokk_bifrost_flow::FlowWorkspaceState::new(),
                root_memo: None,
                cancellation: None,
                cvss_overlays: &[],
                organizational_risk: &[],
                incremental: None,
                identifier_typos: None,
            },
            &mut PolicyBudget::default(),
        )
        .unwrap();

    assert_eq!(
        run.completion(),
        &PolicyRunCompletion::inconclusive(vec![
            PolicyIncompleteReason::Cancelled,
            PolicyIncompleteReason::PartialDiscovery
        ])
        .expect("canonical reasons")
    );
    assert_eq!(run.diagnostics().len(), 1);
    assert_eq!(run.work().scanned_files(), 7);
    assert_eq!(run.work().scanned_source_bytes(), 11);
    assert_eq!(run.work().fact_nodes(), 13);
    assert_eq!(run.work().pipeline_rows(), 17);
    assert_eq!(run.work().examined_references(), 19);
    assert_eq!(
        run.diagnostics()[0].impact(),
        PolicyDiagnosticImpact::RunIncomplete
    );
}

/// The detail of a typestate `QueryIncomplete` joins every gap the selector
/// recorded, so a scoped JVM run with many unresolved Maven dependencies
/// exceeds the report-prose limit.
struct OverlongIncompleteTypestateAdapter;

impl crate::projection::sealed::TypestateAdapter for OverlongIncompleteTypestateAdapter {}

impl TypestatePolicyEvaluator for OverlongIncompleteTypestateAdapter {
    fn compilation_hashes(
        &self,
        _policy: &LoadedPolicy,
        _spec: &ResolvedTypestatePolicySpec,
        _context: &PolicyEvaluationContext<'_>,
        _subject_scope: brokk_bifrost_rql::structural::search::CodeQueryExecutionScope<'_>,
        _budget: &PolicyBudget,
    ) -> Result<TypestateCompilationHashes, TypestateCompilationFailure> {
        let detail = (0..200)
            .map(|index| format!("jvm.dependency_unresolved: org.example:artifact-{index:03}"))
            .collect::<Vec<_>>()
            .join("; ");
        Err(TypestateCompilationFailure::incomplete_many_with_work(
            vec![PolicyIncompleteReason::PartialDiscovery],
            format!("typestate selector did not execute completely: {detail}"),
            PolicyWorkReport::default(),
        ))
    }

    fn evaluate_typestate(
        &self,
        _authority: &TypestateProjectionAuthority,
        _policy: &LoadedPolicy,
        _spec: &ResolvedTypestatePolicySpec,
        _context: &PolicyEvaluationContext<'_>,
        _budget: &PolicyBudget,
    ) -> TypestateProjectionPayload {
        unreachable!("incomplete compilation must stop before evaluation")
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15532: an over-long typestate incomplete detail left the run with no diagnostics"
)]
fn overlong_typestate_compilation_incompleteness_keeps_a_bounded_explanation() {
    let (_temp, analyzer) = assembly_analyzer();
    let typestate_source = crate::test_support::typestate_policy_source(
        "test.typestate-assembly",
        "Typestate assembly",
    );
    let registry = policy_registry("test:typestate-overlong-incomplete", &typestate_source);
    let policy = registry.policies().next().unwrap();
    let run = DefaultPolicyEvaluator::new()
        .with_typestate(&OverlongIncompleteTypestateAdapter)
        .evaluate(
            policy,
            &PolicyEvaluationContext {
                acceptance_hint: None,
                analyzer: &analyzer,
                workspace: None,
                flow_state: &brokk_bifrost_flow::FlowWorkspaceState::new(),
                root_memo: None,
                cancellation: None,
                cvss_overlays: &[],
                organizational_risk: &[],
                incremental: None,
                identifier_typos: None,
            },
            &mut PolicyBudget::default(),
        )
        .unwrap();

    assert_eq!(
        run.completion(),
        &PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PartialDiscovery])
            .expect("canonical reasons")
    );
    assert!(!run.diagnostics_truncated());
    assert_eq!(run.diagnostics().len(), 1);
    let message = run.diagnostics()[0].message();
    assert!(
        message.starts_with("typestate selector did not execute completely: "),
        "{message}"
    );
    assert!(message.ends_with(" [truncated]"), "{message}");
    assert_eq!(message.len(), crate::finding::MAX_REPORT_PROSE_BYTES);
}

#[test]
fn active_close_match_shard_preserves_typestate_completion_and_exact_only_bytes() {
    let (_temp, analyzer) = assembly_analyzer();
    let source = crate::test_support::typestate_policy_source(
        "test.typestate-close-match",
        "Typestate close match",
    );
    let registry = policy_registry("test:typestate-close-match", &source);
    let policy = registry.policies().next().unwrap();
    let adapter = IncompleteTypestateAdapter;
    let flow_state = brokk_bifrost_flow::FlowWorkspaceState::new();
    let context = PolicyEvaluationContext {
        acceptance_hint: None,
        analyzer: &analyzer,
        workspace: None,
        flow_state: &flow_state,
        root_memo: None,
        cancellation: None,
        cvss_overlays: &[],
        organizational_risk: &[],
        incremental: None,
        identifier_typos: None,
    };
    let exact = DefaultPolicyEvaluator::new()
        .with_typestate(&adapter)
        .evaluate(policy, &context, &mut PolicyBudget::default())
        .unwrap();
    let absent = DefaultPolicyEvaluator::new()
        .with_typestate(&adapter)
        .with_semantic_model_input(SemanticModelInput::Activation(
            SemanticModelActivationRead::for_test(None, SemanticModelOverlayStatus::NoModels),
        ))
        .evaluate(policy, &context, &mut PolicyBudget::default())
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&exact).unwrap(),
        serde_json::to_vec(&absent).unwrap()
    );

    let marked = DefaultPolicyEvaluator::new()
        .with_typestate(&adapter)
        .with_semantic_model_input(SemanticModelInput::Activation(
            SemanticModelActivationRead::for_test(
                Some(crate::test_support::close_match_snapshot()),
                SemanticModelOverlayStatus::Ready,
            ),
        ))
        .evaluate(policy, &context, &mut PolicyBudget::default())
        .unwrap();
    assert_eq!(marked.completion(), exact.completion());
}

#[test]
fn duplicate_taint_projection_fails_but_preserves_unrelated_strong_positive() {
    let (_temp, analyzer) = assembly_analyzer();
    let registry = policy_registry("test:taint-assembly", taint_policy_source());
    let policy = registry.policies().next().unwrap();
    let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
    let scenarios = vec![SourceScenarioId::try_new("test", "root").unwrap()];
    let duplicate = raw_taint_projection(
        policy.resolved_taint().unwrap(),
        "sink-duplicate",
        scenarios.clone(),
        false,
    );
    let unique = raw_taint_projection(
        policy.resolved_taint().unwrap(),
        "sink-unique",
        scenarios,
        false,
    );
    let unique_id = PolicyFindingId::from_taint_anchor(
        &policy.definition().metadata.id,
        &unique.pairs[0].anchor,
    );
    let batch = authority.seal_batch(TaintProjectionPayload {
        gap_sites: Default::default(),
        engine: None,
        scope: None,
        projections: vec![duplicate.clone(), unique, duplicate],
        completion: PolicyRunCompletion::Complete,
        diagnostics: Vec::new().into(),
        diagnostics_truncated: false,
        work: PolicyWorkReport::default(),
        authored_arm_closures: Vec::new(),
    });
    let run = assemble_taint_projection_batch(
        policy,
        &authority,
        batch,
        &PolicyEvaluationContext {
            acceptance_hint: None,
            analyzer: &analyzer,
            workspace: None,
            flow_state: &brokk_bifrost_flow::FlowWorkspaceState::new(),
            root_memo: None,
            cancellation: None,
            cvss_overlays: &[],
            organizational_risk: &[],
            incremental: None,
            identifier_typos: None,
        },
        &PolicyBudget::default(),
    )
    .unwrap();

    assert!(matches!(
        run.completion(),
        PolicyRunCompletion::Failed { reasons }
            if reasons == &[PolicyFailureReason::InternalInvariant]
    ));
    assert_eq!(run.findings().len(), 1);
    assert_eq!(run.findings()[0].id(), unique_id);
}

#[test]
fn taint_assembly_keeps_cvss_scenario_display_joined_after_byte_truncation() {
    let (_temp, analyzer) = assembly_analyzer();
    let registry = policy_registry("test:taint-assembly", taint_policy_source());
    let policy = registry.policies().next().unwrap();
    let scenarios = (0..32)
        .map(|index| {
            SourceScenarioId::try_new("test", format!("scenario-{index:03}-{}", "x".repeat(220)))
                .unwrap()
        })
        .collect::<Vec<_>>();
    let adapter = FakeTaintAdapter::complete("sink-scenarios", scenarios, true);
    let evaluator = DefaultPolicyEvaluator::new().with_taint(&adapter);
    let context = PolicyEvaluationContext {
        acceptance_hint: None,
        analyzer: &analyzer,
        workspace: None,
        flow_state: &brokk_bifrost_flow::FlowWorkspaceState::new(),
        root_memo: None,
        cancellation: None,
        cvss_overlays: &[],
        organizational_risk: &[],
        incremental: None,
        identifier_typos: None,
    };
    let mut baseline_budget = PolicyBudget::default();
    let baseline = evaluator
        .evaluate(policy, &context, &mut baseline_budget)
        .unwrap();
    let baseline_finding = &baseline.findings()[0];
    let baseline_cvss = baseline_finding.cvss().unwrap();
    let non_cvss_bytes = baseline_finding
        .evidence()
        .retained_size()
        .saturating_add(baseline_finding.classification().retained_size())
        .saturating_add(baseline_finding.proof().retained_size());
    let evidence_cap = non_cvss_bytes
        .saturating_add(baseline_cvss.retained_size())
        .saturating_sub(1);
    let mut budget = PolicyBudget::builder()
        .with_max_evidence_bytes_per_finding(evidence_cap)
        .unwrap()
        .build()
        .unwrap();
    let run = evaluator.evaluate(policy, &context, &mut budget).unwrap();
    let finding = &run.findings()[0];
    let PolicyFindingEvidence::Taint { evidence } = finding.evidence() else {
        panic!("expected taint evidence");
    };
    let cvss = finding
        .cvss()
        .expect("CVSS retained under reduced headroom");
    assert!(cvss.has_truncated_source_scenarios());
    assert!(
        finding
            .completeness()
            .reasons()
            .contains(&FindingIncompleteReason::SourceScenariosTruncated)
    );
    assert!(cvss.variants().iter().all(|variant| {
        variant
            .source_scenarios()
            .iter()
            .all(|scenario| evidence.source_scenarios().contains(scenario))
    }));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12105: successful attribution detail shedding must retain a run-level cause"
)]
fn taint_finding_that_fits_sheds_attribution_detail_instead_of_dropping() {
    let (_temp, analyzer) = assembly_analyzer();
    let registry = policy_registry("test:taint-assembly", taint_policy_source());
    let policy = registry.policies().next().unwrap();
    let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
    let scenarios = vec![SourceScenarioId::try_new("test", "root").unwrap()];
    let contributors = (0..3)
        .map(|index| ModelAttributionContributor {
            role: ModelAttributionRole::ReadDependency,
            pack_digest: "a".repeat(64),
            record_id: format!("active-pack-{index}-{}", "r".repeat(512)),
            built_from: "0.8.1".to_owned(),
            resolved: "0.8.2".to_owned(),
            direction: "older_artifact".to_owned(),
            mismatch_kinds: vec!["version_nearby".to_owned()],
            selection_rule_id: "cargo-compatible-nearest".to_owned(),
            selection_rule_version: 1,
        })
        .collect::<Vec<_>>();
    let full = ModelAttribution::from_full(contributors, crate::MAX_MODEL_ATTRIBUTION_CONTRIBUTORS);
    assert!(full.contributors_complete);
    let zero_detail = full.without_detail();
    assert!(zero_detail.approximate);
    assert!(zero_detail.contributors.is_empty());
    assert!(!zero_detail.contributors_complete);
    assert_eq!(zero_detail.omitted_at_least, 3);
    zero_detail.validate().unwrap();
    let context = PolicyEvaluationContext {
        acceptance_hint: None,
        analyzer: &analyzer,
        workspace: None,
        flow_state: &brokk_bifrost_flow::FlowWorkspaceState::new(),
        root_memo: None,
        cancellation: None,
        cvss_overlays: &[],
        organizational_risk: &[],
        incremental: None,
        identifier_typos: None,
    };
    let assemble = |attribution: Option<ModelAttribution>, budget: &PolicyBudget| {
        let mut projection = raw_taint_projection(
            policy.resolved_taint().unwrap(),
            "sink-attribution",
            scenarios.clone(),
            false,
        );
        projection.pairs[0].model_attribution = attribution;
        assemble_taint_projection_batch(
            policy,
            &authority,
            authority.seal_batch(TaintProjectionPayload {
                gap_sites: Default::default(),
                engine: None,
                scope: None,
                projections: vec![projection],
                completion: PolicyRunCompletion::Complete,
                diagnostics: Vec::new().into(),
                diagnostics_truncated: false,
                work: PolicyWorkReport::default(),
                authored_arm_closures: Vec::new(),
            }),
            &context,
            budget,
        )
        .unwrap()
    };
    let with_cap = |cap: usize| {
        PolicyBudget::builder()
            .with_max_evidence_bytes_per_finding(cap)
            .unwrap()
            .build()
            .unwrap()
    };
    let unmarked = assemble(None, &PolicyBudget::default());
    let base = &unmarked.findings()[0];
    // Evidence selection depends on the cap, so find the smallest cap at which
    // the unmarked finding survives instead of measuring it under another one.
    let (mut low, mut high) = (0, 1 << 16);
    while low < high {
        let middle = low + (high - low) / 2;
        if assemble(None, &with_cap(middle)).findings().is_empty() {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    // The finding fits with the zero-detail marker and not with the full list.
    assert!(zero_detail.retained_size() < full.retained_size());
    let budget = with_cap(low + zero_detail.retained_size());
    assert_eq!(assemble(None, &budget).findings().len(), 1);
    assert!(
        base.clone()
            .with_model_attribution(Some(full.clone()), &budget)
            .unwrap_err()
            .is_budget_limit_exceeded()
    );
    let run = assemble(Some(full), &budget);
    assert!(
        matches!(run.completion(), PolicyRunCompletion::Inconclusive { reasons, .. }
        if reasons == &[PolicyIncompleteReason::ReportRetentionBudget])
    );
    assert!(
        run.diagnostic_causes()
            .iter()
            .any(|cause| cause.execution_cause()
                == crate::finding::PolicyDiagnosticExecutionCause::DetailRetention)
    );
    assert!(
        run.budget_refusals()
            .iter()
            .any(|lane| lane == "policy/retained_report_bytes")
    );
    assert_eq!(run.work().omitted_findings_lower_bound(), 0);
    assert_eq!(run.findings().len(), 1);
    assert_eq!(run.findings()[0].id(), base.id());
    assert_eq!(run.findings()[0].model_attribution(), Some(&zero_detail));
}

#[test]
fn terminal_adapter_completion_survives_secondary_overlay_budget() {
    let (_temp, analyzer) = assembly_analyzer();
    let registry = policy_registry("test:taint-assembly", taint_policy_source());
    let policy = registry.policies().next().unwrap();
    let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
    let projection = raw_taint_projection(
        policy.resolved_taint().unwrap(),
        "sink-terminal",
        vec![SourceScenarioId::try_new("test", "root").unwrap()],
        false,
    );
    let overlays = vec![OrganizationalRiskOverlay {
        scope: PolicyOverlayScope::AllFindings,
        assessment: risk("high", &["terminal"]),
    }];
    let budget = PolicyBudget::builder()
        .with_max_organizational_risk_overlays(0)
        .unwrap()
        .build()
        .unwrap();
    let run = assemble_taint_projection_batch(
        policy,
        &authority,
        authority.seal_batch(TaintProjectionPayload {
            gap_sites: Default::default(),
            engine: None,
            scope: None,
            projections: vec![projection],
            completion: PolicyRunCompletion::Failed {
                reasons: vec![PolicyFailureReason::WorkspaceIo],
            },
            diagnostics: Vec::new().into(),
            diagnostics_truncated: false,
            work: PolicyWorkReport::default(),
            authored_arm_closures: Vec::new(),
        }),
        &PolicyEvaluationContext {
            acceptance_hint: None,
            analyzer: &analyzer,
            workspace: None,
            flow_state: &brokk_bifrost_flow::FlowWorkspaceState::new(),
            root_memo: None,
            cancellation: None,
            cvss_overlays: &[],
            organizational_risk: &overlays,
            incremental: None,
            identifier_typos: None,
        },
        &budget,
    )
    .unwrap();

    assert!(matches!(
        run.completion(),
        PolicyRunCompletion::Failed { reasons }
            if reasons == &[PolicyFailureReason::WorkspaceIo]
    ));
    assert_eq!(run.findings().len(), 1);
}

#[test]
fn organizational_risk_uses_scope_partial_order_and_shared_ref_retention() {
    let policy_id = PolicyId::new("test.risk").unwrap();
    let anchor = MatchFindingAnchor::strong(
        MatchResultDomain::File,
        WorkspaceRelativePath::new("src/test.rs").unwrap(),
        None,
        None,
        0,
    )
    .unwrap();
    let finding_id = PolicyFindingId::from_match_anchor(&policy_id, &anchor);
    let scenario = SourceScenarioId::try_new("test", "scenario").unwrap();
    let policy_risk = risk("high", &["shared", "policy"]);
    let overlays = vec![
        OrganizationalRiskOverlay {
            scope: PolicyOverlayScope::AllFindings,
            assessment: risk("low", &["all"]),
        },
        OrganizationalRiskOverlay {
            scope: PolicyOverlayScope::Policy {
                policy_id: policy_id.clone(),
            },
            assessment: policy_risk.clone(),
        },
        OrganizationalRiskOverlay {
            scope: PolicyOverlayScope::Finding { finding_id },
            assessment: policy_risk.clone(),
        },
    ];
    assert!(matches!(
        reduce_organizational_risk(
            &overlays,
            &policy_id,
            &finding_id,
            std::slice::from_ref(&scenario),
            &PolicyBudget::default(),
        ),
        OrganizationalRiskReduction::Selected(Some(value)) if value == policy_risk
    ));

    let mut conflicting = overlays;
    conflicting.push(OrganizationalRiskOverlay {
        scope: PolicyOverlayScope::SourceScenario {
            scenario_id: scenario,
        },
        assessment: risk("critical", &["scenario"]),
    });
    assert!(matches!(
        reduce_organizational_risk(
            &conflicting,
            &policy_id,
            &finding_id,
            &[],
            &PolicyBudget::default(),
        ),
        OrganizationalRiskReduction::Selected(Some(_))
    ));
    let scenario = SourceScenarioId::try_new("test", "scenario").unwrap();
    assert!(matches!(
        reduce_organizational_risk(
            &conflicting,
            &policy_id,
            &finding_id,
            std::slice::from_ref(&scenario),
            &PolicyBudget::default(),
        ),
        OrganizationalRiskReduction::Conflict
    ));

    let scenario_a = SourceScenarioId::try_new("test", "scenario-a").unwrap();
    let scenario_b = SourceScenarioId::try_new("test", "scenario-b").unwrap();
    let mismatched_scenarios = vec![
        OrganizationalRiskOverlay {
            scope: PolicyOverlayScope::FindingScenario {
                finding: finding_id,
                scenario: scenario_a.clone(),
            },
            assessment: risk("high", &["finding-scenario"]),
        },
        OrganizationalRiskOverlay {
            scope: PolicyOverlayScope::SourceScenario {
                scenario_id: scenario_b.clone(),
            },
            assessment: risk("critical", &["source-scenario"]),
        },
    ];
    assert!(matches!(
        reduce_organizational_risk(
            &mismatched_scenarios,
            &policy_id,
            &finding_id,
            &[scenario_a, scenario_b],
            &PolicyBudget::default(),
        ),
        OrganizationalRiskReduction::Conflict
    ));

    let mut retained = vec![EvidenceRef::try_new("risk", "shared").unwrap()];
    let budget = PolicyBudget::builder()
        .with_max_evidence_refs_per_finding(2)
        .unwrap()
        .build()
        .unwrap();
    let (filtered, omitted) = retain_organizational_risk_evidence(
        Some(risk("high", &["shared", "policy", "third"])),
        &mut retained,
        &budget,
    );
    assert_eq!(omitted.len(), 1);
    assert_eq!(filtered.unwrap().evidence_refs().len(), 2);
    assert_eq!(retained.len(), 2);
    assert_eq!(
        combined_evidence_omission_lower_bound(0, &omitted, &omitted),
        1
    );
}

#[test]
fn classified_match_finding_over_host_evidence_cap_is_omitted_not_failed() {
    let source = r#"export function run() {
    alpha();
}
"#;
    let budget = PolicyBudget::builder()
        .with_max_evidence_bytes_per_finding(0)
        .unwrap()
        .build()
        .unwrap();
    let run = classified_match_run(source, budget);
    assert!(run.findings().is_empty());
    assert!(matches!(
        run.completion(),
        PolicyRunCompletion::Inconclusive { reasons, .. }
            if reasons.contains(&PolicyIncompleteReason::ReportRetentionBudget)
    ));
    assert_eq!(run.work().omitted_findings_lower_bound(), 1);
    assert!(
        run.diagnostics().iter().any(|diagnostic| {
            diagnostic.code() == &PolicyDiagnosticCode::ReportRetentionBudget
        })
    );
}

/// #2779 regression, the policy-level case: a match policy whose selector
/// query matches more rows than the host's findings cap must end
/// Inconclusive with a diagnostics list that names the truncation
/// (`QueryResultLimit`, from the RQL `ResultLimitReached` diagnostic), not a
/// bare, unexplained reason with an empty diagnostics list -- the OWASP xss
/// category's actual failure mode.
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#2779: omitted classified findings must report the truncation reason"
)]
fn classified_match_run_over_findings_cap_names_the_truncation() {
    let mut source = String::new();
    for index in 0..10 {
        source.push_str(&format!("export function caller{index}() {{ alpha(); }}\n"));
    }
    let budget = PolicyBudget::builder()
        .with_max_findings(3)
        .unwrap()
        .build()
        .unwrap();
    let run = classified_match_run(&source, budget);

    assert!(
        matches!(
            run.completion(),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::QueryResultLimit)
        ),
        "completion: {:?}",
        run.completion()
    );
    assert!(
        !run.diagnostics().is_empty(),
        "an inconclusive run over the findings cap must name the truncation"
    );
    assert!(
        run.diagnostics().iter().any(|diagnostic| matches!(
            diagnostic.code(),
            PolicyDiagnosticCode::CodeQuery {
                code
            } if code.raw_code() == CodeQueryDiagnosticCode::ResultLimitReached
        )),
        "diagnostics: {:?}",
        run.diagnostics()
    );
}

#[test]
fn scenario_display_prefix_selection_is_logarithmic_and_maximal() {
    let calls = std::cell::Cell::new(0_usize);
    let (evidence, omitted) =
        largest_fitting_future_evidence_prefix(16_384, 16_384, 100, |retained, _, _| {
            calls.set(calls.get().saturating_add(1));
            Ok(SizedEvidence(retained))
        })
        .unwrap()
        .unwrap();

    assert_eq!(evidence.retained_size(), 100);
    assert_eq!(omitted, 16_284);
    assert!(calls.get() <= 15);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11321: refusal telemetry was added after selecting a byte-bounded run"
)]
fn aggregate_report_cap_omits_a_stable_finding_prefix() {
    let single_source = r#"export function run() {
    alpha();
}
"#;
    let single_baseline = classified_match_run(single_source, PolicyBudget::default());
    assert_eq!(single_baseline.findings().len(), 1);
    let single_cap = single_baseline.retained_size().saturating_sub(1);
    let single_budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(single_cap)
        .unwrap()
        .build()
        .unwrap();
    let single = classified_match_run(single_source, single_budget);
    assert!(single.findings().is_empty());
    assert!(single.retained_size() <= single_cap);
    assert!(
        single
            .budget_refusals()
            .iter()
            .any(|lane| lane == "policy/retained_report_bytes")
    );
    assert_eq!(single.work().omitted_findings_lower_bound(), 1);

    let multi_source = r#"export function run() {
    alpha();
    alpha();
}
"#;
    let multi_baseline = classified_match_run(multi_source, PolicyBudget::default());
    assert_eq!(multi_baseline.findings().len(), 2);
    let multi_cap = multi_baseline.retained_size().saturating_sub(1);
    let multi_budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(multi_cap)
        .unwrap()
        .build()
        .unwrap();
    let multi = classified_match_run(multi_source, multi_budget);
    assert!(multi.findings().len() < multi_baseline.findings().len());
    assert!(multi.retained_size() <= multi_cap);
    let mut baseline_ids = multi_baseline
        .findings()
        .iter()
        .map(PolicyFinding::id)
        .collect::<Vec<_>>();
    baseline_ids.sort();
    let mut retained_ids = multi
        .findings()
        .iter()
        .map(PolicyFinding::id)
        .collect::<Vec<_>>();
    retained_ids.sort();
    assert_eq!(retained_ids, baseline_ids[..retained_ids.len()].to_vec(),);
    assert!(matches!(
        multi.completion(),
        PolicyRunCompletion::Inconclusive { reasons, .. }
            if reasons.contains(&PolicyIncompleteReason::ReportRetentionBudget)
    ));
}

#[test]
fn cvss_overlay_hash_uses_canonical_labels_and_utc_time() {
    let metadata = |assessed_at: &str, rationale: &str| {
        CvssOverlayEvidenceMetadata::try_new(
            vec![EvidenceRef::try_new("feed", "record-17").expect("evidence ref")],
            rationale.to_string(),
            vec!["applies to production".to_string()],
            "test-feed".to_string(),
            assessed_at.to_string(),
            CvssEvidenceScope::Global,
            Some(CvssExternalArtifactHash::from_bytes([23; 32])),
        )
        .expect("metadata")
    };
    let metric = CvssMetric::Threat {
        metric: CvssThreatMetric::E,
    };
    let value = CvssMetricValue::try_new(metric, CvssMetricValueToken::A).expect("value");
    let local = CvssThreatOverlayEvidence::try_new(
        CvssThreatMetric::E,
        value,
        metadata("2026-07-18T12:34:56+02:00", "trusted feed record"),
    )
    .expect("local-time evidence");
    let utc = CvssThreatOverlayEvidence::try_new(
        CvssThreatMetric::E,
        value,
        metadata("2026-07-18T10:34:56Z", "trusted feed record"),
    )
    .expect("UTC evidence");
    let changed = CvssThreatOverlayEvidence::try_new(
        CvssThreatMetric::E,
        value,
        metadata("2026-07-18T10:34:56Z", "different trusted feed record"),
    )
    .expect("changed evidence");

    assert_eq!(local.metadata().assessed_at(), "2026-07-18T10:34:56Z");
    assert_eq!(local.content_hash(), utc.content_hash());
    assert_ne!(local.content_hash(), changed.content_hash());
    assert_eq!(CvssEvidenceBasis::ThreatFeed.label(), "threat_feed");
    assert_eq!(
        cvss_evidence_scope_labels(CvssEvidenceScope::System {
            system: CvssSystemScope::SubsequentSystem,
        }),
        ("system", Some("subsequent_system"))
    );
}

#[test]
#[hardwon("#13920: kind function silently excluded Rust methods with no advisory")]
fn step_produced_no_rows_advisory_is_dropped_from_policy_diagnostics() {
    let empty_step = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::StepProducedNoRows,
        impact: CodeQueryDiagnosticImpact::Advisory,
        branch: Vec::new(),
        language: "workspace",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("step `filter` rejected all 1 input row(s)"),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        step_index: Some(1),
        step_op: Some("filter".to_string()),
        no_rows_reason: Some(
            brokk_bifrost_rql_api::structural::results::CodeQueryStepNoRowsReason::AllInputsFiltered,
        ),
        cause_codes: Vec::new(),
    });
    let mut kind_excluded = empty_step.clone();
    kind_excluded.code = CodeQueryDiagnosticCode::KindExcludedName;
    kind_excluded.step_index = None;
    kind_excluded.step_op = None;
    kind_excluded.no_rows_reason = None;
    let adapted = adapt_query_diagnostics(&[empty_step, kind_excluded], 8, 64);
    assert!(adapted.diagnostics.is_empty());
    assert!(!adapted.truncated);
    assert!(!adapted.adaptation_failed);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13919: a dead where entry silently dropped files inside an OR group"
)]
fn where_pattern_advisory_is_dropped_from_policy_diagnostics() {
    let dead_entry = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::WherePatternMatchedNoFiles,
        impact: CodeQueryDiagnosticImpact::Advisory,
        branch: Vec::new(),
        language: "workspace",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "the `where` entry `missing/**` matches no analyzed file",
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    });
    let adapted = adapt_query_diagnostics(&[dead_entry], 8, 64);
    assert!(adapted.diagnostics.is_empty());
    assert!(!adapted.truncated);
    assert!(!adapted.adaptation_failed);
}

#[test]
fn broad_advisory_stays_complete_and_untruncated_capability_gap_is_inconclusive() {
    let broad = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::BroadQuery,
        impact: CodeQueryDiagnosticImpact::Advisory,
        branch: Vec::new(),
        language: "workspace",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("broad query"),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    });
    assert!(certainty_reasons(std::slice::from_ref(&broad), &[], false).is_empty());
    assert!(incomplete_reasons(&CodeQueryCompletion::Complete).is_empty());
    for (code, label) in [
        (
            CodeQueryDiagnosticCode::UsesCandidateUnavailable,
            "uses_candidate_unavailable",
        ),
        (
            CodeQueryDiagnosticCode::UsesCandidateIncomplete,
            "uses_candidate_incomplete",
        ),
        (
            CodeQueryDiagnosticCode::UsesCandidateUnresolved,
            "uses_candidate_unresolved",
        ),
        (
            CodeQueryDiagnosticCode::UsesReferenceProjectionMissing,
            "uses_projection_missing",
        ),
        (
            CodeQueryDiagnosticCode::UsesDefinitionProjectionMissing,
            "uses_projection_missing",
        ),
        (
            CodeQueryDiagnosticCode::UsesInverseUnconfirmed,
            "uses_inverse_unconfirmed",
        ),
        (
            CodeQueryDiagnosticCode::UsesIndexedSourceUnavailable,
            "uses_source_unavailable",
        ),
        (
            CodeQueryDiagnosticCode::UsesTargetRangeUnavailable,
            "uses_source_unavailable",
        ),
    ] {
        let completion = CodeQueryCompletion::Incomplete { codes: vec![code] };
        assert_eq!(incomplete_reasons(&completion)[0].label(), label);
    }

    // A policy run drops the advisory entirely: it measures the execution that
    // raised it, and only a whole execution can raise it, so forwarding it
    // would make a sliced run and a full run differ in report bytes and at the
    // retention boundary.
    let adapted = adapt_query_diagnostics(&[broad], 8, 64);
    assert!(adapted.diagnostics.is_empty());
    assert!(!adapted.truncated);
    assert!(!adapted.adaptation_failed);

    let completion = CodeQueryCompletion::Incomplete {
        codes: vec![CodeQueryDiagnosticCode::UnsupportedStructuralFeature],
    };
    assert_eq!(
        incomplete_reasons(&completion),
        vec![PolicyIncompleteReason::CapabilityIncomplete]
    );
}

#[test]
fn secondary_incomplete_cause_does_not_corrupt_terminal_completion() {
    let mut completion = PolicyRunCompletion::Failed {
        reasons: vec![PolicyFailureReason::WorkspaceIo],
    };
    let mut diagnostics = PolicyDiagnostics::new();
    let mut diagnostics_truncated = false;

    record_run_incomplete(
        &mut completion,
        &mut diagnostics,
        &mut diagnostics_truncated,
        PolicyIncompleteReason::ReportRetentionBudget,
        "secondary report budget",
        &PolicyBudget::default(),
    );

    assert!(matches!(
        completion,
        PolicyRunCompletion::Failed { reasons }
            if reasons == vec![PolicyFailureReason::WorkspaceIo]
    ));
    assert!(diagnostics.is_empty());
    assert!(!diagnostics_truncated);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12312: overlong policy prose must be rejected at the report boundary"
)]
fn policy_diagnostic_rejects_overlong_plain_prose() {
    let result = PolicyDiagnostic::try_new(
        PolicyDiagnosticCode::EvaluationFailure,
        PolicyDiagnosticSeverity::Warning,
        PolicyDiagnosticImpact::RunIncomplete,
        "x".repeat(4_097),
        None,
        Vec::new(),
        crate::RelatedLocationOmissions::Known(0),
    );
    assert!(matches!(result, Err(ReportValueError::ProseTooLong { .. })));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#6522: receipt-only cross-domain gaps remain RUN without diagnostics"
)]
fn require_both_receipt_only_gap_is_run_scoped() {
    let query = CodeQuery::from_sexp(r#"(require-both :code (language javascript (function)) :configuration (configuration-facts :format json :node-kind scalar))"#).unwrap();
    let execution = adapt_match_execution(
        &PolicyId::new("test.cross-domain-gap").unwrap(),
        &query,
        &GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown),
        &Default::default(),
        BindingOutputClass::DirectOnly,
        false,
        None,
        Vec::new(),
        Vec::new(),
        &[],
        CodeQueryCompletion::Complete,
        CodeQueryExecutionWork::default(),
        None,
        &PolicyBudget::default(),
    );
    assert_eq!(
        execution.completion.inconclusive_scope(),
        Some(&InconclusiveScope::Run)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#6522: receipt-only reachability source gaps cannot certify absence"
)]
fn reachability_receipt_only_source_gap_is_run_scoped() {
    let query = CodeQuery::from_sexp(r#"(call-reachability :sources (language rust (function :name "missing")) :sinks (language rust (call)))"#).unwrap();
    let execution = adapt_match_execution(
        &PolicyId::new("test.reachability-source-gap").unwrap(),
        &query,
        &GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown),
        &Default::default(),
        BindingOutputClass::DirectOnly,
        false,
        None,
        Vec::new(),
        Vec::new(),
        &[],
        CodeQueryCompletion::Complete,
        CodeQueryExecutionWork::default(),
        None,
        &PolicyBudget::default(),
    );
    assert_eq!(
        execution.completion.inconclusive_scope(),
        Some(&InconclusiveScope::Run)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12312: oversized row-predicate diagnostics failed policy admission"
)]
fn bounded_row_predicate_diagnostic_remains_typed_incomplete() {
    let sites = (0..512)
        .map(|i| format!("statement-{i}: control evidence is incomplete"))
        .collect::<Vec<_>>();
    let message = brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
        format_args!("row predicate is undecided; withheld sites: {sites:?}"),
        format_args!("row predicate is undecided; withheld sites"),
        sites.iter(),
    );
    assert!(message.contains("total_items=512"));
    assert!(message.contains("omitted_items="));
    let diagnostic = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
        code: CodeQueryDiagnosticCode::RowPredicateUndecided,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        related: Vec::new(),
        source: None,
        branch: Vec::new(),
        language: "workspace",
        message: message.clone(),
        exhausted_roots: Vec::new(),
        withheld_rows_path: Some("fixture.rs".into()),
        origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
    });
    let execution = adapt_match_execution(
        &PolicyId::new("test.predicate-diagnostic").unwrap(),
        &CodeQuery::from_sexp("(language rust (function))").unwrap(),
        &GapReceipt::Gap(brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown),
        &Default::default(),
        BindingOutputClass::DirectOnly,
        false,
        None,
        Vec::new(),
        Vec::new(),
        &[diagnostic],
        CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::RowPredicateUndecided],
        },
        CodeQueryExecutionWork::default(),
        None,
        &PolicyBudget::default(),
    );
    assert!(
        matches!(execution.completion, PolicyRunCompletion::Inconclusive { ref reasons, .. }
        if !reasons.contains(&PolicyIncompleteReason::ReportRetentionBudget))
    );
    assert!(!execution.diagnostics_truncated);
    assert_eq!(execution.diagnostics.len(), 1);
    assert!(matches!(
        execution.diagnostics[0].code(),
        PolicyDiagnosticCode::CodeQuery { .. }
    ));
    assert_eq!(execution.diagnostics[0].message(), message.as_str());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#6638+#12936: repeated refusals must retain bounded subjects without changing admission"
)]
fn retained_query_diagnostics_are_a_function_of_the_set_raised() {
    let diagnostic = |message: &str| {
        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Provider,
            ),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "python",
            message: brokk_bifrost_core::bounded_prose!("{message}"),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        })
    };
    // Refusal subjects preserve that same set and admission at every evidence
    // cap, including zero. Reversed producer order must keep the same sites.
    let mut subjects = (0..5).rev().map(|offset| {
        let mut value = diagnostic("call_bindings did not establish complete actual-to-formal coverage");
        let source = brokk_bifrost_rql_api::structural::results::CodeQuerySourceSpan {
            path: if offset == 4 { "z.py" } else { "a.py" }.into(),
            range: brokk_bifrost_rql_api::structural::results::CodeQueryRange {
                start_line: 1, start_column: offset + 1,
                end_line: 1, end_column: offset + 2,
            },
            start_byte: offset, end_byte: offset + 1,
        };
        // Query branches retain provenance without spending policy slots.
        value.branch = vec![offset % 2];
        value.source = Some(source.clone());
        value.related = vec![brokk_bifrost_rql_api::structural::results::CodeQueryRelatedSource {
            source, label: "call-binding refusal: binding=[UnresolvedTarget]; dispatch=Provider; receiver=Unknown".into(),
        }];
        value
    }).collect::<Vec<_>>();
    let baseline = adapt_query_diagnostics(
        &[diagnostic(
            "call_bindings did not establish complete actual-to-formal coverage",
        )],
        1,
        0,
    );
    for cap in [0, 1, 2, 4, 8] {
        let result = adapt_query_diagnostics(&subjects, 1, cap);
        assert_eq!(result.diagnostics.len(), 1);
        assert_eq!(result.truncated, baseline.truncated);
        assert_eq!(result.budget_refusals, baseline.budget_refusals);
        assert_eq!(result.adaptation_failed, baseline.adaptation_failed);
        assert_eq!(
            result.diagnostics.causes().iter().collect::<Vec<_>>(),
            baseline.diagnostics.causes().iter().collect::<Vec<_>>()
        );
        let json = serde_json::to_value(&result.diagnostics[0]).unwrap();
        let primary = result.diagnostics[0].primary().expect("first refused call");
        assert_eq!(primary.path(), "a.py");
        assert_eq!(primary.byte_span().unwrap().start(), 0);
        assert_eq!(result.diagnostics[0].related().len(), cap.min(4));
        assert_eq!(
            json["omitted_related_locations_lower_bound"],
            4usize.saturating_sub(cap)
        );
        assert!(result.diagnostics[0].message().contains("UnresolvedTarget"));
        subjects.reverse();
        let rerun = adapt_query_diagnostics(&subjects, 1, cap);
        assert_eq!(result.diagnostics, rerun.diagnostics);
        assert_eq!(result.diagnostics.causes(), rerun.diagnostics.causes());
    }
    // A capped family keeps the original locationless summary rather than
    // attributing all its causes to one refusal. The cap decision stays the
    // same. Invalid portable paths are omissions, never adaptation errors.
    let mut mixed = subjects.clone();
    for item in &mut mixed {
        item.message = brokk_bifrost_core::bounded_prose!("{} another reason", item.message);
    }
    mixed.extend(subjects.iter().cloned());
    let folded = adapt_query_diagnostics(&mixed, 1, 2);
    assert!(folded.truncated);
    assert_eq!(folded.diagnostics.len(), 1);
    assert!(folded.diagnostics[0].primary().is_none());
    assert!(folded.diagnostics[0].related().is_empty());
    assert!(folded.diagnostics[0].refusal_omissions().is_none());
    // Another cause can lose related evidence during the same family fold.
    // Attaching the refusal subset must not replace Unknown with an exact zero.
    let mut other = diagnostic("another semantic analysis gap");
    other.related = subjects
        .iter()
        .take(2)
        .map(|value| {
            let mut related = value.related[0].clone();
            related.label = "other protocol evidence".into();
            related
        })
        .collect();
    let refused = subjects[0].clone();
    let expected = adapt_query_diagnostics(
        &[crate::evaluator::refusal_identity(&refused), other.clone()],
        1,
        2,
    );
    let mixed_family = adapt_query_diagnostics(&[refused, other], 1, 2);
    assert_eq!(&*mixed_family.diagnostics, &*expected.diagnostics);
    assert_eq!(
        mixed_family.diagnostics.causes().iter().collect::<Vec<_>>(),
        expected.diagnostics.causes().iter().collect::<Vec<_>>()
    );
    assert_eq!(mixed_family.truncated, expected.truncated);
    assert_eq!(mixed_family.budget_refusals, expected.budget_refusals);
    let aggregate = &mixed_family.diagnostics[0];
    assert!(aggregate.primary().is_none());
    assert!(aggregate.related().is_empty());
    assert!(aggregate.refusal_omissions().is_none());
    assert_eq!(
        aggregate.omitted_related_locations_lower_bound(),
        crate::RelatedLocationOmissions::Unknown
    );
    for path in ["foo:bar.py", "aux.rs"] {
        let mut invalid = subjects[0].clone();
        invalid.source.as_mut().unwrap().path = path.into();
        invalid.related[0].source.path = path.into();
        let result = adapt_query_diagnostics(&[invalid], 1, 0);
        assert!(!result.adaptation_failed);
        assert!(!result.truncated);
        assert!(result.diagnostics[0].message().contains("UnresolvedTarget"));
        assert_eq!(result.budget_refusals, baseline.budget_refusals);
        assert!(result.diagnostics[0].primary().is_none());
        assert_eq!(
            result.diagnostics[0].omitted_related_locations_lower_bound(),
            crate::RelatedLocationOmissions::Known(1)
        );
    }
    let repeated = diagnostic("dispatch outcome=unknown");
    let later = diagnostic("dispatch outcome=unproven");
    // One producer raises one diagnostic per call site, so a run raises the
    // same message many times before a different one.
    let mut raised = vec![repeated.clone(); 3];
    raised.push(later.clone());
    let adapted = adapt_query_diagnostics(&raised, 2, 64);
    assert!(!adapted.truncated, "two distinct causes fit two slots");
    assert_eq!(
        adapted
            .diagnostics
            .iter()
            .map(PolicyDiagnostic::message)
            .collect::<Vec<_>>(),
        ["dispatch outcome=unknown", "dispatch outcome=unproven"]
    );
    // Exact repeats of a query diagnostic are one occurrence, so a sliced run
    // whose units each raise it counts as the whole run does (#21077).
    let reordered = adapt_query_diagnostics(&[later, repeated.clone(), repeated], 2, 64);
    assert_eq!(reordered.diagnostics[0].family_count(), 1);
    assert_eq!(adapted.diagnostics[0].family_count(), 1);
    assert_eq!(
        serde_json::to_value(reordered.diagnostics.iter().collect::<Vec<_>>()).unwrap(),
        serde_json::to_value(adapted.diagnostics.iter().collect::<Vec<_>>()).unwrap()
    );
    assert_eq!(reordered.truncated, adapted.truncated);
}

#[test]
fn rejected_detailed_row_does_not_hide_later_positive_candidates() {
    let source = r#"export function run() {
    alpha();
    beta();
}
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "app.ts")
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let mut query = CodeQuery::from_json(&json!({ "match": { "kind": "call" } })).expect("query");
    query.result_detail = CodeQueryResultDetail::Full;
    let detailed = execute_code_query_detailed(
        &analyzer,
        &query,
        PolicyBudget::default().query_limits(),
        None,
    );
    assert_eq!(detailed.result.results.len(), 2);
    assert_eq!(detailed.evidence.len(), 2);
    let query_diagnostics = detailed.result.diagnostics.clone();
    let results = detailed.result.results;
    let mut evidence = detailed.evidence;
    let retained_span = evidence[1].byte_span.clone();
    evidence[0].domain = DetailedCodeQueryDomain::ReceiverAnalysis;

    let adapted = adapt_match_candidates(
        &PolicyId::new("test.partial-row-conversion").expect("policy id"),
        BindingOutputClass::DirectOnly,
        results.iter().map(UnitRowItem::project).collect(),
        evidence.iter().map(UnitRowEvidence::project).collect(),
        query_diagnostics.semantic(),
    );

    assert!(adapted.conversion_failed);
    assert_eq!(adapted.omitted_findings_lower_bound, 1);
    assert_eq!(adapted.candidates.len(), 1);
    assert_eq!(
        adapted.candidates[0]
            .location
            .byte_span()
            .map(|span| span.start()..span.end()),
        retained_span.map(|span| {
            u64::try_from(span.start).expect("start")..u64::try_from(span.end).expect("end")
        })
    );
}

#[test]
fn cancellation_after_query_rows_retains_partial_match_candidates() {
    let source = r#"export function caller() {
    alpha();
    beta();
    gamma();
}
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "app.ts")
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({ "match": { "kind": "call" } })).expect("query");
    let policy_id = PolicyId::new("test.partial-cancellation").expect("policy id");

    let evaluated = (2..96)
        .find_map(|checks| {
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let evaluated = evaluate_match_query_candidates(
                &policy_id,
                false,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &analyzer,
                None,
                &query,
                &PolicyBudget::default(),
                Some(&cancellation),
            );
            (matches!(
                evaluated.completion,
                PolicyRunCompletion::Inconclusive { ref reasons, .. }
                    if reasons.contains(&PolicyIncompleteReason::Cancelled)
            ) && !evaluated.candidates.is_empty()
                && evaluated.candidates.len() < 3)
                .then_some(evaluated)
        })
        .expect("deterministic cancellation retains some positive candidates");

    assert!(!evaluated.candidates.is_empty());
    assert!(evaluated.candidates.len() < 3);
    assert_eq!(
        evaluated.work.retained_findings(),
        evaluated.candidates.len() as u64
    );
}

#[test]
fn value_transfers_is_not_a_match_policy_terminal_domain() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), "app.ts");
    file.write("export function target(payload: string) { return payload; }\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "function", "name": "target" },
        "steps": [{ "op": "procedure_of" }, { "op": "value_transfers" }]
    }))
    .expect("query");
    let evaluated = evaluate_match_query_candidates(
        &PolicyId::new("test.value-transfers").expect("policy id"),
        false,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &analyzer,
        None,
        &query,
        &PolicyBudget::default(),
        None,
    );
    assert!(matches!(
        evaluated.completion,
        PolicyRunCompletion::Failed { ref reasons }
            if reasons.contains(&PolicyFailureReason::InvalidExecutionPlan)
    ));
    assert!(evaluated.candidates.is_empty());
    assert_eq!(evaluated.work.pipeline_rows(), 0);
}

#[test]
fn match_candidate_conversion_accepts_positive_domains_and_rejects_receiver_terminal() {
    let source = r#"export function target(payload: string) { return payload; }
export function caller() { return target("secret"); }
class Service { run() {} }
export function invoke(service: Service) { service.run(); }
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), "app.ts");
    file.write(source).expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let policy_id = PolicyId::new("test.match-domains").expect("policy id");
    let cases = [
        json!({ "match": { "kind": "function", "name": "target" } }),
        json!({
            "match": { "kind": "function", "name": "target" },
            "steps": [{ "op": "enclosing_decl" }]
        }),
        json!({
            "match": { "kind": "function", "name": "target" },
            "steps": [
                { "op": "enclosing_decl" },
                { "op": "references_of", "proof": "proven" }
            ]
        }),
        json!({
            "match": { "kind": "function", "name": "target" },
            "steps": [
                { "op": "enclosing_decl" },
                { "op": "call_sites_to", "proof": "proven" }
            ]
        }),
        json!({
            "match": { "kind": "function", "name": "target" },
            "steps": [
                { "op": "enclosing_decl" },
                { "op": "call_sites_to", "proof": "proven" },
                { "op": "call_input", "parameter_index": 0 }
            ]
        }),
        json!({
            "match": { "kind": "function", "name": "target" },
            "steps": [{ "op": "file_of" }]
        }),
    ];
    let expected = [
        MatchResultDomain::StructuralMatch,
        MatchResultDomain::Declaration,
        MatchResultDomain::ReferenceSite,
        MatchResultDomain::CallSite,
        MatchResultDomain::ExpressionSite,
        MatchResultDomain::File,
    ];
    for (query, expected) in cases.into_iter().zip(expected) {
        let query = CodeQuery::from_json(&query).expect("query");
        let evaluated = evaluate_match_query_candidates(
            &policy_id,
            false,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &analyzer,
            None,
            &query,
            &PolicyBudget::default(),
            None,
        );
        assert_eq!(evaluated.completion, PolicyRunCompletion::Complete);
        assert_eq!(evaluated.candidates.len(), 1);
        assert_eq!(evaluated.candidates[0].evidence.result_domain(), expected);
        assert_eq!(
            evaluated.candidates[0].evidence.anchor().result_domain(),
            expected
        );
        assert_eq!(
            evaluated.candidates[0].evidence.terminal().result_domain(),
            Some(expected)
        );
        assert_eq!(
            evaluated.candidates[0].evidence.terminal().path(),
            Some(evaluated.candidates[0].location.path())
        );
        assert_eq!(
            evaluated.candidates[0].evidence.terminal().location(),
            (expected != MatchResultDomain::File).then_some(&evaluated.candidates[0].location)
        );
        assert_eq!(
            evaluated.candidates[0].location.is_artifact_only(),
            expected == MatchResultDomain::File
        );
    }

    let receiver = CodeQuery::from_json(&json!({
        "match": { "kind": "call", "callee": { "name": "run" } },
        "steps": [{ "op": "receiver_targets" }]
    }))
    .expect("query");
    let evaluated = evaluate_match_query_candidates(
        &policy_id,
        false,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &analyzer,
        None,
        &receiver,
        &PolicyBudget::default(),
        None,
    );
    assert!(matches!(
        evaluated.completion,
        PolicyRunCompletion::Failed { ref reasons }
            if reasons.contains(&PolicyFailureReason::InvalidExecutionPlan)
    ));
    assert!(evaluated.candidates.is_empty());
    assert_eq!(evaluated.work.pipeline_rows(), 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12029: a dispatch-target finding id hashed the arm id, which folds the lever-scoped artifact fingerprint and the site's byte range"
)]
fn dispatch_target_finding_id_is_lever_and_position_free() {
    // One dispatch-target row: its arm id, its positional site id (which is
    // also its root id), its byte offset, and its target.
    let finding_id = |arm_id: &str, site_id: &str, start: usize, target: &str| {
        let key = DetailedCodeQueryKey::DispatchTarget {
            id: arm_id.to_owned(),
            site_id: site_id.to_owned(),
            root_id: site_id.to_owned(),
            ordinal: 0,
            selection_key: target.to_owned(),
        };
        let item = UnitRowItem {
            domain: DetailedCodeQueryDomain::DispatchTarget,
            path: "src/lib.rs".into(),
            range: Some(CodeQueryRange {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 6,
            }),
            evidence: None,
            coverage: None,
            fields: Vec::new(),
            projected_field_names: Vec::new(),
            unknown_fields: Vec::new(),
            terminal: Some(UnitRowItemTerminal::SourcePosition),
            provenance: Vec::new(),
            provenance_truncated: false,
        };
        let evidence = UnitRowEvidence {
            call_path_evidence: None,
            domain: DetailedCodeQueryDomain::DispatchTarget,
            key,
            rel_path: "src/lib.rs".into(),
            nonportable_native_path: false,
            byte_span: Some(start..start + 5),
            stable_owner_candidate: Some(CodeQueryStableOwnerCandidate::Declaration {
                namespace: "rust".to_owned(),
                id: format!("decl:v1:{}", "a".repeat(64)),
            }),
            identities: UnitRowIdentities::None,
            source_slice_sha256: Some([0x42; 32]),
            provenance: Vec::new(),
            source_occurrence: None,
        };
        let adapted = adapt_match_candidates(
            &PolicyId::new("test.dispatch-target-identity").unwrap(),
            BindingOutputClass::DirectOnly,
            vec![item],
            vec![evidence],
            &[],
        );
        assert!(!adapted.conversion_failed);
        let [candidate] = adapted.candidates.as_slice() else {
            panic!("one dispatch-target candidate: {:?}", adapted.candidates);
        };
        candidate.id
    };
    let before = finding_id("arm-1", "site-1", 0, "target-a");
    // A lever rotation changes the arm id; lines inserted above the
    // declaration move the site, which changes its positional id. Neither
    // changes the finding.
    assert_eq!(before, finding_id("arm-2", "site-2", 120, "target-a"));
    assert_ne!(before, finding_id("arm-1", "site-1", 0, "target-b"));
}

#[test]
fn source_backed_analysis_terminals_require_exact_callable_row_evidence() {
    fn row(domain: DetailedCodeQueryDomain) -> (UnitRowItem, UnitRowEvidence) {
        let key = match domain {
            DetailedCodeQueryDomain::DispatchTarget => DetailedCodeQueryKey::DispatchTarget {
                id: "target-1".to_owned(),
                site_id: "site-1".to_owned(),
                root_id: "root-1".to_owned(),
                ordinal: 0,
                selection_key: "selection-1".to_owned(),
            },
            DetailedCodeQueryDomain::CallShape => DetailedCodeQueryKey::CallShape {
                id: "shape-1".to_owned(),
                site_id: "site-1".to_owned(),
            },
            DetailedCodeQueryDomain::CallableSignature => DetailedCodeQueryKey::CallableSignature {
                id: "signature-1".to_owned(),
                declaration_id: "declaration-1".to_owned(),
                site_id: "site-1".to_owned(),
            },
            DetailedCodeQueryDomain::SignatureParameter => {
                DetailedCodeQueryKey::SignatureParameter {
                    id: "parameter-1".to_owned(),
                    signature_id: "signature-1".to_owned(),
                }
            }
            _ => panic!("not a source-backed analysis terminal domain: {domain:?}"),
        };
        let range = CodeQueryRange {
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 6,
        };
        (
            UnitRowItem {
                domain,
                path: "app.py".into(),
                range: Some(range),
                evidence: None,
                coverage: None,
                fields: Vec::new(),
                projected_field_names: Vec::new(),
                unknown_fields: Vec::new(),
                terminal: Some(UnitRowItemTerminal::SourcePosition),
                provenance: Vec::new(),
                provenance_truncated: false,
            },
            UnitRowEvidence {
                call_path_evidence: None,
                domain,
                key,
                rel_path: "app.py".into(),
                nonportable_native_path: false,
                byte_span: Some(0..5),
                stable_owner_candidate: None,
                identities: UnitRowIdentities::None,
                source_slice_sha256: Some([0x42; 32]),
                provenance: Vec::new(),
                source_occurrence: None,
            },
        )
    }

    let policy_id = PolicyId::new("test.source-backed-analysis-terminal").unwrap();
    let dispatch_query = CodeQuery::from_sexp("(dispatch-targets (language rust (call)))")
        .expect("source dispatch query");
    assert!(executable_match_query(&dispatch_query, &PolicyBudget::default()).is_ok());
    for domain in [
        DetailedCodeQueryDomain::DispatchTarget,
        DetailedCodeQueryDomain::CallShape,
        DetailedCodeQueryDomain::CallableSignature,
        DetailedCodeQueryDomain::SignatureParameter,
    ] {
        let (item, evidence) = row(domain);
        let adapted = adapt_match_candidates(
            &policy_id,
            BindingOutputClass::DirectOnly,
            vec![item],
            vec![evidence],
            &[],
        );
        assert!(!adapted.conversion_failed, "{domain:?}");
        assert_eq!(adapted.candidates.len(), 1, "{domain:?}");
        assert!(adapted.incomplete_reasons.is_empty(), "{domain:?}");
    }

    // Exercise public reference projection as well as the complete persisted
    // unit boundary. The terminal deliberately removes signature endpoints.
    use brokk_bifrost_rql_api::structural::results::CodeQueryFile;
    use brokk_bifrost_rql_api::structural::results::CodeQueryProvenance;
    use brokk_bifrost_rql_api::structural::results::CodeQueryProvenanceStep;
    use brokk_bifrost_rql_api::structural::results::CodeQueryResultRef;
    use brokk_bifrost_rql_api::structural::search::unit_results::UnitExecutionResult;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRow;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowProvenanceStep;
    for (domain, coverages) in [
        (
            DetailedCodeQueryDomain::CallableSignature,
            &["exact", "arity_unrecorded", "unrecorded", "incomplete"][..],
        ),
        (DetailedCodeQueryDomain::SignatureParameter, &["exact"][..]),
    ] {
        for &coverage in coverages {
            let (source_item, source_evidence) = row(domain);
            let range = source_item.range.unwrap();
            let reference = if domain == DetailedCodeQueryDomain::CallableSignature {
                CodeQueryResultRef::CallableSignature {
                    id: "signature-1".into(),
                    declaration_id: Some("declaration-1".into()),
                    site_id: "site-1".into(),
                    path: "app.py".into(),
                    range,
                    role: "method",
                    coverage,
                }
            } else {
                CodeQueryResultRef::SignatureParameter {
                    id: "parameter-1".into(),
                    signature_id: "signature-1".into(),
                    path: "app.py".into(),
                    range,
                    parameter_index: 7,
                }
            };
            let kind = reference.kind_label();
            let item = UnitRowItem::project(&CodeQueryResultItem {
                value: CodeQueryResultValue::File {
                    value: CodeQueryFile {
                        path: "app.py".into(),
                        language: "python",
                        package_fq: None,
                        package_syntactic: None,
                    },
                },
                provenance: vec![CodeQueryProvenance {
                    branch: Vec::new(),
                    seed: CodeQueryResultRef::File {
                        path: "app.py".into(),
                    },
                    steps: vec![CodeQueryProvenanceStep {
                        op: kind,
                        result: reference,
                        via: None,
                    }],
                }],
                provenance_truncated: false,
                row_projection: Vec::new(),
            });
            let file_ref = UnitRowProvenanceRef {
                domain: DetailedCodeQueryDomain::File,
                key: DetailedCodeQueryKey::File,
                rel_path: "app.py".into(),
                byte_span: None,
                display_range: None,
                identities: UnitRowIdentities::None,
                source_slice_sha256: None,
            };
            let step_ref = UnitRowProvenanceRef {
                domain,
                key: source_evidence.key,
                rel_path: "app.py".into(),
                byte_span: Some(0..5),
                display_range: Some(range),
                identities: UnitRowIdentities::None,
                source_slice_sha256: Some([0x42; 32]),
            };
            let evidence = UnitRowEvidence {
                call_path_evidence: None,
                domain: DetailedCodeQueryDomain::File,
                key: DetailedCodeQueryKey::File,
                rel_path: "app.py".into(),
                nonportable_native_path: false,
                byte_span: None,
                stable_owner_candidate: None,
                identities: UnitRowIdentities::None,
                source_slice_sha256: None,
                provenance: vec![UnitRowProvenance {
                    branch: Vec::new(),
                    seed: file_ref,
                    steps: vec![UnitRowProvenanceStep {
                        op: kind.into(),
                        result: step_ref,
                        via: None,
                    }],
                }],
                source_occurrence: None,
            };
            let unit = UnitExecutionResult {
                gap_sites: Default::default(),
                memory_reservation: None,
                except_left_complete_empty: None,
                rows: vec![UnitRow {
                    item,
                    evidence,
                    key: serde_json::from_value(json!({"arm":"file", "parts":["app.py"]})).unwrap(),
                }],
                work: Default::default(),
                budgeted_work: Default::default(),
                gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                completion: CodeQueryCompletion::Complete,
                depth_bound_status: None,
                depth_answers: Vec::new(),
                diagnostics: Vec::new(),
                truncated: false,
                reuse: Default::default(),
            };
            let encoded = serde_json::to_vec(&unit).unwrap();
            let unit: UnitExecutionResult = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(serde_json::to_vec(&unit).unwrap(), encoded);
            let [unit_row] = unit.rows.as_slice() else {
                unreachable!()
            };
            let item = &unit_row.item;
            let evidence = &unit_row.evidence;
            let projected = &item.provenance[0].steps[0].result;
            match &projected.value {
                UnitRowItemRefValue::CallableSignature {
                    role,
                    coverage: actual,
                    ..
                } => {
                    assert_eq!(role.as_ref(), "method");
                    assert_eq!(actual.as_ref(), coverage);
                }
                UnitRowItemRefValue::SignatureParameter {
                    parameter_index, ..
                } => assert_eq!(*parameter_index, 7),
                other => panic!("typed callable reference: {other:?}"),
            }
            let candidate = adapt_match_candidate(
                &policy_id,
                item.clone(),
                evidence.clone(),
                &[],
                &mut HashMap::new(),
                &mut HashMap::new(),
            )
            .unwrap();
            assert!(matches!(
                candidate.evidence.terminal(),
                PolicyQueryResultRef::File { .. }
            ));
            assert_eq!(
                candidate.evidence.provenance_truncated(),
                coverage != "exact"
            );
            assert!(
                matches!(candidate.evidence.provenance()[0].steps()[0].result(),
                    PolicyQueryResultRef::StructuralMatch { kind: actual, location, identity }
                    if actual == kind && identity.is_none() && location.path() == "app.py"
                        && location.region().is_some_and(|region| region.start_line() == 1)
                )
            );
            let mut unavailable = evidence.clone();
            unavailable.provenance[0].steps[0]
                .result
                .source_slice_sha256 = None;
            let partial = adapt_match_candidate(
                &policy_id,
                item.clone(),
                unavailable,
                &[],
                &mut HashMap::new(),
                &mut HashMap::new(),
            )
            .unwrap();
            assert!(
                partial.evidence.provenance_truncated(),
                "missing source proof stays partial"
            );
            // Independently poison either half after serialization, including
            // IDs on each side. Matching rendered text alone is insufficient.
            let mut corruptions = vec![
                (true, "/kind", json!("other")),
                (true, "/path", json!("other.py")),
                (true, "/value/id", json!("other-id")),
                (true, "/value/range/start_column", json!(2)),
                (false, "/domain", json!("file")),
                (false, "/key/id", json!("other-id")),
                (false, "/byte_span", json!({"start":5, "end":0})),
                (false, "/rel_path", json!("other.py")),
                (false, "/display_range/start_column", json!(2)),
            ];
            if domain == DetailedCodeQueryDomain::CallableSignature {
                corruptions.extend([
                    (true, "/value/declaration_id", json!("other-declaration")),
                    (true, "/value/declaration_id", json!(null)),
                    (true, "/value/site_id", json!("other-site")),
                    (false, "/key/declaration_id", json!("other-declaration")),
                    (false, "/key/site_id", json!("other-site")),
                ]);
            } else {
                corruptions.extend([
                    (true, "/value/signature_id", json!("other-signature")),
                    (false, "/key/signature_id", json!("other-signature")),
                ]);
            }
            for (public, pointer, replacement) in corruptions {
                let mut bad_item = item.clone();
                let mut bad_evidence = evidence.clone();
                if public {
                    let target = &mut bad_item.provenance[0].steps[0].result;
                    let mut value = serde_json::to_value(&*target).unwrap();
                    *value.pointer_mut(pointer).unwrap() = replacement;
                    *target = serde_json::from_value(value).unwrap();
                } else {
                    let target = &mut bad_evidence.provenance[0].steps[0].result;
                    let mut value = serde_json::to_value(&*target).unwrap();
                    *value.pointer_mut(pointer).unwrap() = replacement;
                    *target = serde_json::from_value(value).unwrap();
                }
                assert!(
                    adapt_match_candidate(
                        &policy_id,
                        bad_item,
                        bad_evidence,
                        &[],
                        &mut HashMap::new(),
                        &mut HashMap::new()
                    )
                    .is_err(),
                    "reject {kind} public={public} {pointer}"
                );
            }
        }
    }

    let (item, evidence) = row(DetailedCodeQueryDomain::DispatchTarget);
    let adapted = adapt_match_candidates(
        &policy_id,
        BindingOutputClass::DirectOnly,
        vec![UnitRowItem {
            range: None,
            ..item
        }],
        vec![evidence],
        &[],
    );
    assert!(adapted.candidates.is_empty());
    assert!(
        adapted
            .incomplete_reasons
            .contains(&PolicyIncompleteReason::CapabilityIncomplete)
    );

    let (item, evidence) = row(DetailedCodeQueryDomain::CallableSignature);
    for (item, evidence) in [
        (
            UnitRowItem {
                range: None,
                ..item.clone()
            },
            evidence.clone(),
        ),
        (
            item.clone(),
            UnitRowEvidence {
                call_path_evidence: None,
                byte_span: None,
                ..evidence.clone()
            },
        ),
        (
            item.clone(),
            UnitRowEvidence {
                call_path_evidence: None,
                source_slice_sha256: None,
                ..evidence.clone()
            },
        ),
    ] {
        let adapted = adapt_match_candidates(
            &policy_id,
            BindingOutputClass::DirectOnly,
            vec![item],
            vec![evidence],
            &[],
        );
        assert!(!adapted.conversion_failed);
        assert!(adapted.candidates.is_empty());
        assert!(
            adapted
                .incomplete_reasons
                .contains(&PolicyIncompleteReason::CapabilityIncomplete)
        );
    }

    let (item, mut evidence) = row(DetailedCodeQueryDomain::CallableSignature);
    evidence.key = DetailedCodeQueryKey::SignatureParameter {
        id: "parameter-1".to_owned(),
        signature_id: "signature-1".to_owned(),
    };
    let adapted = adapt_match_candidates(
        &policy_id,
        BindingOutputClass::DirectOnly,
        vec![item],
        vec![evidence],
        &[],
    );
    assert!(adapted.conversion_failed);
    assert!(adapted.candidates.is_empty());
}

#[test]
fn generation_site_candidate_keeps_typed_identity_and_source_location() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "main.cpp")
        .write("#define FUNCTION(x) ((x) + 1)\n")
        .expect("write source");
    let analyzer = CppAnalyzer::from_project(TestProject::new(root, Language::Cpp));
    let policy_id = PolicyId::new("test.generation-site-projection").expect("policy id");
    let mut query = CodeQuery::from_json(&json!({
        "generation_sites": { "kind": ["preprocessor_definition"] }
    }))
    .expect("query");
    query.result_detail = CodeQueryResultDetail::Full;

    let evaluated = evaluate_match_query_candidates(
        &policy_id,
        false,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &analyzer,
        None,
        &query,
        &PolicyBudget::default(),
        None,
    );

    assert_eq!(evaluated.completion, PolicyRunCompletion::Complete);
    assert_eq!(evaluated.candidates.len(), 1, "{evaluated:#?}");
    let candidate = &evaluated.candidates[0];
    assert_eq!(candidate.location.path(), "main.cpp");
    assert_eq!(
        candidate
            .location
            .region()
            .expect("generation-site region")
            .start_line(),
        1
    );
    let PolicyQueryResultRef::GenerationSite {
        location,
        id,
        ast_id,
        kind,
    } = candidate.evidence.terminal()
    else {
        panic!(
            "generation-site terminal was not typed: {:?}",
            candidate.evidence.terminal()
        );
    };
    assert_eq!(location, &candidate.location);
    assert!(!id.is_empty());
    if let Some(ast_id) = ast_id {
        assert!(!ast_id.is_empty());
    }
    assert_eq!(kind, "preprocessor_definition");
}

#[test]
fn jsx_attribute_value_terminal_anchors_the_exact_policy_operand() {
    let source = r#"const value = "unsafe";
const view = <div dangerouslySetInnerHTML={{ __html: value }} />;
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "app.tsx")
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "jsx_attribute", "name": "dangerouslySetInnerHTML" },
        "steps": [{
            "op": "jsx_attribute_value",
            "identity": "intrinsic",
            "property_name": "__html"
        }],
        "result_detail": "full"
    }))
    .expect("query");
    let policy_id = PolicyId::new("test.jsx-operand-terminal").expect("policy id");

    let evaluated = evaluate_match_query_candidates(
        &policy_id,
        false,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &analyzer,
        None,
        &query,
        &PolicyBudget::default(),
        None,
    );

    assert_eq!(
        evaluated.completion,
        PolicyRunCompletion::Complete,
        "{evaluated:#?}"
    );
    assert_eq!(evaluated.candidates.len(), 1);
    let candidate = &evaluated.candidates[0];
    assert_eq!(
        candidate.evidence.result_domain(),
        MatchResultDomain::JsxAttributeValue
    );
    assert_eq!(
        candidate.evidence.terminal().result_domain(),
        Some(MatchResultDomain::JsxAttributeValue)
    );
    let expected_start = source.rfind("value").expect("value operand");
    assert_eq!(
        candidate
            .location
            .byte_span()
            .map(|span| span.start()..span.end()),
        Some(expected_start as u64..(expected_start + "value".len()) as u64)
    );
}

#[test]
fn direct_call_terminal_downgrades_proven_proof_when_caller_identity_is_unavailable() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root, "app.ts");
    let policy_id = PolicyId::new("test.direct-terminal-identity").expect("policy id");
    let call_range = CodeQueryRange {
        start_line: 2,
        start_column: 1,
        end_line: 2,
        end_column: 10,
    };
    let declaration = |fq_name: &str, id: Option<&str>| CodeQueryDeclaration {
        path: "app.ts".to_string(),
        language: "typescript",
        kind: "function",
        fq_name: fq_name.to_string(),
        start_line: 1,
        end_line: 2,
        signature: None,
        id: id.map(str::to_string),
        site_id: id.map(|id| format!("{id}:0-1")),
        node_range: Some(call_range),
        semantic_model: None,
    };
    let item = CodeQueryResultItem {
        value: CodeQueryResultValue::CallSite {
            value: Box::new(CodeQueryCallSite {
                self_recursion_bound: None,
                site_id: Some("call-site:0-1".to_string()),
                program_point_id: None,
                path: "app.ts".to_string(),
                language: "typescript",
                range: call_range,
                callee_range: call_range,
                caller: declaration("<anonymous>", None),
                callee: Some(declaration("target", Some("function:target"))),
                target_id: None,
                target_fq_name: None,
                boundary_kind: None,
                target_reason: None,
                completeness: "complete",
                coverage: "exhaustive",
                // One of `call_site.call_kind`'s registered values: the row
                // projection reads every field the domain declares, so a
                // hand-built row must spell them as a real execution does.
                call_kind: "function",
                proof: "proven",
                receiver_kind: "implicit",
                argument_identity: None,
                caller_parameter_identity: None,
                receiver: None,
                receiver_site: None,
                arguments: Vec::new(),
                enclosing_closure: None,
            }),
        },
        provenance: Vec::new(),
        provenance_truncated: false,
        row_projection: Vec::new(),
    };
    let evidence = DetailedCodeQueryEvidence {
        selected_pattern_source: Default::default(),
        call_path_evidence: None,
        result_index: 0,
        domain: DetailedCodeQueryDomain::CallSite,
        key: DetailedCodeQueryKey::CallSite {
            site_id: Some("call-site:0-1".to_string()),
            caller_fq_name: "<anonymous>".to_string(),
            callee_fq_name: "target".to_string(),
        },
        file: file.clone(),
        byte_span: Some(30..39),
        stable_owner_candidate: None,
        identities: DetailedCodeQueryProvenanceIdentities::Call {
            caller: None,
            callee: Some(DetailedCodeQueryIdentityCandidate {
                file,
                candidate: CodeQueryStableOwnerCandidate::Declaration {
                    namespace: "typescript".to_string(),
                    id: format!("decl:v1:{}", "0".repeat(64)),
                },
            }),
        },
        source_slice_sha256: Some([7; 32]),
        provenance: Vec::new(),
        decorated_parameter: None,
        source_occurrence: None,
        runtime_keyed_read: None,
    };
    let candidate = adapt_match_candidate(
        &policy_id,
        UnitRowItem::project(&item),
        UnitRowEvidence::project(&evidence),
        &[],
        &mut HashMap::new(),
        &mut HashMap::new(),
    )
    .expect("synthetic detailed/public terminal pair adapts");

    assert!(
        matches!(
            candidate.evidence.terminal(),
            PolicyQueryResultRef::CallSite {
                caller_identity: None,
                callee_identity: Some(_),
                proof: PolicyQueryProof::NameBased,
                ..
            }
        ),
        "unexpected terminal: {:?}",
        candidate.evidence.terminal()
    );
    assert!(matches!(
        candidate.certainty,
        FindingCertainty::Possible { ref reasons }
            if reasons.contains(&CertaintyReason::NameBasedResolution)
    ));
    assert_eq!(candidate.proof.state(), ProofState::Unproven);
}

#[test]
fn strong_fingerprint_ignores_preceding_coordinates_but_tracks_selected_bytes() {
    let policy_id = PolicyId::new("test.fingerprint").expect("policy id");
    let path = WorkspaceRelativePath::new("src/app.ts").expect("path");
    let owner = StableSemanticIdentity::analyzer_declaration_id(
        "typescript",
        path.clone(),
        format!("decl:v1:{}", "3".repeat(64)),
    )
    .expect("owner");
    let anchor = |hash, ordinal| {
        MatchFindingAnchor::strong(
            MatchResultDomain::StructuralMatch,
            path.clone(),
            Some(owner.clone()),
            Some(SourceSliceHash::from_bytes(hash)),
            ordinal,
        )
        .expect("anchor")
    };
    let first = PolicyFindingId::from_match_anchor(&policy_id, &anchor([7; 32], 0));
    let shifted = PolicyFindingId::from_match_anchor(&policy_id, &anchor([7; 32], 0));
    let changed = PolicyFindingId::from_match_anchor(&policy_id, &anchor([8; 32], 0));
    let duplicate = PolicyFindingId::from_match_anchor(&policy_id, &anchor([7; 32], 1));
    assert_eq!(first, shifted);
    assert_ne!(first, changed);
    assert_ne!(first, duplicate);
}

#[test]
fn cross_file_provenance_keeps_target_caller_and_callee_identities_distinct() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "target.ts")
        .write("export function target() {}\n")
        .expect("write target");
    ProjectFile::new(root.clone(), "caller.ts")
        .write("import { target } from './target';\nexport function caller() { target(); }\n")
        .expect("write caller");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let policy_id = PolicyId::new("test.cross-file-provenance").expect("policy id");
    let evaluate = |operation: &str| {
        let query = CodeQuery::from_json(&json!({
            "where": ["target.ts"],
            "match": { "kind": "function", "name": "target" },
            "steps": [
                { "op": "enclosing_decl" },
                { "op": operation, "proof": "proven" }
            ]
        }))
        .expect("query");
        evaluate_match_query_candidates(
            &policy_id,
            false,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &analyzer,
            None,
            &query,
            &PolicyBudget::default(),
            None,
        )
    };

    let reference = evaluate("references_of");
    assert_eq!(reference.candidates.len(), 1);
    let reference_step = reference.candidates[0].evidence.provenance()[0]
        .steps()
        .last()
        .expect("reference step");
    let PolicyQueryResultRef::ReferenceSite {
        target_identity: Some(target_identity),
        ..
    } = reference_step.result()
    else {
        panic!("reference provenance must retain its target identity");
    };
    assert_eq!(target_identity.path().as_str(), "target.ts");

    let call = evaluate("call_sites_to");
    assert_eq!(call.candidates.len(), 1);
    let call_step = call.candidates[0].evidence.provenance()[0]
        .steps()
        .last()
        .expect("call step");
    let PolicyQueryResultRef::CallSite {
        caller_identity: Some(caller_identity),
        callee_identity: Some(callee_identity),
        ..
    } = call_step.result()
    else {
        panic!("call provenance must retain caller and callee identities");
    };
    assert_eq!(caller_identity.path().as_str(), "caller.ts");
    assert_eq!(callee_identity.path().as_str(), "target.ts");
}

#[test]
fn proven_call_without_a_stable_caller_identity_is_name_based_but_keeps_strong_anchor() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "target.ts")
        .write("export function target() {}\n")
        .expect("write target");
    ProjectFile::new(root.clone(), "caller.ts")
        .write("import { target } from './target';\nexport function caller() { target(); }\n")
        .expect("write caller");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let policy_id = PolicyId::new("test.missing-caller-identity").expect("policy id");
    let query = CodeQuery::from_json(&json!({
        "where": ["target.ts"],
        "match": { "kind": "function", "name": "target" },
        "steps": [
            { "op": "enclosing_decl" },
            { "op": "call_sites_to", "proof": "proven" }
        ],
        "result_detail": "full"
    }))
    .expect("query");

    let mut detailed = execute_code_query_detailed(
        &analyzer,
        &query,
        brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(detailed.result.results.len(), 1);
    assert_eq!(detailed.evidence.len(), 1);
    let mut evidence = detailed.evidence.pop().expect("call evidence");
    let call_step = evidence.provenance[0].steps.last_mut().expect("call step");
    let DetailedCodeQueryProvenanceIdentities::Call { caller, .. } =
        &mut call_step.result.identities
    else {
        panic!("expected call identities");
    };
    *caller = None;
    let item = detailed.result.results.pop().expect("call result");
    let mut ordinals = HashMap::new();
    let candidate = adapt_match_candidate(
        &policy_id,
        UnitRowItem::project(&item),
        UnitRowEvidence::project(&evidence),
        detailed.result.diagnostics.semantic(),
        &mut ordinals,
        &mut HashMap::new(),
    )
    .expect("candidate");

    assert!(matches!(
        candidate.evidence.anchor(),
        MatchFindingAnchor::Strong(_)
    ));
    assert!(matches!(
        candidate.certainty,
        FindingCertainty::Possible { reasons }
            if reasons.contains(&CertaintyReason::NameBasedResolution)
    ));
    assert_eq!(candidate.proof.state(), ProofState::Unproven);
    let step = candidate.evidence.provenance()[0]
        .steps()
        .last()
        .expect("call step");
    assert!(matches!(
        step.result(),
        PolicyQueryResultRef::CallSite {
            caller_identity: None,
            callee_identity: Some(_),
            proof: PolicyQueryProof::NameBased,
            ..
        }
    ));
}

/// The finding id of the one class declaration named `name` in `source`,
/// through the strong anchor or, with the source slice withheld, the weak one.
fn class_declaration_finding_id(source: &str, name: &str, weak: bool) -> PolicyFindingId {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "widget.ts")
        .write(source)
        .expect("write widget");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let policy_id = PolicyId::new("test.declaration-anchor").expect("policy id");
    let query = CodeQuery::from_json(&json!({
        "where": ["widget.ts"],
        "match": { "kind": "class", "name": name },
        "steps": [{ "op": "enclosing_decl" }],
        "result_detail": "full"
    }))
    .expect("query");
    let mut detailed = execute_code_query_detailed(
        &analyzer,
        &query,
        brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(detailed.result.results.len(), 1, "{detailed:#?}");
    let item = detailed.result.results.pop().expect("declaration result");
    let mut evidence = UnitRowEvidence::project(&detailed.evidence.pop().expect("evidence"));
    assert_eq!(evidence.domain, DetailedCodeQueryDomain::Declaration);
    assert!(evidence.source_slice_sha256.is_some(), "{evidence:#?}");
    if weak {
        evidence.source_slice_sha256 = None;
    }
    let candidate = adapt_match_candidate(
        &policy_id,
        UnitRowItem::project(&item),
        evidence,
        detailed.result.diagnostics.semantic(),
        &mut HashMap::new(),
        &mut HashMap::new(),
    )
    .expect("candidate");
    assert_eq!(
        matches!(candidate.evidence.anchor(), MatchFindingAnchor::Weak(_)),
        weak
    );
    candidate.id
}

#[brokk_bifrost_test_macros::hardwon(
    "#9084: an edit inside a class gave its declaration-level finding a new id"
)]
#[test]
fn declaration_finding_id_survives_body_edits_on_both_anchor_paths() {
    let original = "export class Widget {\n  run() {}\n}\n";
    // A line above shifts every coordinate; the body gains a doc comment, a
    // changed statement and a new member.
    let edited = "// header\n\nexport class Widget {\n  /** Docs. */\n  run() { return 1; }\n  stop() {}\n}\n";
    let renamed = "export class Gadget {\n  run() {}\n}\n";
    for weak in [false, true] {
        let id = class_declaration_finding_id(original, "Widget", weak);
        assert_eq!(
            id,
            class_declaration_finding_id(edited, "Widget", weak),
            "weak={weak}"
        );
        assert_ne!(
            id,
            class_declaration_finding_id(renamed, "Gadget", weak),
            "weak={weak}"
        );
    }
}

#[test]
fn advisory_ambiguity_only_lowers_findings_from_the_affected_set_branch() {
    let file = ProjectFile::new(std::env::temp_dir(), "app.ts");
    let provenance = |branch| DetailedCodeQueryProvenanceEvidence {
        branch: vec![branch],
        seed: DetailedCodeQueryProvenanceRefEvidence {
            domain: DetailedCodeQueryDomain::File,
            key: DetailedCodeQueryKey::File,
            file: file.clone(),
            byte_span: None,
            display_range: None,
            identities: DetailedCodeQueryProvenanceIdentities::None,
            source_slice_sha256: None,
        },
        steps: Vec::new(),
    };
    let diagnostic = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::ReferenceTargetsAmbiguous,
        impact: CodeQueryDiagnosticImpact::Advisory,
        branch: vec![0],
        language: "typescript",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("branch-local ambiguity"),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    });

    let projected = |branch| UnitRowProvenance::project(&provenance(branch));
    assert_eq!(
        certainty_reasons(std::slice::from_ref(&diagnostic), &[projected(0)], false).len(),
        1
    );
    assert!(certainty_reasons(&[diagnostic], &[projected(1)], false).is_empty());

    let located_ambiguity = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous,
        impact: CodeQueryDiagnosticImpact::Advisory,
        branch: vec![0],
        language: "rust",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "dropped contributor ambiguity",
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        origin_paths:
            brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::single_portable_path(
                "src/dropped_contributor.rs",
            ),
        ambiguity_sites: vec![CodeQueryAmbiguitySite {
            path: "src/dropped_contributor.rs".to_string(),
            start_byte: Some(10),
            end_byte: Some(20),
            owner_fq_name: Some("crate.dropped_contributor".to_string()),
        }],
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    });
    assert!(
        certainty_reasons(
            std::slice::from_ref(&located_ambiguity),
            &[projected(0)],
            false,
        )
        .is_empty(),
        "non-truncated provenance excludes unrelated ambiguity sites"
    );
    assert_eq!(
        certainty_reasons(
            std::slice::from_ref(&located_ambiguity),
            &[projected(0)],
            true,
        )
        .len(),
        1,
        "truncated provenance must preserve ambiguity fail-closed"
    );
    assert_eq!(
        certainty_reasons(
            std::slice::from_ref(&located_ambiguity),
            &[projected(1)],
            true,
        )
        .len(),
        1,
        "truncated provenance may have dropped another branch and must fail closed"
    );
    assert_eq!(
        certainty_reasons(&[located_ambiguity], &[], false).len(),
        1,
        "empty provenance cannot prove branch or site disjointness and must fail closed"
    );
}

#[test]
fn invalid_owner_candidate_forces_weak_anchor() {
    let file = ProjectFile::new(std::env::temp_dir(), "src/app.ts");
    let evidence = DetailedCodeQueryEvidence {
        selected_pattern_source: Default::default(),
        call_path_evidence: None,
        result_index: 0,
        domain: DetailedCodeQueryDomain::StructuralMatch,
        key: DetailedCodeQueryKey::StructuralMatch {
            kind: "call".to_string(),
            analyzer_id: None,
        },
        file,
        byte_span: Some(0..4),
        identities: DetailedCodeQueryProvenanceIdentities::Primary(None),
        stable_owner_candidate: Some(
            brokk_bifrost_rql_api::structural::results::CodeQueryStableOwnerCandidate::Derived {
                namespace: "INVALID".to_string(),
                derivation: CodeQueryStableOwnerDerivation::CanonicalAstIdentity,
                semantic_key: "call:sink".to_string(),
            },
        ),
        source_slice_sha256: Some([1; 32]),
        provenance: Vec::new(),
        decorated_parameter: None,
        source_occurrence: None,
        runtime_keyed_read: None,
    };
    assert!(matches!(OwnerCandidate::Rejected, OwnerCandidate::Rejected));
    let projected = UnitRowEvidence::project(&evidence);
    let path = workspace_relative_path(&projected.rel_path).expect("workspace-relative path");
    let key = weak_finding_key(weak_finding_digest(&projected, &path, None), 0);
    assert!(key.as_str().starts_with("code-query:"));
}

#[test]
fn unicode_location_conversion_preserves_byte_and_codepoint_coordinates() {
    let path = WorkspaceRelativePath::new("src/unicode.ts").expect("path");
    let location = policy_span_location(
        path,
        &(3..7),
        CodeQueryRange {
            start_line: 2,
            start_column: 4,
            end_line: 2,
            end_column: 6,
        },
    )
    .expect("location");
    assert_eq!(location.byte_span().expect("bytes").start(), 3);
    assert_eq!(location.byte_span().expect("bytes").end(), 7);
    assert_eq!(location.region().expect("region").start_column(), 4);
    assert_eq!(location.region().expect("region").end_column(), 6);
}

#[test]
fn weak_key_is_domain_and_span_separated() {
    let file = ProjectFile::new(std::env::temp_dir(), "src/app.ts");
    let evidence = |span| DetailedCodeQueryEvidence {
        selected_pattern_source: Default::default(),
        call_path_evidence: None,
        result_index: 0,
        domain: DetailedCodeQueryDomain::StructuralMatch,
        key: DetailedCodeQueryKey::StructuralMatch {
            kind: "call".to_string(),
            analyzer_id: None,
        },
        file: file.clone(),
        byte_span: Some(span),
        identities: DetailedCodeQueryProvenanceIdentities::Primary(None),
        stable_owner_candidate: None,
        source_slice_sha256: None,
        provenance: Vec::new(),
        decorated_parameter: None,
        source_occurrence: None,
        runtime_keyed_read: None,
    };
    let path = WorkspaceRelativePath::new("src/app.ts").expect("path");
    let key = |span| {
        weak_finding_key(
            weak_finding_digest(&UnitRowEvidence::project(&evidence(span)), &path, None),
            0,
        )
    };
    assert_ne!(key(0..4), key(5..9));
}

#[test]
fn file_anchor_never_uses_a_span() {
    let path = WorkspaceRelativePath::new("src/app.ts").expect("path");
    let anchor = MatchFindingAnchor::strong(MatchResultDomain::File, path, None, None, 0)
        .expect("file anchor");
    assert_eq!(anchor.result_domain(), MatchResultDomain::File);
}

/// The termination mapping, pinned where a fixture cannot reach it.
///
/// Milestone 4 established that `exceeded-budget` is structurally unreachable
/// in the one declared domain: every rewrite consumes one distinct binder root
/// and inserts it into the visited set, so the hop count can never pass the
/// binder's root count. The guard stays in the production loop because the
/// contract needs the terminal and a second domain may well reach it -- so the
/// verdict it maps to is pinned here rather than left to a fixture that cannot
/// exist.
#[test]
fn budget_exhaustion_is_inconclusive_and_only_a_cycle_is_a_counterexample() {
    use super::assertion::{TerminationVerdict, termination_verdict};
    use brokk_bifrost_analysis::analyzer::structural::rewrite_path::RewriteOutcome;

    assert_eq!(
        termination_verdict(&RewriteOutcome::Converged {
            fixed_point: "c".to_string()
        }),
        TerminationVerdict::Satisfied
    );
    assert_eq!(
        termination_verdict(&RewriteOutcome::Cycle {
            witness: vec!["c".to_string(), "a".to_string(), "c".to_string()]
        }),
        TerminationVerdict::Counterexample
    );
    assert_eq!(
        termination_verdict(&RewriteOutcome::ExceededBudget { explored: 4 }),
        TerminationVerdict::Inconclusive,
        "budget exhaustion is absence of evidence: never a finding, never a pass"
    );
}

fn configuration_json_fixture(body: &str) -> (tempfile::TempDir, TypescriptAnalyzer, String) {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "server.json")
        .write(body)
        .expect("write configuration");
    let analyzer = TypescriptAnalyzer::new(std::sync::Arc::new(
        brokk_bifrost_analysis::FilesystemProject::new(&root).expect("filesystem project"),
    ));
    (temp, analyzer, body.to_string())
}

#[test]
fn configuration_fact_near_miss_axes_stay_clean_zeroes() {
    let source = r#"{
  "server": {
    "enabled": true,
    "retries": 2
  }
}
"#;
    let (_temp, analyzer, _source) = configuration_json_fixture(source);
    let policy_id = PolicyId::new("test.configuration-fact").expect("policy id");
    let mut wrong_axes = vec![
        "routes".to_string(),
        "fact_ordinals".to_string(),
        "node_kinds".to_string(),
        "roles".to_string(),
        "scalar_kinds".to_string(),
    ];
    wrong_axes.sort();
    for axis in wrong_axes {
        let mut filter = json!({
            "configuration_facts": {
                "formats": ["json"],
                "keys": ["enabled"]
            }
        });
        let filter_object = filter["configuration_facts"].as_object_mut().unwrap();
        match axis.as_str() {
            "routes" => {
                filter_object.insert(
                    "routes".to_string(),
                    json!([[{"kind": "key", "key": "client"}]]),
                );
            }
            "fact_ordinals" => {
                filter_object.insert("fact_ordinals".to_string(), json!([99]));
            }
            "node_kinds" => {
                filter_object.insert("node_kinds".to_string(), json!(["scalar"]));
            }
            "roles" => {
                filter_object.insert("roles".to_string(), json!(["table_entry"]));
            }
            "scalar_kinds" => {
                filter_object.insert("scalar_kinds".to_string(), json!(["integer"]));
            }
            other => unreachable!("untracked near-miss axis {other}"),
        }
        let query = CodeQuery::from_json(&filter).expect("near-miss query");
        let evaluated = evaluate_match_query_candidates(
            &policy_id,
            false,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &analyzer,
            None,
            &query,
            &PolicyBudget::default(),
            None,
        );
        assert_eq!(
            evaluated.completion,
            PolicyRunCompletion::Complete,
            "axis {axis}: {evaluated:#?}"
        );
        assert!(
            evaluated.candidates.is_empty(),
            "axis {axis} must not match: {evaluated:#?}"
        );
    }
}

#[test]
fn modeled_python_ancestry_survives_unit_roundtrip_and_endpoint_free_projection() {
    use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonAncestryBasis;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowField;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemProvenance;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemProvenanceStep;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemRef;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowProvenanceStep;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowScalar;

    // Transport data only, not an activated runtime/member catalog. Both
    // records explicitly attest the same empty root; neither may disappear.
    let claim = |record: &str| {
        json!({
            "declared_class": {"symbol_id":"fixture-root", "qualified_name":"fixture.Root"},
            "class": {"symbol_id":"fixture-root", "qualified_name":"fixture.Root"},
            "declared_bases": [], "bases": [],
            "provenance": {
                "active_model_set_hash":"a".repeat(64), "pack_digest":"b".repeat(64),
                "pack_id":"test.transport", "pack_version":"1.0.0", "producer":"test-transport",
                "producer_version":"1.0.0", "record_id":record, "origin":"declarative_model",
                "activation":{"status":"active", "reason":"test-only transport", "source_kind":"session",
                    "source_id":"test:transport", "matched_evidence":{"language":"python", "ecosystem":"python",
                        "toolchain":{"name":"cpython", "version":"3.13.5"}}},
                "proof":"pack_fact", "completeness":"partial", "ambiguous":false
            }
        })
    };
    let mut full: PythonAncestryBasis =
        serde_json::from_value(json!({"claims":[claim("first"),claim("second")]})).unwrap();
    // Partial authored claims and ambiguity must survive transport unchanged.
    full.claims[1].provenance.ambiguous = true;
    let range = CodeQueryRange {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 6,
    };
    for basis in [PythonAncestryBasis::default(), full] {
        for project_to_file in [false, true] {
            for deriving_rule_fact in [false, true] {
                let (fact_kind, outcome) = if deriving_rule_fact {
                    ("override", "overrides")
                } else {
                    ("hierarchy", "complete")
                };
                let source_id = |name: &str| deriving_rule_fact.then(|| name.to_owned());
                let hierarchy_key = DetailedCodeQueryKey::PythonHierarchyFact {
                    id: "fact-1".to_owned(),
                    root_id: "root-1".to_owned(),
                    declaration_id: source_id("source-declaration"),
                    owner_id: source_id("source-owner"),
                    target_id: source_id("source-target"),
                    target_owner_id: source_id("source-target_owner"),
                    fact_kind: fact_kind.to_owned(),
                    outcome: outcome.to_owned(),
                    coverage: "complete".to_owned(),
                    reason: None,
                    ancestry_basis: basis.clone(),
                };
                let public_ref = UnitRowItemRef {
                    kind: "python_hierarchy_fact".into(),
                    path: "app.py".into(),
                    value: UnitRowItemRefValue::PythonHierarchyFact {
                        id: "fact-1".into(),
                        root_id: "root-1".into(),
                        declaration_id: source_id("source-declaration"),
                        owner_id: source_id("source-owner"),
                        target_id: source_id("source-target"),
                        target_owner_id: source_id("source-target_owner"),
                        fact_kind: fact_kind.into(),
                        outcome: outcome.into(),
                        coverage: "complete".into(),
                        reason: None,
                        range,
                        ancestry_basis: basis.clone(),
                    },
                };
                let detailed_ref = UnitRowProvenanceRef {
                    domain: DetailedCodeQueryDomain::PythonHierarchyFact,
                    key: hierarchy_key.clone(),
                    rel_path: "app.py".into(),
                    byte_span: Some(0..5),
                    display_range: Some(range),
                    identities: UnitRowIdentities::None,
                    source_slice_sha256: Some([7; 32]),
                };
                let (domain, key, terminal) = if project_to_file {
                    (
                        DetailedCodeQueryDomain::File,
                        DetailedCodeQueryKey::File,
                        UnitRowItemTerminal::File,
                    )
                } else if deriving_rule_fact {
                    (
                        DetailedCodeQueryDomain::PythonRuleFact,
                        DetailedCodeQueryKey::PythonRuleFact {
                            id: "documentation-1".into(),
                            relation: "documentation".into(),
                        },
                        UnitRowItemTerminal::SourcePosition,
                    )
                } else {
                    (
                        DetailedCodeQueryDomain::PythonHierarchyFact,
                        hierarchy_key,
                        UnitRowItemTerminal::PythonHierarchyFact {
                            id: "fact-1".into(),
                            root_id: "root-1".into(),
                            declaration_id: source_id("source-declaration"),
                            owner_id: source_id("source-owner"),
                            target_id: source_id("source-target"),
                            target_owner_id: source_id("source-target_owner"),
                            fact_kind: fact_kind.into(),
                            outcome: outcome.into(),
                            coverage: "complete".into(),
                            reason: None,
                            ancestry_basis: basis.clone(),
                        },
                    )
                };
                let item = UnitRowItem {
                    domain,
                    path: "app.py".into(),
                    range: if project_to_file { None } else { Some(range) },
                    evidence: None,
                    coverage: None,
                    fields: if deriving_rule_fact && !project_to_file {
                        ["proof", "completeness"]
                            .into_iter()
                            .zip(["proven", "complete"])
                            .map(|(name, value)| UnitRowField {
                                name: name.into(),
                                value: UnitRowScalar::ConstrainedEnum(value.into()),
                            })
                            .collect()
                    } else {
                        Vec::new()
                    },
                    projected_field_names: Vec::new(),
                    unknown_fields: Vec::new(),
                    terminal: Some(terminal),
                    provenance: vec![UnitRowItemProvenance {
                        branch: Vec::new(),
                        seed: public_ref.clone(),
                        steps: if deriving_rule_fact {
                            vec![UnitRowItemProvenanceStep {
                                op: "python_documentation".into(),
                                result: public_ref,
                                via: None,
                            }]
                        } else {
                            Vec::new()
                        },
                    }],
                    provenance_truncated: false,
                };
                let detailed = UnitRowEvidence {
                    call_path_evidence: None,
                    domain,
                    key,
                    rel_path: "app.py".into(),
                    nonportable_native_path: false,
                    byte_span: if project_to_file { None } else { Some(0..5) },
                    stable_owner_candidate: None,
                    identities: UnitRowIdentities::None,
                    source_slice_sha256: Some([7; 32]),
                    provenance: vec![UnitRowProvenance {
                        branch: Vec::new(),
                        seed: detailed_ref.clone(),
                        steps: if deriving_rule_fact {
                            vec![UnitRowProvenanceStep {
                                op: "python_documentation".into(),
                                result: detailed_ref,
                                via: None,
                            }]
                        } else {
                            Vec::new()
                        },
                    }],
                    source_occurrence: None,
                };
                // This is the actual reusable-unit serde boundary, with all scalar
                // projections removed and no external endpoint left on the terminal.
                let (item, detailed): (UnitRowItem, UnitRowEvidence) =
                    serde_json::from_slice(&serde_json::to_vec(&(item, detailed)).unwrap())
                        .unwrap();
                if !basis.claims.is_empty() {
                    let mut tampered = detailed.clone();
                    let DetailedCodeQueryKey::PythonHierarchyFact { ancestry_basis, .. } =
                        &mut tampered.provenance[0].seed.key
                    else {
                        unreachable!()
                    };
                    ancestry_basis.claims[0]
                        .provenance
                        .record_id
                        .push_str("-other");
                    assert!(
                        adapt_match_candidate(
                            &PolicyId::new("test.modeled-ancestry").unwrap(),
                            item.clone(),
                            tampered,
                            &[],
                            &mut HashMap::new(),
                            &mut HashMap::new()
                        )
                        .is_err(),
                        "public and detailed contributors must agree"
                    );
                }
                // In this matrix cell no terminal/step has a second basis:
                // corrupt BOTH paired representations, so equality alone cannot
                // reject the record and the typed identity validator must do so.
                if project_to_file && !deriving_rule_fact && !basis.claims.is_empty() {
                    for (pointer, replacement) in [
                        ("/active_model_set_hash", ""),
                        ("/pack_digest", ""),
                        ("/pack_id", ""),
                        ("/pack_version", ""),
                        ("/producer", ""),
                        ("/producer_version", ""),
                        ("/record_id", ""),
                        ("/activation/source_kind", ""),
                        ("/activation/source_id", ""),
                        ("/activation/matched_evidence/language", ""),
                        ("/activation/matched_evidence/ecosystem", ""),
                        ("/activation/matched_evidence/toolchain/name", ""),
                        ("/activation/matched_evidence/toolchain/version", ""),
                        ("/activation/status", ""),
                        ("/activation/status", "inactive"),
                        (
                            "/activation/matched_evidence/toolchain/version",
                            "not-a-version",
                        ),
                        ("/active_model_set_hash", "not-a-sha256"),
                        ("/pack_digest", "not-a-sha256"),
                        ("/pack_id", "invalid\0identity"),
                        (
                            "/activation/matched_evidence/toolchain/name",
                            "invalid\0name",
                        ),
                    ] {
                        let mut invalid = serde_json::to_value(&basis).unwrap();
                        *invalid
                            .pointer_mut(&format!("/claims/0/provenance{pointer}"))
                            .unwrap() = json!(replacement);
                        let invalid: PythonAncestryBasis = serde_json::from_value(invalid).unwrap();
                        let mut invalid_item = item.clone();
                        let mut invalid_detailed = detailed.clone();
                        let UnitRowItemRefValue::PythonHierarchyFact { ancestry_basis, .. } =
                            &mut invalid_item.provenance[0].seed.value
                        else {
                            unreachable!()
                        };
                        *ancestry_basis = invalid.clone();
                        let DetailedCodeQueryKey::PythonHierarchyFact { ancestry_basis, .. } =
                            &mut invalid_detailed.provenance[0].seed.key
                        else {
                            unreachable!()
                        };
                        *ancestry_basis = invalid;
                        assert!(
                            adapt_match_candidate(
                                &PolicyId::new("test.modeled-ancestry").unwrap(),
                                invalid_item,
                                invalid_detailed,
                                &[],
                                &mut HashMap::new(),
                                &mut HashMap::new()
                            )
                            .is_err(),
                            "matching invalid active contributor must be rejected: {pointer}={replacement:?}"
                        );
                    }
                }
                let mut wrong_endpoint = detailed.clone();
                let DetailedCodeQueryKey::PythonHierarchyFact { target_id, .. } =
                    &mut wrong_endpoint.provenance[0].seed.key
                else {
                    unreachable!()
                };
                *target_id = Some("unrelated-source-target".into());
                assert!(
                    adapt_match_candidate(
                        &PolicyId::new("test.modeled-ancestry").unwrap(),
                        item.clone(),
                        wrong_endpoint,
                        &[],
                        &mut HashMap::new(),
                        &mut HashMap::new()
                    )
                    .is_err(),
                    "canonical endpoint identities must agree across the unit boundary"
                );
                let mut truncated = item.clone();
                truncated.provenance_truncated = true;
                let partial = adapt_match_candidate(
                    &PolicyId::new("test.modeled-ancestry").unwrap(),
                    truncated,
                    detailed.clone(),
                    &[],
                    &mut HashMap::new(),
                    &mut HashMap::new(),
                )
                .unwrap();
                assert!(
                    !partial.completeness.is_complete(),
                    "truncated premises cannot qualify"
                );
                let mut open_item = item.clone();
                let mut open_detailed = detailed.clone();
                let UnitRowItemRefValue::PythonHierarchyFact {
                    outcome,
                    coverage,
                    reason,
                    ..
                } = &mut open_item.provenance[0].seed.value
                else {
                    unreachable!()
                };
                *outcome = "incomplete".into();
                *coverage = "open".into();
                *reason = Some("unknown_member_surface".into());
                let DetailedCodeQueryKey::PythonHierarchyFact {
                    outcome,
                    coverage,
                    reason,
                    ..
                } = &mut open_detailed.provenance[0].seed.key
                else {
                    unreachable!()
                };
                *outcome = "incomplete".into();
                *coverage = "open".into();
                *reason = Some("unknown_member_surface".into());
                let open = adapt_match_candidate(
                    &PolicyId::new("test.modeled-ancestry").unwrap(),
                    open_item,
                    open_detailed,
                    &[],
                    &mut HashMap::new(),
                    &mut HashMap::new(),
                )
                .unwrap();
                assert!(
                    !open.completeness.is_complete(),
                    "open premises survive every terminal/projection"
                );
                assert!(
                    matches!(open.evidence.provenance()[0].seed(), PolicyQueryResultRef::PythonHierarchyFact { coverage, reason, .. } if coverage == "open" && reason.as_deref() == Some("unknown_member_surface"))
                );
                let candidate = adapt_match_candidate(
                    &PolicyId::new("test.modeled-ancestry").unwrap(),
                    item,
                    detailed,
                    &[],
                    &mut HashMap::new(),
                    &mut HashMap::new(),
                )
                .unwrap();
                let PolicyQueryResultRef::PythonHierarchyFact { ancestry_basis, .. } =
                    candidate.evidence.provenance()[0].seed()
                else {
                    panic!("projected finding retains typed hierarchy premises")
                };
                assert_eq!(ancestry_basis, &basis);
                let replayed: MatchFindingEvidence =
                    serde_json::from_slice(&serde_json::to_vec(&candidate.evidence).unwrap())
                        .unwrap();
                assert_eq!(
                    replayed.provenance()[0].seed(),
                    candidate.evidence.provenance()[0].seed()
                );
                if !basis.claims.is_empty() {
                    let mut malformed = candidate.evidence.provenance()[0].seed().clone();
                    let PolicyQueryResultRef::PythonHierarchyFact { ancestry_basis, .. } =
                        &mut malformed
                    else {
                        unreachable!()
                    };
                    ancestry_basis.claims[0].bases.push(None);
                    assert!(
                        malformed.validate().is_err(),
                        "aligned unresolved slots are part of the contract"
                    );
                    let mut overallocated = candidate.evidence.provenance()[0].seed().clone();
                    let PolicyQueryResultRef::PythonHierarchyFact { ancestry_basis, .. } =
                        &mut overallocated
                    else {
                        unreachable!()
                    };
                    ancestry_basis.claims[0]
                        .provenance
                        .record_id
                        .reserve(128 * 1024);
                    assert!(
                        overallocated.validate().is_err(),
                        "retained capacities, not just serialized lengths, consume the evidence budget"
                    );
                }
                assert_eq!(
                    candidate
                        .proof
                        .reasons()
                        .iter()
                        .any(|reason| reason.label() == "python_modeled_runtime_c3"),
                    !basis.claims.is_empty()
                );
                assert_eq!(
                    candidate
                        .proof
                        .reasons()
                        .contains(&ProofReason::DirectStructuralMatch),
                    basis.claims.is_empty()
                );
            }
        }
    }
}

use brokk_bifrost_cpp_analysis::analyzer::CppAnalyzer;
#[test]
fn declared_depth_completion_preserves_real_query_causes() {
    let policy_id = PolicyId::new("test.depth-completion-precedence").unwrap();
    let adapt = |status, query_completion| {
        adapt_match_execution(
            &policy_id,
            &CodeQuery::from_sexp("(language rust (function))").unwrap(),
            &GapReceipt::from_completion(&query_completion),
            &Default::default(),
            BindingOutputClass::DirectOnly,
            true,
            Some(status),
            Vec::new(),
            Vec::new(),
            &[],
            query_completion,
            CodeQueryExecutionWork::default(),
            None,
            &PolicyBudget::default(),
        )
        .completion
    };
    for status in [DepthBoundStatus::Reached, DepthBoundStatus::Unknown] {
        assert!(matches!(
            adapt(status, CodeQueryCompletion::Complete),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::DepthBoundReached)
        ));
        assert!(matches!(
            adapt(
                status,
                CodeQueryCompletion::Incomplete {
                    codes: vec![CodeQueryDiagnosticCode::ResultLimitReached]
                }
            ),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if !reasons.contains(&PolicyIncompleteReason::DepthBoundReached)
        ));
        assert!(matches!(
            adapt(status, CodeQueryCompletion::Invalid { codes: vec![] }),
            PolicyRunCompletion::Failed { .. }
        ));
    }
    assert_eq!(
        adapt(DepthBoundStatus::NotReached, CodeQueryCompletion::Complete),
        PolicyRunCompletion::Complete
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "dc6a9b891853: shared query products crossed policy depth-completion consumers"
)]
fn depth_consumer_keys_separate_shared_queries_in_both_orders() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::AnalyzerConfig;

    let source = |id: &str, opted_in: bool| {
        format!(
            r#"(policy :schema-version 1 :id "{id}" :name "Depth consumer" :message "Caller" :severity warning
        :analysis (analysis :type match {} :selector (rql :schema-version 1
          (intersect
            (callers :depth 1 :proof proven (enclosing-decl (language rust (function :name "target"))))
            (enclosing-decl (language rust (function)))))))"#,
            if opted_in {
                ":completion (inconclusive-on [depth_bound_reached])"
            } else {
                ""
            }
        )
    };
    let off = crate::test_support::load_match_policy(&source("test.depth-consumer", false));
    let on = crate::test_support::load_match_policy(&source("test.depth-consumer", true));
    // Every persisted unit family, including prefix envelopes, owns the bit
    // through this hash. Query text alone deliberately remains identical.
    assert_ne!(off.semantic_hash(), on.semantic_hash());
    assert_eq!(
        match_policy_query(&off).unwrap().to_canonical_json(),
        match_policy_query(&on).unwrap().to_canonical_json()
    );
    let off2 = crate::test_support::load_match_policy(&source("test.depth-consumer-off-2", false));
    let on2 = crate::test_support::load_match_policy(&source("test.depth-consumer-on-2", true));
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "lib.rs",
            "pub fn target() {} pub fn middle() { target(); } pub fn root() { middle(); }",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let context = PolicyEvaluationContext {
        acceptance_hint: None,
        analyzer: workspace.analyzer(),
        workspace: Some(&workspace),
        flow_state: &flow,
        root_memo: None,
        cancellation: None,
        cvss_overlays: &[],
        organizational_risk: &[],
        incremental: None,
        identifier_typos: None,
    };
    let budget = PolicyBudget::default();
    let query = executable_match_query(match_policy_query(&on).unwrap(), &budget).unwrap();
    let solo = SubjectQueryBatch::new(workspace.analyzer(), [&on].into_iter(), &budget)
        .execute(&query, &context, &budget, true, false);
    assert_eq!(solo.depth_bound_status, Some(DepthBoundStatus::Reached));
    for first in [false, true] {
        let batch = SubjectQueryBatch::new(
            workspace.analyzer(),
            [&off, &on, &off2, &on2].into_iter(),
            &budget,
        );
        let mut prior = [None, None];
        for opted_in in [first, !first, first, !first] {
            let rows = batch.execute(&query, &context, &budget, opted_in, false);
            assert_eq!(
                rows.depth_bound_status,
                if opted_in {
                    solo.depth_bound_status
                } else {
                    None
                }
            );
            assert_eq!(rows.items.len(), solo.items.len());
            assert_eq!(
                rows.completion,
                CodeQueryCompletion::Complete,
                "{:?}",
                rows.diagnostics
            );
            if let Some(previous) = &prior[usize::from(opted_in)] {
                assert!(
                    Arc::ptr_eq(previous, rows.shared_rows()),
                    "same consumer reuses its product"
                );
            }
            prior[usize::from(opted_in)] = Some(rows.shared_rows().clone());
        }
        // The unit memo shares the same minimal (query, opt-in) owner.
        let files = workspace.analyzer().analyzed_files();
        for opted_in in [first, !first, first, !first] {
            let shared = batch
                .query_units(
                    &query,
                    workspace.analyzer(),
                    Some(&workspace),
                    budget.query_limits(),
                    opted_in,
                    false,
                )
                .unwrap();
            let product = shared.execute(
                None,
                workspace.analyzer(),
                None,
                &ExecutionMemoryBudget::unlimited(),
                || {
                    execute_code_query_unit(
                        workspace.analyzer(),
                        &flow,
                        Some(&workspace),
                        &query,
                        budget.query_limits(),
                        None,
                        CodeQueryExecutionScope::for_seed_files(&files, &files)
                            .with_depth_bound_status(opted_in),
                    )
                },
            );
            assert_eq!(
                product.depth_bound_status,
                if opted_in {
                    solo.depth_bound_status
                } else {
                    None
                }
            );
            assert_eq!(product.depth_answers.is_empty(), !opted_in);
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11321: diagnostic retention hid work cuts and mislabeled related-location cuts"
)]
fn budget_telemetry_keeps_refusals_outside_the_diagnostic_cap() {
    use brokk_bifrost_rql_api::structural::results::CodeQueryExhaustedRoot;
    use brokk_bifrost_rql_api::structural::results::CodeQueryRelatedSource;
    use brokk_bifrost_rql_api::structural::results::CodeQuerySourceSpan;
    let mut diagnostic = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
            brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Budget,
        ),
        code: CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: "workspace",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("cut"),
        source: None,
        related: Vec::new(),
        withheld_rows_path: None,
        origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
        exhausted_roots: vec![CodeQueryExhaustedRoot {
            path: ".".to_string(),
            procedure: None,
            lane: "query/fact_nodes".to_string(),
            stage: None,
            budget: None,
            charge: None,
            feedback_iteration: None,
        }],
        call_relation_facts: None,
    });
    let adapted = adapt_query_diagnostics(&[diagnostic.clone()], 0, 64);
    assert!(adapted.diagnostics.is_empty());
    assert_eq!(
        adapted.budget_refusals,
        ["policy/diagnostics", "query/fact_nodes"]
    );
    let mut cancelled = diagnostic.clone();
    cancelled.exhausted_roots[0].lane = "solver/cancelled".to_string();
    let adapted = adapt_query_diagnostics(&[cancelled], 256, 64);
    assert!(adapted.budget_refusals.is_empty());
    diagnostic.code = CodeQueryDiagnosticCode::ResultLimitReached;
    diagnostic.exhausted_roots.clear();
    let adapted = adapt_query_diagnostics(&[diagnostic.clone()], 256, 64);
    assert!(adapted.result_limit_reached);
    assert!(adapted.budget_refusals.is_empty());
    diagnostic.code = CodeQueryDiagnosticCode::QualifyingTypeUnresolved;
    diagnostic.related.push(CodeQueryRelatedSource {
        source: CodeQuerySourceSpan {
            path: "main.py".to_string(),
            range: CodeQueryRange {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 2,
            },
            start_byte: 0,
            end_byte: 1,
        },
        label: "site".to_string(),
    });
    let diagnostic_budget = crate::budget::PolicyBudget::builder()
        .with_max_related_locations_per_finding(0)
        .unwrap()
        .build()
        .unwrap();
    let adapted = adapt_query_diagnostics(
        &[diagnostic],
        diagnostic_budget.max_diagnostics(),
        diagnostic_budget.max_related_locations_per_finding(),
    );
    assert!(adapted.truncated);
    assert_eq!(
        adapted.budget_refusals,
        ["policy/related_locations_per_diagnostic"]
    );
    // Dropping related locations is certified detail-only retention (#13204).
    assert!(adapted.diagnostics.causes().iter().any(|cause| {
        cause.code() == "report_retention_budget"
            && cause.execution_cause()
                == crate::finding::PolicyDiagnosticExecutionCause::DetailRetention
    }));
    let loaded = crate::test_support::load_match_policy(
        r#"(policy :id "test.diagnostic-retention" :name "Diagnostic retention"
            :message "test" :severity warning
            :analysis (analysis :type match :selector
              (rql (language python (call :callee (name "eval"))))))"#,
    );
    let work = PolicyWorkReport::default().with_budget_refusals(&adapted.budget_refusals);
    let run = crate::finding::PolicyRun::try_new(
        None,
        loaded.definition().metadata.id.clone(),
        loaded.semantic_hash(),
        loaded.definition().analysis.analysis_type(),
        PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::ReportRetentionBudget])
            .unwrap(),
        Vec::new(),
        adapted.diagnostics,
        adapted.truncated,
        work,
        &diagnostic_budget,
    )
    .unwrap();
    let json = serde_json::to_value(run).unwrap();
    assert_eq!(json["findings"], serde_json::json!([]));
    assert_eq!(
        json["budget_refusals"],
        serde_json::json!(["policy/related_locations_per_diagnostic"])
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12105: upstream pointer source omissions lost their operational origin"
)]
fn pointer_source_omissions_survive_retained_projection_and_policy_caps() {
    use brokk_bifrost_core::omission::OmissionCount;
    use brokk_bifrost_rql_api::structural::results::CodeQueryRustPointerFinding;
    use brokk_bifrost_rql_api::structural::results::CodeQuerySourceSpan;
    let registry = policy_registry(
        "test:pointer-omission",
        r#"(policy
        :id "test.pointer-omission" :name "Pointer omission" :message "Pointer access"
        :severity warning :analysis (analysis :type match
            :selector (rql (rust-pointer-findings (procedure-of (language rust (function)))))))"#,
    );
    let policy = registry.policies().next().unwrap();
    let range = CodeQueryRange {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 6,
    };
    let mut ids = Vec::new();
    for (upstream, limit, expected) in [
        (OmissionCount::exact(0), 64, OmissionCount::exact(0)),
        (
            OmissionCount::lower_bound(1),
            64,
            OmissionCount::lower_bound(1),
        ),
        (OmissionCount::exact(0), 0, OmissionCount::exact(1)),
        (
            OmissionCount::lower_bound(1),
            0,
            OmissionCount::lower_bound(2),
        ),
    ] {
        let row = CodeQueryRustPointerFinding {
            id: "pointer-1".into(),
            path: "sink.rs".into(),
            language: "rust",
            range,
            source_ranges: vec![CodeQuerySourceSpan {
                path: "source.rs".into(),
                range,
                start_byte: 0,
                end_byte: 5,
            }],
            source_ranges_omitted: upstream,
            relation: "access_invalid_pointer",
            origin_id: "origin-1".into(),
            origin_kind: "allocation",
            invalidation_cause: Some("deallocated"),
            access_kind: "read",
            strength: "must",
            path_proven: true,
            bounds: "in_bounds",
            byte_offset: Some("0".into()),
            byte_extent: Some("8".into()),
            access_width: Some("4".into()),
            proof: "proven",
            completeness: "complete",
            reason: None,
        };
        let item = UnitRowItem::project(&CodeQueryResultItem {
            value: CodeQueryResultValue::RustPointerFinding {
                value: Box::new(row),
            },
            provenance: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
        });
        let item: UnitRowItem =
            serde_json::from_slice(&serde_json::to_vec(&item).unwrap()).unwrap();
        let evidence = UnitRowEvidence {
            call_path_evidence: None,
            domain: DetailedCodeQueryDomain::RustPointerFinding,
            key: DetailedCodeQueryKey::RustPointerFinding {
                id: "pointer-1".into(),
            },
            rel_path: "sink.rs".into(),
            nonportable_native_path: false,
            byte_span: Some(0..5),
            stable_owner_candidate: None,
            identities: UnitRowIdentities::Primary(None),
            source_slice_sha256: Some([0x42; 32]),
            provenance: Vec::new(),
            source_occurrence: None,
        };
        let candidate = adapt_match_candidate(
            &policy.definition().metadata.id,
            item,
            evidence,
            &[],
            &mut HashMap::new(),
            &mut HashMap::new(),
        )
        .unwrap();
        let budget = PolicyBudget::builder()
            .with_max_related_locations_per_finding(limit)
            .unwrap()
            .build()
            .unwrap();
        let run = assemble_match_run(
            policy,
            EvaluatedMatchPolicy {
                candidates: vec![candidate],
                completion: PolicyRunCompletion::Complete,
                diagnostics: Vec::new().into(),
                diagnostics_truncated: false,
                work: PolicyWorkReport::default(),
            },
            &[],
            &[],
            &budget,
            None,
        )
        .unwrap();
        let [finding] = run.findings() else {
            panic!("retain primary: {run:#?}")
        };
        ids.push(finding.id());
        assert_eq!(finding.related_locations_omitted(), expected);
        if !upstream.is_empty() {
            let causes = serde_json::to_value(run.diagnostic_causes()).unwrap();
            assert!(
                causes.as_array().unwrap().iter().any(|cause| {
                    cause["code"] == "evaluation_failure" && cause["execution_cause"] == "budget"
                }),
                "upstream evidence retention must stay operational: {causes}"
            );
        }
        assert_eq!(finding.related_truncated(), !expected.is_empty());
        assert_eq!(finding.related().len(), usize::from(limit > 0));
        if !expected.is_empty() {
            assert!(
                matches!(finding.completeness(), FindingCompleteness::Partial { reasons }
                if reasons.contains(&FindingIncompleteReason::RelatedLocationsTruncated))
            );
            assert!(!matches!(run.completion(), PolicyRunCompletion::Complete));
        }
        assert_eq!(
            run.budget_refusals()
                .iter()
                .any(|lane| lane == "policy/related_locations_per_finding"),
            limit == 0,
            "upstream omissions are not evidence that the local related-location cap refused data",
        );
    }
    assert!(ids.iter().all(|id| *id == ids[0]));
}

#[test]
fn raw_rql_typestate_partial_outside_root_is_explicitly_evaluation_scoped() {
    let diagnostic = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::TypestateAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: "workspace",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("raw typestate partial"),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    });
    let adapted =
        adapt_query_diagnostic(&diagnostic, &diagnostic, 8, &mut PolicyDiagnostics::new()).unwrap();
    assert_eq!(
        serde_json::to_value(adapted.code()).unwrap(),
        serde_json::json!({
            "type": "code_query", "code": "typestate_analysis_partial", "scope": {"type":"evaluation"}
        })
    );
}

#[test]
fn diagnostic_causes_survive_failed_run_assembly() {
    let registry = policy_registry(
        "test:cause-assembly",
        r#"(policy :id "test.cause-assembly" :name "Cause assembly"
            :message "Matched alpha" :severity warning
            :analysis (analysis :type match
                :selector (rql (language typescript (call :callee (name "alpha"))))))"#,
    );
    let policy = registry.policies().next().unwrap();
    let diagnostic = PolicyDiagnostic::new_bounded(
        PolicyDiagnosticCode::CodeQuery {
            code: CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                .try_into()
                .unwrap(),
        },
        PolicyDiagnosticSeverity::Warning,
        PolicyDiagnosticImpact::RunIncomplete,
        "query did not finish",
    );
    // Deliberately inconsistent completion forces the assembly failure path.
    let run = finish_assembled_run(
        policy,
        PolicyAnalysisType::Match,
        PolicyRunCompletion::Complete,
        Vec::new(),
        vec![diagnostic].into(),
        false,
        PolicyWorkReport::default(),
        "invalid completion",
        &PolicyBudget::default(),
        None,
    )
    .unwrap();
    assert!(matches!(
        run.completion(),
        PolicyRunCompletion::Failed { .. }
    ));
    let causes = serde_json::to_value(run.diagnostic_causes()).unwrap();
    assert!(causes.as_array().unwrap().contains(&json!({
        "code": "execution_budget_exhausted", "impact": "run_incomplete", "execution_cause": "unknown", "origins": [{"diagnostic_code": "execution_budget_exhausted"}]
    })));
    assert!(causes.as_array().unwrap().contains(&json!({
        "code": "evaluation_failure", "impact": "run_failed", "execution_cause": "other", "origins": [{"diagnostic_code": "evaluation_failure"}]
    })));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11552: a call-path certificate erased ambiguity from another contributing set operand"
)]
fn call_path_certificate_preserves_contributing_branch_ambiguity() {
    use brokk_bifrost_rql_api::structural::results::CallPathCoverage;
    use brokk_bifrost_rql_api::structural::results::CallPathEdge;
    use brokk_bifrost_rql_api::structural::results::CallPathEvidence;
    use brokk_bifrost_rql_api::structural::results::CallPathLocation;
    use brokk_bifrost_rql_api::structural::results::CallPathSource;
    use brokk_bifrost_rql_api::structural::results::StaticCallPath;
    use brokk_bifrost_rql_api::structural::results::StaticCallProof;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemProvenance;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemRef;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemRefValue;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowProvenanceRef;
    let location = |start, end| CallPathLocation {
        rel_path: "app.rs".into(),
        byte_span: start..end,
        display_range: CodeQueryRange {
            start_line: 1,
            start_column: start + 1,
            end_line: 1,
            end_column: end + 1,
        },
    };
    let primary = location(0, 12);
    let key = DetailedCodeQueryKey::Declaration {
        kind: "function".into(),
        fq_name: "app.root".into(),
        analyzer_id: None,
    };
    let certificate = CallPathEvidence {
        paths: vec![StaticCallPath {
            source: CallPathSource {
                location: location(0, 4),
                identity: "source".into(),
                expansion_origin: None,
            },
            primary_root: primary.clone(),
            root_identity: "root".into(),
            edges: vec![CallPathEdge {
                caller: "root".into(),
                call_site: location(6, 10),
                static_target: "sink".into(),
                proof: StaticCallProof::DirectDeclaration,
                via_closure: None,
            }],
        }],
        coverage: CallPathCoverage::Complete,
        operational_causes: Vec::new(),
        truncated: false,
    };
    assert!(certificate.validate());
    for code in [
        CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous,
        CodeQueryDiagnosticCode::ReferenceTargetsAmbiguous,
        CodeQueryDiagnosticCode::UsesTargetsAmbiguous,
    ] {
        for contributes in [false, true] {
            let branches = if contributes { vec![0, 1] } else { vec![0] };
            let item = UnitRowItem {
                domain: DetailedCodeQueryDomain::Declaration,
                path: "app.rs".into(),
                range: Some(primary.display_range),
                evidence: None,
                coverage: None,
                fields: Vec::new(),
                projected_field_names: Vec::new(),
                unknown_fields: Vec::new(),
                terminal: Some(UnitRowItemTerminal::Declaration {
                    kind: "function".into(),
                    fq_name: "app.root".into(),
                }),
                provenance: branches
                    .iter()
                    .map(|&branch| UnitRowItemProvenance {
                        branch: vec![branch],
                        seed: UnitRowItemRef {
                            kind: "declaration".into(),
                            path: "app.rs".into(),
                            value: UnitRowItemRefValue::Declaration {
                                kind: "function".into(),
                                fq_name: "app.root".into(),
                                node_range: Some(primary.display_range),
                            },
                        },
                        steps: Vec::new(),
                    })
                    .collect(),
                provenance_truncated: false,
            };
            let evidence = UnitRowEvidence {
                call_path_evidence: Some(certificate.clone()),
                domain: DetailedCodeQueryDomain::Declaration,
                key: key.clone(),
                rel_path: "app.rs".into(),
                nonportable_native_path: false,
                byte_span: Some(primary.byte_span.clone()),
                stable_owner_candidate: None,
                identities: UnitRowIdentities::Primary(None),
                source_slice_sha256: Some([1; 32]),
                provenance: branches
                    .iter()
                    .map(|&branch| UnitRowProvenance {
                        branch: vec![branch],
                        seed: UnitRowProvenanceRef {
                            domain: DetailedCodeQueryDomain::Declaration,
                            key: key.clone(),
                            rel_path: "app.rs".into(),
                            byte_span: Some(primary.byte_span.clone()),
                            display_range: Some(primary.display_range),
                            identities: UnitRowIdentities::Primary(None),
                            source_slice_sha256: Some([1; 32]),
                        },
                        steps: Vec::new(),
                    })
                    .collect(),
                source_occurrence: None,
            };
            let diagnostic = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code,
                impact: CodeQueryDiagnosticImpact::Advisory,
                branch: vec![1],
                language: "rust",
                message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "another contributing query branch is ambiguous",
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            });
            let candidate = adapt_match_candidate(
                &PolicyId::new("test.call-path-branch-certainty").unwrap(),
                item,
                evidence,
                &[diagnostic],
                &mut HashMap::new(),
                &mut HashMap::new(),
            )
            .expect("valid certified declaration adapts");
            if contributes {
                let reason = CertaintyReason::analyzer_ambiguity(code.as_str()).unwrap();
                assert!(
                    matches!(candidate.certainty, FindingCertainty::Possible { ref reasons } if reasons.contains(&reason)),
                    "certificate cannot discharge another branch's {code:?} ambiguity: {:?}",
                    candidate.certainty
                );
            } else {
                assert_eq!(
                    candidate.certainty,
                    FindingCertainty::Definite,
                    "an unrelated branch does not contribute to this finding"
                );
            }
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11442: position-free usage dependencies must not retain finding coordinates after a prefix edit"
)]
fn usage_derived_dispatch_finding_positions_match_warm_and_cold() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::AnalyzerConfig;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::read_ledger::{LookupKind, ReadKey, ReadLedger};
    use std::collections::BTreeSet;
    use std::sync::Arc;

    let original = "package census\nvar F = func(value int) {}\nfunc Caller() { F(1) }\n";
    let project = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.com/census\n\ngo 1.23\n")
        .file("a.go", original)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let policy = crate::test_support::load_match_policy(
        r#"(policy :schema-version 1 :id "test.usage-position" :name "Usage positions" :message "Argument" :severity warning
        :analysis (analysis :type match :selector (rql :schema-version 1
          (language go (dispatch-targets (call :callee (name "F")))))))"#,
    );
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let evaluate = |workspace: &WorkspaceAnalyzer,
                    flow: &brokk_bifrost_flow::FlowWorkspaceState| {
        let ledger = Arc::new(ReadLedger::new());
        let _scope =
            AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), Arc::clone(&ledger));
        let context = PolicyEvaluationContext {
            acceptance_hint: None,
            analyzer: workspace.analyzer(),
            workspace: Some(workspace),
            flow_state: flow,
            root_memo: None,
            cancellation: None,
            cvss_overlays: &[],
            organizational_risk: &[],
            incremental: None,
            identifier_typos: None,
        };
        let run = DefaultPolicyEvaluator::new()
            .evaluate(&policy, &context, &mut PolicyBudget::default())
            .unwrap();
        assert_eq!(run.findings().len(), 1, "{run:?}");
        assert!(
            ledger.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Usages,
                    ..
                }
            )),
            "the actual Go dispatch must consume the usage proof: {:?}",
            ledger.keys()
        );
        run.findings()[0].primary().clone()
    };
    let before = evaluate(&workspace, &flow);
    let file = project.file("a.go");
    file.write(format!("// length-changing prefix\n{original}"))
        .unwrap();
    let warm = workspace.update(&BTreeSet::from([file]));
    let cold = project.workspace_analyzer(AnalyzerConfig::default());
    let after = evaluate(&warm, &flow);
    assert_ne!(before, after);
    assert_eq!(
        after,
        evaluate(&cold, &brokk_bifrost_flow::FlowWorkspaceState::default())
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11321: invalid diagnostic detail lost its cause and omitted severity"
)]
fn omitted_diagnostic_severity_survives_invalid_detail() {
    let message = "x".repeat(5000);
    let mut diagnostics = PolicyDiagnostics::new();
    let mut truncated = false;
    truncated |= retain_adaptation_failure(&mut diagnostics, 0, &message);
    assert!(truncated);
    assert!(diagnostics.is_empty());
    assert_eq!(
        diagnostics.worst_omitted_diagnostic_severity(),
        Some(PolicyDiagnosticSeverity::Error)
    );
    assert!(
        diagnostics
            .causes()
            .iter()
            .any(|cause| cause.code() == "evaluation_failure")
    );
    let mut completion = PolicyRunCompletion::Complete;
    record_run_incomplete(
        &mut completion,
        &mut diagnostics,
        &mut truncated,
        PolicyIncompleteReason::CapabilityIncomplete,
        &message,
        &PolicyBudget::default(),
    );
    assert_eq!(diagnostics.causes().iter().count(), 3);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11321: semantic diagnostic codes lost contextual Provider causes before report retention"
)]
fn diagnostic_causes_preserve_product_execution_metadata_before_loss() {
    for allowance in [0, 1, 16] {
        for message in ["same diagnostic".to_owned(), "x".repeat(4097)] {
            let diagnostic = |incompleteness| {
                CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    uses_omissions: Vec::new(),
                    incompleteness,
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "rust",
                    message: brokk_bifrost_core::bounded_prose!("{message}"),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                    call_relation_facts: None,
                })
            };
            let adapted = adapt_query_diagnostics(
                &[
                    diagnostic(brokk_bifrost_rql_api::structural::results::Incompleteness::Content),
                    diagnostic(brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                        brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Provider,
                    )),
                ],
                allowance,
                64,
            );
            let values = serde_json::to_value(adapted.diagnostics.causes()).unwrap();
            let values = values
                .as_array()
                .unwrap()
                .iter()
                .filter(|value| value["code"] == "semantic_analysis_partial")
                .collect::<Vec<_>>();
            assert_eq!(values.len(), 2, "{values:?}");
            assert_eq!(values[0]["execution_cause"], serde_json::Value::Null);
            assert_eq!(values[1]["execution_cause"], "provider");
            assert!(
                values[1]["origins"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|origin| origin["diagnostic_code"] == "semantic_analysis_partial")
            );
            let mut summary = PolicyDiagnostics::new();
            let mut truncated = false;
            retain_incomplete_summary_diagnostic(
                &mut summary,
                &mut truncated,
                allowance,
                adapted.diagnostics.causes(),
                &[PolicyIncompleteReason::FactNodeBudget],
                incomplete_run_diagnostic(PolicyDiagnosticCode::EvaluationFailure, "incomplete"),
            );
            let promoted = serde_json::to_value(summary.causes()).unwrap();
            let provider = promoted
                .as_array()
                .unwrap()
                .iter()
                .find(|cause| {
                    cause["code"] == "evaluation_failure" && cause["execution_cause"] == "provider"
                })
                .unwrap();
            assert!(
                provider["origins"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|origin| origin["diagnostic_code"] == "semantic_analysis_partial")
            );
            assert!(
                promoted
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|cause| cause["code"] == "evaluation_failure"
                        && cause["execution_cause"] == "budget"
                        && !cause["origins"].as_array().unwrap().is_empty())
            );
            // A summary with its own code keeps that code: upstream origins
            // attach to its entries and no evaluation_failure entry appears.
            let mut overlay = PolicyDiagnostics::new();
            retain_incomplete_summary_diagnostic(
                &mut overlay,
                &mut truncated,
                allowance,
                adapted.diagnostics.causes(),
                &[PolicyIncompleteReason::OrganizationalRiskOverlayBudget],
                incomplete_run_diagnostic(
                    PolicyDiagnosticCode::OrganizationalRiskOverlayBudget,
                    "incomplete",
                ),
            );
            let overlay = serde_json::to_value(overlay.causes()).unwrap();
            let overlay = overlay.as_array().unwrap();
            assert!(
                overlay
                    .iter()
                    .all(|cause| cause["code"] != "evaluation_failure"),
                "{overlay:?}"
            );
            assert!(
                overlay.iter().any(
                    |cause| cause["code"] == "organizational_risk_overlay_budget"
                        && cause["execution_cause"] == "provider"
                        && cause["origins"].as_array().unwrap().iter().any(|origin| {
                            origin["diagnostic_code"] == "semantic_analysis_partial"
                        })
                ),
                "{overlay:?}"
            );
            assert!(
                values
                    .iter()
                    .all(|value| value["impact"] == "run_incomplete")
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12105: successful per-finding retention panicked on related omissions and hid its cause"
)]
fn match_detail_retention_preserves_omission_counts_and_run_cause() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), "app.ts")
        .write("alpha();")
        .unwrap();
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let policy = crate::test_support::load_match_policy(
        r#"(policy :id "test.detail-retention" :name "Retention" :message "matched" :severity warning :analysis (analysis :type match :selector (rql (call))))"#,
    );
    let query = CodeQuery::from_source("(call)").unwrap();
    for upstream in [
        brokk_bifrost_core::omission::OmissionCount::exact(0),
        brokk_bifrost_core::omission::OmissionCount::lower_bound(7),
    ] {
        let mut evaluated = evaluate_match_query_candidates(
            &policy.definition().metadata.id,
            false,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &analyzer,
            None,
            &query,
            &PolicyBudget::default(),
            None,
        );
        assert_eq!(evaluated.candidates.len(), 1);
        let candidate = &mut evaluated.candidates[0];
        candidate.related_omissions = upstream;
        candidate.related.push(
            RelatedPolicyLocation::try_new(
                PolicyLocationRelationship::Evidence,
                candidate.location.clone(),
                vec![EvidenceRef::try_new("test", "optional-related").unwrap()],
            )
            .unwrap()
            .with_label("context ".repeat(400))
            .unwrap(),
        );
        let expected_id = candidate.id;
        let budget = PolicyBudget::builder()
            .with_max_evidence_refs_per_finding(0)
            .unwrap()
            .with_max_diagnostics(0)
            .unwrap()
            .build()
            .unwrap();
        let run = assemble_match_run(&policy, evaluated, &[], &[], &budget, None).unwrap();
        assert_eq!(run.findings().len(), 1);
        assert_eq!(run.findings()[0].id(), expected_id);
        assert!(run.findings()[0].related().is_empty());
        assert_eq!(
            run.findings()[0].related_locations_omitted(),
            upstream.combined(brokk_bifrost_core::omission::OmissionCount::exact(1))
        );
        assert_eq!(run.work().omitted_findings_lower_bound(), 0);
        assert!(
            run.diagnostic_causes()
                .iter()
                .any(|cause| cause.execution_cause()
                    == crate::finding::PolicyDiagnosticExecutionCause::DetailRetention)
        );
        assert!(
            run.budget_refusals()
                .iter()
                .any(|lane| lane == "policy/retained_report_bytes")
        );
    }
}

#[test]
// Hard-won: #12089 interaction: a finding-ID collision crossed retention accounting.
#[brokk_bifrost_test_macros::hardwon(
    "#12089: interaction: failed-run retention deleted strong collision groups"
)]
fn failed_run_retention_preserves_strong_colliding_records() {
    let original = classified_match_run("alpha();", PolicyBudget::default());
    let finding = original.findings()[0].clone();
    assert_eq!(
        finding.identity_stability(),
        FindingIdentityStability::Strong
    );
    let registry = policy_registry("test:classified-retention", CLASSIFIED_MATCH_POLICY);
    let policy = registry.policies().next().unwrap();
    let findings = vec![finding.clone(), finding];
    let run = failed_policy_run_with_findings(
        policy,
        PolicyAnalysisType::Match,
        findings.clone(),
        "test failure after answer discovery",
        PolicyWorkReport::default(),
        &PolicyBudget::default(),
        None,
    )
    .unwrap();
    assert!(matches!(
        run.completion(),
        PolicyRunCompletion::Failed { .. }
    ));
    assert_eq!(
        serde_json::to_value(run.findings()).unwrap(),
        serde_json::json!(findings)
    );
}

#[test]
// Hard-won: #12089 interaction: a finding-ID collision crossed retention accounting.
#[brokk_bifrost_test_macros::hardwon(
    "#12089: interaction: attribution prefix loss left a surviving subject falsely complete"
)]
fn attribution_prefix_collision_loss_marks_surviving_subject_partial() {
    use crate::finding::{
        FurtherFindingsAbsent, PolicySubjectVerdict, PolicySubjectVerdicts, SubjectEnumeration,
        SubjectSelectorEnumeration, SubjectVerdict,
    };
    use crate::finding_identity::AnalysisSubjectRef;
    use serde::de::DeserializeSeed;
    let mut run = classified_match_run("alpha();", PolicyBudget::default());
    let mut wire = serde_json::to_value(&run.findings()[0]).unwrap();
    wire["message"] = json!("x".repeat(4_000));
    let finding = crate::finding::PolicyFindingSeed::new(&PolicyBudget::default())
        .deserialize(wire)
        .unwrap();
    let id = finding.id();
    run.replace_findings(vec![finding.clone(), finding.clone()]);
    let subjects = PolicySubjectVerdicts::new(
        vec![SubjectSelectorEnumeration {
            selector: "src".to_owned(),
            enumeration: SubjectEnumeration::Certified,
        }],
        vec![PolicySubjectVerdict {
            selector: "src".to_owned(),
            location: finding.primary().clone(),
            verdict: SubjectVerdict::Selected {
                bindings: 1,
                subject_keys: vec![AnalysisSubjectRef::try_new("bifrost", "test-subject").unwrap()],
                findings: vec![id],
                further_findings_absent: FurtherFindingsAbsent::Complete,
                finding_location_bound: None,
            },
        }],
    );
    let run = run
        .with_subjects(subjects, &PolicyBudget::default())
        .unwrap();
    let contributor = read_dependency_contributor();
    let attribution = ModelAttribution::from_full(vec![contributor.clone()], 0);
    let mut marked = run.clone();
    marked.replace_findings(
        marked
            .findings()
            .iter()
            .cloned()
            .map(|finding| {
                finding
                    .with_model_attribution(Some(attribution.clone()), &PolicyBudget::default())
                    .unwrap()
            })
            .collect(),
    );
    marked.omit_optional_detail();
    let budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(marked.retained_size() - 1)
        .unwrap()
        .build()
        .unwrap();
    let retained = mark_approximate_family_run(run, vec![contributor], &budget, None).unwrap();
    assert_eq!(retained.findings().len(), 1);
    assert_eq!(retained.findings()[0].id(), id);
    assert_eq!(retained.work().retention_omitted_findings_lower_bound(), 1);
    assert!(matches!(&retained.subjects().unwrap().entries[0].verdict,
        SubjectVerdict::Selected { findings,
            further_findings_absent: FurtherFindingsAbsent::Partial { reasons }, ..
        } if findings == &[id] && reasons == &["findings_truncated"]));
}

#[test]
fn procedure_source_owner_provenance_is_complete_and_edit_stable() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
    use brokk_bifrost_rql::structural::search::execute_code_query_detailed_eager_index_workspace;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemRefValue;
    fn evidence(source: &str, truncated: bool) -> serde_json::Value {
        let source = if truncated {
            (0..17)
                .map(|index| format!("pub fn run{index}() {{}}\n"))
                .collect::<String>()
        } else {
            source.to_owned()
        };
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let mut query = if truncated {
            CodeQuery::from_source("(file-of (procedure-of (language rust (function))))").unwrap()
        } else {
            CodeQuery::from_json(&json!({"match":{"kind":"function","name":"run"},"steps":[{"op":"procedure_of"},{"op":"file_of"}],"result_detail":"full"})).unwrap()
        };
        query.result_detail = CodeQueryResultDetail::Full;
        let detailed = execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            PolicyBudget::default().query_limits(),
            None,
        );
        let rows: Vec<_> = detailed
            .result
            .results
            .iter()
            .map(UnitRowItem::project)
            .collect();
        assert_eq!(rows.len(), 1, "{detailed:?}");
        assert!(matches!(
            rows[0].provenance[0].steps[0].result.value,
            UnitRowItemRefValue::Procedure { .. }
        ));
        assert_eq!(rows[0].provenance_truncated, truncated);
        let evaluated = adapt_match_candidates(
            &PolicyId::new("test.procedure-source-owner").unwrap(),
            BindingOutputClass::DirectOnly,
            rows,
            detailed
                .evidence
                .iter()
                .map(UnitRowEvidence::project)
                .collect(),
            &[],
        );
        assert!(!evaluated.conversion_failed, "{evaluated:?}");
        assert_eq!(evaluated.candidates.len(), 1);
        let result = &evaluated.candidates[0].evidence;
        assert_eq!(result.provenance_truncated(), truncated);
        json!({"id": evaluated.candidates[0].id, "evidence": result})
    }
    let first = evidence("// first\npub fn run() {}", false);
    let changed = evidence("// other\npub fn run() {}", false);
    assert_eq!(first, changed, "unrelated edit must not rotate evidence");
    let shifted = evidence("// inserted\n// first\npub fn run() {}", false);
    assert_eq!(first["id"], shifted["id"]);
    assert_eq!(
        first["evidence"]["provenance"][0]["steps"][0]["result"],
        shifted["evidence"]["provenance"][0]["steps"][0]["result"]
    );
    let mut pending = vec![(String::new(), &first, &shifted)];
    let mut changed_paths = Vec::new();
    while let Some((path, before, after)) = pending.pop() {
        if before == after {
            continue;
        }
        match (before, after) {
            (serde_json::Value::Object(before), serde_json::Value::Object(after))
                if before.keys().eq(after.keys()) =>
            {
                pending.extend(
                    before
                        .iter()
                        .map(|(key, value)| (format!("{path}/{key}"), value, &after[key])),
                );
            }
            (serde_json::Value::Array(before), serde_json::Value::Array(after))
                if before.len() == after.len() =>
            {
                pending.extend(
                    before
                        .iter()
                        .zip(after)
                        .enumerate()
                        .map(|(index, (before, after))| (format!("{path}/{index}"), before, after)),
                );
            }
            _ => changed_paths.push(path),
        }
    }
    assert!(!changed_paths.is_empty());
    assert!(
        changed_paths
            .iter()
            .all(|path| path.starts_with("/evidence/provenance/0/seed/location/")),
        "line insertion changed non-location evidence: {changed_paths:?}"
    );
    assert_eq!(
        evidence("// first\npub fn run() {}", true)["evidence"]["provenance_truncated"],
        true
    );
}

#[test]
fn procedure_source_owner_reader_round_trips_and_refuses_unknown_kinds() {
    let source_owner = StableSemanticIdentity::canonical_ast_identity(
        "rust",
        workspace_relative_path("lib.rs").unwrap(),
        r#"[["function","run"]]"#,
    )
    .unwrap();
    let reference = PolicyQueryResultRef::Procedure { source_owner };
    reference.validate().unwrap();
    let wire = serde_json::to_value(&reference).unwrap();
    assert_eq!(wire.as_object().unwrap().len(), 2);
    assert_eq!(
        serde_json::from_value::<PolicyQueryResultRef>(wire.clone()).unwrap(),
        reference
    );
    let mut unknown = wire;
    unknown["type"] = json!("future_procedure_source_owner");
    assert!(
        serde_json::from_value::<PolicyQueryResultRef>(unknown)
            .unwrap_err()
            .to_string()
            .contains("unknown variant")
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11532: cross-file procedure provenance certified the seed file instead of the target"
)]
fn procedure_source_owner_provenance_uses_the_cross_file_target() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
    use brokk_bifrost_rql::structural::search::execute_code_query_detailed_eager_index_workspace;
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("target.ts", "export function target() {}\n")
        .file(
            "caller.ts",
            "import { target } from './target';\nexport function caller() { target(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "where": ["target.ts"],
        "match": {"kind": "function", "name": "target"},
        "steps": [{"op": "enclosing_decl"}, {"op": "callers", "proof": "proven"}, {"op": "procedure_of"}, {"op": "file_of"}],
        "result_detail": "full"
    }))
    .unwrap();
    let detailed = execute_code_query_detailed_eager_index_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        PolicyBudget::default().query_limits(),
        None,
    );
    let evaluated = adapt_match_candidates(
        &PolicyId::new("test.cross-file-procedure-source-owner").unwrap(),
        BindingOutputClass::DirectOnly,
        detailed
            .result
            .results
            .iter()
            .map(UnitRowItem::project)
            .collect(),
        detailed
            .evidence
            .iter()
            .map(UnitRowEvidence::project)
            .collect(),
        detailed.result.diagnostics.semantic(),
    );
    assert!(!evaluated.conversion_failed, "{evaluated:?}");
    assert_eq!(evaluated.candidates.len(), 1, "{detailed:?}");
    let candidate = &evaluated.candidates[0];
    assert!(!candidate.evidence.provenance_truncated(), "{candidate:?}");
    let references: Vec<_> = candidate
        .evidence
        .provenance()
        .iter()
        .flat_map(|trace| trace.steps())
        .filter_map(|step| match step.result() {
            PolicyQueryResultRef::Procedure { source_owner } => Some(source_owner),
            _ => None,
        })
        .collect();
    assert_eq!(references.len(), 1);
    assert_eq!(references[0].path().as_str(), "caller.ts");
    assert!(references[0].semantic_key().unwrap().contains("caller"));
    assert!(!references[0].semantic_key().unwrap().contains("target"));
}

/// An unmeasured candidate count publishes no metric, so a reader can never
/// mistake "not measured" for "the anchor selected nothing"; a measured zero
/// publishes 0 (#12581).
#[test]
fn match_candidate_sites_metric_is_published_only_when_measured() {
    let policy_id = PolicyId::new("test.candidate-sites").expect("policy id");
    let metric = |candidate_sites: Option<u64>| {
        let evaluated = adapt_match_execution(
            &policy_id,
            &CodeQuery::from_sexp("(language rust (function))").unwrap(),
            &GapReceipt::NoGap,
            &Default::default(),
            BindingOutputClass::DirectOnly,
            false,
            None,
            Vec::new(),
            Vec::new(),
            &[],
            CodeQueryCompletion::Complete,
            CodeQueryExecutionWork::default(),
            candidate_sites,
            &PolicyBudget::default(),
        );
        evaluated
            .work
            .metrics()
            .iter()
            .find(|metric| metric.name() == MATCH_CANDIDATE_SITES_METRIC)
            .map(|metric| (metric.unit(), metric.value()))
    };
    assert_eq!(metric(None), None);
    assert_eq!(metric(Some(0)), Some((PolicyWorkUnit::Count, 0)));
    assert_eq!(metric(Some(7)), Some((PolicyWorkUnit::Count, 7)));
}

#[test]
fn non_utf8_refusal_is_flagged_without_an_omission_count() {
    let query = serde_json::json!({
        "code":"semantic_analysis_partial", "impact":"incomplete", "incompleteness":"content",
        "language":"rust", "has_non_utf8_refusal":true,
        "message":"call_bindings incomplete\ncall-binding refusal: CalleeUnresolved"
    });
    let query: CodeQueryDiagnostic = serde_json::from_value(query).unwrap();
    let result = adapt_query_diagnostics(&vec![query; 6], 1, 2);
    assert_eq!(result.diagnostics.len(), 1);
    let diagnostic = &result.diagnostics[0];
    assert!(diagnostic.primary().is_none());
    assert!(diagnostic.related().is_empty());
    assert_eq!(
        diagnostic.omitted_related_locations_lower_bound(),
        crate::RelatedLocationOmissions::Known(0)
    );
    let counts = diagnostic.refusal_omissions().unwrap();
    assert_eq!(counts.bound_trimmed, 0);
    assert_eq!(counts.unrepresentable_path, 0);
    assert!(counts.has_non_utf8_refusal);
    assert!(diagnostic.message().contains("CalleeUnresolved"));
}

#[test]
fn refusal_render_counts_distinct_nonportable_utf8_sites() {
    let make = |path: &str, offset: usize| {
        let source = serde_json::json!({"path":path,"start_byte":offset,"end_byte":offset+1,
            "range":{"start_line":1,"end_line":1,"start_column":offset+1,"end_column":offset+2}});
        serde_json::from_value::<CodeQueryDiagnostic>(serde_json::json!({
            "code":"semantic_analysis_partial","impact":"incomplete","incompleteness":"content",
            "language":"rust","message":"call_bindings incomplete",
            "source":source,"related":[{"source":source,"label":"call-binding refusal: CalleeUnresolved"}]
        })).unwrap()
    };
    let mut queries = (0..6).map(|n| make("main.rs", n)).collect::<Vec<_>>();
    queries.extend([make("aux.rs", 0), make("foo:bar.rs", 0)]);
    queries.extend(queries.clone());
    let result = adapt_query_diagnostics(&queries, 1, 2);
    let diagnostic = &result.diagnostics[0];
    assert_eq!(result.diagnostics.len(), 1);
    let counts = diagnostic.refusal_omissions().unwrap();
    assert_eq!(counts.bound_trimmed, 3);
    assert_eq!(counts.unrepresentable_path, 2);
    assert!(!counts.has_non_utf8_refusal);
    assert_eq!(
        diagnostic.omitted_related_locations_lower_bound(),
        crate::RelatedLocationOmissions::Known(5)
    );
    assert_eq!(diagnostic.primary().unwrap().path(), "main.rs");
    assert_eq!(diagnostic.related().len(), 2);
    queries.reverse();
    let repeated = adapt_query_diagnostics(&queries, 1, 2);
    assert_eq!(result.diagnostics, repeated.diagnostics);
    assert!(!result.truncated);
    assert!(result.budget_refusals.is_empty());
}

#[test]
fn match_guard_vocabulary_resolution_and_advisory_load_notes() {
    use crate::PolicySourceIdentity;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::AnalyzerConfig;
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::{
        GuardRemovalToken, GuardRemovalVocabulary,
    };
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TestPointerKind {
        Alias,
        Lifecycle,
    }
    struct TestPointerVocab;
    impl GuardRemovalVocabulary for TestPointerVocab {
        fn producer_id(&self) -> &'static str {
            "rust-pointer-findings"
        }
        fn resolve(&self, name: &str) -> Option<GuardRemovalToken> {
            match name {
                "alias" => Some(GuardRemovalToken::new(
                    self.producer_id(),
                    TestPointerKind::Alias,
                )),
                "lifecycle" => Some(GuardRemovalToken::new(
                    self.producer_id(),
                    TestPointerKind::Lifecycle,
                )),
                _ => None,
            }
        }
        fn names(&self) -> Vec<&'static str> {
            vec!["alias", "lifecycle"]
        }
    }

    let policy_source = r#"(policy
        :id "test.pointer-guard-vocab" :name "Pointer guard" :message "Pointer access"
        :severity warning :analysis (analysis :type match
            :selector (rql (rust-pointer-findings (procedure-of (language rust (function)))))
            :guard-barriers [(guard-barrier :id checked
                :predicate (comparison-guard :relation equality :operand either)
                :clean-when true :removes [alias bogus])]))"#;

    // 1. Without any registered vocabulary: load-time note, empty tokens, Advisory note on run.
    let unreg = policy_registry("test:unreg-vocab", policy_source);
    let unreg_policy = unreg.policies().next().unwrap();
    assert_eq!(unreg_policy.match_guard_load_notes().len(), 1);
    assert!(
        unreg_policy.match_guard_load_notes()[0]
            .message
            .contains("no registered removal vocabulary")
    );
    assert!(unreg_policy.match_guards()[0].tokens.is_empty());

    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "pub fn ok() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow_state = brokk_bifrost_flow::FlowWorkspaceState::new();
    let budget = PolicyBudget::default();
    let evaluated = evaluate_match_policy_candidates(
        unreg_policy,
        &flow_state,
        workspace.analyzer(),
        Some(&workspace),
        &budget,
        None,
    );
    assert_eq!(evaluated.completion, PolicyRunCompletion::Complete);
    assert!(evaluated.diagnostics.iter().any(|d| {
        d.code() == &PolicyDiagnosticCode::GuardRemovalVocabularyNote
            && d.severity() == PolicyDiagnosticSeverity::Note
            && d.impact() == PolicyDiagnosticImpact::Advisory
    }));

    // 2. With registered vocabulary: `alias` resolves with checked downcast, `bogus` emits note.
    let mut reg = PolicyRegistry::new_without_workspace(
        Arc::new(crate::TaintCatalogRegistry::new_without_workspace(
            Default::default(),
        )),
        Default::default(),
    )
    .with_guard_vocabulary(Arc::new(TestPointerVocab));
    reg.register_policy_bytes(
        PolicySourceIdentity::new("test:reg-vocab"),
        policy_source.as_bytes(),
    )
    .expect("valid policy");
    let reg_policy = reg.policies().next().unwrap();
    assert_eq!(reg_policy.match_guard_load_notes().len(), 1);
    assert!(
        reg_policy.match_guard_load_notes()[0]
            .message
            .contains("bogus")
    );
    assert_eq!(reg_policy.match_guards()[0].tokens.len(), 1);
    let token = &reg_policy.match_guards()[0].tokens[0];
    assert_eq!(token.producer_id(), "rust-pointer-findings");
    assert_eq!(
        token.downcast::<TestPointerKind>("rust-pointer-findings"),
        Some(&TestPointerKind::Alias)
    );
    assert_eq!(token.downcast::<TestPointerKind>("other-producer"), None);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13672: an optional guard compiler error dropped unrelated pointer findings"
)]
fn pointer_findings_survive_optional_guard_binding_failure() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::CompiledGuardBindings;
    use brokk_bifrost_analysis::analyzer::semantic::{CancellationToken, ProcedureHandle};
    struct FailedGuards;
    impl brokk_bifrost_rql_api::structural::search::guards::MatchGuardBindingSource for FailedGuards {
        fn bindings_for_procedure(
            &self,
            _: &WorkspaceAnalyzer,
            _: &CancellationToken,
            _: &ProcedureHandle,
        ) -> Result<CompiledGuardBindings, String> {
            Err("test-only selected guard unavailable".into())
        }
    }
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "pub fn run() -> usize { let p: *const usize; { let n: usize = 42; p = &n; } unsafe { *p } }")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let query =
        CodeQuery::from_sexp("(rust-pointer-findings (procedure-of (language rust (function))))")
            .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let baseline =
        brokk_bifrost_rql::structural::search::execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &flow,
            &query,
            Default::default(),
            None,
        );
    assert!(!baseline.result.results.is_empty(), "{baseline:#?}");
    let resources = brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources::from_workspace_state(&flow)
        .with_guard_bindings(Some(Arc::new(FailedGuards)));
    let guarded =
        brokk_bifrost_rql::structural::search::execute_code_query_detailed_eager_index_workspace(
            &workspace,
            resources,
            &query,
            Default::default(),
            None,
        );
    assert_eq!(
        serde_json::to_value(&baseline.result.results).unwrap(),
        serde_json::to_value(&guarded.result.results).unwrap()
    );
    assert!(
        guarded
            .result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic
                .message()
                .contains("test-only selected guard unavailable")),
        "{guarded:#?}"
    );
    assert_ne!(
        guarded.result.completion(),
        brokk_bifrost_rql_api::structural::results::CodeQueryCompletion::Complete
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13672: discarded Match guard compilers hid incomplete selector discovery"
)]
fn match_guard_selector_gaps_survive_compiler_transport() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::{
        GuardRemovalToken, GuardRemovalVocabulary,
    };
    struct Vocabulary;
    impl GuardRemovalVocabulary for Vocabulary {
        fn producer_id(&self) -> &'static str {
            "rust-pointer-findings"
        }
        fn resolve(&self, name: &str) -> Option<GuardRemovalToken> {
            (name == "alias").then(|| GuardRemovalToken::new(self.producer_id(), ()))
        }
        fn names(&self) -> Vec<&'static str> {
            vec!["alias"]
        }
    }
    let source = r#"(policy :id "test.match-guard-gap" :name "Guard gap" :message "Pointer access" :severity warning
        :analysis (analysis :type match
          :selector (rql (rust-pointer-findings (procedure-of (language rust (function)))))
          :guard-barriers [(guard-barrier :id checked
            :predicate (call-guard :selector (rql (resolved-call :resolves-to "Missing.allowed" :proof exact (call-bindings (call-shape (language rust (call :callee "allowed")))))) :operand (argument :index 0))
            :clean-when true :removes [alias])]))"#;
    let mut registry = PolicyRegistry::new_without_workspace(
        Arc::new(crate::TaintCatalogRegistry::new_without_workspace(
            Default::default(),
        )),
        Default::default(),
    )
    .with_guard_vocabulary(Arc::new(Vocabulary));
    registry
        .register_policy_bytes(
            crate::PolicySourceIdentity::new("test:match-guard-gap"),
            source.as_bytes(),
        )
        .unwrap();
    let policy = registry.policies().next().unwrap();
    let project = InlineTestProject::with_language(Language::Rust).file("src/lib.rs", "pub fn run(flag: bool) -> usize { if flag {} let p: *const usize; { let n: usize = 42; p = &n; } unsafe { *p } }").build();
    let workspace = project.workspace_analyzer(Default::default());
    let evaluated = evaluate_match_policy_candidates(
        policy,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        workspace.analyzer(),
        Some(&workspace),
        &PolicyBudget::default(),
        None,
    );
    assert!(
        evaluated
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message().contains("IncompleteGuardSelector")),
        "{evaluated:#?}"
    );
    assert_ne!(evaluated.completion, PolicyRunCompletion::Complete);
}

#[test]
#[hardwon("#19859: unknown file attribution and cancellation must stay run-scoped")]
fn match_completion_requires_a_row_anchor_proof_for_file_receipts() {
    use brokk_bifrost_rql_api::structural::results::{GapAttribution, NonEmptyPaths};
    let paths = [WorkspaceRelativePath::new("broken.py").unwrap()]
        .into_iter()
        .collect();
    let receipt = GapReceipt::Gap(GapAttribution::Files(NonEmptyPaths::new(paths)));
    let adapt = |query: &CodeQuery, gap| {
        adapt_match_execution(
            &PolicyId::new("test.file-gap").unwrap(),
            query,
            &gap,
            &Default::default(),
            BindingOutputClass::DirectOnly,
            false,
            None,
            Vec::new(),
            Vec::new(),
            &[],
            CodeQueryCompletion::Incomplete {
                codes: vec![CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete],
            },
            CodeQueryExecutionWork::default(),
            None,
            &PolicyBudget::default(),
        )
        .completion
    };
    let local = CodeQuery::from_sexp("(language python (function))").unwrap();
    let nonlocal =
        CodeQuery::from_sexp("(callers (enclosing-decl (language python (function))))").unwrap();
    assert!(matches!(
        adapt(&local, receipt.clone()).inconclusive_scope(),
        Some(InconclusiveScope::Files { files, truncated: false }) if files == &["broken.py"]
    ));
    assert!(matches!(
        adapt(&nonlocal, receipt.clone()).inconclusive_scope(),
        Some(InconclusiveScope::Run)
    ));
    assert!(matches!(
        adapt(
            &local,
            receipt.union(GapReceipt::Gap(GapAttribution::Unknown))
        )
        .inconclusive_scope(),
        Some(InconclusiveScope::Run)
    ));
    let unknown_with_causes =
        GapReceipt::for_file(WorkspaceRelativePath::new("broken.py").unwrap())
            .forget_file_attribution();
    assert!(matches!(
        unknown_with_causes,
        GapReceipt::Gap(GapAttribution::UnknownWithCauses(_))
    ));
    assert!(matches!(
        adapt(&local, unknown_with_causes).inconclusive_scope(),
        Some(InconclusiveScope::Run)
    ));
    let cancelled = adapt_match_execution(
        &PolicyId::new("test.file-gap").unwrap(),
        &local,
        &GapReceipt::Gap(GapAttribution::Files(NonEmptyPaths::new(
            [WorkspaceRelativePath::new("broken.py").unwrap()]
                .into_iter()
                .collect(),
        ))),
        &Default::default(),
        BindingOutputClass::DirectOnly,
        false,
        None,
        Vec::new(),
        Vec::new(),
        &[],
        CodeQueryCompletion::Cancelled,
        CodeQueryExecutionWork::default(),
        None,
        &PolicyBudget::default(),
    );
    assert_eq!(
        cancelled.completion.inconclusive_scope(),
        Some(&InconclusiveScope::Run)
    );
}

#[test]
fn completion_samples_group_reasons_and_bound_occurrences() {
    use brokk_bifrost_rql_api::structural::results::{GapSite, GapSiteAccumulator};
    let partial = PolicyIncompleteReason::PartialDiscovery;
    let capability = PolicyIncompleteReason::CapabilityIncomplete;
    let deadline = PolicyIncompleteReason::DeadlineExceeded;
    let mut sites = GapSiteAccumulator::default();
    for index in 0..40 {
        let path = WorkspaceRelativePath::new(format!("src/{index:02}.rs")).unwrap();
        sites.record(partial, GapSite::site(path, None, "line\n\u{0}é"));
    }
    sites.record(
        capability,
        GapSite::site(
            WorkspaceRelativePath::new("src/00.rs").unwrap(),
            None,
            &"é".repeat(200),
        ),
    );
    sites.record(deadline, Some(GapSite::run("deadline stopped the run")));
    let completion = completion_with_policy_sites(
        vec![deadline, partial, capability],
        InconclusiveScope::Run,
        sites,
    );
    let json = serde_json::to_value(completion).unwrap();
    let items = json["gap_sites"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 32);
    assert_eq!(json["gap_sites"]["omitted_count"], 10);
    assert!(
        items
            .iter()
            .any(|item| item["reason"] == "deadline_exceeded" && item["scope"] == "run")
    );
    let same_file = items
        .iter()
        .filter(|item| item["file"] == "src/00.rs")
        .collect::<Vec<_>>();
    assert_eq!(same_file.len(), 2);
    assert!(
        same_file
            .iter()
            .any(|item| item["cause"].as_str().unwrap().contains("\\n"))
    );
    assert!(
        same_file
            .iter()
            .all(|item| item["cause"].as_str().unwrap().len() <= 256)
    );
}

#[test]
fn directive_terminal_rejects_mismatched_or_missing_evidence() {
    let range = CodeQueryRange {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 6,
    };
    let item = UnitRowItem {
        domain: DetailedCodeQueryDomain::Directive,
        path: "app.js".into(),
        range: Some(range),
        evidence: None,
        coverage: None,
        fields: Vec::new(),
        projected_field_names: vec!["id".into()],
        unknown_fields: Vec::new(),
        terminal: Some(UnitRowItemTerminal::Directive {
            id: "directive:app.js:abc:0:5".into(),
            scope: UnitRowDirectiveScope::Module,
        }),
        provenance: Vec::new(),
        provenance_truncated: false,
    };
    let evidence = UnitRowEvidence {
        call_path_evidence: None,
        domain: DetailedCodeQueryDomain::Directive,
        key: DetailedCodeQueryKey::Directive {
            id: "directive:app.js:abc:0:5".into(),
        },
        rel_path: "app.js".into(),
        nonportable_native_path: false,
        byte_span: Some(0..5),
        stable_owner_candidate: None,
        identities: UnitRowIdentities::None,
        source_slice_sha256: Some([0x42; 32]),
        provenance: Vec::new(),
        source_occurrence: None,
    };
    let adapt = |item: UnitRowItem, evidence: UnitRowEvidence| {
        adapt_match_candidates(
            &PolicyId::new("test.directive-invariant").unwrap(),
            BindingOutputClass::DirectOnly,
            vec![item],
            vec![evidence],
            &[],
        )
    };
    let valid = adapt(item.clone(), evidence.clone());
    assert!(!valid.conversion_failed);
    assert_eq!(valid.candidates.len(), 1);
    let mut mismatch = evidence.clone();
    mismatch.key = DetailedCodeQueryKey::Directive {
        id: "directive-2".into(),
    };
    let bad = adapt(item.clone(), mismatch);
    assert!(bad.conversion_failed);
    assert!(bad.candidates.is_empty());
    let mut shifted = evidence.clone();
    shifted.byte_span = Some(1..6);
    let bad = adapt(item.clone(), shifted);
    assert!(bad.conversion_failed);
    assert!(bad.candidates.is_empty());
    let mut wrong_path = evidence.clone();
    wrong_path.rel_path = "other.js".into();
    let bad = adapt(item.clone(), wrong_path);
    assert!(bad.conversion_failed);
    assert!(bad.candidates.is_empty());
    let mut missing = evidence;
    missing.source_slice_sha256 = None;
    let bad = adapt(item, missing);
    assert!(bad.conversion_failed);
    assert!(bad.candidates.is_empty());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18519: review found cause origins depended on diagnostic detail admission"
)]
fn incomplete_summary_origins_do_not_depend_on_detail_admission() {
    use crate::finding::PolicyDiagnosticExecutionCause;
    use brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause;

    let mut upstream = PolicyDiagnostics::new();
    upstream.record_typed_cause(
        &PolicyDiagnosticCode::EvaluationFailure,
        PolicyDiagnosticImpact::RunIncomplete,
        PolicyDiagnosticExecutionCause::Known(Some(DiagnosticExecutionCause::Provider)),
    );
    let run = |limit| {
        let mut diagnostics = PolicyDiagnostics::new();
        // The zero-detail run reports detail retention; seed the same cause
        // in both inventories so this compares the summary causes themselves.
        diagnostics.record_detail_retention();
        let mut truncated = false;
        retain_incomplete_summary_diagnostic(
            &mut diagnostics,
            &mut truncated,
            limit,
            upstream.causes(),
            &[PolicyIncompleteReason::FactNodeBudget],
            incomplete_run_diagnostic(PolicyDiagnosticCode::EvaluationFailure, "incomplete"),
        );
        (diagnostics, truncated)
    };
    let (omitted, omitted_truncated) = run(0);
    let (retained, retained_truncated) = run(1);
    assert!(omitted_truncated && !retained_truncated);
    assert!(omitted.is_empty());
    assert_eq!(retained.len(), 1);
    assert_eq!(
        serde_json::to_vec(omitted.causes()).unwrap(),
        serde_json::to_vec(retained.causes()).unwrap()
    );
}

#[test]
#[hardwon("#16266: execution and output memory refusals were confused with row caps")]
fn memory_and_output_diagnostic_reasons() {
    let completion = |code| CodeQueryCompletion::Incomplete { codes: vec![code] };
    assert_eq!(
        incomplete_reasons(&completion(
            CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted
        )),
        vec![PolicyIncompleteReason::ExecutionMemoryBudget]
    );
    // The rendered-output helper retains its historical pipeline code.
    assert_eq!(
        incomplete_reasons(&completion(
            CodeQueryDiagnosticCode::PipelineBudgetExhausted
        )),
        vec![PolicyIncompleteReason::PipelineRowBudget]
    );
}

#[test]
#[hardwon("#16266: an execution byte refusal was labelled as a pipeline row cap")]
fn query_memory_budget_reports_its_own_reason() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    ProjectFile::new(root.clone(), "app.ts")
        .write("export function run() { alpha(); beta(); }\n")
        .unwrap();
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({ "match": { "kind": "call" } })).unwrap();
    let mut limits = PolicyBudget::default().query_limits();
    limits.max_pipeline_bytes = 1;
    let result = execute_code_query_detailed(&analyzer, &query, limits, None);
    assert!(result.work.scanned_files > 0, "{result:?}");
    assert_eq!(
        incomplete_reasons(&result.result.completion()),
        vec![PolicyIncompleteReason::ExecutionMemoryBudget]
    );
    assert!(
        result
            .result
            .diagnostics
            .iter()
            .any(|d| d.code() == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted)
    );
    let mut output_limits = PolicyBudget::default().query_limits();
    output_limits.max_rendered_output_bytes = Some(1);
    let output = execute_code_query_detailed(&analyzer, &query, output_limits, None);
    assert!(output.work.scanned_files > 0);
    assert_eq!(
        incomplete_reasons(&output.result.completion()),
        vec![PolicyIncompleteReason::PipelineRowBudget]
    );
}

#[test]
fn prepared_rust_pointer_policy_uses_shared_inert_drop_memo() {
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::test_support::inert_drop_query_proofs;
    let registry = policy_registry(
        "test:pointer-memo",
        r#"(policy :id "test.pointer-memo" :name "Pointer memo" :message "Pointer access" :severity warning
          :analysis (analysis :type match :selector (rql (rust-pointer-findings (procedure-of (language rust (function)))))))"#,
    );
    let policy = registry.policies().next().unwrap();
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", "pub struct S; pub fn run() { S {}; }")
        .build();
    let workspace = project.workspace_analyzer(Default::default());
    let token = brokk_bifrost_core::CancellationToken::new();
    assert!(matches!(
        workspace
            .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
            .unwrap(),
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
    ));
    let _request = AnalyzerQueryScope::with_read_ledger(
        workspace.analyzer(),
        Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::default()),
    );
    let evaluated = evaluate_match_policy_candidates(
        policy,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        workspace.analyzer(),
        Some(&workspace),
        &PolicyBudget::default(),
        None,
    );
    assert_eq!(
        evaluated.completion,
        PolicyRunCompletion::Complete,
        "{evaluated:#?}"
    );
    assert!(
        !inert_drop_query_proofs(&workspace).is_empty(),
        "policy selector must retain an inert-drop proof"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21024: compressing dispatch reasons must preserve refusal identities and sites"
)]
fn aggregated_dispatch_reasons_preserve_refusal_identity_and_sites() {
    let make = |offset: usize, compact: bool| {
        let reason = if compact {
            "candidate x2"
        } else {
            "candidate; candidate"
        };
        let label = format!("call-binding refusal: dispatch=[{reason}]");
        let source = serde_json::json!({"path":"src/lib.rs", "start_byte":offset,"end_byte":offset+1,
            "range":{"start_line":1,"end_line":1,"start_column":offset+1,"end_column":offset+2}});
        serde_json::from_value::<CodeQueryDiagnostic>(serde_json::json!({
            "code":"call_binding_dispatch_partial", "impact":"incomplete", "incompleteness":"content", "language":"rust",
            "message":format!("call_bindings exact selector proof remains unavailable\n{label}"),
            "source":source, "related":[{"source":source,"label":label}]
        })).unwrap()
    };
    let original: Vec<_> = (0..3).map(|n| make(n, false)).collect();
    let compact: Vec<_> = (0..3).map(|n| make(n, true)).collect();
    for (left, right) in original.iter().zip(&compact) {
        assert!(is_call_binding_refusal(left) && is_call_binding_refusal(right));
        assert_eq!(refusal_identity(left), refusal_identity(right));
        let locations = |d| {
            refusal_subjects(d)
                .into_iter()
                .map(|s| s.source)
                .collect::<Vec<_>>()
        };
        assert_eq!(locations(left), locations(right));
    }
    let original = adapt_query_diagnostics(&original, 10, 10);
    let compact = adapt_query_diagnostics(&compact, 10, 10);
    assert_eq!(original.diagnostics.len(), compact.diagnostics.len());
    assert_eq!(original.diagnostics.len(), 1);
    assert_eq!(
        original.diagnostics[0].primary(),
        compact.diagnostics[0].primary()
    );
    assert_eq!(
        original.diagnostics[0].related().len(),
        compact.diagnostics[0].related().len()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21024+#21077: dispatch reasons and duplicate diagnostic counts must remain invariant across seed units"
)]
fn aggregated_call_binding_diagnostics_match_whole_and_sliced() {
    use brokk_bifrost_rql_api::engine::wrappers::{execute_code_query_unit, merge_unit_rows};
    use brokk_bifrost_rql_api::structural::search::scope::CodeQueryExecutionScope;
    use std::hash::{Hash, Hasher};
    let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname='coverage_slice'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "pub mod a; pub mod b; pub mod shared;\n")
        .file("src/a.rs", "pub fn entry_a() { crate::shared::run(); }\n")
        .file("src/b.rs", "pub fn entry_b() { crate::shared::run(); }\n")
        .file(
            "src/shared.rs",
            r#"
pub trait Runner { fn run(&mut self, flag: &str); }
pub struct A; pub struct B; pub struct C;
impl A { pub fn hidden(&self) {} }
impl Runner for A { fn run(&mut self, _: &str) {} }
impl Runner for B { fn run(&mut self, _: &str) {} }
impl Runner for C { fn run(&mut self, _: &str) {} }
pub fn run() { let mut a = A; Runner::run(&mut a, "x"); let pointer: *const A = &a; pointer.hidden(); }
"#,
        )
        .build();
    let workspace = fixture.certified_workspace_analyzer(Default::default());
    let analyzer = workspace.analyzer();
    let files = analyzer.analyzed_files();
    let query = CodeQuery::from_sexp(r#"(call-bindings (call-shape (call-sites-from (callees :depth 2 (enclosing-decl (language rust (function :name/regex "^entry_")))))))"#).unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let run = |scope| {
        execute_code_query_unit(
            analyzer,
            &flow,
            Some(&workspace),
            &query,
            Default::default(),
            None,
            scope,
        )
    };
    let whole = merge_unit_rows(&query, [run(CodeQueryExecutionScope::whole_workspace())]);
    let units = files
        .iter()
        .map(|file| {
            run(CodeQueryExecutionScope::for_seed_files(
                std::slice::from_ref(file),
                &files,
            ))
        })
        .collect::<Vec<_>>();
    for (file, unit) in files.iter().zip(&units) {
        if file.rel_path().ends_with("a.rs") || file.rel_path().ends_with("b.rs") {
            assert!(
                unit.diagnostics.iter().any(|d| d.code
                    == CodeQueryDiagnosticCode::CallBindingDispatchPartial
                    && d.message.contains(" x3")),
                "{file:?}: {:?}",
                unit.diagnostics
            );
        }
    }
    let sliced = merge_unit_rows(&query, units);
    let identities = |diagnostics: &[CodeQueryDiagnostic]| {
        let mut values = diagnostics
            .iter()
            .map(|d| {
                let mut identity = if is_call_binding_refusal(d) {
                    refusal_identity(d)
                } else {
                    d.clone()
                };
                identity.step_index = None;
                identity.step_op = None;
                identity.no_rows_reason = None;
                identity.cause_codes.clear();
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                identity.hash(&mut hasher);
                hasher.finish()
            })
            .collect::<Vec<_>>();
        values.sort_unstable();
        values.dedup();
        values
    };
    assert!(
        whole.diagnostics.iter().any(|d| d.code
            == CodeQueryDiagnosticCode::CallBindingDispatchPartial
            && d.message.contains(" x3")),
        "{:?}",
        whole.diagnostics
    );
    assert!(
        whole
            .diagnostics
            .iter()
            .any(|d| d.message.contains("retained an incomplete callee lookup")),
        "{:?}",
        whole.diagnostics
    );
    assert_eq!(
        identities(&whole.diagnostics),
        identities(&sliced.diagnostics)
    );
    let full = adapt_query_diagnostics(&whole.diagnostics, 100, 100);
    let parts = adapt_query_diagnostics(&sliced.diagnostics, 100, 100);
    let refusal_entries = |diagnostics: &PolicyDiagnostics| {
        diagnostics
            .iter()
            .filter(|d| d.message().contains("\ncall-binding refusal:"))
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(
        refusal_entries(&full.diagnostics),
        refusal_entries(&parts.diagnostics)
    );
    assert!(!refusal_entries(&full.diagnostics).is_empty());
    // A non-refusal diagnostic reached from several units is one diagnostic
    // of the whole execution: its count must not grow with the slicing
    // (#21077), whether the list is retained verbatim or folded at the cap.
    let counted = |diagnostics: &PolicyDiagnostics| {
        diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.clone(), diagnostic.family_count()))
            .collect::<Vec<_>>()
    };
    assert_eq!(counted(&full.diagnostics), counted(&parts.diagnostics));
    assert!(
        full.diagnostics.iter().any(|d| d
            .message()
            .contains("retained an incomplete callee lookup")
            && d.family_count() == 1),
        "{:?}",
        full.diagnostics
    );
    // Every mix of fresh and replayed seed units counts as the whole run
    // does, unfolded and folded (#21077). A replayed unit has lost every
    // query-local field.
    let replay = |unit| {
        crate::units::deserialize_policy_unit_rows(
            &crate::units::serialize_policy_unit_rows(&unit)
                .unwrap()
                .json,
        )
        .unwrap()
    };
    let fresh_units = || {
        files
            .iter()
            .map(|file| {
                run(CodeQueryExecutionScope::for_seed_files(
                    std::slice::from_ref(file),
                    &files,
                ))
            })
            .collect::<Vec<_>>()
    };
    let seeded =
        |file: &ProjectFile| file.rel_path().ends_with("a.rs") || file.rel_path().ends_with("b.rs");
    let folded_full = adapt_query_diagnostics(&whole.diagnostics, 1, 100);
    assert!(folded_full.truncated);
    for replayed in [[false, false], [true, false], [false, true], [true, true]] {
        let mut seed = 0;
        let units = files
            .iter()
            .zip(fresh_units())
            .map(|(file, unit)| {
                if !seeded(file) {
                    return unit;
                }
                seed += 1;
                if replayed[seed - 1] {
                    replay(unit)
                } else {
                    unit
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(seed, 2);
        let merged = merge_unit_rows(&query, units);
        for (cap, expected) in [(100, &full), (1, &folded_full)] {
            let adapted = adapt_query_diagnostics(&merged.diagnostics, cap, 100);
            assert_eq!(adapted.truncated, expected.truncated, "{replayed:?} {cap}");
            assert_eq!(
                counted(&expected.diagnostics),
                counted(&adapted.diagnostics),
                "{replayed:?} {cap}"
            );
        }
    }
    // Two units can raise diagnostics that agree in every public field but
    // name different native files. The merge keeps both carriers; policy
    // counts the public diagnostic once in every cache state.
    let twin = |file: &ProjectFile| {
        let mut diagnostic = serde_json::from_value::<CodeQueryDiagnostic>(serde_json::json!({
            "code": "call_binding_selector_rejected", "impact": "incomplete",
            "incompleteness": "content", "language": "rust",
            "message": "call_bindings selector proof is unavailable"
        }))
        .unwrap();
        let memory =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        diagnostic.undecided_call_sites =
            brokk_bifrost_rql_api::structural::results::UndecidedCallSites::freeze(
                [
                    brokk_bifrost_rql_api::structural::results::UndecidedCallSite {
                        file: file.clone(),
                        source_identity: None,
                        call_range: (0, 1),
                        actual_range: None,
                        actual_id: None,
                    },
                ]
                .into_iter()
                .collect(),
                false,
                memory.try_reserve(1024).unwrap(),
                memory,
            );
        diagnostic
    };
    let twins = files
        .iter()
        .zip(fresh_units())
        .filter(|(file, _)| seeded(file))
        .map(|(file, mut unit)| {
            unit.diagnostics = vec![twin(file)];
            unit
        })
        .collect::<Vec<_>>();
    assert_eq!(twins.len(), 2);
    let merged = merge_unit_rows(&query, twins);
    let native_files = merged
        .diagnostics
        .iter()
        .map(|d| d.undecided_call_sites.native_file().cloned())
        .collect::<Vec<_>>();
    assert_eq!(native_files.len(), 2, "{:?}", merged.diagnostics);
    assert_ne!(native_files[0], native_files[1]);
    let adapted = adapt_query_diagnostics(&merged.diagnostics, 100, 100);
    assert_eq!(
        adapted
            .diagnostics
            .iter()
            .map(PolicyDiagnostic::family_count)
            .collect::<Vec<_>>(),
        [1]
    );
}
