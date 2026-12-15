use super::*;
use crate::classification::{ClassificationProvenance, TaxonomyClassification};
use crate::definition::TaintEntryId;
use crate::finding_identity::{AnalysisEventRef, AnalysisFindingId, OpaqueFindingKey};
use crate::future_evidence::{
    FlowFindingEvidence, TaintFindingAnchor, TaintFindingEvidence, TaintProjectionFactsHash,
};
use brokk_bifrost_test_macros::hardwon;

#[test]
fn empty_run_admits_exact_finding_limit() {
    let run = run_at(PolicyRunCompletion::Complete);
    let budget = PolicyBudget::builder()
        .with_max_findings(0)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(run.validate_against_budget(&budget), Ok(()));
}

#[test]
fn detached_findings_are_no_longer_retained_by_run() {
    let mut run = run_at(PolicyRunCompletion::Complete);
    let loaded = loaded_match_policy();
    let finding = finding_with(
        &loaded,
        match_evidence(),
        Vec::new(),
        None,
        &PolicyBudget::default(),
    )
    .unwrap();
    run.replace_findings(vec![finding]);
    let detached = run.take_findings();
    assert_eq!(detached.len(), 1);
    assert_eq!(run.work().retained_findings(), 0);
}

// Hard-won: #16935: projection lost uncertainty when a colliding finding ID survived.
#[test]
fn output_projection_reconciles_subject_links_and_colliding_ids() {
    let loaded = loaded_match_policy();
    let finding = finding_with(
        &loaded,
        match_evidence(),
        Vec::new(),
        None,
        &PolicyBudget::default(),
    )
    .unwrap();
    let id = finding.id();
    let other_location = crate::test_support::policy_test_location("src/app.rs", 20, 22, 2);
    let PolicyFindingEvidence::Match { evidence } = match_evidence() else {
        unreachable!()
    };
    let other_evidence = PolicyFindingEvidence::Match {
        evidence: MatchFindingEvidence::try_new(
            MatchResultDomain::CallSite,
            evidence.anchor().clone(),
            call_terminal_at(other_location.clone()),
            Vec::new(),
            false,
        )
        .unwrap(),
    };
    let other = PolicyFinding::try_new(
        loaded.definition().metadata.id.clone(),
        loaded.semantic_hash(),
        FindingSeverity::Warning,
        "finding".to_owned(),
        FindingClassification::Unclassified,
        FindingCertainty::Definite,
        FindingCompleteness::Complete,
        other_location,
        Vec::new(),
        false,
        0,
        other_evidence,
        false,
        0,
        None,
        None,
        ProofMetadata::try_new(
            ProofState::Proven,
            vec![ProofReason::DirectStructuralMatch],
            Vec::new(),
        )
        .unwrap(),
        Vec::new(),
        false,
        0,
        &PolicyBudget::default(),
    )
    .unwrap();
    assert_eq!(other.id(), id);
    let mut run = run_at(PolicyRunCompletion::Complete);
    run.replace_findings(vec![finding, other]);
    let subjects = PolicySubjectVerdicts::new(
        vec![SubjectSelectorEnumeration {
            selector: "src".to_owned(),
            enumeration: SubjectEnumeration::Certified,
        }],
        vec![PolicySubjectVerdict {
            selector: "src".to_owned(),
            location: crate::test_support::policy_test_location("src/app.rs", 1, 2, 1),
            verdict: SubjectVerdict::Selected {
                bindings: 1,
                subject_keys: vec![AnalysisSubjectRef::try_new("bifrost", "test-subject").unwrap()],
                findings: vec![id],
                further_findings_absent: FurtherFindingsAbsent::Complete,
                finding_location_bound: None,
            },
        }],
    );
    let mut genuinely_partial = subjects.clone();
    if let SubjectVerdict::Selected {
        further_findings_absent,
        finding_location_bound,
        ..
    } = &mut genuinely_partial.entries[0].verdict
    {
        *further_findings_absent =
            FurtherFindingsAbsent::partial(vec!["source_incomplete".to_owned()]);
        *finding_location_bound = Some(FindingLocationBound::Unbounded);
    }
    let mut incomplete_run = run
        .clone()
        .with_subjects(genuinely_partial, &PolicyBudget::default())
        .unwrap();
    incomplete_run
        .project_findings(|_| false, &PolicyBudget::default())
        .unwrap();
    assert!(!incomplete_run.completion().is_reliable());
    incomplete_run
        .apply_unknown_verdict(UnknownVerdict::FailClosed, &PolicyBudget::default())
        .unwrap();
    assert_eq!(
        incomplete_run.unknown_verdict(),
        Some(UnknownVerdict::FailClosed)
    );
    assert!(matches!(
        &incomplete_run.subjects().unwrap().entries[0].verdict,
        SubjectVerdict::Selected { further_findings_absent: FurtherFindingsAbsent::Partial { reasons }, .. }
            if reasons == &["findings_outside_selection", "source_incomplete"]
    ));
    run = run
        .with_subjects(subjects, &PolicyBudget::default())
        .unwrap();
    let mut tight_run = run.clone();
    let tight_budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(tight_run.retained_size() - 1)
        .unwrap()
        .build()
        .unwrap();
    tight_run.project_findings(|_| true, &tight_budget).unwrap();
    assert!(tight_run.retained_size() <= tight_budget.max_retained_report_bytes());
    assert_eq!(tight_run.subjects().unwrap().omitted.selected, 1);
    assert!(!tight_run.completion().is_reliable());
    assert!(
        matches!(tight_run.completion(), PolicyRunCompletion::Inconclusive { gap_sites: Some(sites), .. } if sites.items.is_empty() && sites.omitted_count > 0)
    );
    run.project_findings(
        |finding| finding.primary().byte_span() == location().byte_span(),
        &PolicyBudget::default(),
    )
    .unwrap();
    assert_eq!(run.validate_subjects(), Ok(()));
    assert!(matches!(
        &run.subjects().unwrap().entries[0].verdict,
        SubjectVerdict::Selected { findings, further_findings_absent: FurtherFindingsAbsent::Partial { reasons }, finding_location_bound: Some(FindingLocationBound::Unbounded), .. }
            if findings == &[id] && reasons == &["findings_outside_selection"]
    ));
    run.project_findings(|_| false, &PolicyBudget::default())
        .unwrap();
    assert_eq!(run.validate_subjects(), Ok(()));
    assert_eq!(run.work().retained_findings(), 0);
    assert_eq!(run.work().omitted_findings_lower_bound(), 0);
    assert_eq!(run.completion(), &PolicyRunCompletion::Complete);
    run.apply_unknown_verdict(UnknownVerdict::FailClosed, &PolicyBudget::default())
        .unwrap();
    assert_eq!(run.unknown_verdict(), None);
    assert!(matches!(
        &run.subjects().unwrap().entries[0].verdict,
        SubjectVerdict::Selected { findings, further_findings_absent: FurtherFindingsAbsent::Partial { reasons }, finding_location_bound: Some(FindingLocationBound::Unbounded), .. }
            if findings.is_empty() && reasons == &["findings_outside_selection"]
    ));
    let wire = serde_json::to_value(run.subjects().unwrap()).unwrap();
    assert_eq!(
        wire["entries"][0]["verdict"]["further_findings_absent"]["reasons"][0],
        "findings_outside_selection"
    );
}

// Hard-won: #16935: whole-run omissions overstated omissions inside the output fence.
#[test]
fn output_projection_preserves_whole_run_inconclusiveness() {
    let completion =
        PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PipelineRowBudget]).unwrap();
    let mut run = run_at(completion.clone());
    run.add_omitted_findings(3);
    let diagnostics = serde_json::to_value(run.diagnostics()).unwrap();
    run.project_findings(|_| true, &PolicyBudget::default())
        .unwrap();
    assert_eq!(run.completion(), &completion);
    assert_eq!(run.work().omitted_findings_lower_bound(), 0);
    assert_eq!(
        serde_json::to_value(run.diagnostics()).unwrap(),
        diagnostics
    );
}

#[test]
#[hardwon("#10985: attribution retention truncation reconciles subject finding joins")]
fn replaced_findings_are_reconciled_with_subject_verdicts() {
    let loaded = loaded_match_policy();
    let finding = finding_with(
        &loaded,
        match_evidence(),
        Vec::new(),
        None,
        &PolicyBudget::default(),
    )
    .unwrap();
    let finding_id = finding.id();
    let mut run = run_at(PolicyRunCompletion::Complete);
    run.replace_findings(vec![finding]);
    let subjects = PolicySubjectVerdicts::new(
        vec![SubjectSelectorEnumeration {
            selector: "src".to_owned(),
            enumeration: SubjectEnumeration::Certified,
        }],
        vec![PolicySubjectVerdict {
            selector: "src".to_owned(),
            location: crate::test_support::policy_test_location("src/app.rs", 1, 2, 1),
            verdict: SubjectVerdict::Selected {
                bindings: 1,
                subject_keys: vec![AnalysisSubjectRef::try_new("bifrost", "test-subject").unwrap()],
                findings: vec![finding_id],
                further_findings_absent: FurtherFindingsAbsent::Complete,
                finding_location_bound: None,
            },
        }],
    );
    run = run
        .with_subjects(subjects, &PolicyBudget::default())
        .unwrap();

    let original_counts = finding_record_counts(run.findings());
    run.replace_findings(Vec::new());
    run.reconcile_subject_findings(&original_counts, &PolicyBudget::default())
        .unwrap();

    assert_eq!(run.validate_subjects(), Ok(()));
    assert!(matches!(
        &run.subjects().unwrap().entries[0].verdict,
        SubjectVerdict::Selected {
            findings,
            further_findings_absent: FurtherFindingsAbsent::Partial { reasons },
            finding_location_bound: Some(FindingLocationBound::Unbounded),
            ..
        } if findings.is_empty() && reasons == &["findings_truncated"]
    ));
}

#[test]
fn refused_subject_reconciliation_restores_valid_completion() {
    let completion =
        PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PipelineRowBudget]).unwrap();
    let mut run = run_at(completion.clone())
        .with_subjects(
            PolicySubjectVerdicts::new(Vec::new(), Vec::new()),
            &PolicyBudget::default(),
        )
        .unwrap();
    run.set_retained_report_bytes(12345);
    let before = run.clone();
    let budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(0)
        .unwrap()
        .build()
        .unwrap();
    assert!(
        run.reconcile_subject_findings(&Default::default(), &budget)
            .is_err()
    );
    assert_eq!(run.completion(), &completion);
    assert_eq!(run, before);
    assert!(run.completion().validate().is_ok());
}

#[test]
fn refused_unknown_verdict_restores_the_run() {
    let mut run = run_at(
        PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PipelineRowBudget]).unwrap(),
    );
    run.set_retained_report_bytes(12345);
    let before = run.clone();
    let budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(0)
        .unwrap()
        .build()
        .unwrap();
    assert!(
        run.apply_unknown_verdict(UnknownVerdict::FailClosed, &budget)
            .is_err()
    );
    assert_eq!(run, before);
}

#[test]
fn obligation_overflow_restores_prior_obligations() {
    let mut run = run_at(
        PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PipelineRowBudget]).unwrap(),
    );
    run.set_obligations(&[obligation()], false, 0, &PolicyBudget::default())
        .unwrap();
    let before = run.obligations().to_vec();
    let completion_before = run.completion().clone();
    let with_sample = run.retained_size();
    let limit = with_sample - run.gap_sites_heap_bytes();
    let budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(limit)
        .unwrap()
        .build()
        .unwrap();
    let original = obligation();
    let larger = PolicyObligation::try_new(
        "a-much-larger-obligation-assertion-that-exceeds-the-old-size",
        original.kind(),
        original.group(),
        original.group_key(),
        original.partitions().to_vec(),
        original.partitions_truncated(),
        original.reasons().to_vec(),
        None,
        None,
    )
    .unwrap();
    let mut sample_trimmed = run.clone();
    let sample_budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(with_sample)
        .unwrap()
        .build()
        .unwrap();
    sample_trimmed
        .set_obligations(std::slice::from_ref(&larger), false, 0, &sample_budget)
        .unwrap();
    assert!(
        matches!(sample_trimmed.completion(), PolicyRunCompletion::Inconclusive { gap_sites: Some(sites), .. } if sites.items.is_empty() && sites.omitted_count == 1)
    );
    assert!(matches!(
        run.set_obligations(&[larger], false, 0, &budget),
        Err(PolicyRunError::RetainedReportBytesExceeded { .. })
    ));
    assert_eq!(run.obligations(), before);
    assert_eq!(run.completion(), &completion_before);
}

#[test]
fn diagnostic_loss_invalidates_reliable_completion() {
    let mut run = run_at(PolicyRunCompletion::Complete);
    run.replace_diagnostics(Vec::new(), true);
    assert_eq!(
        run.validate_against_budget(&PolicyBudget::default()),
        Err(PolicyRunError::CompletionDoesNotReflectDiagnostics)
    );
}

#[test]
fn fail_closed_unknown_verdict_is_an_error() {
    let mut run = run_at(
        PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PipelineRowBudget]).unwrap(),
    );
    run.apply_unknown_verdict(UnknownVerdict::FailClosed, &PolicyBudget::default())
        .unwrap();
    let diagnostic = run
        .diagnostics()
        .iter()
        .find(|diagnostic| *diagnostic.code() == PolicyDiagnosticCode::UnknownVerdictFailClosed)
        .unwrap();
    assert_eq!(diagnostic.severity(), PolicyDiagnosticSeverity::Error);
    assert_eq!(diagnostic.impact(), PolicyDiagnosticImpact::RunIncomplete);
}

#[test]
fn diagnostic_cap_retains_exactly_two_distinct_families() {
    let diagnostics: Vec<_> = ["alpha", "beta", "gamma"]
        .into_iter()
        .map(|family| {
            PolicyDiagnostic::try_new_in_family(
                PolicyDiagnosticCode::EvaluationFailure,
                PolicyDiagnosticSeverity::Warning,
                PolicyDiagnosticImpact::RunIncomplete,
                family,
                family,
                None,
                Vec::new(),
                crate::RelatedLocationOmissions::Known(0),
            )
            .unwrap()
        })
        .collect();
    let mut diagnostics: PolicyDiagnostics = diagnostics.into();
    assert!(normalize_policy_diagnostics_bounded(&mut diagnostics, 2));
    assert_eq!(diagnostics.len(), 2);
}

#[test]
fn changed_range_procedures_count_at_the_report_byte_edge() {
    let base = run_at(PolicyRunCompletion::Complete);
    let scope = PolicyRunScope::changed_range(vec![location()], Vec::new());
    let expected = base.retained_size() + retained_extra(&scope);
    let run = base.with_scope(Some(scope));
    let exact = PolicyBudget::builder()
        .with_max_retained_report_bytes(expected)
        .unwrap()
        .build()
        .unwrap();
    let below = PolicyBudget::builder()
        .with_max_retained_report_bytes(expected - 1)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(run.validate_against_budget(&exact), Ok(()));
    assert!(matches!(
        run.validate_against_budget(&below),
        Err(PolicyRunError::RetainedReportBytesExceeded { .. })
    ));
}

#[test]
fn selected_roots_canonicalizes_and_charges_mandatory_roster_before_emission() {
    let paths = [
        WorkspaceRelativePath::new("src/z.rs").unwrap(),
        WorkspaceRelativePath::new("src/a.rs").unwrap(),
        WorkspaceRelativePath::new("src/z.rs").unwrap(),
    ];
    let scope = PolicyRunScope::selected_roots(paths.clone());
    assert_eq!(scope.kind(), PolicyRunScopeKind::SelectedRoots);
    assert_eq!(
        scope
            .seed_files()
            .iter()
            .map(WorkspaceRelativePath::as_str)
            .collect::<Vec<_>>(),
        vec!["src/a.rs", "src/z.rs"]
    );
    assert_eq!(scope.fallback_origin(), None);
    assert!(!scope.is_resident_workspace_fallback());
    assert_eq!(
        serde_json::to_value(&scope).unwrap(),
        serde_json::json!({
            "kind": "selected-roots",
            "seed_files": ["src/a.rs", "src/z.rs"],
        })
    );

    let empty = PolicyRunScope::selected_roots(Vec::new());
    assert_eq!(empty.kind(), PolicyRunScopeKind::SelectedRoots);
    assert!(empty.seed_files().is_empty());
    assert_eq!(
        serde_json::to_value(&empty).unwrap(),
        serde_json::json!({
            "kind": "selected-roots",
            "seed_files": [],
        })
    );

    // Pre-execution reservation against per-policy budget: exact fits, exact - 1 refuses.
    let preflight_exact = size_of::<PolicyRun>() + retained_extra(&scope);
    let exact_preflight_budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(preflight_exact)
        .unwrap()
        .build()
        .unwrap();
    let below_preflight_budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(preflight_exact - 1)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(
        PolicyRunScope::try_selected_roots(paths.clone(), &exact_preflight_budget),
        Ok(scope.clone())
    );
    assert!(matches!(
        PolicyRunScope::try_selected_roots(paths, &below_preflight_budget),
        Err(PolicyRunError::RetainedReportBytesExceeded { max }) if max == preflight_exact - 1
    ));

    // Combined run + scope reservation via try_with_scope.
    let base = run_at(PolicyRunCompletion::Complete);
    let expected = base.retained_size() + retained_extra(&scope);
    let exact = PolicyBudget::builder()
        .with_max_retained_report_bytes(expected)
        .unwrap()
        .build()
        .unwrap();
    let below = PolicyBudget::builder()
        .with_max_retained_report_bytes(expected - 1)
        .unwrap()
        .build()
        .unwrap();
    let run = base
        .clone()
        .try_with_scope(Some(scope.clone()), &exact)
        .unwrap();
    assert_eq!(run.work().retained_report_bytes(), expected as u64);
    assert!(matches!(
        base.try_with_scope(Some(scope), &below),
        Err(PolicyRunError::RetainedReportBytesExceeded { max }) if max == expected - 1
    ));
}

#[test]
fn resident_workspace_fallback_carries_typed_attribution_distinct_from_legacy_workspace() {
    let legacy = PolicyRunScope::workspace(vec!["family unsupported".to_string()]);
    assert_eq!(legacy.kind(), PolicyRunScopeKind::Workspace);
    assert_eq!(legacy.fallback_origin(), None);
    assert!(!legacy.is_resident_workspace_fallback());
    assert_eq!(
        serde_json::to_value(&legacy).unwrap(),
        serde_json::json!({
            "kind": "workspace",
            "widened": ["family unsupported"],
        })
    );

    let fallback =
        PolicyRunScope::resident_workspace_fallback(vec!["taint requires whole workspace".into()]);
    assert_eq!(fallback.kind(), PolicyRunScopeKind::Workspace);
    assert_eq!(
        fallback.fallback_origin(),
        Some(PolicyRunScopeFallbackOrigin::ResidentSelectedRoots)
    );
    assert!(fallback.is_resident_workspace_fallback());
    assert_eq!(
        serde_json::to_value(&fallback).unwrap(),
        serde_json::json!({
            "kind": "workspace",
            "widened": ["taint requires whole workspace"],
            "fallback_origin": "resident-selected-roots",
        })
    );
}

#[test]
fn one_character_identifier_is_accepted_in_a_finding_value() {
    let value = CertaintyReason::analyzer_ambiguity("x").unwrap();
    assert_eq!(value.label(), "x");
}

fn site_diagnostic(family: &str, site: u64) -> PolicyDiagnostic {
    PolicyDiagnostic::try_new_in_family(
        PolicyDiagnosticCode::EvaluationFailure,
        PolicyDiagnosticSeverity::Warning,
        PolicyDiagnosticImpact::RunIncomplete,
        family,
        format!("{family} at site {site}"),
        Some(PolicySourceLocation::span(
            path(),
            PolicyByteSpan::new(site, site + 1).unwrap(),
            PolicyDisplayRegion::new(site + 1, 1, site + 1, 2).unwrap(),
        )),
        Vec::new(),
        crate::RelatedLocationOmissions::Known(0),
    )
    .unwrap()
}

const FAMILIES: [&str; 3] = ["alpha_family", "beta_family", "gamma_family"];

fn site_corpus(per_family: u64) -> Vec<PolicyDiagnostic> {
    // Sites are deliberately produced in a scrambled order.
    let mut corpus = Vec::new();
    for site in (0..per_family).rev() {
        for (index, family) in FAMILIES.iter().enumerate() {
            corpus.push(site_diagnostic(family, site * 7 + index as u64 + 1));
        }
    }
    corpus
}

#[test]
#[hardwon("#13204: the family fold dropped every location and the typed retention cause")]
fn folded_family_keeps_exact_count_and_minimum_primary() {
    let mut diagnostics: PolicyDiagnostics = vec![
        site_diagnostic("site_family", 9),
        site_diagnostic("site_family", 2),
        site_diagnostic("site_family", 5),
    ]
    .into();
    assert!(normalize_policy_diagnostics_bounded(&mut diagnostics, 1));
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].family_count(), 3);
    assert_eq!(diagnostics[0].message(), "site_family");
    assert!(diagnostics[0].related().is_empty());
    assert_eq!(diagnostics[0].primary(), site_diagnostic("x", 2).primary());
}

#[test]
#[hardwon("#13204: the family fold dropped every location and the typed retention cause")]
fn family_count_is_independent_of_occurrence_count() {
    for per_family in [10u64, 100, 1000] {
        let mut diagnostics: PolicyDiagnostics = site_corpus(per_family).into();
        assert!(normalize_policy_diagnostics_bounded(&mut diagnostics, 8));
        assert_eq!(diagnostics.len(), FAMILIES.len(), "{per_family}");
        for (index, entry) in diagnostics.iter().enumerate() {
            assert_eq!(entry.family_count(), per_family);
            assert!(entry.primary().is_some());
            let family = entry.family().to_owned();
            let position = FAMILIES.iter().position(|f| *f == family).unwrap() as u64;
            assert_eq!(
                entry.primary(),
                site_diagnostic("x", position + 1).primary(),
                "{index}"
            );
        }
    }
}

#[test]
#[hardwon("#13204: the family fold dropped every location and the typed retention cause")]
fn fold_is_independent_of_production_and_insertion_order() {
    let corpus = site_corpus(40);
    let mut batch: PolicyDiagnostics = corpus.clone().into();
    assert!(normalize_policy_diagnostics_bounded(&mut batch, 5));

    let mut reversed: PolicyDiagnostics = corpus.iter().rev().cloned().collect::<Vec<_>>().into();
    assert!(normalize_policy_diagnostics_bounded(&mut reversed, 5));

    // Warm: one at a time through the bounded insert, folding repeatedly.
    let mut incremental = PolicyDiagnostics::new();
    for diagnostic in corpus {
        insert_policy_diagnostic_bounded(&mut incremental, diagnostic, 5);
    }
    let render = |d: &PolicyDiagnostics| serde_json::to_string(&d[..]).unwrap();
    assert_eq!(render(&batch), render(&reversed));
    assert_eq!(render(&batch), render(&incremental));
}

#[test]
#[hardwon("#13204: the family fold dropped every location and the typed retention cause")]
fn every_fold_records_the_detail_only_retention_cause() {
    let mut diagnostics: PolicyDiagnostics = site_corpus(5).into();
    assert!(normalize_policy_diagnostics_bounded(&mut diagnostics, 3));
    let causes: Vec<_> = diagnostics
        .causes()
        .iter()
        .filter(|cause| cause.code() == "report_retention_budget")
        .collect();
    assert_eq!(causes.len(), 1);
    assert_eq!(
        causes[0].execution_cause(),
        PolicyDiagnosticExecutionCause::DetailRetention
    );
    assert_eq!(causes[0].impact(), PolicyDiagnosticImpact::RunIncomplete);

    // The bounded insert path reports the same cause.
    let mut inserted = PolicyDiagnostics::new();
    for diagnostic in site_corpus(5) {
        insert_policy_diagnostic_bounded(&mut inserted, diagnostic, 3);
    }
    assert!(
        inserted
            .causes()
            .iter()
            .any(|cause| cause.code() == "report_retention_budget"
                && cause.execution_cause() == PolicyDiagnosticExecutionCause::DetailRetention)
    );

    // Nothing is recorded when nothing was truncated.
    let mut whole: PolicyDiagnostics = site_corpus(1).into();
    assert!(!normalize_policy_diagnostics_bounded(&mut whole, 8));
    assert!(
        whole
            .causes()
            .iter()
            .all(|cause| cause.code() != "report_retention_budget")
    );
}

/// Build a run with one finding over `corpus` under a diagnostic cap.
fn run_with_corpus(corpus: Vec<PolicyDiagnostic>, cap: usize) -> PolicyRun {
    let loaded = loaded_match_policy();
    let budget = PolicyBudget::builder()
        .with_max_diagnostics(cap)
        .unwrap()
        .build()
        .unwrap();
    let finding = finding_with(&loaded, match_evidence(), Vec::new(), None, &budget).unwrap();
    let mut diagnostics: PolicyDiagnostics = corpus.into();
    let truncated = normalize_policy_diagnostics_bounded(&mut diagnostics, cap);
    let reasons = if truncated {
        vec![
            PolicyIncompleteReason::PartialDiscovery,
            PolicyIncompleteReason::ReportRetentionBudget,
        ]
    } else {
        vec![PolicyIncompleteReason::PartialDiscovery]
    };
    PolicyRun::try_new(
        None,
        loaded.definition().metadata.id.clone(),
        loaded.semantic_hash(),
        PolicyAnalysisType::Match,
        PolicyRunCompletion::inconclusive(reasons).unwrap(),
        vec![finding],
        diagnostics,
        truncated,
        PolicyWorkReport::default(),
        &budget,
    )
    .unwrap()
}

#[test]
#[hardwon("#13204: the family fold dropped every location and the typed retention cause")]
fn truncation_leaves_findings_and_completion_unchanged_and_keeps_every_family() {
    let corpus = site_corpus(80);
    let whole = run_with_corpus(corpus.clone(), 256);
    let folded = run_with_corpus(corpus, 8);
    assert!(!whole.diagnostics_truncated());
    assert!(folded.diagnostics_truncated());
    assert_eq!(whole.diagnostics().len(), 240);
    assert_eq!(folded.diagnostics().len(), 3);

    // Findings are byte-identical.
    assert_eq!(
        serde_json::to_string(whole.findings()).unwrap(),
        serde_json::to_string(folded.findings()).unwrap()
    );
    // Completion differs only by the detail-only retention reason.
    let reasons = |run: &PolicyRun| match run.completion() {
        PolicyRunCompletion::Inconclusive { reasons, .. } => reasons.clone(),
        other => panic!("{other:?}"),
    };
    let mut expected = reasons(&whole);
    expected.push(PolicyIncompleteReason::ReportRetentionBudget);
    expected.sort();
    let mut actual = reasons(&folded);
    actual.sort();
    assert_eq!(expected, actual);

    // The typed cause is present only on the truncated report.
    let retention = |run: &PolicyRun| {
        run.diagnostic_causes()
            .iter()
            .filter(|cause| cause.code() == "report_retention_budget")
            .map(|cause| cause.execution_cause())
            .collect::<Vec<_>>()
    };
    assert!(retention(&whole).is_empty());
    assert_eq!(
        retention(&folded),
        vec![PolicyDiagnosticExecutionCause::DetailRetention]
    );

    // Each family keeps its exact count and a representative primary that is
    // the minimum of the untruncated run's primaries for that family.
    for entry in folded.diagnostics() {
        let members: Vec<_> = whole
            .diagnostics()
            .iter()
            .filter(|d| d.family() == entry.family())
            .collect();
        assert_eq!(entry.family_count(), members.len() as u64);
        assert_eq!(
            entry.primary(),
            members.iter().filter_map(|d| d.primary()).min()
        );
        assert!(entry.primary().is_some());
    }
}

#[test]
#[hardwon("#13204: detail-only diagnostic truncation must not downgrade a Complete run")]
fn complete_run_past_the_diagnostic_limit_stays_complete() {
    let advisory = |family: &str, site: u64| {
        PolicyDiagnostic::try_new_in_family(
            PolicyDiagnosticCode::EvaluationFailure,
            PolicyDiagnosticSeverity::Note,
            PolicyDiagnosticImpact::Advisory,
            family,
            format!("{family} at site {site}"),
            Some(PolicySourceLocation::span(
                path(),
                PolicyByteSpan::new(site, site + 1).unwrap(),
                PolicyDisplayRegion::new(site + 1, 1, site + 1, 2).unwrap(),
            )),
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        )
        .unwrap()
    };
    let corpus: Vec<_> = (0..80u64)
        .flat_map(|site| FAMILIES.iter().map(move |family| (family, site)))
        .map(|(family, site)| advisory(family, site * 3 + 1))
        .collect();
    let build = |cap: usize| {
        let loaded = loaded_match_policy();
        let budget = PolicyBudget::builder()
            .with_max_diagnostics(cap)
            .unwrap()
            .build()
            .unwrap();
        let finding = finding_with(&loaded, match_evidence(), Vec::new(), None, &budget).unwrap();
        let mut diagnostics: PolicyDiagnostics = corpus.clone().into();
        let truncated = normalize_policy_diagnostics_bounded(&mut diagnostics, cap);
        PolicyRun::try_new(
            None,
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
            vec![finding],
            diagnostics,
            truncated,
            PolicyWorkReport::default(),
            &budget,
        )
        .unwrap()
    };
    let whole = build(256);
    let folded = build(8);
    assert!(!whole.diagnostics_truncated() && folded.diagnostics_truncated());
    assert_eq!(whole.completion(), &PolicyRunCompletion::Complete);
    assert_eq!(folded.completion(), &PolicyRunCompletion::Complete);
    assert!(folded.completion().is_reliable());
    assert_eq!(folded.diagnostics().len(), FAMILIES.len());
    assert_eq!(
        serde_json::to_string(whole.findings()).unwrap(),
        serde_json::to_string(folded.findings()).unwrap()
    );
    let retention: Vec<_> = folded
        .diagnostic_causes()
        .iter()
        .filter(|cause| cause.code() == "report_retention_budget")
        .map(|cause| cause.execution_cause())
        .collect();
    assert_eq!(
        retention,
        vec![PolicyDiagnosticExecutionCause::DetailRetention]
    );
    folded
        .validate_against_budget(&PolicyBudget::default())
        .unwrap();

    // Losing whole families is not detail-only: more distinct families than
    // the cap keeps the cause but must still make a reliable run inconclusive.
    let many: Vec<_> = (0..6u64)
        .map(|index| advisory(&format!("family_{index}"), index + 1))
        .collect();
    let mut dropped: PolicyDiagnostics = many.into();
    assert!(normalize_policy_diagnostics_bounded(&mut dropped, 3));
    assert!(dropped.entries_dropped());
    let mut completion = PolicyRunCompletion::Complete;
    completion.reflect_truncated_diagnostics(&dropped);
    assert!(matches!(
        completion,
        PolicyRunCompletion::Inconclusive { .. }
    ));
    let loaded = loaded_match_policy();
    assert_eq!(
        PolicyRun::try_new(
            None,
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
            Vec::new(),
            dropped,
            true,
            PolicyWorkReport::default(),
            &PolicyBudget::default(),
        )
        .unwrap_err(),
        PolicyRunError::CompletionDoesNotReflectDiagnostics
    );

    // A truncation without the certified detail-only cause still cannot
    // coexist with a reliable completion.
    let loaded = loaded_match_policy();
    assert_eq!(
        PolicyRun::try_new(
            None,
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
            Vec::new(),
            Vec::new(),
            true,
            PolicyWorkReport::default(),
            &PolicyBudget::default(),
        )
        .unwrap_err(),
        PolicyRunError::CompletionDoesNotReflectDiagnostics
    );
}

fn taint_evidence_with_witness() -> PolicyFindingEvidence {
    let scenario = crate::finding_identity::SourceScenarioId::try_new("taint", "a").unwrap();
    let scenario_hash = SourceScenarioSetHash::try_from_scenarios(vec![scenario.clone()]).unwrap();
    let endpoint = crate::resolved::ResolvedEndpointIdentity::Local {
        policy_id: PolicyId::new("security.flow").unwrap(),
        entry_id: TaintEntryId::new("endpoint").unwrap(),
    };
    let taint = TaintFindingEvidence::try_new(
        AnalysisFindingId::try_new("taint", "one").unwrap(),
        TaintFindingAnchor::weak(OpaqueFindingKey::try_new("taint", "one").unwrap()),
        AnalysisEventRef::try_new("taint", "sink").unwrap(),
        endpoint.clone(),
        endpoint,
        "source".to_string(),
        "sink".to_string(),
        Vec::new(),
        Vec::new(),
        None,
        Vec::new(),
        Vec::new(),
        vec![crate::definition::TaintLabel::new("untrusted").unwrap()],
        Vec::new(),
        false,
        vec![scenario],
        false,
        0,
        scenario_hash,
        vec![WitnessId::try_new("taint", "missing").unwrap()],
        false,
        TaintProjectionFactsHash::from_bytes([1; 32]),
        &PolicyBudget::default(),
    )
    .unwrap();
    PolicyFindingEvidence::Taint { evidence: taint }
}

fn weak_finding_with(
    evidence: PolicyFindingEvidence,
    cvss: Option<CvssAssessmentSet>,
) -> Result<PolicyFinding, PolicyFindingError> {
    let loaded = loaded_match_policy();
    PolicyFinding::try_new(
        loaded.definition().metadata.id.clone(),
        loaded.semantic_hash(),
        FindingSeverity::Warning,
        "finding".to_string(),
        FindingClassification::Unclassified,
        FindingCertainty::Definite,
        FindingCompleteness::partial(vec![FindingIncompleteReason::StableAnchorWeak]).unwrap(),
        location(),
        Vec::new(),
        false,
        0,
        evidence,
        false,
        0,
        cvss,
        None,
        ProofMetadata::try_new(
            ProofState::Proven,
            vec![ProofReason::DirectStructuralMatch],
            Vec::new(),
        )
        .unwrap(),
        Vec::new(),
        false,
        0,
        &PolicyBudget::default(),
    )
}

#[test]
fn taint_first_witness_reference_must_be_retained() {
    assert!(matches!(
        weak_finding_with(taint_evidence_with_witness(), None),
        Err(PolicyFindingError::DanglingWitnessReference { .. })
    ));
}

#[test]
fn flow_first_witness_reference_must_be_retained() {
    let PolicyFindingEvidence::Taint { evidence } = taint_evidence_with_witness() else {
        unreachable!()
    };
    let flow = PolicyFindingEvidence::Flow {
        evidence: FlowFindingEvidence::new(evidence),
    };
    assert!(matches!(
        weak_finding_with(flow, None),
        Err(PolicyFindingError::DanglingWitnessReference { .. })
    ));
}

#[test]
fn cvss_scenario_display_must_join_every_taint_scenario() {
    let endpoint = crate::resolved::ResolvedEndpointIdentity::Local {
        policy_id: PolicyId::new("security.flow").unwrap(),
        entry_id: TaintEntryId::new("endpoint").unwrap(),
    };
    let scenario =
        |name| crate::finding_identity::SourceScenarioId::try_new("taint", name).unwrap();
    let a = scenario("a");
    let b = scenario("b");
    let c = scenario("c");
    let set_hash = SourceScenarioSetHash::try_from_scenarios(vec![a.clone(), b.clone()]).unwrap();
    let taint = TaintFindingEvidence::try_new(
        AnalysisFindingId::try_new("taint", "two_scenarios").unwrap(),
        TaintFindingAnchor::weak(OpaqueFindingKey::try_new("taint", "two_scenarios").unwrap()),
        AnalysisEventRef::try_new("taint", "sink").unwrap(),
        endpoint.clone(),
        endpoint,
        "source".to_string(),
        "sink".to_string(),
        Vec::new(),
        Vec::new(),
        None,
        Vec::new(),
        Vec::new(),
        vec![crate::definition::TaintLabel::new("untrusted").unwrap()],
        Vec::new(),
        false,
        vec![a.clone(), b],
        false,
        0,
        set_hash,
        Vec::new(),
        false,
        TaintProjectionFactsHash::from_bytes([1; 32]),
        &PolicyBudget::default(),
    )
    .unwrap();
    let vulnerability = VulnerabilityIdentity::from_bytes(
        crate::future_evidence::taint_vulnerability_digest(taint.anchor()),
    );
    let cvss = unscored_cvss(vulnerability, vec![a, c], set_hash, false);
    assert!(matches!(
        weak_finding_with(PolicyFindingEvidence::Taint { evidence: taint }, Some(cvss)),
        Err(PolicyFindingError::CvssSourceScenarioJoinMismatch)
    ));
}

fn assert_run_byte_edge(run: &PolicyRun, expected: usize) {
    let exact = PolicyBudget::builder()
        .with_max_retained_report_bytes(expected)
        .unwrap()
        .build()
        .unwrap();
    let below = PolicyBudget::builder()
        .with_max_retained_report_bytes(expected - 1)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(run.validate_against_budget(&exact), Ok(()));
    assert!(matches!(
        run.validate_against_budget(&below),
        Err(PolicyRunError::RetainedReportBytesExceeded { .. })
    ));
}

#[test]
fn unsupported_capability_heap_counts_at_byte_edge() {
    let base = run_at(PolicyRunCompletion::Complete).retained_size();
    let capability = PolicyCapability::query_feature("rust", "occurrences").unwrap();
    let PolicyCapability::QueryFeature { language, feature } = &capability else {
        unreachable!()
    };
    let expected = base + language.capacity() + feature.capacity();
    let run = run_at(PolicyRunCompletion::Unsupported { capability });
    assert_run_byte_edge(&run, expected);
}

#[test]
fn unsupported_domain_reason_counts_at_byte_edge() {
    let base = run_at(PolicyRunCompletion::Complete).retained_size();
    let capability = PolicyCapability::QueryDomain {
        domain: "rust".to_string(),
        capability: Some("resolution".to_string()),
        reason: "missing_provider".to_string(),
    };
    let PolicyCapability::QueryDomain {
        domain,
        capability: label,
        reason,
    } = &capability
    else {
        unreachable!()
    };
    let expected =
        base + domain.capacity() + label.as_ref().unwrap().capacity() + reason.capacity();
    let run = run_at(PolicyRunCompletion::Unsupported { capability });
    assert_run_byte_edge(&run, expected);
}

#[test]
fn unavailable_capability_reason_counts_at_byte_edge() {
    let base = run_at(PolicyRunCompletion::Complete).retained_size();
    let unavailable = UnavailablePolicyCapability {
        label: "rust".to_string(),
        reason: "model_not_installed".to_string(),
    };
    let expected = base
        + size_of::<UnavailablePolicyCapability>()
        + unavailable.label.capacity()
        + unavailable.reason.capacity();
    let run = run_at(PolicyRunCompletion::NotRun {
        unavailable_capabilities: vec![unavailable],
        selected_by: PolicySelectionProvenance::ExplicitPolicyId,
    });
    assert_run_byte_edge(&run, expected);
}

fn rebuild_finding(
    finding: &PolicyFinding,
    classification: FindingClassification,
    certainty: FindingCertainty,
    completeness: FindingCompleteness,
    proof: ProofMetadata,
) -> PolicyFinding {
    PolicyFinding::try_new(
        finding.policy_id().clone(),
        finding.policy_hash(),
        finding.severity(),
        finding.message().to_owned(),
        classification,
        certainty,
        completeness,
        finding.primary().clone(),
        finding.related().to_vec(),
        finding.related_truncated(),
        finding.omitted_related_locations_lower_bound(),
        finding.evidence().clone(),
        finding.evidence_refs_truncated(),
        finding.omitted_evidence_refs_lower_bound(),
        finding.cvss().cloned(),
        finding.organizational_risk().cloned(),
        proof,
        finding.witnesses().to_vec(),
        finding.witnesses_truncated(),
        finding.omitted_witnesses_lower_bound(),
        &PolicyBudget::default(),
    )
    .unwrap()
}

#[test]
fn proof_only_evidence_reference_obeys_finding_cap() {
    let loaded = loaded_match_policy();
    let finding = finding_with(
        &loaded,
        match_evidence(),
        Vec::new(),
        None,
        &PolicyBudget::default(),
    )
    .unwrap();
    let proof = ProofMetadata::try_new(
        ProofState::Proven,
        vec![ProofReason::DirectStructuralMatch],
        vec![EvidenceRef::try_new("query", "proof").unwrap()],
    )
    .unwrap();
    let finding = rebuild_finding(
        &finding,
        finding.classification().clone(),
        finding.certainty().clone(),
        finding.completeness().clone(),
        proof,
    );
    let zero = PolicyBudget::builder()
        .with_max_evidence_refs_per_finding(0)
        .unwrap()
        .build()
        .unwrap();
    assert!(matches!(
        finding.validate_against_budget(&zero),
        Err(PolicyFindingError::Value(ReportValueError::TooManyItems {
            field: "finding_evidence_refs",
            ..
        }))
    ));
}

#[test]
fn shared_proof_and_witness_reference_counts_once() {
    let loaded = loaded_match_policy();
    let reference = EvidenceRef::try_new("query", "shared").unwrap();
    let step = WitnessStep::try_new(
        WitnessStepKind::Call,
        Some(location()),
        "call",
        vec![reference.clone()],
    )
    .unwrap();
    let witness = BoundedWitness::try_new(
        WitnessId::try_new("query", "witness").unwrap(),
        vec![step],
        false,
        0,
    )
    .unwrap();
    let finding = finding_with(
        &loaded,
        match_evidence(),
        vec![witness],
        None,
        &PolicyBudget::default(),
    )
    .unwrap();
    let proof = ProofMetadata::try_new(
        ProofState::Proven,
        vec![ProofReason::DirectStructuralMatch],
        vec![reference],
    )
    .unwrap();
    let finding = rebuild_finding(
        &finding,
        finding.classification().clone(),
        finding.certainty().clone(),
        finding.completeness().clone(),
        proof,
    );
    let one = PolicyBudget::builder()
        .with_max_evidence_refs_per_finding(1)
        .unwrap()
        .build()
        .unwrap();
    assert_eq!(finding.validate_against_budget(&one), Ok(()));
}

#[test]
fn classification_only_evidence_reference_obeys_finding_cap() {
    let loaded = loaded_match_policy();
    let finding = finding_with(
        &loaded,
        match_evidence(),
        Vec::new(),
        None,
        &PolicyBudget::default(),
    )
    .unwrap();
    let classification = FindingClassification::classified(
        TaxonomyClassification::try_new("cwe", "0", None, ClassificationProvenance::PolicyFallback)
            .unwrap(),
        vec![
            TaxonomyClassification::try_new(
                "cwe",
                "1",
                None,
                ClassificationProvenance::analysis_evidence(
                    "bifrost.test",
                    vec![EvidenceRef::try_new("query", "classification").unwrap()],
                )
                .unwrap(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let finding = rebuild_finding(
        &finding,
        classification,
        finding.certainty().clone(),
        finding.completeness().clone(),
        finding.proof().clone(),
    );
    let zero = PolicyBudget::builder()
        .with_max_evidence_refs_per_finding(0)
        .unwrap()
        .build()
        .unwrap();
    assert!(matches!(
        finding.validate_against_budget(&zero),
        Err(PolicyFindingError::Value(ReportValueError::TooManyItems {
            field: "finding_evidence_refs",
            ..
        }))
    ));
}

fn run_with_finding(finding: PolicyFinding) -> PolicyRun {
    let mut run = run_at(PolicyRunCompletion::Complete);
    run.replace_findings(vec![finding]);
    run
}

#[test]
fn may_evidence_reason_reservation_counts_at_byte_edge() {
    let loaded = loaded_match_policy();
    let original = finding_with(
        &loaded,
        match_evidence(),
        Vec::new(),
        None,
        &PolicyBudget::default(),
    )
    .unwrap();
    let base = run_with_finding(original.clone()).retained_size();
    let mut reason = String::with_capacity(64);
    reason.push_str("may");
    let certainty =
        FindingCertainty::possible(vec![CertaintyReason::MayEvidence { reason }]).unwrap();
    let finding = rebuild_finding(
        &original,
        original.classification().clone(),
        certainty,
        original.completeness().clone(),
        original.proof().clone(),
    );
    let FindingCertainty::Possible { reasons } = finding.certainty() else {
        unreachable!()
    };
    let CertaintyReason::MayEvidence { reason } = &reasons[0] else {
        unreachable!()
    };
    let expected = base + reasons.capacity() * size_of::<CertaintyReason>() + reason.capacity();
    assert_run_byte_edge(&run_with_finding(finding), expected);
}

#[test]
fn ambiguity_code_reservation_counts_at_byte_edge() {
    let loaded = loaded_match_policy();
    let original = finding_with(
        &loaded,
        match_evidence(),
        Vec::new(),
        None,
        &PolicyBudget::default(),
    )
    .unwrap();
    let base = run_with_finding(original.clone()).retained_size();
    let mut code = String::with_capacity(72);
    code.push_str("bifrost.ambiguous");
    let certainty =
        FindingCertainty::possible(vec![CertaintyReason::AnalyzerAmbiguity { code }]).unwrap();
    let finding = rebuild_finding(
        &original,
        original.classification().clone(),
        certainty,
        original.completeness().clone(),
        original.proof().clone(),
    );
    let FindingCertainty::Possible { reasons } = finding.certainty() else {
        unreachable!()
    };
    let CertaintyReason::AnalyzerAmbiguity { code } = &reasons[0] else {
        unreachable!()
    };
    let expected = base + reasons.capacity() * size_of::<CertaintyReason>() + code.capacity();
    assert_run_byte_edge(&run_with_finding(finding), expected);
}

#[test]
fn partial_finding_reasons_count_at_byte_edge() {
    let loaded = loaded_match_policy();
    let original = finding_with(
        &loaded,
        match_evidence(),
        Vec::new(),
        None,
        &PolicyBudget::default(),
    )
    .unwrap();
    let base = run_with_finding(original.clone()).retained_size();
    let mut reasons = Vec::with_capacity(4);
    reasons.push(FindingIncompleteReason::DeclaredNonExhaustive);
    let completeness = FindingCompleteness::Partial { reasons };
    let finding = rebuild_finding(
        &original,
        original.classification().clone(),
        original.certainty().clone(),
        completeness,
        original.proof().clone(),
    );
    let FindingCompleteness::Partial { reasons } = finding.completeness() else {
        unreachable!()
    };
    let expected = base + reasons.capacity() * size_of::<FindingIncompleteReason>();
    assert!(reasons.capacity() > reasons.len());
    assert_eq!(
        finding.completeness().retained_size(),
        size_of::<FindingCompleteness>()
            + reasons.capacity() * size_of::<FindingIncompleteReason>()
    );
    assert_run_byte_edge(&run_with_finding(finding), expected);
}

#[test]
fn typestate_partial_policy_wire_requires_scope_and_preserves_evaluation_attribution() {
    let raw = CodeQueryDiagnosticCode::TypestateAnalysisPartial;
    assert_eq!(
        PolicyCodeQueryDiagnostic::try_from(raw),
        Err(ReportValueError::TypestatePartialScopeRequired)
    );
    let subject_key = AnalysisSubjectRef::try_new("bifrost", "subject").unwrap();
    let diagnostic = |scope, message| {
        PolicyDiagnostic::try_new(
            PolicyDiagnosticCode::CodeQuery {
                code: PolicyCodeQueryDiagnostic::TypestatePartial { scope },
            },
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::RunIncomplete,
            message,
            None,
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        )
        .unwrap()
    };
    let root = diagnostic(
        TypestatePartialScope::Root {
            subject_key: subject_key.clone(),
        },
        "analysis incomplete",
    );
    let evaluation = diagnostic(TypestatePartialScope::Evaluation, "analysis incomplete");
    assert_eq!(
        serde_json::to_value(root.code()).unwrap(),
        serde_json::json!({
            "type": "code_query", "code": "typestate_analysis_partial",
            "scope": {"type": "root", "subject_key": "bifrost:subject"}
        })
    );
    let other = PolicyDiagnosticCode::CodeQuery {
        code: CodeQueryDiagnosticCode::SemanticBudgetExhausted
            .try_into()
            .unwrap(),
    };
    assert_eq!(
        serde_json::to_value(other).unwrap(),
        serde_json::json!({
            "type": "code_query", "code": "semantic_budget_exhausted"
        })
    );
    assert_eq!(
        root.code().retained_size(),
        size_of::<PolicyDiagnosticCode>() + subject_key.as_str().len()
    );
    let other_root = diagnostic(
        TypestatePartialScope::Root {
            subject_key: subject_key.clone(),
        },
        "another root gap",
    );
    let other_evaluation = diagnostic(TypestatePartialScope::Evaluation, "another evaluation gap");
    let diagnostics = vec![root, other_root, evaluation, other_evaluation];
    let mut diagnostics: PolicyDiagnostics = diagnostics.into();
    assert!(normalize_policy_diagnostics_bounded(&mut diagnostics, 2));
    assert!(diagnostics.iter().any(|diagnostic| matches!(
        diagnostic.code(),
        PolicyDiagnosticCode::CodeQuery {
            code: PolicyCodeQueryDiagnostic::TypestatePartial {
                scope: TypestatePartialScope::Evaluation
            }
        }
    )));
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| diagnostic.family_count() == 2)
    );
}

#[test]
#[hardwon("#13204: P4 gate refused >256-diagnostic reports lacking the typed retention cause")]
fn selected_root_diagnostic_caps_record_retention_inventory() {
    for cap in [0, 1] {
        let mut run = run_at(
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::CapabilityIncomplete])
                .unwrap(),
        );
        let budget = PolicyBudget::builder()
            .with_max_diagnostics(cap)
            .unwrap()
            .build()
            .unwrap();
        run.retain_selected_root_diagnostics(
            (0..3).map(|site| {
                PolicyDiagnostic::new_bounded(
                    PolicyDiagnosticCode::EvaluationFailure,
                    PolicyDiagnosticSeverity::Warning,
                    PolicyDiagnosticImpact::RunIncomplete,
                    format!("root gap {site}"),
                )
            }),
            &budget,
        );
        assert!(run.diagnostics_truncated());
        assert!(run.diagnostic_entries_dropped_for_test());
        assert!(
            run.budget_refusals()
                .iter()
                .any(|lane| lane == "policy/diagnostics")
        );
        assert!(
            run.diagnostic_causes()
                .iter()
                .any(|cause| cause.code() == "report_retention_budget"
                    && cause.execution_cause() == PolicyDiagnosticExecutionCause::DetailRetention)
        );
    }
}

#[test]
fn selected_root_diagnostics_use_compact_vector_size_for_sample_admission() {
    let make_run = || {
        run_at(
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::CapabilityIncomplete])
                .unwrap(),
        )
    };
    let diagnostics = || {
        (0..2).map(|site| {
            PolicyDiagnostic::new_bounded(
                PolicyDiagnosticCode::EvaluationFailure,
                PolicyDiagnosticSeverity::Warning,
                PolicyDiagnosticImpact::RunIncomplete,
                format!("root gap {site}"),
            )
        })
    };
    let mut probe = make_run();
    assert!(probe.omit_last_gap_site());
    probe.retain_selected_root_diagnostics(diagnostics(), &PolicyBudget::default());
    let cap = probe.retained_size();
    let budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(cap)
        .unwrap()
        .build()
        .unwrap();
    let mut first = make_run();
    let original = first.completion().clone();
    first.retain_selected_root_diagnostics(diagnostics().take(1), &budget);
    assert_eq!(
        first.completion(),
        &original,
        "the first diagnostic fits without trimming"
    );
    let mut run = make_run();
    run.retain_selected_root_diagnostics(diagnostics(), &budget);
    assert_eq!(run.diagnostics().len(), 2);
    assert_eq!(
        run.completion(),
        probe.completion(),
        "the second diagnostic trims exactly the sample"
    );
    assert!(!run.diagnostics_truncated());
}

#[test]
fn semantic_diagnostic_filter_does_not_claim_retention() {
    let mut diagnostics: PolicyDiagnostics = vec![PolicyDiagnostic::new_bounded(
        PolicyDiagnosticCode::EvaluationFailure,
        PolicyDiagnosticSeverity::Warning,
        PolicyDiagnosticImpact::FindingPartial,
        "superseded semantic note",
    )]
    .into();
    diagnostics.retain_semantic_diagnostics(|_| false);
    assert_eq!(diagnostics.worst_omitted_diagnostic_severity(), None);
    diagnostics.clear();
    assert!(
        !diagnostics
            .causes()
            .iter()
            .any(|cause| cause.code() == "report_retention_budget")
    );
}

#[test]
#[hardwon("#13204: omitting a duplicate-ID advisory rejected reliable runs and lost findings")]
fn duplicate_id_advisory_omission_preserves_run_and_findings() {
    for cap in [0, 1] {
        let loaded = loaded_match_policy();
        let budget = PolicyBudget::builder()
            .with_max_diagnostics(cap)
            .unwrap()
            .build()
            .unwrap();
        let finding = finding_with(&loaded, match_evidence(), Vec::new(), None, &budget).unwrap();
        let diagnostics = (0..cap)
            .map(|_| {
                PolicyDiagnostic::new_bounded(
                    PolicyDiagnosticCode::EvaluationFailure,
                    PolicyDiagnosticSeverity::Note,
                    PolicyDiagnosticImpact::Advisory,
                    "occupied slot",
                )
            })
            .collect::<Vec<_>>();
        let run = PolicyRun::try_new(
            None,
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
            vec![finding.clone(), finding.clone()],
            diagnostics,
            false,
            PolicyWorkReport::default(),
            &budget,
        )
        .unwrap();
        assert_eq!(run.findings().len(), 2);
        assert!(
            run.findings()
                .iter()
                .all(|retained| retained.id() == finding.id())
        );
        assert!(
            matches!(run.completion(), PolicyRunCompletion::Inconclusive { reasons, .. } if reasons.contains(&PolicyIncompleteReason::ReportRetentionBudget))
        );
        assert!(
            run.diagnostic_causes()
                .iter()
                .any(|cause| cause.code() == "duplicate_finding_id")
        );
        assert!(
            run.diagnostic_causes()
                .iter()
                .any(|cause| cause.code() == "report_retention_budget"
                    && cause.execution_cause() == PolicyDiagnosticExecutionCause::DetailRetention)
        );
    }
}

#[test]
#[hardwon(
    "#13204: rendered folded representatives deduplicated an incoming site and lost its count"
)]
fn folded_representative_equal_site_is_counted_in_incremental_insertion() {
    let first = site_diagnostic("site_family", 2);
    let second = site_diagnostic("site_family", 9);
    let mut third = first.clone();
    third.set_message_for_test("site_family".to_owned());
    let mut incremental: PolicyDiagnostics = vec![first.clone(), second.clone()].into();
    assert!(normalize_policy_diagnostics_bounded(&mut incremental, 1));
    assert!(insert_policy_diagnostic_bounded(
        &mut incremental,
        third.clone(),
        1
    ));
    let mut batch: PolicyDiagnostics = vec![first, second, third].into();
    assert!(normalize_policy_diagnostics_bounded(&mut batch, 1));
    assert_eq!(incremental[0].family_count(), 3);
    assert_eq!(
        serde_json::to_value(&incremental[..]).unwrap(),
        serde_json::to_value(&batch[..]).unwrap()
    );
    assert_eq!(
        serde_json::to_value(incremental.causes()).unwrap(),
        serde_json::to_value(batch.causes()).unwrap()
    );
}

#[test]
#[hardwon("#13204: folding must retain multiplicity of every produced occurrence")]
fn repeated_occurrences_match_batch_folding_in_every_insertion_order() {
    let sites = [
        site_diagnostic("site_family", 2),
        site_diagnostic("site_family", 9),
    ];
    let mut batch: PolicyDiagnostics =
        vec![sites[0].clone(), sites[1].clone(), sites[0].clone()].into();
    normalize_policy_diagnostics_bounded(&mut batch, 1);
    for order in [[0, 1, 0], [0, 0, 1], [1, 0, 0]] {
        let mut incremental = PolicyDiagnostics::new();
        for index in order {
            insert_policy_diagnostic_bounded(&mut incremental, sites[index].clone(), 1);
        }
        assert_eq!(incremental.len(), 1);
        assert_eq!(incremental[0].family_count(), 3);
        assert_eq!(
            serde_json::to_value(&incremental[..]).unwrap(),
            serde_json::to_value(&batch[..]).unwrap()
        );
    }
}

#[test]
#[hardwon("#13204: spare diagnostic capacity split an already folded family")]
fn folded_family_keeps_merging_below_the_cap() {
    let sites: Vec<_> = [5, 9, 13, 0]
        .into_iter()
        .map(|site| site_diagnostic("site_family", site))
        .collect();
    let mut incremental = PolicyDiagnostics::new();
    for site in &sites {
        insert_policy_diagnostic_bounded(&mut incremental, site.clone(), 2);
    }
    let mut batch: PolicyDiagnostics = sites.into();
    normalize_policy_diagnostics_bounded(&mut batch, 2);
    assert_eq!(incremental.len(), 1);
    assert_eq!(incremental[0].family_count(), 4);
    assert_eq!(
        serde_json::to_value(&incremental[..]).unwrap(),
        serde_json::to_value(&batch[..]).unwrap()
    );
}

#[test]
#[hardwon("#13204: detail-only diagnostic folding widened a file-scoped inconclusive verdict")]
fn diagnostic_folding_preserves_concrete_inconclusive_file_scope() {
    let files = vec![WorkspaceRelativePath::new("src/lib.rs").unwrap()];
    let scope = InconclusiveScope::of_files(&files);
    let mut completion = PolicyRunCompletion::inconclusive_in(
        vec![PolicyIncompleteReason::CapabilityIncomplete],
        scope.clone(),
    )
    .unwrap();
    let mut diagnostics: PolicyDiagnostics = vec![
        site_diagnostic("site_family", 1),
        site_diagnostic("site_family", 2),
    ]
    .into();
    normalize_policy_diagnostics_bounded(&mut diagnostics, 1);
    completion.reflect_truncated_diagnostics(&diagnostics);
    assert!(
        matches!(&completion, PolicyRunCompletion::Inconclusive { scope: actual, .. } if actual == &scope)
    );
    diagnostics.clear();
    completion.reflect_truncated_diagnostics(&diagnostics);
    assert!(matches!(
        completion,
        PolicyRunCompletion::Inconclusive {
            scope: InconclusiveScope::Run,
            ..
        }
    ));
}

#[test]
#[hardwon("#13204: exact duplicate multiplicity changed unfolded diagnostic output")]
fn unfolded_multiplicity_keeps_existing_wire_and_rendered_count() {
    let diagnostic = site_diagnostic("one_family", 1);
    let expected = serde_json::to_value(&diagnostic).unwrap();
    let mut batch: PolicyDiagnostics =
        vec![diagnostic.clone(), diagnostic.clone(), diagnostic.clone()].into();
    assert!(!normalize_policy_diagnostics_bounded(&mut batch, 4));
    let mut incremental = PolicyDiagnostics::new();
    for _ in 0..3 {
        assert!(!insert_policy_diagnostic_bounded(
            &mut incremental,
            diagnostic.clone(),
            4
        ));
    }
    for diagnostics in [&batch, &incremental] {
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].family_count(), 3);
        assert_eq!(diagnostics[0].rendered_family_count(), 1);
        assert_eq!(serde_json::to_value(&diagnostics[0]).unwrap(), expected);
    }
}

#[test]
#[hardwon("#13204: a bare truncation flag incorrectly certified file-scoped incompleteness")]
fn uncertified_truncation_widens_concrete_file_scope() {
    let files = vec![WorkspaceRelativePath::new("src/lib.rs").unwrap()];
    let mut completion = PolicyRunCompletion::inconclusive_in(
        vec![PolicyIncompleteReason::CapabilityIncomplete],
        InconclusiveScope::of_files(&files),
    )
    .unwrap();
    completion.reflect_truncated_diagnostics(&PolicyDiagnostics::new());
    assert!(matches!(
        completion,
        PolicyRunCompletion::Inconclusive {
            scope: InconclusiveScope::Run,
            ..
        }
    ));
}

#[test]
#[hardwon("#13204: later singleton families escaped a previously folded diagnostic list")]
fn sticky_folding_matches_batch_for_later_families_in_any_order() {
    let sites: Vec<_> = (1..=7)
        .map(|site| site_diagnostic("alpha_family", site))
        .chain((1..=2).map(|site| site_diagnostic("beta_family", site)))
        .collect();
    let mut batch: PolicyDiagnostics = sites.clone().into();
    normalize_policy_diagnostics_bounded(&mut batch, 4);
    let orders = [
        vec![0, 1, 2, 3, 4, 7, 5, 8, 6],
        (0..9).rev().collect(),
        vec![7, 8, 0, 1, 2, 3, 4, 5, 6],
    ];
    for order in orders {
        let mut incremental = PolicyDiagnostics::new();
        for index in order {
            insert_policy_diagnostic_bounded(&mut incremental, sites[index].clone(), 4);
        }
        assert!(incremental.folded());
        assert_eq!(incremental.len(), 2);
        assert_eq!(incremental[0].family_count(), 7);
        assert_eq!(incremental[1].family_count(), 2);
        assert_eq!(
            serde_json::to_value(&incremental[..]).unwrap(),
            serde_json::to_value(&batch[..]).unwrap()
        );
    }
}

#[test]
#[hardwon("#13204: producer-supplied summaries were mistaken for retention-folded families")]
fn producer_summary_stays_verbatim_until_its_family_actually_merges() {
    let summary = site_diagnostic("alpha_family", 5).with_family_count(3);
    let new_site = site_diagnostic("alpha_family", 0);
    let mut repeated_summary = PolicyDiagnostics::new();
    assert!(!insert_policy_diagnostic_bounded(
        &mut repeated_summary,
        summary.clone(),
        4
    ));
    assert!(!insert_policy_diagnostic_bounded(
        &mut repeated_summary,
        summary.clone(),
        4
    ));
    assert!(!repeated_summary.folded());
    assert_eq!(repeated_summary[0].family_count(), 6);
    assert_eq!(repeated_summary[0].message(), summary.message());
    let mut below_cap: PolicyDiagnostics = vec![summary.clone(), new_site.clone()].into();
    assert!(!normalize_policy_diagnostics_bounded(&mut below_cap, 4));
    assert!(!below_cap.folded());
    assert_eq!(below_cap.len(), 2);
    assert!(below_cap.iter().any(|entry| entry == &summary));
    let others: Vec<_> = (1..=5)
        .map(|site| site_diagnostic("beta_family", site))
        .collect();
    let mut incremental = PolicyDiagnostics::new();
    insert_policy_diagnostic_bounded(&mut incremental, summary.clone(), 4);
    for entry in &others {
        insert_policy_diagnostic_bounded(&mut incremental, entry.clone(), 4);
    }
    assert!(incremental.folded());
    assert_eq!(
        incremental
            .iter()
            .find(|entry| entry.family() == "alpha_family")
            .unwrap(),
        &summary
    );
    insert_policy_diagnostic_bounded(&mut incremental, new_site.clone(), 4);
    let mut batch: PolicyDiagnostics = std::iter::once(summary)
        .chain(others)
        .chain(std::iter::once(new_site))
        .collect();
    normalize_policy_diagnostics_bounded(&mut batch, 4);
    assert_eq!(incremental[0].family_count(), 4);
    assert_eq!(
        serde_json::to_value(&incremental[..]).unwrap(),
        serde_json::to_value(&batch[..]).unwrap()
    );
}

#[test]
fn diagnostic_list_merges_preserve_sticky_fold_state() {
    let mut folded: PolicyDiagnostics = (0..5)
        .map(|site| site_diagnostic("alpha_family", site))
        .collect();
    normalize_policy_diagnostics_bounded(&mut folded, 4);
    let summary = folded.omitted_summary();
    let mut omitted = PolicyDiagnostics::new();
    omitted.merge_omitted_summary(&summary);
    assert!(omitted.folded());
    let mut merged = PolicyDiagnostics::new();
    merged.merge(folded);
    for site in 0..2 {
        insert_policy_diagnostic_bounded(&mut merged, site_diagnostic("beta_family", site), 4);
    }
    assert!(merged.folded());
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[1].family_count(), 2);
}

#[test]
#[hardwon("#13204: P4 gate could not locate a provider cause hidden in a null-cause folded family")]
fn folded_families_keep_execution_causes_separate() {
    use brokk_bifrost_rql::DiagnosticExecutionCause;
    let entries: Vec<_> = [None, Some(DiagnosticExecutionCause::Provider)]
        .into_iter()
        .flat_map(|cause| {
            [1, 2].into_iter().map(move |site| {
                site_diagnostic("one_family", site + if cause.is_some() { 10 } else { 0 })
                    .with_execution_cause(cause)
            })
        })
        .collect();
    let mut batch: PolicyDiagnostics = entries.clone().into();
    normalize_policy_diagnostics_bounded(&mut batch, 2);
    assert_eq!(batch.len(), 2);
    for cause in [None, Some(DiagnosticExecutionCause::Provider)] {
        let entry = batch
            .iter()
            .find(|entry| {
                entry.execution_cause_for_test() == PolicyDiagnosticExecutionCause::Known(cause)
            })
            .unwrap();
        assert_eq!(entry.family_count(), 2);
        assert_eq!(
            entry.primary(),
            entries[if cause.is_some() { 2 } else { 0 }].primary()
        );
    }
    let mut incremental = PolicyDiagnostics::new();
    for entry in entries.into_iter().rev() {
        insert_policy_diagnostic_bounded(&mut incremental, entry, 2);
    }
    assert_eq!(incremental[..], batch[..]);
}

#[test]
#[hardwon("#13204: P4 gate could not locate a provider cause hidden in a null-cause folded family")]
fn folded_family_prefers_the_minimum_real_primary_over_null() {
    use brokk_bifrost_rql::DiagnosticExecutionCause;
    let mut missing = site_diagnostic("one_family", 99)
        .with_execution_cause(Some(DiagnosticExecutionCause::Provider));
    missing.set_primary_for_test(None);
    let located = [7, 2].map(|site| {
        site_diagnostic("one_family", site)
            .with_execution_cause(Some(DiagnosticExecutionCause::Provider))
    });
    let expected = located[1].primary().cloned();
    for entries in [
        vec![missing.clone(), located[0].clone(), located[1].clone()],
        vec![located[1].clone(), located[0].clone(), missing],
    ] {
        let mut diagnostics: PolicyDiagnostics = entries.into();
        normalize_policy_diagnostics_bounded(&mut diagnostics, 1);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].primary(), expected.as_ref());
        assert_eq!(diagnostics[0].family_count(), 3);
        assert_eq!(
            diagnostics[0].execution_cause_for_test(),
            PolicyDiagnosticExecutionCause::Known(Some(DiagnosticExecutionCause::Provider))
        );
    }
}

#[test]
#[hardwon(
    "#13204: tied omission metadata separated exact duplicates and triggered order-dependent folding"
)]
fn omission_metadata_orders_duplicates_consistently_before_the_cap() {
    let a = site_diagnostic("one_family", 1);
    let mut b = a.clone();
    b.set_omitted_related_locations_lower_bound_for_test(RelatedLocationOmissions::Known(1));
    assert!(!a.same_detail(&b));
    assert_ne!(
        compare_policy_diagnostics(&a, &b),
        std::cmp::Ordering::Equal
    );
    let entries = [a, b];
    let mut batch: PolicyDiagnostics =
        vec![entries[0].clone(), entries[0].clone(), entries[1].clone()].into();
    assert!(!normalize_policy_diagnostics_bounded(&mut batch, 2));
    for order in [[0, 1, 0], [0, 0, 1], [1, 0, 0]] {
        let mut incremental = PolicyDiagnostics::new();
        for index in order {
            assert!(!insert_policy_diagnostic_bounded(
                &mut incremental,
                entries[index].clone(),
                2
            ));
        }
        assert!(!incremental.folded());
        assert_eq!(incremental[..], batch[..]);
    }
}

#[test]
#[hardwon("#13204: folded singleton families hid the multiplicity of exact repeated occurrences")]
fn folded_list_renders_exact_repeat_counts_for_singleton_families() {
    let y = site_diagnostic("beta_family", 3);
    let entries = vec![
        site_diagnostic("alpha_family", 1),
        site_diagnostic("alpha_family", 2),
        y.clone(),
        y.clone(),
        y.clone(),
    ];
    let mut batch: PolicyDiagnostics = entries.clone().into();
    normalize_policy_diagnostics_bounded(&mut batch, 2);
    let mut incremental = PolicyDiagnostics::new();
    for entry in entries {
        insert_policy_diagnostic_bounded(&mut incremental, entry, 2);
    }
    assert_eq!(incremental[..], batch[..]);
    let actual = incremental
        .iter()
        .find(|entry| entry.family() == "beta_family")
        .unwrap();
    assert_eq!(actual.family_count(), 3);
    assert_eq!(actual.rendered_family_count(), 3);
    assert_eq!(actual.message(), y.message());
    assert_eq!(serde_json::to_value(actual).unwrap()["family_count"], 3);
}

#[test]
#[hardwon("#13204: folded lane witnesses depended on arrival order")]
fn folded_lane_witness_matches_batch_in_both_orders() {
    let root = |path: &str| brokk_bifrost_rql_api::structural::CodeQueryExhaustedRoot {
        path: path.into(),
        procedure: None,
        lane: "query/fact_nodes".into(),
        stage: None,
        budget: None,
        charge: None,
        feedback_iteration: None,
    };
    let mut a = site_diagnostic("x", 1);
    a.set_exhausted_roots_for_test(vec![root("z.rs")]);
    let mut b = site_diagnostic("x", 2);
    b.set_exhausted_roots_for_test(vec![root("a.rs")]);
    let y = site_diagnostic("y", 3);
    let entries = [a, b, y];
    let mut batch: PolicyDiagnostics = entries.to_vec().into();
    normalize_policy_diagnostics_bounded(&mut batch, 2);
    for order in [[0, 1, 2], [1, 0, 2], [0, 2, 1], [1, 2, 0]] {
        let mut incremental = PolicyDiagnostics::new();
        for index in order {
            insert_policy_diagnostic_bounded(&mut incremental, entries[index].clone(), 2);
        }
        assert_eq!(incremental[..], batch[..]);
        assert_eq!(
            incremental
                .iter()
                .find(|d| d.family() == "x")
                .unwrap()
                .exhausted_roots()[0]
                .path,
            "a.rs"
        );
    }
}

#[test]
#[hardwon("#13204: displayed repeated refusal counts suppressed call-binding subjects")]
fn folded_exact_repeats_keep_refusal_subjects() {
    let refusal = site_diagnostic("refusal", 1);
    let mut diagnostics = PolicyDiagnostics::new();
    for diagnostic in [
        refusal.clone(),
        refusal,
        site_diagnostic("x", 2),
        site_diagnostic("x", 3),
    ] {
        insert_policy_diagnostic_bounded(&mut diagnostics, diagnostic, 2);
    }
    let refusal = diagnostics
        .iter()
        .find(|d| d.family() == "refusal")
        .unwrap()
        .clone();
    assert_eq!(refusal.rendered_family_count(), 2);
    let subject = brokk_bifrost_rql::structural::CodeQueryRelatedSource {
        source: brokk_bifrost_rql::structural::CodeQuerySourceSpan {
            path: "call.py".into(),
            start_byte: 0,
            end_byte: 1,
            range: brokk_bifrost_rql::structural::CodeQueryRange {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 2,
            },
        },
        label: "refused call".into(),
    };
    let attached =
        crate::evaluator::attach_refusal_subjects(refusal, &[subject], 8, true, "refusal");
    assert_eq!(attached.primary().unwrap().path(), "call.py");
    assert!(attached.refusal_omissions().unwrap().has_non_utf8_refusal);
}

#[test]
#[hardwon("#13204: cause-only variants duplicated the fixed-point coverage diagnostic on the wire")]
fn exact_detail_duplicates_join_specific_causes_and_preserve_inventory() {
    use brokk_bifrost_rql::DiagnosticExecutionCause;
    for causes in [
        [
            PolicyDiagnosticExecutionCause::Known(None),
            PolicyDiagnosticExecutionCause::Unknown,
        ],
        [
            PolicyDiagnosticExecutionCause::Known(None),
            PolicyDiagnosticExecutionCause::Known(Some(DiagnosticExecutionCause::Provider)),
        ],
    ] {
        for order in [[0, 1], [1, 0]] {
            let mut diagnostics = PolicyDiagnostics::new();
            for index in order {
                let mut diagnostic = site_diagnostic("same_site", 1);
                diagnostic.set_execution_cause_for_test(causes[index]);
                insert_policy_diagnostic_bounded(&mut diagnostics, diagnostic, 2);
            }
            assert_eq!(diagnostics.len(), 1);
            assert_eq!(diagnostics[0].family_count(), 2);
            assert_eq!(
                diagnostics[0].execution_cause_for_test(),
                causes
                    .into_iter()
                    .find(|cause| matches!(cause, PolicyDiagnosticExecutionCause::Known(Some(_))))
                    .unwrap_or(PolicyDiagnosticExecutionCause::Known(None))
            );
            for cause in causes {
                assert!(
                    diagnostics
                        .causes()
                        .iter()
                        .any(|entry| entry.execution_cause() == cause)
                );
            }
        }
    }
}

#[test]
#[hardwon("#18519: review found cause origins could push a run past its retained report cap")]
fn selected_root_origin_over_budget_keeps_typed_cause() {
    let mut run = run_at(
        PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::CapabilityIncomplete])
            .unwrap(),
    );
    let limit = run.retained_size() + 128;
    let budget = PolicyBudget::builder()
        .with_max_retained_report_bytes(limit)
        .unwrap()
        .build()
        .unwrap();
    let diagnostic = PolicyDiagnostic::new_bounded(
        PolicyDiagnosticCode::EvaluationFailure,
        PolicyDiagnosticSeverity::Warning,
        PolicyDiagnosticImpact::RunIncomplete,
        "selected root was incomplete".repeat(30),
    );
    run.retain_selected_root_diagnostics([diagnostic], &budget);
    assert!(run.diagnostics_truncated());
    assert!(run.retained_size() <= limit);
    assert!(run.validate_against_budget(&budget).is_ok());
    let report = serde_json::to_value(&run).unwrap();
    assert_eq!(report["completion"]["type"], "inconclusive");
    let causes = &report["diagnostic_causes"];
    let cause = causes
        .as_array()
        .unwrap()
        .iter()
        .find(|cause| cause["code"] == "evaluation_failure")
        .unwrap();
    assert_eq!(cause["execution_cause"], "unknown");
    assert!(!cause["origins"].as_array().unwrap().is_empty());
}
