use crate::inline_project::InlineTestProject;
use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::read_ledger::{
    LookupKind, LookupQuestion, ReadKey, ReadLedger,
};
use brokk_bifrost_analysis::analyzer::read_verification::{
    ChangedFacts, HeadInputs, LookupMemo, LookupReplayAnswer, LookupReplayLimits, NoSummaryAnswers,
    replay_lookup, verify_read_set,
};
use brokk_bifrost_analysis::analyzer::usages::{
    ExplicitCandidateProvider, FuzzyResult, UsageFinder, UsageQueryCompletion, find_usages,
    query_usages, reusable_usage_answer_digest, usage_answer_digest,
};
use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, IAnalyzer, Language};
use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::analyzer::usages::model::{UsageHitKind, UsageProof, UsageProofAuthority};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_test_macros::hardwon;
use std::path::Path;
use std::sync::Arc;

fn ensure_tool_resolution(analyzer: &dyn IAnalyzer) {
    let cancellation = CancellationToken::new();
    let outcome = analyzer
        .ensure_resolution_for_tool(&cancellation, &cancellation)
        .expect("test tool resolution");
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{outcome:?}"
    );
}

#[test]
#[hardwon("#11442: a narrow replay memo fill hid a wider fresh usage answer")]
fn usage_answer_replay_memo_preserves_limits_and_full_publication() {
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.com/census\n\ngo 1.23\n")
        .file("a.go", "package census\nfunc Target() {}\n")
        .file("b.go", "package census\nfunc Reader() { Target() }\n")
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    ensure_tool_resolution(workspace.analyzer());
    let analyzer = workspace.analyzer();
    let target = analyzer
        .get_declarations(&fixture.file("a.go"))
        .into_iter()
        .find(|unit| unit.identifier() == "Target")
        .expect("target");
    let wide = LookupReplayLimits::default();
    let narrow = LookupReplayLimits {
        max_usage_files: 0,
        ..wide
    };
    let question = LookupQuestion::declaration(&target);
    let mut memo = LookupMemo::new();
    assert!(matches!(
        memo.answer(
            &workspace,
            LookupKind::Usages,
            &question,
            narrow,
            &NoSummaryAnswers
        ),
        LookupReplayAnswer::Unavailable | LookupReplayAnswer::Answer(None)
    ));
    assert!(
        memo.is_empty(),
        "a refused query must not fill the replay memo"
    );
    let narrow_query = UsageFinder::new().query(analyzer, std::slice::from_ref(&target), 0, 1000);
    let narrow_digest = usage_answer_digest(&narrow_query, &target);
    let LookupReplayAnswer::Answer(Some(wide_hit)) = memo.answer(
        &workspace,
        LookupKind::Usages,
        &question,
        wide,
        &NoSummaryAnswers,
    ) else {
        panic!("admitted wide answer")
    };
    let wide_fill = replay_lookup(
        &workspace,
        LookupKind::Usages,
        &question,
        wide,
        &NoSummaryAnswers,
    )
    .expect("fresh wide answer");
    assert_ne!(narrow_digest, wide_hit);
    assert_eq!(wide_hit, wide_fill);
    let key = ReadKey::lookup(LookupKind::Usages, question, narrow_digest);
    let inputs = HeadInputs {
        models: wide_fill,
        policy_semantic_hash: wide_fill,
        policy_source: wide_fill,
        configuration: wide_fill,
        epoch: wide_fill,
    };
    let changed = ChangedFacts::between(&workspace, &workspace);
    for memo in [&mut memo, &mut LookupMemo::new()] {
        assert!(
            !verify_read_set(
                &workspace,
                &changed,
                &inputs,
                std::slice::from_ref(&key),
                wide,
                &NoSummaryAnswers,
                memo
            )
            .is_unchanged()
        );
    }
    // The key still binds every limit even for other replay funnels that can
    // return a digest for a bounded answer.
    let narrow_callers = LookupReplayLimits {
        call_relations:
            brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: 0,
                ..wide.call_relations
            },
        ..wide
    };
    let question = LookupQuestion::declaration(&target);
    let narrow_callers_digest = memo.answer(
        &workspace,
        LookupKind::Callers,
        &question,
        narrow_callers,
        &NoSummaryAnswers,
    );
    let wide_callers_hit = memo.answer(
        &workspace,
        LookupKind::Callers,
        &question,
        wide,
        &NoSummaryAnswers,
    );
    assert_ne!(narrow_callers_digest, wide_callers_hit);
    assert_eq!(
        wide_callers_hit,
        LookupReplayAnswer::Answer(replay_lookup(
            &workspace,
            LookupKind::Callers,
            &question,
            wide,
            &NoSummaryAnswers
        ))
    );
    let ledger = Arc::new(ReadLedger::new());
    let query = {
        let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
        query_usages(
            analyzer,
            std::slice::from_ref(&target),
            wide.max_usage_files,
            wide.max_usages,
        )
    };
    assert!(query.has_complete_coverage());
    assert_eq!(usage_answer_digest(&query, &target), wide_fill);
    assert!(ledger.keys().iter().any(|key| matches!(key, ReadKey::Lookup { kind: LookupKind::Usages, digest, .. } if *digest == wide_fill)));
}

#[test]
#[hardwon(
    "#11442: usage v1 conflated cancelled emptiness and convenience results hid cancellation"
)]
fn usage_answer_digest_distinguishes_coverage_and_proof_tiers() {
    let fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.com/census\n\ngo 1.23\n")
        .file(
            "a.go",
            "package census\nfunc Target() {}\nfunc Unused() {}\n",
        )
        .file("b.go", "package census\nfunc Reader() { Target() }\n")
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    ensure_tool_resolution(workspace.analyzer());
    let analyzer = workspace.analyzer();
    let declarations = analyzer.get_declarations(&fixture.file("a.go"));
    let target = declarations
        .iter()
        .find(|unit| unit.identifier() == "Target")
        .expect("target");
    let unused = declarations
        .iter()
        .find(|unit| unit.identifier() == "Unused")
        .expect("unused");
    let token = CancellationToken::default();
    token.cancel();
    let cancelled = UsageFinder::new().with_cancellation(token.clone()).query(
        analyzer,
        std::slice::from_ref(unused),
        1000,
        1000,
    );
    let complete = UsageFinder::new().query(analyzer, std::slice::from_ref(unused), 1000, 1000);
    {
        let _scope = AnalyzerQueryScope::with_cancellation(analyzer, &token);
        for result in [
            find_usages(analyzer, std::slice::from_ref(unused)),
            UsageFinder::new()
                .with_cancellation(token.clone())
                .find_usages_default(analyzer, std::slice::from_ref(unused)),
        ] {
            assert!(
                matches!(result, FuzzyResult::Failure { reason_kind, .. } if reason_kind == "cancelled")
            );
        }
    }
    assert_eq!(cancelled.completion, UsageQueryCompletion::Cancelled);
    assert!(reusable_usage_answer_digest(&cancelled, unused).is_none());
    assert!(complete.has_complete_coverage());
    assert!(cancelled.result.all_hits_including_imports().is_empty());
    assert!(complete.result.all_hits_including_imports().is_empty());
    assert_ne!(
        usage_answer_digest(&cancelled, unused),
        usage_answer_digest(&complete, unused)
    );
    let provider =
        ExplicitCandidateProvider::new(Arc::new([fixture.file("b.go")].into_iter().collect()));
    let truncated = UsageFinder::new().query_with_provider(
        analyzer,
        std::slice::from_ref(unused),
        Some(&provider),
        0,
        1000,
    );
    let complete = UsageFinder::new().query_with_provider(
        analyzer,
        std::slice::from_ref(unused),
        Some(&provider),
        1000,
        1000,
    );
    assert_eq!(
        truncated.completion,
        UsageQueryCompletion::CandidateFilesBudgetExhausted
    );
    assert!(reusable_usage_answer_digest(&truncated, unused).is_none());
    assert!(truncated.result.all_hits_including_imports().is_empty());
    assert_ne!(
        usage_answer_digest(&truncated, unused),
        usage_answer_digest(&complete, unused)
    );

    let source_limited = UsageFinder::new().query_with_provider_and_source_budget(
        analyzer,
        std::slice::from_ref(unused),
        Some(&provider),
        1000,
        1000,
        Some(0),
    );
    assert_eq!(
        source_limited.completion,
        UsageQueryCompletion::SourceBytesBudgetExhausted
    );
    assert!(reusable_usage_answer_digest(&source_limited, unused).is_none());
    assert_ne!(
        usage_answer_digest(&source_limited, unused),
        usage_answer_digest(&complete, unused)
    );

    let mut query = UsageFinder::new().query(analyzer, std::slice::from_ref(target), 1000, 1000);
    let original = usage_answer_digest(&query, target);
    let FuzzyResult::Success {
        hits_by_overload, ..
    } = &query.result
    else {
        panic!("expected success")
    };
    let hit = hits_by_overload[target].first().expect("reader").clone();
    let mut shifted = hit.clone();
    shifted.start_offset += 23;
    shifted.end_offset += 23;
    shifted.line += 1;
    shifted.snippet = format!("// padding\n{}", shifted.snippet);
    query.result = FuzzyResult::success(target.clone(), [shifted].into_iter().collect());
    assert_eq!(original, usage_answer_digest(&query, target));
    for edited in [
        hit.clone().with_reason_kind("unresolved_receiver"),
        hit.clone().with_reference_kind(
            brokk_bifrost_core::analyzer::usages::model::ReferenceKind::FieldWrite,
        ),
        {
            let mut hit = hit.clone();
            hit.kind = UsageHitKind::Import;
            hit
        },
        {
            let mut hit = hit.clone();
            hit.proof = UsageProof::Unproven;
            hit
        },
        {
            // Rename refuses an implied hit it would accept when spelled.
            let mut hit = hit.clone();
            hit.spelling = brokk_bifrost_core::analyzer::usages::model::ReferenceSpelling::Implied;
            hit
        },
    ] {
        query.result = FuzzyResult::success(target.clone(), [edited].into_iter().collect());
        assert_ne!(original, usage_answer_digest(&query, target));
    }
    query.result = FuzzyResult::success_with_unproven(
        target.clone(),
        [hit.clone()].into_iter().collect(),
        [hit].into_iter().collect(),
    );
    let unproven = usage_answer_digest(&query, target);
    assert_ne!(original, unproven);
    let FuzzyResult::Success {
        unproven_total_by_overload,
        ..
    } = &mut query.result
    else {
        unreachable!()
    };
    *unproven_total_by_overload
        .get_mut(target)
        .expect("unproven count") += 1;
    assert_ne!(unproven, usage_answer_digest(&query, target));
    assert!(
        reusable_usage_answer_digest(&query, target).is_none(),
        "omitted unproven evidence is a limit cut"
    );
    let native = usage_answer_digest(&query, target);
    assert_eq!(query.proof_authority, UsageProofAuthority::Native);
    query.proof_authority = UsageProofAuthority::Legacy;
    assert_ne!(native, usage_answer_digest(&query, target));
}

#[test]
#[hardwon("#11443: truncated Go package-variable census hid a write")]
fn go_package_function_value_refuses_a_write_outside_candidate_budget() {
    use brokk_bifrost_analysis::analyzer::languages::LanguageSupport;
    use brokk_bifrost_go_analysis::analyzer::go::GoSupport;
    let declaration = "package census\nvar F = func() {}\nfunc Caller() { F() }\n";
    let mut fixture = InlineTestProject::with_language(Language::Go)
        .file("go.mod", "module example.com/census\n\ngo 1.23\n")
        .file("a.go", declaration);
    for index in 0..1001 {
        fixture = fixture.file(
            format!("f{index:04}.go"),
            format!("package census\nfunc Local{index}() {{ F := 1; _ = F }}\n"),
        );
    }
    let fixture = fixture
        .file(
            "zzz_writer.go",
            "package census\nfunc Write() { F = func() {} }\n",
        )
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    ensure_tool_resolution(workspace.analyzer());
    let analyzer = workspace.analyzer();
    let variable = analyzer
        .get_declarations(&fixture.file("a.go"))
        .into_iter()
        .find(|unit| unit.identifier() == "F")
        .expect("package variable");
    let bounded = UsageFinder::new().query(analyzer, std::slice::from_ref(&variable), 1000, 1000);
    assert_eq!(
        bounded.completion,
        UsageQueryCompletion::CandidateFilesBudgetExhausted
    );
    assert!(
        !bounded
            .candidate_files
            .contains(&fixture.file("zzz_writer.go")),
        "fixture must omit the write"
    );
    assert!(
        matches!(bounded.result, FuzzyResult::Success { .. }),
        "the old result-only proof saw Success"
    );
    // The old result-only validator saw only the declaring name and a
    // proven direct call: no unproven site or retained write already refused it.
    // These byte ranges name the fixed fixture's F declaration and F() callee.
    let FuzzyResult::Success {
        hits_by_overload,
        unproven_by_overload,
        unproven_total_by_overload,
    } = &bounded.result
    else {
        unreachable!()
    };
    assert_eq!(
        unproven_total_by_overload
            .get(&variable)
            .copied()
            .unwrap_or_default(),
        0
    );
    assert!(
        unproven_by_overload
            .get(&variable)
            .is_none_or(|hits| hits.is_empty())
    );
    let hits = hits_by_overload
        .get(&variable)
        .expect("retained direct call");
    assert!(
        hits.iter()
            .any(|hit| (hit.start_offset, hit.end_offset) == (49, 50))
    );
    assert!(
        hits.iter().all(|hit| hit.file == fixture.file("a.go")
            && ((hit.start_offset, hit.end_offset) == (19, 20)
                || ((hit.start_offset, hit.end_offset) == (49, 50)
                    && hit.kind
                        == brokk_bifrost_core::analyzer::usages::model::UsageHitKind::Reference))),
        "unexpected bounded evidence: {hits:?}"
    );
    let proof = GoSupport
        .stable_package_function_value_proof(analyzer, &variable, declaration)
        .expect("package var proof applies");
    let reason = proof.expect_err("incomplete census must not certify no writes");
    assert!(reason.contains("incomplete coverage"), "{reason}");
    let complete = UsageFinder::new().query(analyzer, std::slice::from_ref(&variable), 2000, 2000);
    assert!(complete.has_complete_coverage());
    assert!(
        complete
            .result
            .all_hits_including_imports()
            .iter()
            .any(|hit| hit.file == fixture.file("zzz_writer.go")),
        "complete census sees the assignment"
    );
}

#[test]
#[hardwon("#11442: group coverage inventory cannot be replayed as a single-overload answer")]
fn usage_answer_group_fill_replays_per_overload_and_ignores_irrelevant_candidates() {
    let build = |extra: Option<&str>| {
        let mut project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/census\n\ngo 1.23\n")
            .file(
                "a.go",
                "package census\nfunc First() {}\nfunc Second() {}\n",
            )
            .file("b.go", "package census\nfunc ReaderFirst() { First() }\n")
            .file("c.go", "package census\nfunc ReaderSecond() { Second() }\n");
        if let Some(extra) = extra {
            project = project.file("d.go", extra);
        }
        project.build()
    };
    let fixture = build(None);
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    ensure_tool_resolution(workspace.analyzer());
    let analyzer = workspace.analyzer();
    let targets = analyzer
        .get_declarations(&fixture.file("a.go"))
        .into_iter()
        .filter(|unit| matches!(unit.identifier(), "First" | "Second"))
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 2);
    let ledger = Arc::new(ReadLedger::new());
    let group = {
        let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
        query_usages(analyzer, &targets, 1000, 1000)
    };
    let reads = ledger
        .keys()
        .into_iter()
        .filter(|key| {
            matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Usages,
                    ..
                }
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(reads.len(), 2);
    for target in &targets {
        assert_eq!(
            reusable_usage_answer_digest(&group, target),
            replay_lookup(
                &workspace,
                LookupKind::Usages,
                &LookupQuestion::declaration(target),
                LookupReplayLimits::default(),
                &NoSummaryAnswers
            )
        );
    }
    let irrelevant = build(Some("package census\nfunc Unrelated() {}\n"));
    let irrelevant_workspace = irrelevant.workspace_analyzer(AnalyzerConfig::default());
    ensure_tool_resolution(irrelevant_workspace.analyzer());
    let added_hit = build(Some("package census\nfunc AddedReader() { First() }\n"));
    let added_hit_workspace = added_hit.workspace_analyzer(AnalyzerConfig::default());
    ensure_tool_resolution(added_hit_workspace.analyzer());
    let digest = usage_answer_digest(&group, &targets[0]);
    let inputs = HeadInputs {
        models: digest,
        policy_semantic_hash: digest,
        policy_source: digest,
        configuration: digest,
        epoch: digest,
    };
    for (head, unchanged) in [(&irrelevant_workspace, true), (&added_hit_workspace, false)] {
        let changed = ChangedFacts::between(&workspace, head);
        assert_eq!(
            verify_read_set(
                head,
                &changed,
                &inputs,
                &reads,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new()
            )
            .is_unchanged(),
            unchanged
        );
    }
    let refused_ledger = Arc::new(ReadLedger::new());
    let refused = {
        let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&refused_ledger));
        query_usages(analyzer, &targets, 0, 1000)
    };
    assert!(
        targets
            .iter()
            .all(|target| refused.complete_answer(target).is_none())
    );
    assert!(refused_ledger.reuse_refused());
    assert!(refused_ledger.publishable_keys().is_none());
    assert!(!refused_ledger.keys().iter().any(|key| matches!(
        key,
        ReadKey::Lookup {
            kind: LookupKind::Usages,
            ..
        }
    )));
}

#[test]
#[hardwon("#11442: ranked usage answers must reject a target change within the same file")]
fn usage_answer_ranked_sites_replay_prefix_edits_and_reject_target_changes() {
    let source = "package census\nfunc Target() {}\nfunc Other() {}\nfunc Reader() { Target() }\n";
    let build = |source: &str| {
        InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/census\n\ngo 1.23\n")
            .file("a.go", source)
            .build()
    };
    let base = build(source);
    let workspace = base.workspace_analyzer(AnalyzerConfig::default());
    ensure_tool_resolution(workspace.analyzer());
    let target = workspace
        .analyzer()
        .get_declarations(&base.file("a.go"))
        .into_iter()
        .find(|unit| unit.identifier() == "Target")
        .unwrap();
    let ledger = Arc::new(ReadLedger::new());
    let answer = {
        let _scope =
            AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), Arc::clone(&ledger));
        query_usages(workspace.analyzer(), &[target], 1000, 1000)
    };
    assert!(answer.has_complete_coverage());
    let keys = ledger.keys();
    let semantic = keys
        .iter()
        .filter(|key| {
            matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Usages,
                    ..
                }
            )
        })
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(semantic.len(), 1);
    assert!(
        keys.iter().any(
            |key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == "a.go")
        )
    );
    for (source, unchanged) in [
        (
            format!("// padding before every declaration\n{source}"),
            true,
        ),
        (
            source.replace("Reader() { Target()", "Reader() { Other()"),
            false,
        ),
    ] {
        let head = build(&source);
        let head = head.workspace_analyzer(AnalyzerConfig::default());
        ensure_tool_resolution(head.analyzer());
        let changed = ChangedFacts::between(&workspace, &head);
        let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
        let verify = |reads: &[ReadKey]| {
            verify_read_set(
                &head,
                &changed,
                &inputs,
                reads,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
            .is_unchanged()
        };
        assert_eq!(verify(&semantic), unchanged);
        assert!(
            !verify(&keys),
            "published coordinates depend on file content"
        );
    }
}

#[test]
#[hardwon("#11442: unproven usage coordinates need file reads just like proven coordinates")]
fn usage_publication_records_unproven_site_positions() {
    let fixture = InlineTestProject::with_language(Language::Python)
        .file("defs.py", "class Service:\n    def update(self): pass\nclass Other:\n    def update(self): pass\n")
        .file("proven.py", "from defs import Service\ndef caller():\n    Service().update()\n")
        .file("unknown.py", "def caller(receiver):\n    receiver.update()\n")
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    ensure_tool_resolution(workspace.analyzer());
    let analyzer = workspace.analyzer();
    let target = analyzer
        .get_definitions("defs.Service.update")
        .into_iter()
        .next()
        .unwrap();
    let ledger = Arc::new(ReadLedger::new());
    let query = {
        let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
        query_usages(analyzer, std::slice::from_ref(&target), 1000, 1000)
    };
    let (hits, unproven) = match &query.result {
        FuzzyResult::Success {
            hits_by_overload,
            unproven_by_overload,
            ..
        }
        | FuzzyResult::Incomplete {
            hits_by_overload,
            unproven_by_overload,
            ..
        } => (hits_by_overload, unproven_by_overload),
        other => panic!("expected usage evidence: {other:?}"),
    };
    assert!(
        hits.get(&target).is_some_and(|hits| !hits.is_empty()),
        "{:?}",
        query.result
    );
    let unknown = unproven.get(&target).expect("unproven candidates");
    assert!(
        unknown
            .iter()
            .any(|hit| hit.file == fixture.file("unknown.py")),
        "{:?}",
        query.result
    );
    let keys = ledger.keys();
    for hit in hits.values().chain(unproven.values()).flatten() {
        assert!(keys.iter().any(|key| matches!(key, ReadKey::File { rel_path, .. } if rel_path.as_ref() == brokk_bifrost_analysis::path_utils::rel_path_string(&hit.file))), "missing file dependency for {hit:?}: {keys:?}");
    }
}

#[test]
#[hardwon("#18128: grouped Java overload receipts must match single-target replay")]
fn java_grouped_overload_receipts_are_per_declaration() {
    let project = InlineTestProject::with_language(Language::Java)
        .file("Service.java", "class Service { static void helper(int x) {} static void helper(boolean x) {} }\n")
        .file("Caller.java", "class Caller { void intCall() { Service.helper(1); } void boolCall() { Service.helper(true); } }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let targets = analyzer
        .get_declarations(&project.file("Service.java"))
        .into_iter()
        .filter(|unit| unit.identifier() == "helper")
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 2);
    let cancellation = CancellationToken::default();
    cancellation.cancel();
    let cancelled = UsageFinder::new()
        .with_cancellation(cancellation)
        .query(analyzer, &targets, 1000, 1000);
    assert_eq!(cancelled.completion, UsageQueryCompletion::Cancelled);
    let ledger = Arc::new(ReadLedger::new());
    let group = {
        let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
        query_usages(analyzer, &targets, 1000, 1000)
    };
    assert!(!ledger.reuse_refused(), "group usage must remain reusable");
    let reads = ledger
        .keys()
        .into_iter()
        .filter(|key| {
            matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Usages,
                    ..
                }
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(reads.len(), 2, "{reads:?}");
    let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
    let changed = ChangedFacts::between(&workspace, &workspace);
    assert!(
        verify_read_set(
            &workspace,
            &changed,
            &inputs,
            &reads,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new()
        )
        .is_unchanged()
    );
    assert!(group.has_complete_coverage(), "{:?}", group.result);
    let FuzzyResult::Success {
        hits_by_overload,
        unproven_by_overload,
        ..
    } = &group.result
    else {
        panic!("{:?}", group.result)
    };
    for target in &targets {
        assert!(hits_by_overload[target].is_empty(), "{:?}", group.result);
        let callers = unproven_by_overload[target]
            .iter()
            .map(|hit| hit.enclosing.identifier())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(callers, ["boolCall", "intCall"].into_iter().collect());
    }
    for target in &targets {
        let single = UsageFinder::new().query(analyzer, std::slice::from_ref(target), 1000, 1000);
        assert!(single.has_complete_coverage(), "{:?}", single.result);
        assert_eq!(
            reusable_usage_answer_digest(&group, target),
            reusable_usage_answer_digest(&single, target)
        );
        let FuzzyResult::Success {
            hits_by_overload,
            unproven_by_overload,
            ..
        } = &single.result
        else {
            panic!("{:?}", single.result)
        };
        assert!(
            hits_by_overload
                .get(target)
                .is_none_or(|hits| hits.is_empty()),
            "{:?}",
            single.result
        );
        let unproven = &unproven_by_overload[target];
        assert_eq!(unproven.len(), 2, "{:?}", single.result);
        let callers = unproven
            .iter()
            .map(|hit| hit.enclosing.identifier())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(callers, ["boolCall", "intCall"].into_iter().collect());
    }
}

#[test]
#[hardwon("#13970: grouped content-refused usage receipts failed per-overload replay")]
fn content_refused_group_usage_receipts_verify_per_overload() {
    let long = "A".repeat(20_000);
    let refused = format!("class Refused {{ int a{long} = Service.helper(1); }}\n");
    for with_refusal in [false, true] {
        let mut builder = InlineTestProject::with_language(Language::Java)
            .file("Service.java", "class Service { static int helper(int n) { return n; } static int helper(boolean b) { return 2; } }\n");
        if with_refusal {
            builder = builder.file("Refused.java", &refused);
        }
        let fixture = builder.build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let analyzer = workspace.analyzer();
        let targets = analyzer
            .get_all_declarations()
            .into_iter()
            .filter(|unit| unit.identifier() == "helper")
            .collect::<Vec<_>>();
        assert_eq!(targets.len(), 2);
        let ledger = Arc::new(ReadLedger::new());
        let group = {
            let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            query_usages(analyzer, &targets, 1000, 1000)
        };
        assert_eq!(group.refused_sources.is_empty(), !with_refusal);
        assert_eq!(group.has_complete_coverage(), !with_refusal);
        for target in &targets {
            let digest = reusable_usage_answer_digest(&group, target).unwrap_or_else(|| {
                panic!(
                    "reusable group answer: {:?}, graph={:?}",
                    group.result, group.graph_failure
                )
            });
            assert_eq!(
                Some(digest),
                replay_lookup(
                    &workspace,
                    LookupKind::Usages,
                    &LookupQuestion::declaration(target),
                    LookupReplayLimits::default(),
                    &NoSummaryAnswers
                ),
                "group receipt must verify per overload; refusal={with_refusal}, target={target:?}"
            );
            assert!(ledger.keys().iter().any(|key| matches!(key, ReadKey::Lookup { kind: LookupKind::Usages, digest: stored, .. } if *stored == digest)));
        }
    }
}

#[test]
#[hardwon("#18162: grouped C++ overload receipts must match single-target replay")]
fn cpp_grouped_overload_receipts_are_per_declaration() {
    let project = InlineTestProject::with_language(Language::Cpp)
        .file("service.cc", "void helper(int x) {} void helper(bool x) {} void intCall() { helper(1); } void boolCall() { helper(true); } void control() {} void controlCall() { control(); }\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let declarations = analyzer.get_declarations(&project.file("service.cc"));
    let targets = declarations
        .iter()
        .filter(|unit| unit.identifier() == "helper")
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 2);
    let ledger = Arc::new(ReadLedger::new());
    let group = {
        let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
        query_usages(analyzer, &targets, 1000, 1000)
    };
    assert!(!ledger.reuse_refused());
    let reads = ledger
        .keys()
        .into_iter()
        .filter(|key| {
            matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Usages,
                    ..
                }
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(reads.len(), 2, "{reads:?}");
    let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
    let changed = ChangedFacts::between(&workspace, &workspace);
    assert!(
        verify_read_set(
            &workspace,
            &changed,
            &inputs,
            &reads,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new()
        )
        .is_unchanged()
    );
    assert!(group.has_complete_coverage(), "{:?}", group.result);
    for target in &targets {
        let single = UsageFinder::new().query(analyzer, std::slice::from_ref(target), 1000, 1000);
        assert!(single.has_complete_coverage(), "{:?}", single.result);
        assert_eq!(
            reusable_usage_answer_digest(&group, target),
            reusable_usage_answer_digest(&single, target)
        );
    }
    let control = declarations
        .iter()
        .find(|unit| unit.identifier() == "control")
        .unwrap();
    let answer = UsageFinder::new().query(analyzer, std::slice::from_ref(control), 1000, 1000);
    let FuzzyResult::Success {
        hits_by_overload, ..
    } = answer.result
    else {
        panic!("control query failed")
    };
    assert!(
        hits_by_overload[control]
            .iter()
            .any(|hit| hit.enclosing.identifier() == "controlCall")
    );
}

fn cpp_type_family_fixture(
    included_forwards: usize,
    consumer_tail: &str,
) -> crate::inline_project::BuiltInlineTestProject {
    let mut consumer = String::new();
    for index in 0..included_forwards {
        consumer.push_str(&format!("#include \"forward_{index}.h\"\n"));
    }
    consumer.push_str(consumer_tail);
    let mut builder = InlineTestProject::with_language(Language::Cpp);
    for index in 0..32 {
        builder = builder.file(
            format!("forward_{index}.h"),
            "namespace gfx { class Size; }\n",
        );
    }
    builder
        .file("definition.h", "namespace gfx { class Size {}; }\n")
        .file("consumer.cpp", consumer)
        .build()
}

fn cpp_type_family_target(
    analyzer: &dyn IAnalyzer,
    project: &crate::inline_project::BuiltInlineTestProject,
    rel_path: &str,
) -> CodeUnit {
    let file = project.file(rel_path);
    analyzer
        .get_definitions("gfx.Size")
        .into_iter()
        .find(|unit| unit.source() == &file)
        .unwrap_or_else(|| panic!("gfx::Size declaration in {rel_path}"))
}

#[test]
#[hardwon("#18162: grouped C++ Type receipts must match single-target replay")]
fn cpp_grouped_type_receipts_are_per_declaration() {
    let project =
        cpp_type_family_fixture(32, "namespace gfx { void consume() { Size* value; } }\n");
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let mut targets = analyzer.get_definitions("gfx.Size");
    assert_eq!(
        targets.len(),
        33,
        "the fixture must retain every physical gfx::Size declaration"
    );
    let definition = project.file("definition.h");
    let consumer = project.file("consumer.cpp");
    targets.sort_by_key(|unit| unit.source().rel_path() == Path::new("definition.h"));
    assert_ne!(targets.first().expect("target").source(), &definition);
    let forward_order = targets.clone();
    let mut definition_order = forward_order.clone();
    definition_order.sort_by_key(|unit| unit.source().rel_path() != Path::new("definition.h"));
    assert_eq!(
        definition_order.first().expect("target").source(),
        &definition
    );

    for ordered in [&forward_order, &definition_order] {
        let ledger = Arc::new(ReadLedger::new());
        let group = {
            let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
            query_usages(analyzer, ordered, 1000, 1000)
        };
        assert!(!ledger.reuse_refused());
        assert!(group.has_complete_coverage(), "{:?}", group.result);
        let receipts = ledger
            .keys()
            .into_iter()
            .filter(|key| {
                matches!(
                    key,
                    ReadKey::Lookup {
                        kind: LookupKind::Usages,
                        ..
                    }
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            receipts.len(),
            33,
            "one reusable receipt per physical declaration: {receipts:?}"
        );
        let FuzzyResult::Success {
            hits_by_overload, ..
        } = &group.result
        else {
            panic!("grouped type query must be complete: {:?}", group.result);
        };
        for target in ordered {
            let single =
                UsageFinder::new().query(analyzer, std::slice::from_ref(target), 1000, 1000);
            assert!(single.has_complete_coverage(), "{:?}", single.result);
            assert_eq!(
                reusable_usage_answer_digest(&group, target),
                reusable_usage_answer_digest(&single, target),
                "target={target:?}"
            );
            if target.source() == &definition {
                assert!(
                    hits_by_overload
                        .get(target)
                        .is_none_or(|hits| hits.is_empty()),
                    "the definition bucket must not inherit the forwards' consumer hit: {:?}",
                    hits_by_overload.get(target)
                );
            } else {
                let hits = hits_by_overload
                    .get(target)
                    .unwrap_or_else(|| panic!("forward bucket missing for {target:?}"));
                assert_eq!(
                    hits.len(),
                    1,
                    "forward bucket must hold the consumer hit: {target:?}"
                );
                assert_eq!(hits.iter().next().expect("hit").file, consumer);
            }
        }
    }
}

#[test]
#[hardwon("#18162: asymmetric C++ Type visibility keeps grouped buckets per declaration")]
fn cpp_grouped_type_receipts_keep_asymmetric_visibility_buckets() {
    let project = cpp_type_family_fixture(1, "namespace gfx { void consume() { Size* value; } }\n");
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let forward_0 = cpp_type_family_target(analyzer, &project, "forward_0.h");
    let forward_1 = cpp_type_family_target(analyzer, &project, "forward_1.h");
    let definition = cpp_type_family_target(analyzer, &project, "definition.h");
    let targets = vec![forward_0.clone(), forward_1.clone(), definition.clone()];
    let ledger = Arc::new(ReadLedger::new());
    let group = {
        let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
        query_usages(analyzer, &targets, 1000, 1000)
    };
    assert!(group.has_complete_coverage(), "{:?}", group.result);
    assert_eq!(
        ledger
            .keys()
            .into_iter()
            .filter(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Usages,
                    ..
                }
            ))
            .count(),
        3
    );
    let FuzzyResult::Success {
        hits_by_overload, ..
    } = &group.result
    else {
        panic!("grouped type query must be complete: {:?}", group.result);
    };
    for target in &targets {
        let single = UsageFinder::new().query(analyzer, std::slice::from_ref(target), 1000, 1000);
        assert!(single.has_complete_coverage(), "{:?}", single.result);
        assert_eq!(
            reusable_usage_answer_digest(&group, target),
            reusable_usage_answer_digest(&single, target),
            "target={target:?}"
        );
    }
    let forward_0_hits = hits_by_overload.get(&forward_0).expect("forward_0 bucket");
    assert_eq!(forward_0_hits.len(), 1);
    assert_eq!(
        forward_0_hits.iter().next().expect("hit").file,
        project.file("consumer.cpp")
    );
    for empty in [&forward_1, &definition] {
        assert!(
            hits_by_overload
                .get(empty)
                .is_none_or(|hits| hits.is_empty()),
            "an invisible declaration's bucket must stay empty: {empty:?}"
        );
    }
}

#[test]
#[hardwon("#18162: capped grouped C++ Type buckets replay each declaration's sample")]
fn cpp_grouped_type_receipts_replay_each_owners_cap() {
    let project = cpp_type_family_fixture(
        32,
        "namespace gfx { void consume() { Size* first; Size* second; Size* third; } }\n",
    );
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let targets = analyzer.get_definitions("gfx.Size");
    assert_eq!(targets.len(), 33);
    let group = query_usages(analyzer, &targets, 1000, 2);
    let FuzzyResult::Incomplete {
        hits_by_overload,
        diagnostics,
        ..
    } = &group.result
    else {
        panic!(
            "capped grouped type query must be incomplete: {:?}",
            group.result
        );
    };
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.reason_kind == "too_many_callsites"),
        "the grouped answer must report the callsite cap: {diagnostics:?}"
    );
    let definition = project.file("definition.h");
    let consumer = project.file("consumer.cpp");
    let mut capped_buckets = 0;
    for target in &targets {
        let single = UsageFinder::new().query(analyzer, std::slice::from_ref(target), 1000, 2);
        match &single.result {
            FuzzyResult::TooManyCallsites { sample_hits, .. } => {
                let bucket = hits_by_overload.get(target).cloned().unwrap_or_default();
                assert_eq!(
                    bucket.len(),
                    2,
                    "a capped forward must keep exactly max_usages hits: {target:?}"
                );
                // The accumulator samples one hit past the cap before the
                // scan stops; grouped assembly trims the union to max_usages.
                // Compare the group bucket with that same first `max_usages`
                // slice of the single query's sample.
                let expected_sample: std::collections::BTreeSet<_> =
                    sample_hits.iter().take(2).cloned().collect();
                assert_eq!(
                    bucket, expected_sample,
                    "the grouped bucket must replay the first max_usages of the single query's capped sample: {target:?}"
                );
                assert!(bucket.iter().all(|hit| hit.file == consumer));
                capped_buckets += 1;
            }
            FuzzyResult::Success {
                hits_by_overload: single_hits,
                ..
            } => {
                assert!(
                    single_hits.get(target).is_none_or(|hits| hits.is_empty()),
                    "the gated owner's single answer is empty"
                );
                assert!(
                    hits_by_overload
                        .get(target)
                        .is_none_or(|hits| hits.is_empty()),
                    "a gated owner's grouped bucket must stay empty: {target:?}"
                );
                assert_eq!(target.source(), &definition);
            }
            other => panic!("unexpected single capped result for {target:?}: {other:?}"),
        }
    }
    assert_eq!(
        capped_buckets, 32,
        "the 32 visible forwards must each keep their own capped sample"
    );
}

#[test]
#[hardwon("#18162: grouped Kotlin overload receipts must match single-target replay")]
fn kotlin_grouped_overload_receipts_are_per_declaration() {
    let project = InlineTestProject::with_language(Language::Kotlin)
        .file(
            "Service.kt",
            "package p\n\nfun helper(x: Int) {}\nfun helper(x: Boolean) {}\n",
        )
        .file(
            "Caller.kt",
            "package p\n\nfun intCall() {\n    helper(1)\n}\n\nfun boolCall() {\n    helper(true)\n}\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    ensure_tool_resolution(analyzer);
    let targets = analyzer
        .get_declarations(&project.file("Service.kt"))
        .into_iter()
        .filter(|unit| unit.identifier() == "helper")
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 2);
    let cancellation = CancellationToken::default();
    cancellation.cancel();
    let cancelled = UsageFinder::new()
        .with_cancellation(cancellation)
        .query(analyzer, &targets, 1000, 1000);
    assert_eq!(cancelled.completion, UsageQueryCompletion::Cancelled);
    let ledger = Arc::new(ReadLedger::new());
    let group = {
        let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
        query_usages(analyzer, &targets, 1000, 1000)
    };
    assert!(!ledger.reuse_refused(), "group usage must remain reusable");
    let reads = ledger
        .keys()
        .into_iter()
        .filter(|key| {
            matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Usages,
                    ..
                }
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(reads.len(), 2, "{reads:?}");
    let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
    let changed = ChangedFacts::between(&workspace, &workspace);
    assert!(
        verify_read_set(
            &workspace,
            &changed,
            &inputs,
            &reads,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new()
        )
        .is_unchanged()
    );
    assert!(group.has_complete_coverage(), "{:?}", group.result);
    let FuzzyResult::Success {
        hits_by_overload,
        unproven_by_overload,
        ..
    } = &group.result
    else {
        panic!("{:?}", group.result)
    };
    for target in &targets {
        assert!(hits_by_overload[target].is_empty(), "{:?}", group.result);
        let callers = unproven_by_overload[target]
            .iter()
            .map(|hit| hit.enclosing.identifier())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(callers, ["boolCall", "intCall"].into_iter().collect());
    }
    for target in &targets {
        let single = UsageFinder::new().query(analyzer, std::slice::from_ref(target), 1000, 1000);
        assert!(single.has_complete_coverage(), "{:?}", single.result);
        assert_eq!(
            reusable_usage_answer_digest(&group, target),
            reusable_usage_answer_digest(&single, target)
        );
        let FuzzyResult::Success {
            hits_by_overload,
            unproven_by_overload,
            ..
        } = &single.result
        else {
            panic!("{:?}", single.result)
        };
        assert!(
            hits_by_overload
                .get(target)
                .is_none_or(|hits| hits.is_empty()),
            "{:?}",
            single.result
        );
        let unproven = &unproven_by_overload[target];
        assert_eq!(unproven.len(), 2, "{:?}", single.result);
        let callers = unproven
            .iter()
            .map(|hit| hit.enclosing.identifier())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(callers, ["boolCall", "intCall"].into_iter().collect());
    }
}

#[test]
#[hardwon("#18162: grouped C# overload receipts must replay per declaration")]
fn csharp_grouped_overload_receipts_are_per_declaration() {
    let project = InlineTestProject::with_language(Language::CSharp)
        .file("Service.cs", "class Service { public static void Helper() {} public static void Helper(int x) {} } class Caller { void Run() { Service.Helper(); Service.Helper(1); } }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let analyzer = workspace.analyzer();
    let targets = analyzer
        .get_declarations(&project.file("Service.cs"))
        .into_iter()
        .filter(|unit| unit.identifier() == "Helper")
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 2);
    let ledger = Arc::new(ReadLedger::new());
    let group = {
        let _scope = AnalyzerQueryScope::with_read_ledger(analyzer, Arc::clone(&ledger));
        query_usages(analyzer, &targets, 1000, 1000)
    };
    assert!(!ledger.reuse_refused());
    let reads = ledger
        .keys()
        .into_iter()
        .filter(|key| {
            matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::Usages,
                    ..
                }
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(reads.len(), 2, "{reads:?}");
    let inputs = brokk_bifrost_analysis::test_support::read_ledger_test_inputs();
    let changed = ChangedFacts::between(&workspace, &workspace);
    assert!(
        verify_read_set(
            &workspace,
            &changed,
            &inputs,
            &reads,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new()
        )
        .is_unchanged()
    );
    assert!(group.has_complete_coverage(), "{:?}", group.result);
    for target in &targets {
        let single = UsageFinder::new().query(analyzer, std::slice::from_ref(target), 1000, 1000);
        assert!(single.has_complete_coverage(), "{:?}", single.result);
        assert_eq!(
            reusable_usage_answer_digest(&group, target),
            reusable_usage_answer_digest(&single, target)
        );
    }
}
