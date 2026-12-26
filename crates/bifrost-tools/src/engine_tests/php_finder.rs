#[cfg(test)]
mod php_extraction_tests {

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_core::analyzer::model::CodeUnit;

    use brokk_bifrost_analysis::analyzer::usages::finder::DEFAULT_MAX_FILES;

    use brokk_bifrost_analysis::analyzer::usages::finder::DEFAULT_MAX_USAGES;

    use brokk_bifrost_core::hash::HashSet;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_analysis::analyzer::usages::finder::UsageFinder;

    use brokk_bifrost_analysis::analyzer::usages::finder::UsageQueryCompletion;

    use brokk_bifrost_analysis::analyzer::usages::finder::test_support::augmentation_of;

    use brokk_bifrost_analysis::analyzer::usages::finder::test_support::default_route_candidates;

    use brokk_bifrost_analysis::analyzer::usages::finder::test_support::write_fixture;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    fn php_composer_fixture() -> (
        tempfile::TempDir,
        brokk_bifrost_php_analysis::PhpAnalyzer,
        CodeUnit,
    ) {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonicalize temp dir");
        let mut files = vec![
        (
            "composer.json".to_string(),
            r#"{"autoload":{"psr-4":{"App\\":"src/"}}}"#.to_string(),
        ),
        (
            "src/Domain/Service.php".to_string(),
            "<?php\nnamespace App\\Domain;\n\nclass Service {\n    public function run(): void {}\n}\n".to_string(),
        ),
        (
            "src/Http/Controller.php".to_string(),
            "<?php\nnamespace App\\Http;\n\nuse App\\Domain\\Service;\n\nclass Controller {\n    public function handle(Service $service): void {\n        $service->run();\n    }\n}\n".to_string(),
        ),
    ];
        for index in 0..6 {
            files.push((
            format!("src/Unrelated/Widget{index}.php"),
            format!(
                "<?php\nnamespace App\\Unrelated;\n\nclass Widget{index} {{\n    public function tick(): void {{}}\n}}\n"
            ),
        ));
        }
        let borrowed: Vec<(&str, &str)> = files
            .iter()
            .map(|(rel, content)| (rel.as_str(), content.as_str()))
            .collect();
        write_fixture(&root, &borrowed);

        let analyzer = brokk_bifrost_php_analysis::PhpAnalyzer::from_project(
            brokk_bifrost_core::analyzer::project::TestProject::new(root.clone(), Language::Php),
        );
        let target = analyzer
            .declarations(&ProjectFile::new(root, "src/Domain/Service.php"))
            .into_iter()
            .find(|unit| unit.is_class())
            .expect("fixture declares the Service class");
        (temp, analyzer, target)
    }

    #[test]
    fn b_a_supplemental_augmentation_is_dropped_first_by_the_file_count_budget() {
        let (_temp, analyzer, target) = php_composer_fixture();

        let routed = default_route_candidates(&analyzer, &target);
        let augmentation = augmentation_of(&analyzer, &target);
        assert!(augmentation.protected.is_empty());
        let supplemental_only: HashSet<ProjectFile> = augmentation
            .supplemental
            .difference(&routed)
            .cloned()
            .collect();
        assert!(
            supplemental_only
                .iter()
                .any(|file| file.rel_path().starts_with("src/Unrelated")),
            "composer autoload visibility must expand to the unrelated files: {:?}",
            augmentation.supplemental
        );

        let result = UsageFinder::new().query(
            &analyzer,
            std::slice::from_ref(&target),
            routed.len(),
            DEFAULT_MAX_USAGES,
        );

        assert_eq!(
            result.completion,
            UsageQueryCompletion::CandidateFilesBudgetExhausted
        );
        assert_eq!(
            result.candidate_files, routed,
            "the budget must keep exactly the protected set"
        );
        for file in &supplemental_only {
            assert!(!result.candidate_files.contains(file), "{file:?} survived");
        }
    }

    #[test]
    fn c_cancellation_during_a_supplemental_augmentation_abandons_the_query() {
        let (_temp, analyzer, target) = php_composer_fixture();

        let complete = UsageFinder::new().query(
            &analyzer,
            std::slice::from_ref(&target),
            DEFAULT_MAX_FILES,
            DEFAULT_MAX_USAGES,
        );
        assert_eq!(complete.completion, UsageQueryCompletion::Complete);
        assert!(!complete.candidate_files.is_empty());

        let mut cancelled = 0usize;
        for checks in 1..=400 {
            let result = UsageFinder::new()
                .with_cancellation(CancellationToken::cancel_after_checks_for_test(checks))
                .query(
                    &analyzer,
                    std::slice::from_ref(&target),
                    DEFAULT_MAX_FILES,
                    DEFAULT_MAX_USAGES,
                );
            if result.completion != UsageQueryCompletion::Cancelled {
                continue;
            }
            if result.candidate_files.is_empty() {
                cancelled += 1;
                assert!(!result.candidate_files_truncated);
                assert!(result.result.all_hits_including_imports().is_empty());
                continue;
            }
            assert_eq!(
                result.candidate_files, complete.candidate_files,
                "a cancelled query reported a half-expanded scope at checks={checks}"
            );
        }
        assert!(
            cancelled > 0,
            "the sweep must reach the discovery-time cancellation window"
        );
    }
}

#[test]
fn php_incomplete_descendants_skip_alias_augmentation() {
    // #12331: a caller-only gap no longer poisons the descendant index.
    // #12331 (7a9cabcf028) made complete_descendant_query withhold a
    // descendant answer only when the fill's own receipt is incomplete. The
    // old version of this test recorded a gap on the caller's scope and
    // expected alias augmentation to be skipped; that gap is not a fill
    // refusal.
    //
    // There is no product-surface assertion here today. The only available
    // product queries cannot isolate the caller gap from other reasons for
    // an open answer, so the captured query incompleteness checked below is
    // the completion signal that policy and RQL consume.
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::languages::{CandidateCtx, LanguageSupport};
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerQueryScope, IAnalyzer, QueryReadIncomplete, capture_query_reads,
    };
    use brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason;
    use brokk_bifrost_core::analyzer::{CodeUnitIndex, Language};
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_php::graph_support::php_import_alias_candidates;
    use brokk_bifrost_php_analysis::PhpAnalyzer;
    let project = InlineTestProject::with_language(Language::Php)
        .file("Base.php", "<?php namespace Demo; class Base {}")
        .file(
            "Child.php",
            "<?php namespace Demo; class Child extends Base {}",
        )
        .file(
            "Alias.php",
            "<?php namespace Client; use Demo\\Base as Alias;",
        )
        .build();

    let child = project.file("Child.php");
    let baseline_analyzer = PhpAnalyzer::new(project.project_dyn());
    let baseline_owner = baseline_analyzer
        .declarations(&project.file("Base.php"))
        .into_iter()
        .find(|unit| unit.identifier() == "Base")
        .unwrap();
    let selected = baseline_analyzer.indexed_source(&child).unwrap();
    let oid = baseline_analyzer.indexed_blob_oid(&child).unwrap();
    assert_eq!(
        git2::Oid::hash_object(git2::ObjectType::Blob, selected.as_bytes()).unwrap(),
        oid
    );
    let before = php_import_alias_candidates(
        &baseline_owner,
        &baseline_analyzer,
        Some(&baseline_analyzer),
        &baseline_analyzer,
        &Vec::new,
    )
    .unwrap();

    // (a) Genuine in-fill refusal. The analyzer is cold: retained file states
    // are dropped, then Child.php is replaced by binary bytes before the first descendant
    // query, so the fill itself cannot read the file and must refuse.
    {
        let mut cold = PhpAnalyzer::new(project.project_dyn());
        let owner = cold
            .declarations(&project.file("Base.php"))
            .into_iter()
            .find(|unit| unit.identifier() == "Base")
            .unwrap();
        cold.clear_retained_file_states_for_test();
        std::fs::write(project.file("Child.php").abs_path(), b"\xff\xfe\x00\x01").unwrap();
        let failure = php_import_alias_candidates(&owner, &cold, Some(&cold), &cold, &|| {
            panic!("incomplete hierarchy must skip alias files")
        })
        .unwrap_err();
        assert!(!failure.is_complete(), "{failure:?}");
        assert!(
            failure
                .open
                .iter()
                .any(|reason| matches!(reason, HierarchyOpenReason::DescendantIndexUnavailable)),
            "{failure:?}"
        );
        // Restore the file for the converse below.
        std::fs::write(
            project.file("Child.php").abs_path(),
            "<?php namespace Demo; class Child extends Base {}",
        )
        .unwrap();
        assert_eq!(
            cold.indexed_source(&child).as_deref(),
            Some(selected.as_str())
        );
        let after =
            php_import_alias_candidates(&owner, &cold, Some(&cold), &cold, &Vec::new).unwrap();
        assert_eq!(after, before);
    }

    // (b) Converse: a gap recorded only on the caller's scope leaves the
    // descendant index complete, so alias augmentation proceeds, and the
    // caller's captured incompleteness holds exactly that gap.
    let analyzer = PhpAnalyzer::new(project.project_dyn());
    let owner = analyzer
        .declarations(&project.file("Base.php"))
        .into_iter()
        .find(|unit| unit.identifier() == "Base")
        .unwrap();
    let gap = QueryReadIncomplete::SemanticEvidenceGap("refused alias hierarchy".into());
    let alias_file = project.file("Alias.php");
    let (_, reads) = capture_query_reads(&analyzer, || {
        let query = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        analyzer.record_query_incomplete(gap.clone());
        let candidates =
            php_import_alias_candidates(&owner, &analyzer, Some(&analyzer), &analyzer, &|| {
                vec![alias_file.clone()]
            })
            .unwrap();
        assert!(candidates.contains(&alias_file), "{candidates:?}");
        assert!(
            candidates.contains(&project.file("Child.php")),
            "{candidates:?}"
        );
        let token = CancellationToken::default();
        let augmentation = brokk_bifrost_php_analysis::analyzer::php::PhpSupport
            .candidate_augmentation(&CandidateCtx {
                analyzer: &analyzer,
                target: &owner,
                cancellation: &token,
            });
        assert!(
            augmentation.is_some_and(|value| !value.supplemental.is_empty()),
            "alias augmentation must proceed once the descendant index is complete"
        );
        assert_eq!(query.captured_read_incompleteness(), vec![gap.clone()]);
    });
    assert_eq!(reads.execution_dependences(), 0, "{reads:?}");
}
