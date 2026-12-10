#[cfg(test)]
mod jvm_extraction_tests {

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_analysis::analyzer::structural::derived_cache::DerivedLayerBuildMetrics;

    use brokk_bifrost_analysis::analyzer::structural::derived_cache::DerivedLayerBuildOutcome;

    use brokk_bifrost_analysis::analyzer::structural::derived_cache::DirectImportTopologyLimits;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_analysis::analyzer::structural::derived_cache::build_direct_import_topology;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_core::analyzer::query_token::QueryScope;

    use brokk_bifrost_jvm_analysis::analyzer::JavaAnalyzer;

    use brokk_bifrost_core::analyzer::project::TestProject;
    use std::path::PathBuf;

    #[brokk_bifrost_test_macros::hardwon(
        "#15812: partial Kotlin graph prefetch retained an incomplete workspace index"
    )]
    #[test]
    fn partial_kotlin_import_graph_does_not_poison_later_resolution() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::structural::derived_cache::RequestLocalDirectImportGraph;
        use brokk_bifrost_core::analyzer::CodeUnitIndex;
        use brokk_bifrost_jvm_analysis::analyzer::KotlinAnalyzer;
        use std::sync::Arc;

        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical root");
        let target = ProjectFile::new(root.clone(), "api/Target.kt");
        let first = ProjectFile::new(root.clone(), "uses/First.kt");
        let second = ProjectFile::new(root.clone(), "uses/Second.kt");
        target.write("package api\nclass Target\n").unwrap();
        first
            .write("package uses\nimport api.Target\nclass First\n")
            .unwrap();
        second
            .write("package uses\nimport api.Target\nclass Second\n")
            .unwrap();
        let analyzer = KotlinAnalyzer::new(Arc::new(TestProject::new(root, Language::Kotlin)));
        assert!(
            !analyzer
                .import_analysis_provider()
                .unwrap()
                .prefetch_preserves_point_answers()
        );
        let scope = AnalyzerQueryScope::new(&analyzer);
        let mut graph = RequestLocalDirectImportGraph::from_files(analyzer.analyzed_files());
        assert!(!graph.ensure_forward(
            &analyzer,
            scope.token(),
            std::slice::from_ref(&first),
            10,
            10,
            None
        ));
        assert!(!graph.ensure_forward(
            &analyzer,
            scope.token(),
            std::slice::from_ref(&second),
            10,
            10,
            None
        ));
        assert_eq!(graph.imports_of(&second), vec![target.clone()]);
        assert_eq!(graph.imports_of(&first), vec![target]);
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#15812: cold importer graph build issued one read transaction per source file"
    )]
    #[test]
    fn cold_java_import_graph_batches_definition_reads() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::structural::derived_cache::RequestLocalDirectImportGraph;
        use brokk_bifrost_core::analyzer::CodeUnitIndex;

        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical root");
        let mut targets = Vec::new();
        let mut consumers = Vec::new();
        for i in 0..20 {
            let target = ProjectFile::new(root.clone(), format!("api/Target{i}.java"));
            target
                .write(format!("package api; public class Target{i} {{}}\n"))
                .unwrap();
            let consumer = ProjectFile::new(root.clone(), format!("use/Consumer{i}.java"));
            consumer
                .write(format!(
                    "package use; import api.Target{i}; public class Consumer{i} {{}}\n"
                ))
                .unwrap();
            targets.push(target);
            consumers.push(consumer);
        }
        let bounded_analyzer =
            JavaAnalyzer::from_project(TestProject::new(root.clone(), Language::Java));
        let bounded_scope = AnalyzerQueryScope::new(&bounded_analyzer);
        let bounded_hooks = bounded_analyzer.test_hooks();
        bounded_hooks.reset_definition_prefetch_batch_count_for_test();
        let mut small_edge_budget =
            RequestLocalDirectImportGraph::from_files(bounded_analyzer.analyzed_files());
        assert!(small_edge_budget.ensure_complete(
            &bounded_analyzer,
            bounded_scope.token(),
            100,
            1,
            None
        ));
        assert_eq!(bounded_hooks.definition_prefetch_batch_count_for_test(), 0);

        let analyzer = JavaAnalyzer::from_project(TestProject::new(root, Language::Java));
        assert!(
            analyzer
                .import_analysis_provider()
                .unwrap()
                .prefetch_preserves_point_answers()
        );
        let files = analyzer.analyzed_files();
        let scope = AnalyzerQueryScope::new(&analyzer);
        let hooks = analyzer.test_hooks();
        hooks.reset_definition_prefetch_batch_count_for_test();
        hooks.reset_definition_candidates_query_count_for_test();
        let mut graph = RequestLocalDirectImportGraph::from_files(files.clone());
        assert!(!graph.ensure_complete(&analyzer, scope.token(), 100, 100, None));
        assert!(graph.is_complete());
        assert_eq!(hooks.definition_prefetch_batch_count_for_test(), 1);
        assert!(hooks.definition_candidates_query_count_for_test() < 10);
        for (consumer, target) in consumers.iter().zip(&targets) {
            assert_eq!(graph.imports_of(consumer), vec![target.clone()]);
            assert_eq!(graph.importers_of(target), vec![consumer.clone()]);
        }
        assert_eq!(graph.persisted_edges().len(), 20);

        let cancelled = CancellationToken::default();
        cancelled.cancel();
        hooks.reset_definition_prefetch_batch_count_for_test();
        let mut cancelled_graph = RequestLocalDirectImportGraph::from_files(files.clone());
        assert!(cancelled_graph.ensure_complete(
            &analyzer,
            scope.token(),
            100,
            100,
            Some(&cancelled)
        ));
        assert!(!cancelled_graph.is_complete());
        assert_eq!(cancelled_graph.resolved_files(), 0);
        assert!(cancelled_graph.persisted_edges().is_empty());
        assert_eq!(hooks.definition_prefetch_batch_count_for_test(), 0);

        let mut bounded = RequestLocalDirectImportGraph::from_files(files);
        assert!(bounded.ensure_complete(&analyzer, scope.token(), 0, 100, None));
        assert!(!bounded.is_complete());
        assert_eq!(bounded.resolved_files(), 0);
        assert!(bounded.persisted_edges().is_empty());
    }

    #[test]
    fn topology_construction_preflights_fixed_memory_before_resolution() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), "bench/Target.java")
            .write("package bench; public class Target {}\n")
            .expect("write target");
        let analyzer = JavaAnalyzer::from_project(TestProject::new(root, Language::Java));

        let scope = AnalyzerQueryScope::new(&analyzer);
        let token = scope.token();
        let build = build_direct_import_topology(
            &analyzer,
            token,
            &CancellationToken::default(),
            DirectImportTopologyLimits {
                max_files: 100,
                max_edges: 100,
                construction_limit_bytes: 1,
            },
        );

        assert!(matches!(
            build.outcome,
            DerivedLayerBuildOutcome::Unavailable {
                over_budget: true,
                metrics: DerivedLayerBuildMetrics {
                    resolved_files: 0,
                    resolved_edges: 0,
                    ..
                },
                ..
            }
        ));
        assert!(build.fallback.is_none());
    }
    #[test]
    fn topology_limits_reject_without_returning_partial_edges() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(root.clone(), PathBuf::from("bench/Target.java"))
            .write("package bench; public class Target {}\n")
            .expect("write target");
        ProjectFile::new(root.clone(), PathBuf::from("bench/Consumer.java"))
            .write("package bench; import bench.Target; public class Consumer {}\n")
            .expect("write consumer");
        let analyzer = JavaAnalyzer::from_project(TestProject::new(root, Language::Java));

        let scope = AnalyzerQueryScope::new(&analyzer);
        let token = scope.token();
        let outcome = build_direct_import_topology(
            &analyzer,
            token,
            &CancellationToken::default(),
            DirectImportTopologyLimits {
                max_files: 100,
                max_edges: 0,
                construction_limit_bytes: 1024 * 1024,
            },
        );

        assert!(matches!(
            outcome.outcome,
            DerivedLayerBuildOutcome::Unavailable {
                over_budget: true,
                ..
            }
        ));
        assert!(outcome.fallback.is_some());
    }
}
