#[cfg(test)]
mod csharp_extraction_tests {
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language, WorkspaceAnalyzer};
    use brokk_bifrost_analysis::inline_project::InlineTestProject;
    use std::collections::BTreeSet;

    #[brokk_bifrost_test_macros::hardwon(
        "#6729: C# membership-scoped scans queried through a cloned analyzer whose request caches reset on every nested scope"
    )]
    #[test]
    fn csharp_warm_usage_scan_reuses_request_reads_across_membership_scopes() {
        // This regression now runs on the pooled store.
        use crate::searchtools::{ScanUsagesByReferenceParams, scan_usages_by_reference};
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context;
        use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::{
            begin_production_general_sql_trace, finish_production_general_sql_trace,
        };

        let fixture = InlineTestProject::new()
            .file("Base.cs", "namespace Example; public class Base { public virtual int Run() { return 1; } }")
            .file("Service.cs", "namespace Example; public class Service : Base { public override int Run() { return 2; } }")
            .file("Consumer.cs", "namespace Example; public class Consumer { public Service Make(Service service) { service.Run(); return new Service(); } public int Call(Base value) { return value.Run(); } }")
            .build();
        let project = fixture.project_dyn();
        let context = ephemeral_store_context(project.as_ref()).unwrap();
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            project,
            AnalyzerConfig::default(),
            context,
        )
        .unwrap();
        let scan = || {
            scan_usages_by_reference(
                workspace.analyzer(),
                ScanUsagesByReferenceParams {
                    symbols: vec!["Example.Service".to_owned()],
                    include_tests: true,
                    paths: None,
                    include_same_owner: true,
                },
            )
        };
        let warm = scan();
        assert_eq!(warm.summary.found, 1, "{warm:#?}");
        assert!(warm.results[0].total_hits.unwrap() > 0, "{warm:#?}");
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let _trace_scope = begin_production_general_sql_trace(store);
        let measured = scan();
        let cost = finish_production_general_sql_trace(store);
        assert_eq!(
            serde_json::to_value(&warm).unwrap(),
            serde_json::to_value(&measured).unwrap()
        );
        eprintln!(
            "warm C# usage scan: {} statements, {} decoded rows",
            cost.statement_count(),
            cost.decoded_rows
        );
        if std::env::var_os("BIFROST_SQL_PROFILE").is_some() {
            // The production trace owns SQLite's hook during this scan.
            eprintln!("warm C# SQL statements: {cost:#?}");
        }
        // Bound request work rather than elapsed time. Nested per-file scopes
        // must retain the outer scan's definition and source read caches.
        // The warm scan ran 180 statements before C# unseen-branch checking.
        // That check adds one indexed SELECT. The cloned-analyzer regression
        // ran 279 statements; on Dapper it raised a warm scan from 26,849 to
        // 630,115 statements.
        assert!(cost.statement_count() < 200, "{cost:#?}");
    }
    #[test]
    fn index_warm_clone_freezes_source_and_publishes_every_generation_warm_cell() {
        let fixture = InlineTestProject::new()
            .file(
                "src/lib.rs",
                "pub trait Runnable {}\npub struct Worker;\nimpl Runnable for Worker {}\n",
            )
            .file("src/JavaWorker.java", "class JavaWorker {}\n")
            .file("src/KotlinWorker.kt", "class KotlinWorker\n")
            .file("src/ScalaWorker.scala", "class ScalaWorker\n")
            .file("src/CSharpWorker.cs", "class CSharpWorker {}\n")
            .build();
        assert_eq!(
            fixture.languages(),
            BTreeSet::from([
                Language::CSharp,
                Language::Java,
                Language::Kotlin,
                Language::Rust,
                Language::Scala,
            ])
        );

        let rust_file = fixture.file("src/lib.rs");
        let scheduled_source =
            "pub trait Scheduled {}\npub struct Worker;\nimpl Scheduled for Worker {}\n";
        rust_file
            .write(scheduled_source)
            .expect("write scheduled Rust source");
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            fixture.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("mixed ephemeral workspace should build");
        assert!(!workspace.query_indexes_warm());

        let frozen_project = super::super::declaration_candidates::image_project_at(
            fixture.root(),
            &[
                ("src/lib.rs", scheduled_source),
                ("src/JavaWorker.java", "class JavaWorker {}\n"),
                ("src/KotlinWorker.kt", "class KotlinWorker\n"),
                ("src/ScalaWorker.scala", "class ScalaWorker\n"),
                ("src/CSharpWorker.cs", "class CSharpWorker {}\n"),
            ],
        );
        let warm_snapshot = workspace.clone_for_index_warm(frozen_project);
        assert!(!warm_snapshot.query_indexes_warm());
        warm_snapshot.warm_query_indexes();
        assert!(warm_snapshot.query_indexes_warm());
        assert!(
            workspace.query_indexes_warm(),
            "warming the frozen clone must publish into every live generation-owned cell"
        );

        rust_file
            .write("pub trait Later {}\npub struct Worker;\nimpl Later for Worker {}\n")
            .expect("write later Rust source");
        assert_eq!(
            warm_snapshot
                .analyzer()
                .project()
                .read_source(&rust_file)
                .unwrap(),
            scheduled_source
        );
        let WorkspaceAnalyzer::Multi(multi) = &warm_snapshot else {
            panic!("five-language workspace must have delegates");
        };
        assert_eq!(
            multi
                .build_context()
                .expect("workspace build context")
                .project()
                .read_source(&rust_file)
                .unwrap(),
            scheduled_source,
            "future delegate construction must retain the frozen source view"
        );
    }
}
