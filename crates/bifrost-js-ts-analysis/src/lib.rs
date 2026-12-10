pub mod analyzer {
    pub use brokk_bifrost_analysis::analyzer::*;
    pub mod javascript;
    pub use javascript::JavascriptAnalyzer;
    pub mod js_ts;
    pub use js_ts::{JsTsDependencyPackAdapter, resolve_js_ts_semantic_pack_dependencies};
    pub mod typescript;
    pub use typescript::TypescriptAnalyzer;
    pub mod usages {
        pub use brokk_bifrost_analysis::analyzer::usages::*;
        pub mod get_definition {
            pub use brokk_bifrost_analysis::analyzer::usages::get_definition::*;
            pub mod js_ts;
        }
        pub mod get_type {
            pub use brokk_bifrost_analysis::analyzer::usages::get_type::*;
            pub mod js_ts;
            pub(crate) use js_ts::resolve_js_ts_type_bounded;
        }
        pub mod js_ts_graph;
    }
}

pub use analyzer::javascript::JavascriptAnalyzer;
pub use analyzer::js_ts::*;
pub use analyzer::typescript::TypescriptAnalyzer;
pub use analyzer::usages::js_ts_graph::JsTsExportUsageGraphStrategy;
#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_supports_v1()
-> &'static brokk_bifrost_analysis::analyzer::languages::LanguageTable {
    use brokk_bifrost_analysis::analyzer::languages::{LanguageSupport, LanguageTable};
    use std::sync::OnceLock;

    static TABLE: OnceLock<LanguageTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        LanguageTable::partial_for_tests(vec![
            &JavascriptSupport as &dyn LanguageSupport,
            &TypescriptSupport as &dyn LanguageSupport,
        ])
    })
}

#[cfg(test)]
pub use brokk_bifrost_analysis::inline_project;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_typescript_project(
    source: &str,
) -> (
    tempfile::TempDir,
    brokk_bifrost_analysis::analyzer::ProjectFile,
    TypescriptAnalyzer,
) {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(root.clone(), "src/app.ts");
    file.write(source).expect("write source");
    let analyzer =
        TypescriptAnalyzer::from_project(brokk_bifrost_analysis::analyzer::TestProject::new(
            root,
            brokk_bifrost_analysis::analyzer::Language::TypeScript,
        ));
    (temp, file, analyzer)
}

pub use brokk_bifrost_analysis::{CancellationToken, cancellation, hash, path_utils};

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_store_language_supports_v1()
-> &'static brokk_bifrost_analysis::analyzer::store::StoreLanguageTable {
    static TABLE: std::sync::OnceLock<brokk_bifrost_analysis::analyzer::store::StoreLanguageTable> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| __brokk_bifrost_language_supports_v1().store_supports())
}

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_solver_language_hooks_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::resolution::solver_language_hooks::SolverLanguageHooks>{
    let _ = language;
    None
}

// Only the standalone unit-test executable supplies this partial registry.
#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_knowledge_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge> {
    use brokk_bifrost_core::analyzer::Language;
    match language {
        Language::JavaScript => Some(&brokk_bifrost_js_ts::JavascriptKnowledge),
        Language::TypeScript => Some(&brokk_bifrost_js_ts::TypescriptKnowledge),
        Language::None => None,
        other => panic!(
            "standalone test registry for brokk-bifrost-js-ts-analysis does not register language knowledge for {other:?}"
        ),
    }
}

#[cfg(test)]
mod token_move_tests {
    use super::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::Language;
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: pinned mutation scans must not publish missing per-file facts"
    )]
    fn pinned_mutation_scan_does_not_publish() {
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file(
                "app.js",
                "const cp = require('child_process'); cp.execSync('true');\n",
            )
            .build();
        let workspace = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_persisted_with_budget(
            project.project_dyn(), Default::default(), &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        ).unwrap();
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let pinned = workspace
            .pin_current_view(&brokk_bifrost_core::CancellationToken::default())
            .unwrap();
        let count = || {
            store.execute_selection_publication(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM module_member_mutation_facts",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
            })
        };
        assert_eq!(count(), 0);
        store.execute_selection_publication(|conn| conn.execute_batch("CREATE TEMP TRIGGER mutation_guard BEFORE INSERT ON module_member_mutation_facts BEGIN SELECT RAISE(ABORT, 'unexpected publication'); END;").unwrap());
        let lock = brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire(
            store.db_path().expect("persisted store"),
            "pinned scan test",
        )
        .unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let answer = std::thread::scope(|scope| {
            scope.spawn(|| {
                let answer = brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::js_ts_mutation_answer_for_test(pinned.analyzer().analyzer());
                sender.send(answer).unwrap();
            });
            let result = receiver.recv_timeout(std::time::Duration::from_secs(5));
            drop(lock);
            result.expect("pinned scan waited for the build lock")
        });
        assert!(answer.is_some());
        assert_eq!(count(), 0);
        store.execute_selection_publication(|conn| {
            conn.execute_batch("DROP TRIGGER mutation_guard;").unwrap()
        });
        let live = brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::js_ts_mutation_answer_for_test(workspace.analyzer());
        assert_eq!(answer, live);
        assert_eq!(count(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: duplicate blobs across batches must preserve ordered per-file fold accounting"
    )]
    fn duplicate_blob_fold_outcomes_keep_file_order_and_work() {
        const A: &str = "const cp = require('child_process'); cp.execSync('true');\n";
        const B: &str = "const cp = require('child_process'); cp.execSync = replacement;\n";
        let a = InlineTestProject::with_language(Language::JavaScript)
            .file("a.js", A)
            .build();
        let b = InlineTestProject::with_language(Language::JavaScript)
            .file("b.js", B)
            .build();
        let aba = InlineTestProject::with_language(Language::JavaScript)
            .file("a.js", A)
            .file("b.js", B)
            .file("c.js", A)
            .build();
        let wa = a.workspace_analyzer(Default::default());
        let wb = b.workspace_analyzer(Default::default());
        let waba = aba.workspace_analyzer(Default::default());
        let scan = brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::js_ts_mutation_answer_with_work_for_test;
        let (a_answer, a_work) = scan(wa.analyzer());
        let (b_answer, b_work) = scan(wb.analyzer());
        let (aba_answer, aba_work) = scan(waba.analyzer());
        assert!(a_answer.is_some() && b_answer.is_some());
        assert_ne!(a_answer, b_answer);
        assert_eq!(aba_answer, b_answer);
        assert_eq!(aba_work, 2 * a_work + b_work);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: mutation preparation must obey the semantic ensure wait deadline"
    )]
    fn mutation_ensure_waiter_can_leave_while_shared_flight_continues() {
        use brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Condvar, Mutex, mpsc};
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file(
                "app.js",
                "const cp = require('child_process'); cp.execSync('true');\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let (entered, observed) = mpsc::channel();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let gate_release = Arc::clone(&release);
        let calls = Arc::new(AtomicUsize::new(0));
        let gate_calls = Arc::clone(&calls);
        let _gate =
            brokk_bifrost_analysis::analyzer::semantic_ir_backfill::test_mutation_gate::pause(
                workspace.store().unwrap(),
                move || {
                    gate_calls.fetch_add(1, Ordering::SeqCst);
                    entered.send(()).unwrap();
                    let guard = gate_release.0.lock().unwrap();
                    drop(
                        gate_release
                            .1
                            .wait_while(guard, |released| !*released)
                            .unwrap(),
                    );
                },
            );
        let build = brokk_bifrost_core::CancellationToken::default();
        let wait = brokk_bifrost_core::CancellationToken::default();
        wait.cancel();
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                workspace
                    .ensure_semantic_ir_for_languages(&[Language::JavaScript], &build, &wait)
                    .unwrap()
            });
            observed
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            let first = waiter.join().unwrap();
            let second = workspace
                .ensure_semantic_ir_for_languages(&[Language::JavaScript], &build, &wait)
                .unwrap();
            // The flight registry is updated before ensure returns, so this
            // does not depend on when a duplicate worker would reach the gate.
            let (flights_while_blocked, _) =
                brokk_bifrost_analysis::analyzer::semantic_ir_backfill::flight_state_for_test(
                    workspace.store().unwrap(),
                    Language::JavaScript,
                );
            let calls_while_blocked = calls.load(Ordering::SeqCst);
            {
                let mut released = release.0.lock().unwrap();
                *released = true;
                release.1.notify_all();
            }
            assert_eq!(flights_while_blocked, 1, "waiters share the running flight");
            assert_eq!(calls_while_blocked, 1, "waiters share the running flight");
            assert!(matches!(
                first,
                SemanticIrEnsureOutcome::StillPreparing { .. }
            ));
            assert!(matches!(
                second,
                SemanticIrEnsureOutcome::StillPreparing { .. }
            ));
            let outcome = workspace
                .ensure_semantic_ir_for_languages(
                    &[Language::JavaScript],
                    &build,
                    &brokk_bifrost_core::CancellationToken::default(),
                )
                .unwrap();
            assert!(matches!(outcome, SemanticIrEnsureOutcome::Ready(_)));
            // A completed flight may be retried before readiness is certified.
            let warm = workspace
                .ensure_semantic_ir_for_languages(&[Language::JavaScript], &build, &wait)
                .unwrap();
            assert!(
                matches!(warm, SemanticIrEnsureOutcome::Ready(_)),
                "a complete warm view does not wait on a new flight"
            );
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: uppercase TSX paths sharing a blob must use the analyzer dialect"
    )]
    fn mutation_storage_dialect_and_persisted_hits_match_fresh_scan() {
        use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::{
            js_ts_mutation_answer_for_test, js_ts_mutation_answer_with_work_for_test,
            take_mutation_source_reads_for_test,
        };
        let source = "const cp = require('child_process'); cp.execSync('true');";
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file("x.ts", source)
            .file("y.TSX", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let (fresh, work) = js_ts_mutation_answer_with_work_for_test(analyzer);
        let single = InlineTestProject::with_language(Language::TypeScript)
            .file("x.ts", source)
            .build();
        let single_workspace = single.workspace_analyzer(Default::default());
        let (single_answer, single_work) =
            js_ts_mutation_answer_with_work_for_test(single_workspace.analyzer());
        assert!(single_work > 0);
        assert_eq!(fresh, single_answer);
        assert_eq!(work, 2 * single_work);
        assert!(fresh.is_some());
        let token = brokk_bifrost_core::CancellationToken::default();
        assert!(matches!(
            workspace
                .ensure_semantic_ir_for_languages(&[Language::TypeScript], &token, &token)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ));
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let rows: i64 = store.execute_selection_publication(|conn| {
            conn.query_row(
                "SELECT count(*) FROM module_member_mutation_facts",
                [],
                |r| r.get(0),
            )
            .unwrap()
        });
        assert_eq!(rows, 2);
        let identities: (i64, i64) = store.execute_selection_publication(|conn| conn.query_row(
            "SELECT count(DISTINCT blob_id), count(DISTINCT dialect) FROM module_member_mutation_facts", [], |r| Ok((r.get(0)?, r.get(1)?))
        ).unwrap());
        assert_eq!(identities, (1, 2));
        take_mutation_source_reads_for_test();
        assert_eq!(js_ts_mutation_answer_for_test(analyzer), fresh);
        assert_eq!(take_mutation_source_reads_for_test(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: uppercase TSX must parse JSX with the analyzer grammar"
    )]
    fn uppercase_tsx_jsx_matches_fresh_scan() {
        use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::{
            js_ts_mutation_answer_for_test, js_ts_mutation_answer_with_work_for_test,
            js_ts_mutation_baseline_answer_for_test,
        };
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "Component.TSX",
                "const cp = require('child_process'); cp.execSync('true'); const x = <div />;",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let fresh = js_ts_mutation_answer_with_work_for_test(workspace.analyzer()).0;
        assert!(fresh.is_some(), "JSX must produce a complete fresh answer");
        assert_eq!(
            fresh,
            js_ts_mutation_baseline_answer_for_test(workspace.analyzer())
        );
        let token = brokk_bifrost_core::CancellationToken::default();
        assert!(matches!(
            workspace
                .ensure_semantic_ir_for_languages(&[Language::TypeScript], &token, &token)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ));
        assert_eq!(js_ts_mutation_answer_for_test(workspace.analyzer()), fresh);
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let dialect: String = store.execute_selection_publication(|conn| {
            conn.query_row(
                "SELECT dialect FROM module_member_mutation_facts",
                [],
                |r| r.get(0),
            )
            .unwrap()
        });
        assert_eq!(dialect, "typescript-tsx");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: refused source paths must not reuse old mutation documents"
    )]
    fn refused_path_never_reuses_mutation_document() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::{
            js_ts_mutation_answer_with_work_for_test, take_mutation_source_reads_for_test,
        };
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file(
                "app.js",
                "const cp = require('child_process'); cp.execSync('true');",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let token = brokk_bifrost_core::CancellationToken::default();
        assert!(matches!(
            workspace
                .ensure_semantic_ir_for_languages(&[Language::JavaScript], &token, &token)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ));
        let WorkspaceAnalyzer::Multi(multi) = &workspace else {
            panic!("expected multi analyzer")
        };
        let js = multi.delegates()[&Language::JavaScript]
            .as_any()
            .downcast_ref::<crate::JavascriptAnalyzer>()
            .unwrap();
        let file = project.file("app.js");
        let key = js
            .inner()
            .mutation_fact_blob_key(&file)
            .expect("published blob selected");
        assert!(js.inner().record_mutation_fact_read(&file, &key));
        let fresh = js_ts_mutation_answer_with_work_for_test(workspace.analyzer()).0;
        assert!(fresh.is_some());
        js.inner().deny_live_oid_for_test(&file);
        assert!(js.inner().mutation_fact_blob_key(&file).is_none());
        assert!(!js.inner().record_mutation_fact_read(&file, &key));
        take_mutation_source_reads_for_test();
        let after = js_ts_mutation_answer_with_work_for_test(workspace.analyzer()).0;
        assert_eq!(after, fresh);
        assert!(
            take_mutation_source_reads_for_test() > 0,
            "denied file must be extracted from source"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: publication and reads must bound retained mutation JSON bytes"
    )]
    fn oversized_mutation_documents_are_batched_without_answer_changes() {
        const CHILD: &str = "BIFROST_18394_LARGE_BATCH_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact").arg("token_move_tests::oversized_mutation_documents_are_batched_without_answer_changes")
                .env(CHILD, "1").status().unwrap();
            assert!(status.success());
            return;
        }
        use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::{
            js_ts_mutation_answer_with_work_for_test, take_mutation_source_reads_for_test,
        };
        let limit = brokk_bifrost_analysis::analyzer::store::concrete_store_test_support::MODULE_MUTATION_BATCH_BYTES;
        let source = |ch: char, n: usize| {
            format!(
                "const x = require('{}'); const cp = require('child_process'); cp.execSync('true');",
                ch.to_string().repeat(n)
            )
        };
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file("a.js", source('a', limit / 2))
            .file("b.js", source('b', limit / 2))
            .file("c.js", source('c', limit + 1))
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let fresh = js_ts_mutation_answer_with_work_for_test(workspace.analyzer()).0;
        assert!(fresh.is_some());
        let count = brokk_bifrost_analysis::analyzer::store::concrete_store_test_support::mutation_publication_batch_count_for_test;
        let before = count();
        let token = brokk_bifrost_core::CancellationToken::default();
        assert!(matches!(
            workspace
                .ensure_semantic_ir_for_languages(&[Language::JavaScript], &token, &token)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ));
        assert!(
            count() >= before + 2,
            "large JSON facts must publish in multiple batches"
        );
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let (rows, largest): (i64, i64) = store.execute_selection_publication(|conn| {
            conn.query_row(
                "SELECT count(*), max(length(json(facts))) FROM module_member_mutation_facts",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        });
        assert_eq!(rows, 3);
        assert!(largest > limit as i64);
        take_mutation_source_reads_for_test();
        assert_eq!(
            js_ts_mutation_answer_with_work_for_test(workspace.analyzer()).0,
            fresh
        );
        assert_eq!(take_mutation_source_reads_for_test(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18394: a withdrawn canonical source must not keep mutation readiness pending"
    )]
    fn withdrawn_source_does_not_keep_mutation_ensure_pending() {
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file(
                "app.js",
                "const cp = require('child_process'); cp.execSync('true');",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let token = brokk_bifrost_core::CancellationToken::default();
        let ensure = |wait: &brokk_bifrost_core::CancellationToken| {
            workspace
                .ensure_semantic_ir_for_languages(&[Language::JavaScript], &token, wait)
                .unwrap()
        };
        assert!(matches!(
            ensure(&token),
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ));
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        store.execute_selection_publication(|conn| {
            assert_eq!(
                conn.execute("DELETE FROM module_member_mutation_facts", [])
                    .unwrap(),
                1
            );
            assert_eq!(
                conn.execute(
                    "UPDATE blob_meta SET is_complete=0 WHERE lang='javascript'",
                    []
                )
                .unwrap(),
                1
            );
        });
        let wait = brokk_bifrost_core::CancellationToken::default();
        wait.cancel();
        assert!(matches!(
            ensure(&wait),
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ));
    }

    #[test]
    fn mutation_token_move_recollects_only_mutation_facts() {
        const CHILD: &str = "BIFROST_18394_TOKEN_MOVE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("token_move_tests::mutation_token_move_recollects_only_mutation_facts")
                .arg("--nocapture")
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file(
                "app.js",
                "const cp = require('child_process'); cp.execSync('true');\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().expect("workspace store").as_ref(),
        );
        let epoch =
            brokk_bifrost_analysis::analyzer::store::epoch::module_member_mutation_producer_epoch();
        let old: &'static str = Box::leak(
            brokk_bifrost_core::lever_tokens::lever_label_before_last_token(
                "module-member-mutation",
                include_str!("../../bifrost-store/levers/module-member-mutation.tokens"),
            )
            .into_boxed_str(),
        );
        assert_ne!(old, epoch);
        brokk_bifrost_analysis::analyzer::store::epoch::set_module_mutation_epoch_for_test(Some(
            old,
        ));
        let ask = || {
            brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::js_ts_mutation_answer_for_test(analyzer)
        };
        let (before, before_reads) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(analyzer, ask);
        assert!(before.is_some());
        let ensure = || {
            workspace
                .ensure_semantic_ir_for_languages(
                    &[Language::JavaScript],
                    &brokk_bifrost_core::CancellationToken::default(),
                    &brokk_bifrost_core::CancellationToken::default(),
                )
                .unwrap()
        };
        assert!(matches!(
            ensure(),
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ));
        let count = brokk_bifrost_analysis::analyzer::store::concrete_store_test_support::mutation_presence_query_count_for_test;
        let prior_checks = count();
        assert!(matches!(
            ensure(),
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ));
        assert_eq!(
            count(),
            prior_checks,
            "unchanged warm ensure must issue no mutation presence SQL"
        );
        let expired = brokk_bifrost_core::CancellationToken::default();
        expired.cancel();
        assert!(matches!(
            workspace
                .ensure_semantic_ir_for_languages(
                    &[Language::JavaScript],
                    &brokk_bifrost_core::CancellationToken::default(),
                    &expired,
                )
                .unwrap(),
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ));
        assert_eq!(
            count(),
            prior_checks,
            "expired warm wait must not trigger a presence query"
        );
        let (persisted, persisted_reads) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(analyzer, ask);
        assert_eq!(before, persisted);
        assert_eq!(before_reads.keys(), persisted_reads.keys());
        assert_eq!(
            before_reads.explicit_verdict(),
            persisted_reads.explicit_verdict()
        );
        assert_eq!(
            before_reads.ambient_verdict(),
            persisted_reads.ambient_verdict()
        );
        let source = std::fs::read_to_string(project.root().join("app.js")).unwrap();
        let file = project.file("app.js");
        let tree =
            brokk_bifrost_js_ts::syntax::parse_js_ts_tree(&file, &source, Language::JavaScript)
                .unwrap();
        let root = tree.root_node();
        let lexical = brokk_bifrost_js_ts::syntax::JsTsLexicalBindingIndex::build(root, &source);
        let imports = brokk_bifrost_js_ts::syntax::compute_import_binder_for_root(&source, root);
        let extracted = brokk_bifrost_js_ts::syntax::module_mutation_facts::extract(
            root, &source, &lexical, &imports,
        );
        let json: String = store.execute_selection_publication(|conn| {
            conn.query_row(
                "SELECT json(facts) FROM module_member_mutation_facts",
                [],
                |row| row.get(0),
            )
            .unwrap()
        });
        let persisted_document =
            brokk_bifrost_js_ts::syntax::module_mutation_facts::decode_projection(&json).unwrap();
        let extracted_projection =
            brokk_bifrost_js_ts::syntax::module_mutation_facts::encode_projection(&extracted)
                .unwrap();
        let normalized = brokk_bifrost_js_ts::syntax::module_mutation_facts::decode_projection(
            &extracted_projection,
        )
        .unwrap();
        assert_eq!(normalized, persisted_document);
        let prior: Vec<String> = store.execute_selection_publication(|conn| {
            let mut stmt = conn
                .prepare("SELECT producer_epoch FROM module_member_mutation_facts")
                .unwrap();
            stmt.query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        });
        assert!(!prior.is_empty());
        assert!(prior.iter().all(|value| value == old));
        let epochs_before: Vec<(String, String, i64)> =
            store.execute_selection_publication(|conn| {
                let mut stmt = conn
                    .prepare("SELECT lang,epoch,generation FROM analysis_epochs ORDER BY lang")
                    .unwrap();
                stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap()
            });
        assert!(!epochs_before.is_empty());
        let source_before: Vec<(String, i64)> = store.execute_selection_publication(|conn| {
            let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'source_%'").unwrap();
            let tables: Vec<String> = stmt.query_map([], |row| row.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
            drop(stmt);
            tables.into_iter().map(|table| {
                let count = conn.query_row(&format!("SELECT count(*) FROM \"{table}\""), [], |row| row.get(0)).unwrap();
                for operation in ["INSERT", "UPDATE", "DELETE"] {
                    conn.execute_batch(&format!("CREATE TEMP TRIGGER \"guard_{table}_{operation}\" BEFORE {operation} ON main.\"{table}\" BEGIN SELECT RAISE(ABORT, 'source facts rewritten'); END;")).unwrap();
                }
                (table, count)
            }).collect()
        });
        assert!(source_before.iter().map(|(_, count)| count).sum::<i64>() > 0);
        let blobs_before: Vec<(String, String, i64)> =
            store.execute_selection_publication(|conn| {
                let mut stmt = conn
                    .prepare("SELECT blob_oid,lang,generation FROM blobs ORDER BY blob_oid,lang")
                    .unwrap();
                stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap()
            });
        assert!(!blobs_before.is_empty());
        brokk_bifrost_analysis::analyzer::store::epoch::set_module_mutation_epoch_for_test(Some(
            epoch,
        ));
        let before_epoch_check = count();
        assert!(matches!(
            ensure(),
            brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)
        ));
        assert!(
            count() > before_epoch_check,
            "producer epoch move must recheck mutation facts"
        );
        let after = ask();
        assert_eq!(before, after);
        let (current, source_after): (Vec<String>, Vec<(String, i64)>) = store
            .execute_selection_publication(move |conn| {
                let mut stmt = conn
                    .prepare("SELECT producer_epoch FROM module_member_mutation_facts")
                    .unwrap();
                let epochs = stmt
                    .query_map([], |row| row.get(0))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                let counts = source_before
                    .iter()
                    .map(|(table, _)| {
                        (
                            table.clone(),
                            conn.query_row(
                                &format!("SELECT count(*) FROM \"{table}\""),
                                [],
                                |row| row.get(0),
                            )
                            .unwrap(),
                        )
                    })
                    .collect();
                assert_eq!(source_before, counts);
                (epochs, counts)
            });
        assert!(!source_after.is_empty());
        let epochs_after: Vec<(String, String, i64)> =
            store.execute_selection_publication(|conn| {
                let mut stmt = conn
                    .prepare("SELECT lang,epoch,generation FROM analysis_epochs ORDER BY lang")
                    .unwrap();
                stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap()
            });
        assert_eq!(epochs_before, epochs_after);
        let blobs_after: Vec<(String, String, i64)> = store.execute_selection_publication(|conn| {
            let mut stmt = conn
                .prepare("SELECT blob_oid,lang,generation FROM blobs ORDER BY blob_oid,lang")
                .unwrap();
            stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        });
        assert_eq!(blobs_before, blobs_after);
        assert_eq!(current.len(), prior.len());
        assert!(current.iter().all(|value| value == epoch));
    }
}
