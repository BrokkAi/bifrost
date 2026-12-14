use super::JavaAnalyzer;
use crate::inline_project::InlineTestProject;
use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
use brokk_bifrost_analysis::analyzer::read_ledger::{ReadKey, ReadLedger};
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_test_macros::hardwon;
use std::sync::Arc;

/// An immutable revision view over `root` with exactly `files` visible. The
/// view answers from its own tree, so the disk bytes under `root` stay
/// unchanged while an analyzer reads the selected content.
fn revision_project(root: &std::path::Path, files: &[(&str, &str)]) -> Arc<dyn Project> {
    use brokk_bifrost_analysis::revision_input::image::{
        RevisionImageProject, RevisionObjectDatabase,
    };
    use brokk_bifrost_analysis::revision_input::tree_builder::{SyntheticTreeBuilder, TreeChange};
    use brokk_bifrost_core::analyzer::tree_identity::{HostExternalContext, TreeScope};
    let objects =
        Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).expect("revision object database"));
    let changes = files
        .iter()
        .map(|(rel_path, source)| TreeChange::UpsertBytes {
            rel_path: std::path::PathBuf::from(rel_path),
            bytes: source.as_bytes().to_vec(),
            mode: 0o100644,
        })
        .collect::<Vec<_>>();
    let tree = SyntheticTreeBuilder::build(&objects, None, &changes).expect("revision tree");
    Arc::new(
        RevisionImageProject::from_tree(
            objects,
            tree,
            root.to_path_buf(),
            TreeScope::Whole,
            HostExternalContext {
                host_root: Some(root.to_path_buf()),
                host_config_dir: None,
                ..Default::default()
            },
            Vec::new(),
            None,
        )
        .expect("revision project"),
    )
}

#[test]
#[hardwon("#7424: enum-switch proofs depend on another file and its current snapshot")]
fn enum_switch_cache_replays_reads_and_tracks_content_changes() {
    let original_enum = "enum Mode { A, B }";
    let project = InlineTestProject::with_language(Language::Java)
        .file("Mode.java", original_enum)
        .file(
            "Use.java",
            "class Use { void run(Mode m) { switch (m) { case A: break; } } }",
        )
        .build();
    let analyzer = JavaAnalyzer::new(project.project_dyn());
    let use_file = project.file("Use.java");
    let enum_file = project.file("Mode.java");
    let enum_oid = git2::Oid::hash_object(git2::ObjectType::Blob, original_enum.as_bytes())
        .expect("enum blob hash");

    let query = || {
        let ledger = Arc::new(ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
        let rows = analyzer
            .statement_source_facts(
                &use_file,
                &mut brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
            )
            .expect("facts");
        drop(scope);
        (rows, ledger.keys())
    };
    let (cold, cold_reads) = query();
    let (warm, warm_reads) = query();
    assert!(cold.switches[0].missing_enum_case, "{cold:?}");
    assert!(
        Arc::ptr_eq(&cold, &warm),
        "the second read must hit the cache"
    );
    assert_eq!(cold_reads, warm_reads);
    assert!(
        warm_reads.contains(&ReadKey::file(
            Language::Java,
            "Mode.java",
            enum_oid,
            brokk_bifrost_core::gitblob::ParseVariant::Empty
        )),
        "enum declaration must be a replayed input: {warm_reads:?}"
    );

    let complete = JavaAnalyzer::new(revision_project(
        project.root(),
        &[
            ("Mode.java", "enum Mode { A }"),
            (
                "Use.java",
                "class Use { void run(Mode m) { switch (m) { case A: break; } } }",
            ),
        ],
    ));
    let rows = complete
        .statement_source_facts(
            &use_file,
            &mut brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
        )
        .expect("selected facts");
    assert!(!rows.switches[0].missing_enum_case, "{rows:?}");
    assert!(!rows.switches[0].enum_proof_undecided, "{rows:?}");

    enum_file
        .write("enum Mode { A, B, C }")
        .expect("write the changed enum to disk");
    // The saved enum is a new session over current disk, while `complete`
    // keeps the immutable tree it was opened on.
    let missing = JavaAnalyzer::new(project.project_dyn());
    let rows = missing
        .statement_source_facts(
            &use_file,
            &mut brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
        )
        .expect("updated facts");
    assert!(rows.switches[0].missing_enum_case, "{rows:?}");
    let rows = complete
        .statement_source_facts(
            &use_file,
            &mut brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
        )
        .expect("old snapshot facts");
    assert!(!rows.switches[0].missing_enum_case, "{rows:?}");
}

#[test]
fn earlier_unprepared_lookup_does_not_poison_source_statement_facts() {
    use crate::analyzer::jvm::external::with_external_data_stop_for_test;
    use brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict;

    let project = InlineTestProject::with_language(Language::Java)
        .file(
            "Use.java",
            "import dep.Mode; class Use { void f(Mode m) { switch (m) { case A: break; } } }",
        )
        .build();
    let analyzer = JavaAnalyzer::new(project.project_arc());
    let file = project.file("Use.java");
    let ledger = Arc::new(ReadLedger::new());
    let scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
    let mut reuse = ReuseVerdict::Content;
    let source_facts = with_external_data_stop_for_test(|| {
        use brokk_bifrost_jvm::java::graph_support::JavaSource;
        assert!(
            analyzer.resolved_imports(&file).is_err(),
            "the unresolved import must reach the acquisition seam"
        );
        analyzer.statement_source_facts(&file, &mut reuse)
    });
    let source_facts = source_facts.expect("an unrelated earlier stop must not poison this fill");
    assert!(ledger.channels().bound_to_execution());
    assert!(ledger.publishable_keys().is_none());
    drop(scope);

    let recovered = analyzer
        .statement_source_facts(&file, &mut ReuseVerdict::Content)
        .expect("prepared facts");
    let fresh = JavaAnalyzer::new(project.project_arc());
    let expected = fresh
        .statement_source_facts(&file, &mut ReuseVerdict::Content)
        .expect("fresh facts");
    assert_eq!(recovered, expected);
    assert_eq!(source_facts, expected);
}

#[test]
fn statement_fill_stops_when_its_selector_needs_external_data() {
    use crate::analyzer::jvm::external::with_external_data_stop_for_test;
    use brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict;
    let project = InlineTestProject::with_language(Language::Java)
        .file("dep/Mode.java", "package dep; public enum Mode { A, B }")
        .file(
            "Use.java",
            "import dep.*; class Use { void f(Mode m) { switch (m) { case A: break; } } }",
        )
        .build();
    let analyzer = JavaAnalyzer::new(project.project_arc());
    let file = project.file("Use.java");
    let ledger = Arc::new(ReadLedger::new());
    let scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
    let mut reuse = ReuseVerdict::Content;
    for _ in 0..2 {
        let rows =
            with_external_data_stop_for_test(|| analyzer.statement_source_facts(&file, &mut reuse));
        assert!(
            rows.is_none(),
            "stopped statement fill must drop rows: {rows:?}"
        );
    }
    assert!(!reuse.is_content());
    assert!(ledger.channels().bound_to_execution());
    assert!(ledger.publishable_keys().is_none());
    drop(scope);
    assert!(
        analyzer
            .statement_source_facts(&file, &mut ReuseVerdict::Content)
            .is_some()
    );
}

/// One file's statement facts are keyed by its exact blob, so a fill that ran
/// while the file's import facts were unavailable must report that gap and
/// must not leave a row that a later, complete fill would replay.
#[test]
#[hardwon(
    "#19466: unavailable import facts left the lexical environment incomplete without recording a query-read gap, so a memo whose admission reads only captured gaps could not tell that fill apart from a complete one"
)]
fn statement_facts_report_the_gap_of_a_fill_without_import_facts() {
    use brokk_bifrost_analysis::analyzer::QueryScope;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
        DirtyFileStateStatus, TreeSitterAnalyzer,
    };
    let use_source = "class Use { void run(Mode m) { switch (m) { case A: break; } } }";
    let project = InlineTestProject::with_language(Language::Java)
        .file("Mode.java", "enum Mode { A }")
        .file("Use.java", use_source)
        .build();
    let analyzer = JavaAnalyzer::new(project.project_dyn());
    let use_file = project.file("Use.java");
    let oid = analyzer
        .inner
        .content_oid_of(&use_file, use_source)
        .expect("the fixture's live identity");
    let key =
        TreeSitterAnalyzer::<super::adapter::JavaAdapter>::transient_cache_key(oid, &use_file);

    // A retained file state without canonical source facts is the shape
    // `import_info_of_checked` refuses: the file and its blob are unchanged,
    // only the import publication is missing.
    let install = |with_source_facts: bool| {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let parsed = TreeSitterAnalyzer::analyze_source(
            &mut parser,
            analyzer.inner.adapter.as_ref(),
            &use_file,
            use_source.to_owned(),
        )
        .expect("Use.java parses");
        let mut state = parsed.state;
        if !with_source_facts {
            state.source_facts = None;
        }
        let dirty = TreeSitterAnalyzer::<super::adapter::JavaAdapter>::dirty_file_state(
            Arc::new(state),
            Arc::clone(&analyzer.inner.store_context.generations),
            Vec::new(),
            1,
            "test retained source".into(),
            DirtyFileStateStatus::Retryable,
        );
        analyzer
            .inner
            .state
            .insert_dirty_file_state_for_test(key.clone(), dirty);
    };
    let imports_available = || {
        let scope = AnalyzerQueryScope::new(&analyzer);
        analyzer
            .import_analysis_provider_for_file(&use_file)
            .expect("Java import provider")
            .import_info_of_checked(scope.token(), &use_file)
            .is_some()
    };
    let query = || {
        let scope = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::new(ReadLedger::new()));
        let rows = analyzer
            .statement_source_facts(
                &use_file,
                &mut brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
            )
            .expect("statement facts");
        drop(scope);
        rows
    };

    install(false);
    assert!(!imports_available(), "the overlay withholds import facts");
    let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
    let unavailable = analyzer
        .statement_source_facts(
            &use_file,
            &mut brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
        )
        .expect("statement facts");
    let gaps = capture.captured_read_incompleteness();
    drop(capture);
    assert!(
        gaps.iter().any(|gap| matches!(
            gap,
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                detail
            ) if detail.contains("import facts unavailable")
        )),
        "the fill must report the missing import facts: {gaps:?}"
    );
    assert!(
        unavailable.switches[0].enum_proof_undecided,
        "{unavailable:?}"
    );

    install(true);
    assert!(imports_available(), "import facts return for the same blob");
    let available = query();
    assert!(
        !available.switches[0].enum_proof_undecided,
        "the undecided row from the unavailable fill was served again: {available:?}"
    );
    assert!(
        !Arc::ptr_eq(&unavailable, &available),
        "the second read must rebuild, not replay the row of the unavailable fill"
    );
}
