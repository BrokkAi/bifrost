// Included inside rust_crates::tests, like rust_crates_content_witnesses.rs, to reuse the
// real workspace fixtures. Direct dependencies enter the frontier up front. The seed
// prefetches their published re-export routes so a reached transitive crate can join the
// same pass. The recorded frontier is the final fixpoint, so a warm incremental derive
// and a fresh derive agree.
use brokk_bifrost_store::analyzer::store::rust_crates::derivation::{
    DeriveEvent, take_derive_events_for_test,
};

#[test]
#[hardwon("#21193: fresh Rust readiness filled every unit before checking attestation")]
#[expect(clippy::disallowed_methods, reason = "inspect persisted frontier evidence and trace readiness SQL")]
fn fresh_rust_ensure_fills_only_unattested_incomplete_units() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['a','b']\nresolver='2'\n")
        .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
        .file("a/src/lib.rs", "pub struct Complete;\n")
        .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n")
        .file("b/src/lib.rs", "mod absent; pub use missing::Unrelated; pub fn present() {}\n")
        .build();
    let open = || WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), AnalyzerConfig::default()).unwrap();
    let seed = open();
    prepare_rust_for_test(&seed);
    let store = store_of(&seed);
    let report = store.reconcile_rust_crates(&staged_rust_snapshot(store)).unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let rows: Vec<(String, bool, bool)> = store.read_conn().unwrap().prepare(
        "SELECT c.crate_name,s.complete,EXISTS(SELECT 1 FROM rust_content_frontiers f WHERE f.summary_id=s.summary_id AND f.attested=1) FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id) JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL ORDER BY c.crate_name"
    ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(rows, [("a".to_owned(), true, true), ("b".to_owned(), false, false)]);
    drop(seed);
    let fresh = open();
    let store = store_of(&fresh);
    let snapshot = staged_rust_snapshot(store);
    let workspace = snapshot.workspace_id.as_str().to_owned();
    let generation = snapshot.generation.0;
    let revision = snapshot.revision;
    store.conn.execute_fixture(move |conn| {
        conn.execute("INSERT INTO rust_package_route_active_attempts(workspace_id,generation,revision,incarnation,attempt_id) VALUES(?1,?2,?3,0,zeroblob(16))", rusqlite::params![workspace,generation,revision])?;
        Ok::<_, rusqlite::Error>(())
    }).unwrap();
    let candidate = fresh.clone_for_pack_activation();
    let before = store.rust_pinned_selection_counts_for_test();
    prepare_rust_for_test(&fresh);
    let after = store.rust_pinned_selection_counts_for_test();
    assert_eq!((after.0-before.0, after.1-before.1), (2,1));
    use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::{begin_production_general_sql_trace, checkpoint_production_selected_sql_trace, finish_production_general_sql_trace};
    let trace = begin_production_general_sql_trace(store);
    { let conn = store.read_conn().unwrap(); conn.query_row("SELECT 1", [], |_| Ok(())).unwrap(); }
    checkpoint_production_selected_sql_trace();
    brokk_bifrost_store::analyzer::store::rust_crates::observe_rust_reconcile_counts_for_test(&snapshot.workspace_id);
    // Mirror installing the activation clone after the source has latched readiness.
    let installed = candidate;
    prepare_rust_for_test(&installed);
    assert!(brokk_bifrost_store::analyzer::store::rust_crates::take_rust_reconcile_counts_for_test().is_empty(), "the installed candidate must not reconcile again");
    let cost = finish_production_general_sql_trace(store);
    drop(trace);
    assert_eq!(store.rust_pinned_selection_counts_for_test(), after);
    assert_eq!(cost.statement_count(), 0);
}

#[test]
#[hardwon("6b897c917dc5: an unchanged context-only retry cleared a failed Rust preparation; #21193: a later retry refilled every Rust unit")]
#[expect(clippy::disallowed_methods, reason = "attach a test SQL trace to the general reader")]
fn failed_context_only_prepare_is_retried_without_changed_paths() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::fail_next_rust_context_preflight_for_test;
    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='context_retry'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "#[path = \"missing.inc\"] mod missing; pub struct Local;\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let generated = project.file("src/missing.inc");
    generated.write("pub struct Generated;\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([generated]));
    let token = brokk_bifrost_core::CancellationToken::new();
    fail_next_rust_context_preflight_for_test(project.root());
    assert!(
        updated
            .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
            .is_err()
    );
    let snapshot = updated.analyzer().selected_workspace_snapshots_for_reads().unwrap()["rust"].clone();
    brokk_bifrost_store::analyzer::store::rust_crates::observe_rust_reconcile_counts_for_test(&snapshot.workspace_id);
    let store = store_of(&updated);
    let before = store.rust_pinned_selection_counts_for_test();
    prepare_rust_for_test(&updated);
    let after = store.rust_pinned_selection_counts_for_test();
    assert_eq!((after.0 - before.0, after.1 - before.1), (1, 1), "one changed Rust unit needs one S1 probe and one fill");
    use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::{begin_production_general_sql_trace, checkpoint_production_selected_sql_trace, finish_production_general_sql_trace};
    let trace = begin_production_general_sql_trace(store);
    {
        let conn = store.read_conn().unwrap();
        conn.query_row("SELECT 1", [], |_| Ok(())).unwrap();
    }
    checkpoint_production_selected_sql_trace();
    prepare_rust_for_test(&updated);
    let cost = finish_production_general_sql_trace(store);
    drop(trace);
    assert_eq!(cost.statement_count(), 0, "the second Rust ensure opens no readiness SQL reader");
    assert_eq!(store.rust_pinned_selection_counts_for_test(), after, "the second Rust request performs no probes or fills");
    let counts = brokk_bifrost_store::analyzer::store::rust_crates::take_rust_reconcile_counts_for_test();
    assert!(!counts.is_empty(), "created path must trigger reconciliation");
    let scope: String = store_of(&updated).conn.execute(|conn| conn.query_row("SELECT t.broad_partial_scope FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND t.crate_name='context_retry'", [], |row| row.get(0)).unwrap());
    assert_eq!(scope, "global", "existing non-Rust module must widen partial scope");
}

#[test]
#[hardwon("6b897c917dc5: an unchanged context-only retry cleared a failed Rust preparation")]
fn repeated_context_only_prepare_failure_remains_visible() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::fail_next_rust_context_prepare_for_test;
    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='context_retry'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "pub struct Local;\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let source = project.file("src/lib.rs");
    source.write("pub struct Changed;\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([source]));
    let token = brokk_bifrost_core::CancellationToken::new();
    for force in [true, false] {
        fail_next_rust_context_prepare_for_test(project.root(), force);
        assert!(
            updated
                .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
                .is_err()
        );
    }
    prepare_rust_for_test(&updated);
    assert!(
        updated
            .analyzer()
            .get_all_declarations()
            .iter()
            .any(|unit| unit.short_name() == "Changed")
    );
}

#[test]
#[hardwon("#17224: Rust context failures must block workspace candidate installation")]
fn rust_context_failure_blocks_workspace_candidate() {
    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='candidate_health'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "#[path = \"missing.inc\"] mod missing; pub struct Local;\n",
        )
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let fence = workspace.begin_pending_candidate_fence().unwrap().unwrap();
    let scope = fence.enter_read_scope();
    let generated = project.file("src/missing.inc");
    generated.write("pub struct Generated;\n").unwrap();
    let candidate = workspace.update(&BTreeSet::from([generated]));
    let token = brokk_bifrost_core::CancellationToken::new();
    let outcome = candidate
        .ensure_resolution_for_languages(&[Language::Rust], &token, &token)
        .unwrap();
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared { .. }
        ),
        "{outcome:?}"
    );
    drop(scope);
    fence.commit().unwrap();
    let snapshot = candidate.analyzer().selected_workspace_snapshots_for_reads().unwrap()["rust"].clone();
    brokk_bifrost_store::analyzer::store::rust_crates::observe_rust_reconcile_counts_for_test(&snapshot.workspace_id);
    prepare_rust_for_test(&candidate);
    let counts = brokk_bifrost_store::analyzer::store::rust_crates::take_rust_reconcile_counts_for_test();
    assert!(!counts.is_empty(), "created path must be reconciled after the fence commits");
    let scope: String = store_of(&candidate).conn.execute(|conn| conn.query_row("SELECT t.broad_partial_scope FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND t.crate_name='candidate_health'", [], |row| row.get(0)).unwrap());
    assert_eq!(scope, "global");
}

#[test]
#[hardwon("#17224: a multi-wave Rust reconcile must census missing frontiers once")]
fn multi_wave_censuses_missing_frontiers_once() {
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['leaf','mid','top','orphan']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='census_leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("mid/Cargo.toml", "[package]\nname='census_mid'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ncensus_leaf={path='../leaf'}\n")
        .file("top/Cargo.toml", "[package]\nname='census_top'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ncensus_mid={path='../mid'}\n")
        .file("orphan/Cargo.toml", "[package]\nname='census_orphan'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf/src/lib.rs", "pub struct Before;\n")
        .file("mid/src/lib.rs", "pub use census_leaf::*;\n")
        .file("top/src/lib.rs", "pub use census_mid::*;\n")
        .file("orphan/src/lib.rs", "pub struct Unrelated;\n").build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let orphan = take_derive_events_for_test(store)
        .into_iter()
        .find(|event| crate_label(store, &event.consumer) == "census_orphan:lib")
        .unwrap()
        .consumer;
    store
        .conn
        .execute_fixture(move |conn| {
            assert!(
                conn.execute(
                    "DELETE FROM rust_content_frontiers WHERE consumer_unit=?1",
                    [orphan.as_slice()]
                )? > 0
            );
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    take_s1_events_for_test(store);
    store.observe_rust_content_consumer_queries_for_test();
    let leaf = project.file("leaf/src/lib.rs");
    leaf.write("pub struct After;\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([leaf]));
    prepare_rust_for_test(&updated);
    let store = store_of(&updated);
    let queries = store.take_rust_content_consumer_queries_for_test();
    assert!(
        queries.len() >= 2,
        "the fixture must reach multiple changed waves: {queries:?}"
    );
    assert!(
        queries[0].missing_frontiers_scanned,
        "first wave must scan: {queries:?}"
    );
    assert!(
        queries[0].changed.contains(&orphan),
        "the deleted frontier must be repaired in the first wave: orphan={orphan:?} {queries:?}"
    );
    assert_eq!(
        queries
            .iter()
            .filter(|event| event.missing_frontiers_scanned)
            .count(),
        1,
        "{queries:?}"
    );
    let events = take_s1_events_for_test(store);
    assert!(
        events.contains(&S1Event::ExporterStarted(orphan)),
        "deleted unrelated frontier must rederive: {events:?}"
    );
}

#[test]
#[hardwon(
    "d3a93bca8477: a selected consumer with a missing frontier was reused without examination"
)]
fn missing_consumer_frontier_rederives_on_provider_change() {
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    let native_attempts =
        brokk_bifrost_store::analyzer::store::rust_inmem_solver::native_attempts_for_test();
    let recipe_refusals =
        brokk_bifrost_store::analyzer::store::rust_inmem_solver::missing_used_recipes_for_test();

    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['provider','unrelated','consumer']\nresolver='2'\n")
        .file("provider/Cargo.toml", "[package]\nname='missing_frontier_provider'\nversion='0.1.0'\nedition='2021'\n")
        .file("provider/src/lib.rs", "pub struct Item;\n")
        .file("unrelated/Cargo.toml", "[package]\nname='missing_frontier_unrelated'\nversion='0.1.0'\nedition='2021'\n")
        .file("unrelated/src/lib.rs", "pub struct Other;\n")
        .file("consumer/Cargo.toml", "[package]\nname='missing_frontier_consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nmissing_frontier_provider={path='../provider'}\n")
        .file("consumer/src/lib.rs", "pub fn use_it(_: missing_frontier_provider::Item) {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace = project.certified_workspace_analyzer(config.clone());
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let consumer = take_derive_events_for_test(store)
        .into_iter()
        .find(|event| crate_label(store, &event.consumer) == "missing_frontier_consumer:lib")
        .expect("consumer was derived")
        .consumer;
    let remove_frontier = |store: &ConcreteAnalyzerStore| {
        store
            .conn
            .execute_fixture(move |conn| {
                let removed = conn.execute(
                    "DELETE FROM rust_content_frontiers WHERE consumer_unit=?1",
                    [consumer.as_slice()],
                )?;
                assert!(removed > 0, "consumer must start with a frontier");
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        take_s1_events_for_test(store);
        store.observe_rust_content_consumer_queries_for_test();
    };
    // An unrelated changed unit cannot discover this consumer via reverse
    // dependencies. The forward missing-frontier scan must still schedule it.
    remove_frontier(store);
    let unrelated = project.file("unrelated/src/lib.rs");
    unrelated
        .write("pub struct Other;\npub fn added() {}\n")
        .unwrap();
    let workspace = workspace.update(&BTreeSet::from([unrelated]));
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let queries = store.take_rust_content_consumer_queries_for_test();
    // Missing frontier witnesses are examined during scheduler initialization,
    // before the later reverse-consumer query can see the already-pending unit.
    let events = take_s1_events_for_test(store);
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == S1Event::ExporterStarted(consumer))
            .count(),
        1,
        "missing frontier must derive exactly once: {events:?}; queries: {queries:?}"
    );

    let persisted = store
        .conn
        .execute_fixture(move |conn| {
            conn.query_row(
                "SELECT count(*) FROM rust_content_frontiers WHERE consumer_unit=?1 AND attested=1",
                [consumer.as_slice()],
                |row| row.get::<_, i64>(0),
            )
        })
        .unwrap();
    assert!(
        persisted > 0,
        "rederivation must persist an attested frontier"
    );
    let unrelated = project.file("unrelated/src/lib.rs");
    unrelated
        .write("pub struct Other;\npub fn added() {}\npub fn added_again() {}\n")
        .unwrap();
    let workspace = workspace.update(&BTreeSet::from([unrelated]));
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let events = take_s1_events_for_test(store);
    assert!(
        !events.contains(&S1Event::ExporterStarted(consumer)),
        "persisted frontier was not reused: {events:?}"
    );

    // A real provider edit must also rederive the unchanged consumer and
    // produce the same definition as a fresh workspace.
    remove_frontier(store);
    let provider = project.file("provider/src/lib.rs");
    provider
        .write("pub mod nested {\n    pub struct Item;\n}\npub use nested::Item;\n")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([provider]));
    prepare_rust_for_test(&updated);
    let store = store_of(&updated);
    let events = take_s1_events_for_test(store);
    assert_eq!(
        events
            .iter()
            .filter(|event| **event == S1Event::ExporterStarted(consumer))
            .count(),
        1,
        "consumer must rederive exactly once: {events:?}"
    );
    let definition =
        |workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
            let answer = crate::searchtools::get_definitions_by_location(
                workspace.analyzer(),
                crate::searchtools::GetDefinitionParams {
                    references: vec![crate::searchtools::DefinitionReferenceQuery {
                        path: "consumer/src/lib.rs".into(),
                        line: Some(1),
                        column: Some(46),
                    }],
                },
            );
            assert_eq!(answer.results[0].status, "resolved", "{answer:?}");
            serde_json::to_value(answer).unwrap()
        };
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    assert_eq!(definition(&updated), definition(&fresh));
    assert!(
        brokk_bifrost_store::analyzer::store::rust_inmem_solver::native_attempts_for_test()
            > native_attempts,
        "normal builds and updates must run the native worker"
    );
    assert_eq!(
        brokk_bifrost_store::analyzer::store::rust_inmem_solver::missing_used_recipes_for_test(),
        recipe_refusals,
        "normal builds and updates must not refuse a used local name recipe"
    );
}

#[test]
#[hardwon(
    "#17224+#18682: deliberately unattested incomplete frontiers must not widen unrelated changes (1226a6ce4666)"
)]
fn incomplete_frontier_preserves_scoped_reconcile_and_missing_proofs() {
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['provider','unrelated','consumer']\nresolver='2'\n")
        .file("provider/Cargo.toml", "[package]\nname='boundary_provider'\nversion='0.1.0'\nedition='2021'\n")
        .file("provider/src/lib.rs", "pub struct Item;\n")
        .file("unrelated/Cargo.toml", "[package]\nname='boundary_unrelated'\nversion='0.1.0'\nedition='2021'\n")
        .file("unrelated/src/lib.rs", "pub struct Other;\n")
        .file("consumer/Cargo.toml", "[package]\nname='boundary_consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nboundary_provider={path='../provider'}\n")
        .file("consumer/src/lib.rs", "mod absent; pub fn use_it(_: boundary_provider::Item) {}\n")
        .build();
    let mut workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let keys = take_derive_events_for_test(store);
    let consumer = keys
        .iter()
        .find(|event| crate_label(store, &event.consumer) == "boundary_consumer:lib")
        .unwrap()
        .consumer;
    let complete = keys
        .iter()
        .find(|event| crate_label(store, &event.consumer) == "boundary_unrelated:lib")
        .unwrap()
        .consumer;
    let check_frontier = |store: &ConcreteAnalyzerStore, key: [u8; 32]| {
        store.conn.execute_fixture(move |conn| conn.query_row(
            "SELECT s.complete, f.attested FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id) JOIN rust_content_frontiers f ON f.consumer_unit=v.unit_key AND f.summary_id=v.summary_id WHERE v.lang='rust' AND v.valid_until IS NULL AND v.unit_key=?1",
            [key.as_slice()], |row| Ok((row.get::<_, bool>(0)?, row.get::<_, bool>(1)?))))
            .unwrap()
    };
    assert_eq!(check_frontier(store, consumer), (false, false));
    assert_eq!(check_frontier(store, complete), (true, true));
    take_s1_events_for_test(store);
    let unrelated = project.file("unrelated/src/lib.rs");
    unrelated
        .write("pub struct Other; pub fn first() {}\n")
        .unwrap();
    workspace = workspace.update(&BTreeSet::from([unrelated]));
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let events = take_s1_events_for_test(store);
    assert!(!events.iter().any(|event| matches!(event, S1Event::ExporterStarted(key) | S1Event::SummaryDeriveStarted(key) if *key == consumer)), "{events:?}");
    let provider = project.file("provider/src/lib.rs");
    provider
        .write("pub struct Item { pub field: u8 }\n")
        .unwrap();
    workspace = workspace.update(&BTreeSet::from([provider]));
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let events = take_s1_events_for_test(store);
    assert!(
        events.contains(&S1Event::ExporterStarted(consumer)),
        "{events:?}"
    );
    assert_eq!(check_frontier(store, consumer), (false, false));
    store
        .conn
        .execute_fixture(move |conn| {
            assert!(
                conn.execute(
                    "DELETE FROM rust_content_frontiers WHERE consumer_unit=?1",
                    [consumer.as_slice()]
                )? > 0
            );
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    take_s1_events_for_test(store);
    let unrelated = project.file("unrelated/src/lib.rs");
    unrelated
        .write("pub struct Other; pub fn second() {}\n")
        .unwrap();
    workspace = workspace.update(&BTreeSet::from([unrelated]));
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let events = take_s1_events_for_test(store);
    assert!(
        events.contains(&S1Event::ExporterStarted(consumer)),
        "{events:?}"
    );
    assert_eq!(check_frontier(store, complete), (true, true));
    store
        .conn
        .execute_fixture(move |conn| {
            assert!(
                conn.execute(
                    "UPDATE rust_content_frontiers SET attested=0 WHERE consumer_unit=?1",
                    [complete.as_slice()]
                )? > 0
            );
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    take_s1_events_for_test(store);
    let provider = project.file("provider/src/lib.rs");
    provider
        .write("pub struct Item { pub field: u8 } pub fn later() {}\n")
        .unwrap();
    workspace = workspace.update(&BTreeSet::from([provider]));
    prepare_rust_for_test(&workspace);
    let events = take_s1_events_for_test(store_of(&workspace));
    assert!(
        events.contains(&S1Event::ExporterStarted(complete)),
        "{events:?}"
    );
}

#[test]
#[hardwon("5ba33191c1d1: store re-export capture restart discarded a full solve")]
fn seeded_transitive_capture_matches_a_fresh_build_without_restart() {
    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['leaf','middle','consumer']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='restart_leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("middle/Cargo.toml", "[package]\nname='restart_middle'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nrestart_leaf={path='../leaf'}\n")
        .file("consumer/Cargo.toml", "[package]\nname='restart_consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nrestart_middle={path='../middle'}\n")
        .file("leaf/src/lib.rs", "pub struct Item;\n")
        .file("middle/src/lib.rs", "pub use restart_leaf::Item;\n")
        .file("consumer/src/lib.rs", "pub use restart_middle::Item;\npub fn take(_: Item) {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace = project.certified_workspace_analyzer(config.clone());
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let consumer = take_derive_events_for_test(store)
        .into_iter()
        .find(|event| crate_label(store, &event.consumer) == "restart_consumer:lib")
        .expect("consumer was derived")
        .consumer;
    let source = project.file("consumer/src/lib.rs");
    source
        .write("pub use restart_middle::Item;\npub fn take(_: Item) {}\npub fn updated() {}\n")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([source]));
    prepare_rust_for_test(&updated);
    let events = take_derive_events_for_test(store_of(&updated));
    let event = events
        .iter()
        .find(|event| event.consumer == consumer)
        .expect("consumer rederived");
    assert_eq!((event.passes, event.restarts.len()), (1, 0), "{event:?}");
    let definition =
        |workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
            let result = crate::searchtools::get_definitions_by_location(
                workspace.analyzer(),
                crate::searchtools::GetDefinitionParams {
                    references: vec![crate::searchtools::DefinitionReferenceQuery {
                        path: "consumer/src/lib.rs".into(),
                        line: Some(2),
                        column: Some(16),
                    }],
                },
            );
            assert_eq!(result.results[0].status, "resolved", "{result:?}");
            serde_json::to_value(result).unwrap()
        };
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    assert_eq!(definition(&updated), definition(&fresh));
}

#[test]
fn same_head_recipe_fill_retries_an_incomplete_native_consumer() {
    use brokk_bifrost_analysis::analyzer::store::js_ts_resolution_producer_support::parsed_fixture_state;
    use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;
    use brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter;
    use brokk_bifrost_store::analyzer::store::{WorkspaceId, test_blob_oid};

    const SOURCE: &str = "pub fn outer() { fn local_item() {} local_item(); }\n";
    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[workspace]\nmembers=['consumer','other']\nresolver='2'\n",
        )
        .file(
            "consumer/Cargo.toml",
            "[package]\nname='recipe_consumer'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("consumer/src/lib.rs", SOURCE)
        .file(
            "other/Cargo.toml",
            "[package]\nname='recipe_other'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("other/src/lib.rs", "pub fn other() {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace = project.certified_workspace_analyzer(config.clone());
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let consumer = take_derive_events_for_test(store)
        .into_iter()
        .find(|event| crate_label(store, &event.consumer) == "recipe_consumer:lib")
        .expect("consumer derived")
        .consumer;
    let oid = test_blob_oid(SOURCE.as_bytes()).to_string();
    let (recipe_id, language, namespace, spelling) = store.conn.execute_fixture(move |conn| {
        let (recipe_id, language, namespace, spelling): (i64, i64, i64, String) = conn.query_row(
            "SELECT identity.id,identity.semantic_language,identity.namespace,identity.spelling
             FROM resolution_paths path
             JOIN blobs blob ON blob.id=path.blob_id
             JOIN resolution_node_catalog scope ON scope.blob_id=path.blob_id AND scope.local_key=path.start_node
             JOIN resolution_node_catalog endpoint ON endpoint.blob_id=path.blob_id AND endpoint.local_key=path.end_node
             JOIN resolution_rust_declaration_authorities authority ON authority.blob_id=endpoint.blob_id AND authority.semantic_key=endpoint.semantic_local_key
             JOIN resolution_identities identity ON identity.id=path.start_lead_identity
             WHERE blob.blob_oid=?1 AND scope.kind=1 AND scope.source_scope IS NOT NULL
               AND path.root_terminal IS NULL AND path.end_lead_identity IS NULL AND path.end_lead_local IS NULL
               AND identity.spelling='local_item' LIMIT 1",
            [&oid], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        )?;
        // Model an identity inserted without a recipe. Preserve its real digest
        // and restore the immutability guard before exposing the fixture state.
        let guard: String = conn.query_row(
            "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='resolution_identity_recipe_update_guard'",
            [], |row| row.get(0),
        )?;
        conn.execute_batch("SAVEPOINT unfilled_recipe_fixture; DROP TRIGGER resolution_identity_recipe_update_guard")?;
        conn.execute("UPDATE resolution_identities SET semantic_language=NULL,namespace=NULL,spelling=NULL WHERE id=?1", [recipe_id])?;
        conn.execute_batch(&guard)?;
        conn.execute("DELETE FROM rust_content_frontiers WHERE consumer_unit=?1", [consumer.as_slice()])?;
        conn.execute_batch("RELEASE unfilled_recipe_fixture")?;
        Ok::<_, rusqlite::Error>((recipe_id, language, namespace, spelling))
    }).unwrap();
    let before =
        brokk_bifrost_store::analyzer::store::rust_inmem_solver::missing_used_recipes_for_test();
    let other = project.file("other/src/lib.rs");
    other
        .write("pub fn other() {}\npub fn changed() {}\n")
        .unwrap();
    let incomplete = workspace.update(&BTreeSet::from([other]));
    let token = brokk_bifrost_core::CancellationToken::new();
    let error = incomplete.ensure_resolution_for_languages(&[Language::Rust], &token, &token)
        .expect_err("missing recipe must fail the reconciliation");
    assert!(error.to_string().contains("recipe"), "{error:?}");
    assert!(
        brokk_bifrost_store::analyzer::store::rust_inmem_solver::missing_used_recipes_for_test()
            > before
    );
    let answer = crate::searchtools::get_definitions_by_location(
        incomplete.analyzer(),
        crate::searchtools::GetDefinitionParams {
            references: vec![crate::searchtools::DefinitionReferenceQuery {
                path: "consumer/src/lib.rs".into(),
                line: Some(1),
                column: Some(37),
            }],
        },
    );
    assert!(
        !answer.results[0].completion.is_complete(),
        "missing recipe must be incomplete: {answer:?}"
    );
    let store = store_of(&incomplete);
    let snapshot = store
        .workspace_snapshots_for_current_languages(
            &WorkspaceId::for_root(project.root()),
            &["rust".to_string()],
        )
        .unwrap()
        .remove("rust")
        .unwrap();
    store.conn.execute_fixture(move |conn| conn.execute(
        "UPDATE resolution_identities SET semantic_language=?1,namespace=?2,spelling=?3 WHERE id=?4",
        rusqlite::params![language,namespace,spelling,recipe_id],
    )).unwrap();
    take_derive_events_for_test(store);
    let adapter = RustAdapter::for_tests();
    let prepared = ConcreteAnalyzerStore::prepare_parsed_blob(
        &brokk_bifrost_core::gitblob::BlobKey::unvaried(test_blob_oid(SOURCE.as_bytes()), "rust"),
        snapshot.generation,
        &adapter,
        parsed_fixture_state(&adapter, "consumer/src/lib.rs", SOURCE),
    )
    .unwrap();
    store
        .publish_selected_parsed_content(
            &snapshot,
            "consumer/src/lib.rs",
            prepared,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .unwrap();
    store.reconcile_rust_crates_unless_current(&snapshot).unwrap();
    let events = take_derive_events_for_test(store);
    assert!(
        events.iter().any(|event| event.consumer == consumer),
        "same-head publication must retry consumer: {events:?}"
    );
    // The analyzer retains the failed update's explicit error until a real
    // subsequent update, even though same-head publication repaired the store.
    let other = project.file("other/src/lib.rs");
    other
        .write("pub fn other() {}\npub fn changed() {}\npub fn retry() {}\n")
        .unwrap();
    let repaired = incomplete.update(&BTreeSet::from([other]));
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&repaired);
    prepare_rust_for_test(&fresh);
    let definition =
        |workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
            let result = crate::searchtools::get_definitions_by_location(
                workspace.analyzer(),
                crate::searchtools::GetDefinitionParams {
                    references: vec![crate::searchtools::DefinitionReferenceQuery {
                        path: "consumer/src/lib.rs".into(),
                        line: Some(1),
                        column: Some(37),
                    }],
                },
            );
            assert!(result.results[0].completion.is_complete(), "{result:?}");
            assert_eq!(result.results[0].status, "resolved", "{result:?}");
            serde_json::to_value(result).unwrap()
        };
    assert_eq!(definition(&repaired), definition(&fresh));
}

#[test]
fn native_solver_reexport_chain_preserves_its_target() {
    use std::fmt::Write as _;
    let size = std::env::var("BIFROST_SCALE_N")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(128);
    let mut source = String::from("pub mod m0 { pub struct Item; }\n");
    for index in 1..=size {
        writeln!(
            source,
            "pub mod m{index} {{ pub use crate::m{}::Item; }}",
            index - 1
        )
        .unwrap();
    }
    writeln!(source, "pub fn use_it(_: m{size}::Item) {{}}").unwrap();
    let project = InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[package]\nname='native_chain'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", source)
        .build();
    brokk_bifrost_store::analyzer::store::rust_inmem_solver::take_solver_micros_for_test();
    brokk_bifrost_store::analyzer::store::rust_inmem_solver::take_native_binding_work_for_test();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let micros =
        brokk_bifrost_store::analyzer::store::rust_inmem_solver::take_solver_micros_for_test();
    assert!(micros > 0, "the native solver must run");
    let result = crate::searchtools::get_definitions_by_location(
        workspace.analyzer(),
        crate::searchtools::GetDefinitionParams {
            references: vec![crate::searchtools::DefinitionReferenceQuery {
                path: "src/lib.rs".into(),
                line: Some(size + 2),
                column: Some(22 + size.to_string().len()),
            }],
        },
    );
    assert_eq!(result.results[0].status, "resolved", "{result:?}");
}

#[test]
fn competing_unindexed_globs_report_external_boundaries() {
    let project = InlineTestProject::new()
        .file("Cargo.toml", "[package]\nname='extern_root_glob'\nversion='0.0.0'\nedition='2021'\n[workspace]\n[dependencies]\nmissing='0.0.0'\n")
        .file("src/lib.rs", "use std::sync::atomic::Ordering::*;\nuse missing::prelude::*;\npub mod inner { use core::cmp::Ordering::*; pub fn least() -> core::cmp::Ordering { Less } }\npub fn probe() -> std::sync::atomic::Ordering { let _ = format!(\"x\"); let _ = thing(); Acquire }\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let result = crate::searchtools::get_definitions_by_location(
        workspace.analyzer(),
        crate::searchtools::GetDefinitionParams {
            references: [57, 79, 88]
                .into_iter()
                .map(|column| crate::searchtools::DefinitionReferenceQuery {
                    path: "src/lib.rs".into(),
                    line: Some(4),
                    column: Some(column),
                })
                .collect(),
        },
    );
    for answer in result.results {
        assert!(
            answer.definitions.is_empty(),
            "unindexed globs cannot prove a target: {answer:?}"
        );
        assert_eq!(answer.status, "unresolvable_import_boundary", "{answer:?}");
        assert!(
            answer
                .diagnostics
                .iter()
                .any(|d| d.kind == "unindexed_import_boundary"),
            "{answer:?}"
        );
    }
}

#[test]
#[hardwon("#16070: public transitive re-exports restarted Rust crate derivation")]
fn public_transitive_reexports_capture_the_surface_frontier() {
    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['leaf','middle','facade','consumer']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("middle/Cargo.toml", "[package]\nname='middle'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf={path='../leaf'}\n")
        .file("facade/Cargo.toml", "[package]\nname='facade'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nmiddle={path='../middle'}\n")
        .file("consumer/Cargo.toml", "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade={path='../facade'}\n")
        .file("leaf/src/lib.rs", "pub mod inner { pub struct Named; pub struct Globbed; }\n")
        .file("middle/src/lib.rs", "pub use leaf::inner::{Named, Globbed};\n")
        .file("facade/src/lib.rs", "pub mod api { pub use middle::*; }\n")
        .file("consumer/src/lib.rs", "pub use facade::api::*;\n")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let events = take_derive_events_for_test(store);
    let facade = events
        .iter()
        .find(|event| crate_label(store, &event.consumer) == "facade:lib")
        .unwrap();
    assert_eq!(
        (facade.passes, facade.restarts.len()),
        (1, 0),
        "{:#?}",
        describe(store, &events)
    );
    assert!(
        facade
            .frontier
            .iter()
            .any(|key| crate_label(store, key) == "leaf:lib"),
        "{:#?}",
        describe(store, &events)
    );
    // The further consumer captures both intermediate and leaf providers.
    let consumer = events
        .iter()
        .find(|event| crate_label(store, &event.consumer) == "consumer:lib")
        .unwrap();
    assert!(
        consumer
            .restarts
            .iter()
            .any(|(key, _)| crate_label(store, key) == "middle:lib"),
        "{:#?}",
        describe(store, &events)
    );
    assert!(
        consumer
            .frontier
            .iter()
            .any(|key| crate_label(store, key) == "leaf:lib")
    );
    let file = project.file("facade/src/lib.rs");
    file.write("pub mod api { pub use middle::*; }\npub fn changed() {}\n")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    prepare_rust_for_test(&updated);
    let warm_store = store_of(&updated);
    let warm = take_derive_events_for_test(warm_store);
    let facade = warm
        .iter()
        .find(|event| crate_label(warm_store, &event.consumer) == "facade:lib")
        .unwrap();
    assert_eq!(
        (facade.passes, facade.restarts.len()),
        (1, 0),
        "{:#?}",
        describe(warm_store, &warm)
    );
    assert!(
        facade
            .frontier
            .iter()
            .any(|key| crate_label(warm_store, key) == "leaf:lib"),
        "{:#?}",
        describe(warm_store, &warm)
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&fresh);
    assert_eq!(
        recorded_frontiers(warm_store),
        recorded_frontiers(store_of(&fresh))
    );
    assert_eq!(export_answers(warm_store), export_answers(store_of(&fresh)));
}

/// Which crates of [`identity_project`] glob-import the unindexed crate `serde`.
const SERDE_PYC: u8 = 1;
const SERDE_COREC: u8 = 2;
const SERDE_GOC: u8 = 4;
const SERDE_ANALYSIS: u8 = 8;
const SERDE_GOAN: u8 = 16;

/// A `root` crate that names items through `analysis::analyzer`, whose published exports
/// reach `corec`, `pyc` and `goc`; none of them is a direct dependency of `root`. `root`'s
/// module `refdiff` is open (an unexpanded item macro), so every name it imports that is
/// absent in some namespace stays open there. `serde` is declared but never indexed.
fn identity_project(serde: u8) -> BuiltInlineTestProject {
    let dep = |flag: u8| if serde & flag != 0 { "serde='1'\n" } else { "" };
    let glob = |flag: u8| {
        if serde & flag != 0 {
            "pub use serde::*;\n"
        } else {
            ""
        }
    };
    InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['corec','pyc','goc','analysis','goan','jsts','root']\nresolver='2'\n")
        .file("corec/Cargo.toml", format!("[package]\nname='corec'\nversion='0.1.0'\nedition='2021'\n[dependencies]\n{}", dep(SERDE_COREC)))
        .file("pyc/Cargo.toml", format!("[package]\nname='pyc'\nversion='0.1.0'\nedition='2021'\n[dependencies]\n{}", dep(SERDE_PYC)))
        .file("goc/Cargo.toml", format!("[package]\nname='goc'\nversion='0.1.0'\nedition='2021'\n[dependencies]\n{}", dep(SERDE_GOC)))
        .file("analysis/Cargo.toml", format!("[package]\nname='analysis'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ncorec={{path='../corec'}}\npyc={{path='../pyc'}}\n{}", dep(SERDE_ANALYSIS)))
        .file("goan/Cargo.toml", format!("[package]\nname='goan'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nanalysis={{path='../analysis'}}\ngoc={{path='../goc'}}\n{}", dep(SERDE_GOAN)))
        .file("jsts/Cargo.toml", "[package]\nname='jsts'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nanalysis={path='../analysis'}\n")
        .file("root/Cargo.toml", "[package]\nname='root'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nanalysis={path='../analysis'}\ngoan={path='../goan'}\njsts={path='../jsts'}\n")
        .file("corec/src/lib.rs", format!("{}pub struct CodeUnit {{ pub x: u8 }}\npub struct Other {{ pub x: u8 }}\npub fn helper() {{}}\n", glob(SERDE_COREC)))
        .file("pyc/src/lib.rs", format!("pub mod decl {{ {} pub fn deco() {{}} }}\npub struct PyThing {{ pub x: u8 }}\n", glob(SERDE_PYC)))
        .file("goc/src/lib.rs", format!("{}pub struct GoItem {{ pub x: u8 }}\npub mod structural {{ pub struct Idx {{ pub x: u8 }} pub fn go_use() {{}} }}\n", glob(SERDE_GOC)))
        .file("analysis/src/lib.rs", format!("pub mod analyzer {{\n pub use corec::{{CodeUnit, Other, helper}};\n pub use pyc::decl::deco;\n pub use pyc::PyThing;\n {}}}\n", glob(SERDE_ANALYSIS)))
        .file("goan/src/lib.rs", format!("pub use goc::structural::*;\npub mod analyzer {{ pub mod go {{ pub use goc::GoItem; pub use goc::structural::*; {} }} }}\npub use analysis::analyzer::*;\n", glob(SERDE_GOAN)))
        .file("jsts/src/lib.rs", "pub mod analyzer { pub mod js_ts { pub use analysis::analyzer::*; } }\n")
        .file("root/src/lib.rs", "pub use goan::*;\npub mod analyzer {\n pub use analysis::analyzer::*;\n pub use goan::analyzer::go;\n pub use jsts::analyzer::js_ts::*;\n}\nmod refdiff {\n use crate::analyzer::{CodeUnit, Other, helper, deco, PyThing};\n unknown_macro! {}\n pub fn f(_: CodeUnit, _: Other, _: PyThing) { helper(); deco(); }\n}\n")
        .build()
}

/// Per live crate, its binding blockers as text: owner module, namespace, name, reason,
/// boundary and evidence, independent of topology ids.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn binding_blockers(store: &ConcreteAnalyzerStore) -> Vec<String> {
    let conn = store.read_conn().unwrap();
    let mut rows: Vec<String> = conn
        .prepare(
            "SELECT t.crate_name || ':' || t.target_kind || ' ' || o.module_path || ' ' || b.namespace
                    || ' ' || b.name || ' ' || b.reason || ' ' || b.boundary || ' ' || b.evidence_form
                    || ' ' || b.evidence_kind || ' ' || coalesce(b.evidence_name, '-')
                    || ' ' || b.evidence_module_path
             FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
             JOIN rust_resolution_unit_summary_binding_owners o USING(summary_id)
             JOIN rust_resolution_unit_summary_binding_blockers b USING(summary_id,owner_handle)
             WHERE v.lang='rust' AND v.valid_until IS NULL",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    rows.sort();
    rows
}

/// What one derivation path of `identity_project` produced for `root`.
#[derive(Debug, PartialEq, Eq)]
struct RootPath {
    passes: usize,
    restarts: Vec<(String, &'static str)>,
    blockers: Vec<String>,
    exports: Vec<(String, Vec<String>)>,
    frontiers: Vec<(String, String, Vec<String>)>,
}

fn derive_root_path(project: &BuiltInlineTestProject) -> RootPath {
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let events = take_derive_events_for_test(store);
    let root = events
        .iter()
        .find(|event| crate_label(store, &event.consumer) == "root:lib")
        .unwrap();
    RootPath {
        passes: root.passes,
        restarts: root
            .restarts
            .iter()
            .map(|(key, cause)| (crate_label(store, key), *cause))
            .collect(),
        blockers: binding_blockers(store),
        exports: export_answers(store),
        frontiers: recorded_frontiers(store),
    }
}

/// Speculative transitive glob captures preserve external boundaries without a restart.
/// Compare independent fresh builds as well as checking that the boundary is present.
#[test]
fn glob_export_seed_preserves_boundaries_and_fresh_answers() {
    // (unindexed glob sites, `root::refdiff` has `external_declared_unindexed` rows)
    let variants: [(u8, bool); 6] = [
        (0, false),
        (SERDE_PYC, false),
        (SERDE_COREC, false),
        (SERDE_GOC, false),
        (SERDE_ANALYSIS, true),
        (SERDE_ANALYSIS | SERDE_GOAN, true),
    ];
    for (serde, external_in_refdiff) in variants {
        let project = identity_project(serde);
        let actual = derive_root_path(&project);
        let fresh = derive_root_path(&project);
        assert_eq!(
            (actual.passes, actual.restarts.len()),
            (1, 0),
            "serde={serde}: {actual:?}"
        );
        assert_eq!(actual.blockers, fresh.blockers, "serde={serde}: blockers");
        assert_eq!(actual.exports, fresh.exports, "serde={serde}: exports");
        assert_eq!(
            actual.frontiers, fresh.frontiers,
            "serde={serde}: frontiers"
        );
        let refdiff_external = actual
            .blockers
            .iter()
            .filter(|row| {
                row.starts_with("root:lib crate::refdiff ")
                    && row.contains(" external_declared_unindexed ")
            })
            .count();
        assert_eq!(
            refdiff_external > 0,
            external_in_refdiff,
            "serde={serde}: {:#?}",
            actual.blockers
        );
    }
}

/// A `root` crate whose closed module `refdiff` globs an unindexed crate (`serde`) and names
/// `CodeUnit` through `crate::analyzer`. `corec` declares `CodeUnit` in a module with an unexpanded
/// macro, so `crate::analyzer::CodeUnit` is open and absent in the macro and value namespaces and
/// the glob may still supply it there. `root` also re-exports `analysis`'s `PyThing` and `Other`,
/// whose defining crates are transitive dependencies.
fn speculative_open_glob_project(private_reexport: bool) -> BuiltInlineTestProject {
    let reexport = if private_reexport { "use" } else { "pub use" };
    InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['corec','pyc','analysis','root']\nresolver='2'\n")
        .file("corec/Cargo.toml", "[package]\nname='corec'\nversion='0.1.0'\nedition='2021'\n")
        .file("pyc/Cargo.toml", "[package]\nname='pyc'\nversion='0.1.0'\nedition='2021'\n")
        .file("analysis/Cargo.toml", "[package]\nname='analysis'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ncorec={path='../corec'}\npyc={path='../pyc'}\n")
        .file("root/Cargo.toml", "[package]\nname='speculative_root'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nanalysis={path='../analysis'}\nserde='1'\n")
        .file("corec/src/lib.rs", "pub mod model {\n thread_local! { static CACHE: u8 = 0; }\n pub struct CodeUnit { pub x: u8 }\n}\npub use model::CodeUnit;\npub struct Other { pub x: u8 }\npub fn helper() {}\n")
        .file("pyc/src/lib.rs", "pub mod decl { pub fn deco() {} }\npub struct PyThing { pub x: u8 }\n")
        .file("analysis/src/lib.rs", "pub mod analyzer {\n pub use corec::{CodeUnit, Other, helper};\n pub use pyc::decl::deco;\n pub use pyc::PyThing;\n}\n")
        .file("root/src/lib.rs", format!("{reexport} analysis::analyzer::{{PyThing as PyRoot, Other as OtherRoot}};\npub mod analyzer {{\n pub use analysis::analyzer::*;\n}}\nmod refdiff {{\n use crate::analyzer::{{CodeUnit, Other, helper, deco, PyThing}};\n use serde::*;\n}}\n"))
        .build()
}

/// What one derivation of `speculative_open_glob_project` produced for `root`.
#[derive(Debug, PartialEq, Eq)]
struct RootDerivation {
    passes: usize,
    restart_causes: Vec<&'static str>,
    blockers: Vec<String>,
    exports: Vec<(String, Vec<String>)>,
}

fn derive_root(project: &BuiltInlineTestProject) -> RootDerivation {
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let events = take_derive_events_for_test(store);
    let root = events
        .iter()
        .find(|event| crate_label(store, &event.consumer) == "speculative_root:lib")
        .unwrap();
    RootDerivation {
        passes: root.passes,
        restart_causes: root.restarts.iter().map(|(_, cause)| *cause).collect(),
        blockers: binding_blockers(store),
        exports: export_answers(store),
    }
}

/// A named import with an open target remains open to an unindexed competing glob.
#[test]
#[hardwon(
    "ce14f0c4bf5a: speculative seeds skipped IMPORT_COMPLETE and dropped external_declared_unindexed open boundaries"
)]
fn seeded_capture_keeps_the_open_glob_boundary_of_a_named_import() {
    for private_reexport in [false, true] {
        let project = speculative_open_glob_project(private_reexport);
        let actual = derive_root(&project);
        let fresh = derive_root(&project);
        let case = format!("private_reexport={private_reexport}");
        assert_eq!(
            (actual.passes, actual.restart_causes.len()),
            (1, 0),
            "{case}: {actual:?}"
        );
        for namespace in ["macro", "value"] {
            let prefix = format!("speculative_root:lib crate::refdiff {namespace} ");
            assert!(
                actual.blockers.iter().any(|row| {
                    row.starts_with(&prefix) && row.contains(" CodeUnit OpenBoundary ")
                }),
                "{case}: {namespace} named import must stay open: {:#?}",
                actual.blockers
            );
            assert!(
                actual.blockers.iter().any(|row| {
                    row.starts_with(&prefix)
                        && row.contains("  OpenBoundary external_declared_unindexed ")
                }),
                "{case}: {namespace} competing glob must stay open: {:#?}",
                actual.blockers
            );
        }
        assert_eq!(actual.blockers, fresh.blockers, "{case}: blockers");
        assert_eq!(actual.exports, fresh.exports, "{case}: exports");
    }
}

/// `name:kind` of a crate key, from its selected summary context.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn crate_label(store: &ConcreteAnalyzerStore, key: &[u8; 32]) -> String {
    store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT context.crate_name || ':' || context.target_kind FROM resolution_unit_summary_versions version JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE version.lang='rust' AND version.unit_key=?1 AND version.valid_until IS NULL LIMIT 1",
            [key.as_slice()],
            |row| row.get(0),
        )
        .unwrap()
}

/// Per live crate: its content key and recorded frontier providers, named.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn recorded_frontiers(store: &ConcreteAnalyzerStore) -> Vec<(String, String, Vec<String>)> {
    let conn = store.read_conn().unwrap();
    let live: Vec<(String, [u8; 32], [u8; 32])> = conn
        .prepare(
            "SELECT context.crate_name || ':' || context.target_kind, v.unit_key, f.content_key
             FROM resolution_unit_summary_versions v
             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             JOIN rust_content_frontiers f ON f.summary_id=v.summary_id AND f.consumer_unit=v.unit_key
               AND f.workspace_id=v.workspace_id AND f.generation=v.generation
               AND f.frontier_id=(SELECT max(latest.frontier_id) FROM rust_content_frontiers latest
                   WHERE latest.summary_id=v.summary_id AND latest.consumer_unit=v.unit_key
                     AND latest.workspace_id=v.workspace_id AND latest.generation=v.generation)
             WHERE v.lang='rust' AND v.valid_until IS NULL ORDER BY 1",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    live.into_iter()
        .map(|(name, key, digest)| {
            let providers: Vec<[u8; 32]> = conn
                .prepare(
                    "SELECT p.provider_unit FROM rust_content_frontiers f
                     JOIN rust_frontier_providers p USING(frontier_id)
                     WHERE f.consumer_unit=?1 AND f.content_key=?2",
                )
                .unwrap()
                .query_map(
                    rusqlite::params![key.as_slice(), digest.as_slice()],
                    |row| row.get(0),
                )
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            let mut providers: Vec<String> = providers
                .iter()
                .map(|provider| crate_label(store, provider))
                .collect();
            providers.sort();
            (name, lower_hex(&digest), providers)
        })
        .collect()
}

fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Per live crate: its derived export rows and target crate keys, independent of topology ids.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn export_answers(store: &ConcreteAnalyzerStore) -> Vec<(String, Vec<String>)> {
    let conn = store.read_conn().unwrap();
    let live: Vec<(String, i64)> = conn
        .prepare(
            "SELECT context.crate_name || ':' || context.target_kind, v.summary_id
             FROM resolution_unit_summary_versions v
             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             WHERE v.lang='rust' AND v.valid_until IS NULL ORDER BY 1",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    live.into_iter()
        .map(|(name, summary)| {
            let mut rows: Vec<String> = conn
                .prepare(
                    "SELECT module_path || '|' || namespace || '|' || name || '|' || origin || '|' || visibility
                            || '|' || coalesce(target_module_path, '') || '|' || coalesce(target_name, '')
                            || '|' || hex(target_unit_key)
                     FROM rust_resolution_unit_summary_exports_surface WHERE summary_id = ?1",
                )
                .unwrap()
                .query_map([summary], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            rows.sort();
            (name, rows)
        })
        .collect()
}

fn describe(store: &ConcreteAnalyzerStore, events: &[DeriveEvent]) -> Vec<String> {
    let mut lines: Vec<String> = events
        .iter()
        .map(|event| {
            format!(
                "{} passes={} restarts={:?} recorded={:?}",
                crate_label(store, &event.consumer),
                event.passes,
                event
                    .restarts
                    .iter()
                    .map(|(key, cause)| (crate_label(store, key), *cause))
                    .collect::<Vec<_>>(),
                event
                    .frontier
                    .iter()
                    .map(|key| crate_label(store, key))
                    .collect::<Vec<_>>()
            )
        })
        .collect();
    lines.sort();
    lines
}

fn store_of(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
) -> &ConcreteAnalyzerStore {
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    )
}

/// A capture may restart the native worker once for transitive dependencies.
fn assert_pass_budget(store: &ConcreteAnalyzerStore, event: &DeriveEvent, text: &[String]) {
    let label = crate_label(store, &event.consumer);
    assert!(event.passes <= 2, "{label}: {text:#?}");
}

fn frontier_seed_project() -> BuiltInlineTestProject {
    InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['a','b','c','app','stdlib','nostd','glob','d','e','mid','top']\nresolver='2'\n")
        .file("c/Cargo.toml", "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n")
        .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nc={path='../c'}\n")
        .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='../b'}\n")
        .file("app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file("stdlib/Cargo.toml", "[package]\nname='stdlib'\nversion='0.1.0'\nedition='2021'\n")
        .file("nostd/Cargo.toml", "[package]\nname='nostd'\nversion='0.1.0'\nedition='2021'\n")
        .file("d/Cargo.toml", "[package]\nname='d'\nversion='0.1.0'\nedition='2021'\n")
        .file("e/Cargo.toml", "[package]\nname='e'\nversion='0.1.0'\nedition='2021'\n")
        .file("glob/Cargo.toml", "[package]\nname='glob'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nd={path='../d'}\ne={path='../e'}\n")
        .file("mid/Cargo.toml", "[package]\nname='mid'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nd={path='../d'}\ne={path='../e'}\n")
        .file("top/Cargo.toml", "[package]\nname='top'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nmid={path='../mid'}\n")
        // `mid` shadows the glob's `Thing` with an explicit import; `top` reaches both through `mid`.
        .file("mid/src/lib.rs", "pub use d::*;\npub use e::Thing;\n")
        .file("top/src/lib.rs", "use mid::{Thing, Other};\npub fn f(_: Thing, _: Other) {}\n")
        .file("c/src/lib.rs", "pub struct Inner;\npub fn deep() -> u8 { 1 }\n")
        .file("b/src/lib.rs", "pub use c::*;\n")
        .file("a/src/lib.rs", "pub use b::Inner;\npub fn shallow() -> u8 { 1 }\n")
        .file("a/tests/t.rs", "use a::Inner;\n#[test]\nfn t() { let _ = Inner; }\n")
        .file("app/src/main.rs", "use a::Inner;\nfn main() { let _ = Inner; }\n")
        .file("stdlib/src/lib.rs", "use std::collections::HashMap;\npub fn m() -> HashMap<u8, u8> { HashMap::new() }\n")
        .file("nostd/src/lib.rs", "#![no_std]\npub fn n() -> u8 { 1 }\n")
        .file("d/src/lib.rs", "pub struct Thing;\npub struct Other;\n")
        .file("e/src/lib.rs", "pub struct Thing;\n")
        // An explicit import shadows the glob's `Thing`; the glob still supplies `Other`.
        .file("glob/src/lib.rs", "pub use d::*;\npub use e::Thing;\n")
        .build()
}

#[test]
#[hardwon(
    "#14219: derive_exports restarted the whole pipeline for crates reached through dependency re-exports"
)]
fn reexport_closure_captures_providers_cold_and_warm() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = frontier_seed_project();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let cold = take_derive_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    );
    let cold_text = describe(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
        &cold,
    );
    for name in [
        "a:lib",
        "t:test",
        "app:bin",
        "stdlib:lib",
        "nostd:lib",
        "top:lib",
    ] {
        assert!(
            cold_text
                .iter()
                .any(|line| line.starts_with(&format!("{name} "))),
            "{name} must derive cold: {cold_text:#?}"
        );
    }
    for event in &cold {
        assert_pass_budget(store_of(&workspace), event, &cold_text);
    }
    // Body edits only: every demand is unchanged, but each crate's raw input changes.
    let edits = [
        (
            "a/src/lib.rs",
            "pub use b::Inner;\npub fn shallow() -> u8 { 2 }\n",
        ),
        (
            "a/tests/t.rs",
            "use a::Inner;\n#[test]\nfn t() { let _ = Inner; let _ = 1; }\n",
        ),
        (
            "app/src/main.rs",
            "use a::Inner;\nfn main() { let _ = Inner; let _ = 1; }\n",
        ),
        (
            "stdlib/src/lib.rs",
            "use std::collections::HashMap;\npub fn m() -> HashMap<u8, u8> { let _ = 1; HashMap::new() }\n",
        ),
        ("nostd/src/lib.rs", "#![no_std]\npub fn n() -> u8 { 2 }\n"),
        (
            "top/src/lib.rs",
            "use mid::{Thing, Other};\npub fn f(_: Thing, _: Other) { let _ = 1; }\n",
        ),
    ];
    let files: BTreeSet<_> = edits
        .iter()
        .map(|(path, text)| {
            let file = project.file(path);
            file.write(text).unwrap();
            file
        })
        .collect();
    let updated = workspace.update(&files);
    prepare_rust_for_test(&updated);
    let warm = take_derive_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        ),
    );
    let warm_text = describe(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        ),
        &warm,
    );
    for name in [
        "a:lib",
        "t:test",
        "app:bin",
        "stdlib:lib",
        "nostd:lib",
        "top:lib",
    ] {
        assert!(
            warm_text
                .iter()
                .any(|line| line.starts_with(&format!("{name} "))),
            "{name} must derive again after its edit: cold={cold_text:#?} warm={warm_text:#?}"
        );
    }
    for event in &warm {
        assert_pass_budget(store_of(&updated), event, &warm_text);
    }
    // The recorded frontier is what was read: app reads a and the declaring crate c, which
    // a re-exports from b.
    let app = recorded_frontiers(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        ),
    )
    .into_iter()
    .find(|(name, ..)| name == "app:bin")
    .unwrap();
    for name in ["a:lib", "c:lib"] {
        assert!(app.2.iter().any(|provider| provider == name), "{app:?}");
    }
}

#[test]
#[hardwon(
    "#14219: derive_exports restarted the whole pipeline for crates reached through dependency re-exports"
)]
fn incremental_and_fresh_derives_agree_across_seeded_route_edits() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = frontier_seed_project();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted_without_automatic_gc(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let _ = take_derive_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    );
    // (path, text, crate that must be derived again by this step)
    // 1. provider route edit after seeding: b narrows its glob to a named route;
    // 2. a pure route-row change on the closure member b that nothing in app reads.
    //    It is a type reexport: foreign reexport steps capture only type-namespace
    //    routes (#14219), so a value-only alias would leave a's inputs unchanged;
    // 3. app names `c`, a crate it does not depend on but which is seeded: it stays
    //    unresolved, exactly as in a fresh derive;
    // 4. restore b's glob, so the closure again carries every c export.
    let steps: [(&str, &str, &str); 4] = [
        ("b/src/lib.rs", "pub use c::Inner;\n", "a:lib"),
        (
            "b/src/lib.rs",
            "pub use c::Inner;\npub use c::Inner as UnusedAlias;\n",
            "a:lib",
        ),
        (
            "app/src/main.rs",
            "use a::Inner;\nuse c::deep;\nfn main() { let _ = Inner; let _ = deep(); }\n",
            "app:bin",
        ),
        ("b/src/lib.rs", "pub use c::*;\n", "a:lib"),
    ];
    let mut current = workspace;
    for (path, text, rederived) in steps {
        let file = project.file(path);
        file.write(text).unwrap();
        let updated = current.update(&BTreeSet::from([file]));
        prepare_rust_for_test(&updated);
        let events = take_derive_events_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref(),
            ),
        );
        let event_text = describe(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref(),
            ),
            &events,
        );
        assert!(
            event_text
                .iter()
                .any(|line| line.starts_with(&format!("{rederived} "))),
            "{path}: {rederived} must derive again: {event_text:#?}"
        );
        let warm = recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref(),
            ),
        );
        let warm_answers = export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref(),
            ),
        );
        let fresh_analyzer = project.certified_workspace_analyzer(config.clone());
        prepare_rust_for_test(&fresh_analyzer);
        let fresh = recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh_analyzer.store().unwrap().as_ref(),
            ),
        );
        assert_eq!(
            warm, fresh,
            "{path}: incremental vs fresh frontier rows and content keys"
        );
        assert_eq!(
            warm_answers,
            export_answers(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    fresh_analyzer.store().unwrap().as_ref()
                )
            ),
            "{path}: incremental vs fresh derived exports"
        );
        current = updated;
    }
}

#[test]
#[hardwon(
    "#14219: derive_exports restarted the whole pipeline for crates reached through dependency re-exports"
)]
fn body_path_use_without_an_import_needs_no_seed_and_matches_fresh() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['a','b','body','imp']\nresolver='2'\n")
        .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n")
        .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='../b'}\n")
        .file("body/Cargo.toml", "[package]\nname='body'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file("imp/Cargo.toml", "[package]\nname='imp'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file("b/src/lib.rs", "pub struct Inner;\n")
        .file("a/src/lib.rs", "pub use b::Inner;\n")
        // body names the re-exported item in a type path, with no import row.
        .file("body/src/lib.rs", "pub type T = a::Inner;\n")
        // imp imports it, so the seed admits the declaring crate before the first pass.
        .file("imp/src/lib.rs", "use a::Inner;\npub fn g() { let _ = Inner; }\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let events = take_derive_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    );
    let text = describe(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
        &events,
    );
    let find = |name: &str| {
        events
            .iter()
            .find(|event| {
                crate_label(
                    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                        workspace.store().unwrap().as_ref(),
                    ),
                    &event.consumer,
                ) == name
            })
            .unwrap_or_else(|| panic!("{name} derived: {text:#?}"))
    };
    let imp = find("imp:lib");
    assert_eq!((imp.passes, imp.restarts.len()), (1, 0), "{text:#?}");
    assert!(
        imp.frontier
            .iter()
            .any(|key| crate_label(store_of(&workspace), key) == "b:lib")
    );
    let body = find("body:lib");
    assert!(
        body.restarts.iter().all(|(key, cause)| *cause == "demand"
            && crate_label(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    workspace.store().unwrap().as_ref()
                ),
                key
            ) == "b:lib"),
        "a body path restarts for the declaring crate, by its own demand: {text:#?}"
    );
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    assert_eq!(
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref()
            )
        ),
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
    assert_eq!(
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref()
            )
        ),
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
    eprintln!(
        "BODY RESTARTS: {:?} passes={}",
        body.restarts.len(),
        body.passes
    );
}

/// The live published summary id of every lib crate, by crate name.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn live_summary_ids(store: &ConcreteAnalyzerStore) -> std::collections::BTreeMap<String, i64> {
    let conn = store.read_conn().unwrap();
    conn.prepare(
        "SELECT context.crate_name, summary_versions.summary_id
         FROM resolution_unit_summary_versions AS summary_versions
         JOIN rust_resolution_unit_summary_contexts AS context USING(summary_id)
         WHERE summary_versions.lang = 'rust' AND summary_versions.valid_until IS NULL
           AND context.target_kind = 'lib'",
    )
    .unwrap()
    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

#[test]
#[hardwon("#14219: a seeded but unnamed re-exported crate made its consumer republish")]
fn a_re_exported_crate_the_consumer_never_names_stays_out_of_its_frontier() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    // leaf depends on alpha, which re-exports base's `first`; leaf names only alpha's own
    // `alpha`, in a body path, and has no import row that reaches the re-export.
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['base','alpha','leaf']\nresolver='2'\n")
        .file("base/Cargo.toml", "[package]\nname='base_unit'\nversion='0.1.0'\nedition='2021'\n")
        .file("base/src/lib.rs", "pub fn first() -> u32 { 1 }\n")
        .file("alpha/Cargo.toml", "[package]\nname='alpha_unit'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nbase_unit={path='../base'}\n")
        .file("alpha/src/lib.rs", "pub use base_unit::first;\npub fn alpha() -> u32 { crate::first() }\n")
        .file("leaf/Cargo.toml", "[package]\nname='leaf_unit'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nalpha_unit={path='../alpha'}\n")
        .file("leaf/src/lib.rs", "pub fn leaf() -> u32 { alpha_unit::alpha() }\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let cold = take_derive_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    );
    let cold_text = describe(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
        &cold,
    );
    let leaf = cold
        .iter()
        .find(|event| {
            crate_label(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    workspace.store().unwrap().as_ref(),
                ),
                &event.consumer,
            ) == "leaf_unit:lib"
        })
        .unwrap();
    let frontier: Vec<String> = leaf
        .frontier
        .iter()
        .map(|key| {
            crate_label(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    workspace.store().unwrap().as_ref(),
                ),
                key,
            )
        })
        .collect();
    assert_eq!(frontier, ["alpha_unit:lib"], "{cold_text:#?}");
    let recorded = recorded_frontiers(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    );
    let leaf_recorded = recorded
        .iter()
        .find(|(name, ..)| name == "leaf_unit:lib")
        .unwrap();
    assert_eq!(leaf_recorded.2, ["alpha_unit:lib"], "{recorded:#?}");
    let before = live_summary_ids(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    );

    // A new public item in base changes its interface.
    let file = project.file("base/src/lib.rs");
    file.write("pub fn first() -> u32 { 1 }\npub struct Second;\n")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    prepare_rust_for_test(&updated);
    let warm = take_derive_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        ),
    );
    let warm_text = describe(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        ),
        &warm,
    );
    assert!(
        !warm_text
            .iter()
            .any(|line| line.starts_with("leaf_unit:lib ")),
        "no derive of leaf: {warm_text:#?}"
    );
    let after = live_summary_ids(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        ),
    );
    assert_eq!(
        before["leaf_unit"], after["leaf_unit"],
        "leaf is not republished by a change to a crate it never names: {before:?} -> {after:?}"
    );
    assert_ne!(before["base_unit"], after["base_unit"]);
}

/// `deep` imports `Wanted` through `hub`'s glob re-exports (`pub use left::*; pub use
/// right::*;`, only `left` declares it), and through its own `pub use hub::api` plus a
/// `crate::api::Wanted` path. `shadow` imports a name that `hub2` declares locally while its
/// glob target `left` also declares it: the glob target must stay out of the frontier.
fn glob_seed_project() -> BuiltInlineTestProject {
    let package = |name: &str, dependencies: &[&str]| {
        let mut text =
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\n");
        for dependency in dependencies {
            text.push_str(&format!("{dependency}={{path='../{dependency}'}}\n"));
        }
        text
    };
    InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['left','right','hub','hub2','deep','rel','shadow','leaf2','shadowed','actual','alias','cyc','als']\nresolver='2'\n")
        .file("left/Cargo.toml", package("left", &[]))
        .file("right/Cargo.toml", package("right", &[]))
        .file("hub/Cargo.toml", package("hub", &["left", "right"]))
        .file("hub2/Cargo.toml", package("hub2", &["left"]))
        .file("deep/Cargo.toml", package("deep", &["hub"]))
        .file("rel/Cargo.toml", package("rel", &["hub"]))
        .file("shadow/Cargo.toml", package("shadow", &["hub2"]))
        .file("leaf2/Cargo.toml", package("leaf2", &[]))
        .file("shadowed/Cargo.toml", package("shadowed", &["leaf2"]))
        .file("actual/Cargo.toml", package("actual", &[]))
        .file("alias/Cargo.toml", package("alias", &["shadowed", "actual"]))
        .file("cyc/Cargo.toml", package("cyc", &["hub"]))
        // Two imports bind `a`, each expanding it to itself plus a suffix: the seed walk
        // must stop on its step budget instead of branching without bound.
        .file("cyc/src/lib.rs", "use a::x as a;\nuse a::y as a;\nuse a::z;\n")
        .file("als/Cargo.toml", package("als", &["hub"]))
        // A crate-root alias of a dependency, reached through a crate-relative path.
        .file("als/src/lib.rs", "use hub as h;\nuse crate::h::Wanted;\npub fn w(_: Wanted) {}\n")
        .file("leaf2/src/lib.rs", "pub struct Api;\n")
        .file("shadowed/src/lib.rs", "pub use leaf2::Api;\n")
        .file("actual/src/lib.rs", "pub struct Api;\n")
        // `extern crate actual as shadowed;` replaces the manifest `shadowed` for this
        // crate, so `shadowed::Api` is `actual`'s and `leaf2` must stay out of the seed.
        .file("alias/src/lib.rs", "extern crate actual as shadowed;\nuse shadowed::Api;\npub fn a(_: Api) {}\n")
        .file("left/src/lib.rs", "pub struct Wanted;\npub struct Local;\n")
        .file("right/src/lib.rs", "pub struct Unrelated;\n")
        .file("hub/src/lib.rs", "pub use left::*;\npub use right::*;\npub mod api { pub use left::*; }\n")
        .file("hub2/src/lib.rs", "pub use left::*;\npub struct Local;\n")
        // Several modules import the same dependency path: the seed reads its rows once.
        .file("deep/src/lib.rs", "use hub::Wanted;\npub fn f(_: Wanted) {}\nmod m1 { use hub::Wanted; pub fn a(_: Wanted) {} }\nmod m2 { use hub::Wanted; pub fn b(_: Wanted) {} }\n")
        .file("rel/src/lib.rs", "pub use hub::api;\npub mod user {\n    use crate::api::Wanted;\n    pub fn g(_: Wanted) {}\n}\n")
        .file("shadow/src/lib.rs", "use hub2::Local;\npub fn h(_: Local) {}\n")
        .build()
}

#[test]
#[hardwon(
    "#14219: the frontier seed missed crates reached through glob re-exports and crate-relative imports"
)]
fn capture_follows_globs_and_relative_heads_and_stays_precise() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = glob_seed_project();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let events = take_derive_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    );
    let text = describe(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
        &events,
    );
    let find = |name: &str| {
        events
            .iter()
            .find(|event| {
                crate_label(
                    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                        workspace.store().unwrap().as_ref(),
                    ),
                    &event.consumer,
                ) == name
            })
            .unwrap_or_else(|| panic!("{name} derived: {text:#?}"))
    };
    // (i) a name only a glob supplies, (ii) a crate:: path through the consumer's own
    // re-export: capture transitive providers on demand.
    for name in [
        "deep:lib",
        "rel:lib",
        "shadow:lib",
        "alias:lib",
        "cyc:lib",
        "als:lib",
    ] {
        let event = find(name);
        assert!(event.passes <= 2, "{name}: {text:#?}");
    }
    let frontier = |name: &str| -> Vec<String> {
        find(name)
            .frontier
            .iter()
            .map(|key| {
                crate_label(
                    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                        workspace.store().unwrap().as_ref(),
                    ),
                    key,
                )
            })
            .collect()
    };
    // (iii) `right` is a glob target without `Wanted`: neither seeded nor recorded.
    assert!(
        !frontier("deep:lib").contains(&"right:lib".to_owned()),
        "{text:#?}"
    );
    assert!(
        frontier("deep:lib").contains(&"left:lib".to_owned()),
        "{text:#?}"
    );
    // (iv) hub2 declares `Local` itself, which shadows the glob's `left::Local`.
    assert!(
        !frontier("shadow:lib").contains(&"left:lib".to_owned()),
        "{text:#?}"
    );
    // An extern-crate alias shadows the manifest `shadowed`: its re-export target is not
    // part of what `alias` demands.
    assert!(
        !frontier("alias:lib").contains(&"leaf2:lib".to_owned()),
        "{text:#?}"
    );
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    assert_eq!(
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref()
            )
        ),
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
    assert_eq!(
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref()
            )
        ),
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
}

#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn staged_rust_snapshot(store: &ConcreteAnalyzerStore) -> WorkspaceSnapshotId {
    store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'",
            [],
            |row| {
                Ok(WorkspaceSnapshotId {
                    workspace_id: brokk_bifrost_store::analyzer::store::WorkspaceId(row.get(0)?),
                    lang: "rust".into(),
                    generation: brokk_bifrost_store::analyzer::store::GenerationId::from_persisted(
                        row.get(1)?,
                    ),
                    revision: row.get(2)?,
                })
            },
        )
        .unwrap()
}

#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn staged_rust_lookup(store: &ConcreteAnalyzerStore) -> Vec<u8> {
    store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT s.lookup_digest FROM resolution_unit_summaries s
             JOIN resolution_unit_summary_versions v USING(summary_id)
             WHERE v.lang='rust' AND v.valid_until IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn combined_rust_workers_reuse_connections_after_hit_and_production() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    use brokk_bifrost_store::analyzer::store::rust_unit_summaries::set_rust_worker_connection_hook_for_test;
    use std::sync::{Arc, Mutex};

    const CHILD: &str = "BIFROST_RUST_REUSE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "engine_tests::rust_crates::tests::combined_rust_workers_reuse_connections_after_hit_and_production", "--nocapture"])
            .env(CHILD, "1").env("BIFROST_PARALLELISM", "1").env("RAYON_NUM_THREADS", "1")
            .output().unwrap();
        assert!(output.status.success(), "stdout: {}\nstderr: {}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"), "stdout: {}\nstderr: {}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        return;
    }
    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['a','b','c','d']\nresolver='2'\n")
        .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
        .file("a/src/lib.rs", "pub struct A;\n")
        .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n")
        .file("b/src/lib.rs", "pub struct B;\n")
        .file("c/Cargo.toml", "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n")
        .file("c/src/lib.rs", "pub struct C;\n")
        .file("d/Cargo.toml", "[package]\nname='d'\nversion='0.1.0'\nedition='2021'\n")
        .file("d/src/lib.rs", "pub struct D;\n").build();
    let workspace = WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), AnalyzerConfig::default()).unwrap();
    prepare_rust_for_test(&workspace);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(workspace.store().unwrap().as_ref());
    let observed = Arc::new(Mutex::new(Vec::new()));
    let captured = observed.clone();
    let opens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = opens.clone();
    set_rust_worker_connection_hook_for_test(Some(Arc::new(move |conn, attached| {
        let id = match conn.query_row("SELECT test_rust_worker_connection_id()", [], |row| row.get::<_, i64>(0)) {
            Ok(id) => id,
            Err(_) => {
                let id = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst) as i64 + 1;
                conn.create_scalar_function("test_rust_worker_connection_id", 0, rusqlite::functions::FunctionFlags::SQLITE_UTF8, move |_| Ok(id))?;
                id
            }
        };
        captured.lock().unwrap().push((id, attached));
        Ok(())
    })));
    take_s1_events_for_test(store);
    let before = opens.load(std::sync::atomic::Ordering::SeqCst);
    let report = store.reconcile_rust_crates(&staged_rust_snapshot(store)).unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    let hits = events.iter().filter(|event| matches!(event, S1Event::Hit(_))).count();
    let hits_reads = std::mem::take(&mut *observed.lock().unwrap());
    assert!(hits >= 2 && hits_reads.len() >= 2 && hits_reads.iter().all(|(_, attached)| !attached), "{events:?} {hits_reads:?}");
    assert!(opens.load(std::sync::atomic::Ordering::SeqCst) - before <= 1, "{hits_reads:?}");
    assert!(hits_reads.windows(2).any(|pair| pair[0].0 == pair[1].0), "{hits_reads:?}");

    store.conn.execute_fixture(|conn| { conn.execute("DELETE FROM rust_content_frontiers", [])?; Ok::<_, rusqlite::Error>(()) }).unwrap();
    let before = opens.load(std::sync::atomic::Ordering::SeqCst);
    let report = store.reconcile_rust_crates(&staged_rust_snapshot(store)).unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    let produced = std::mem::take(&mut *observed.lock().unwrap());
    assert!(events.iter().filter(|event| matches!(event, S1Event::ExporterStarted(_))).count() >= 2, "{events:?}");
    assert!(opens.load(std::sync::atomic::Ordering::SeqCst) - before <= 1, "{produced:?}");
    assert!(produced.windows(2).any(|pair| pair[0].1 && pair[0].0 == pair[1].0), "{produced:?}");
    set_rust_worker_connection_hook_for_test(None);
}

#[test]
#[hardwon("#21193: an attested S1 hit needlessly filled the Rust unit selection")]
fn rust_staged_s1_hit_skips_export_and_summary_and_repairs_lost_proof() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='s1_seam'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "pub struct Original;\npub fn get() -> crate::Original { Original }",
        )
        .build();
    let config = AnalyzerConfig::default();
    let open = || {
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone()).unwrap()
    };
    let definition = |workspace: &WorkspaceAnalyzer| {
        let answer = crate::searchtools::get_definitions_by_location(
            workspace.analyzer(),
            crate::searchtools::GetDefinitionParams {
                references: vec![crate::searchtools::DefinitionReferenceQuery {
                    path: "src/lib.rs".into(),
                    line: Some(2),
                    column: Some(25),
                }],
            },
        );
        assert_eq!(answer.results[0].status, "resolved", "{answer:?}");
        assert_eq!(answer.results[0].definitions.len(), 1, "{answer:?}");
        serde_json::to_value(answer).unwrap()
    };
    let fresh_original = project.certified_workspace_analyzer(config.clone());
    prepare_rust_for_test(&fresh_original);
    let original_definition = definition(&fresh_original);
    let first = open();
    prepare_rust_for_test(&first);
    let original = export_answers(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            first.store().unwrap().as_ref(),
        ),
    );
    drop(first);

    let reopened = open();
    prepare_rust_for_test(&reopened);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        reopened.store().unwrap().as_ref(),
    );
    let before = staged_rust_lookup(store);
    take_s1_events_for_test(store);
    let reservations = brokk_bifrost_store::analyzer::store::rust_unit_summaries::stage_reservations_for_test(store.db_path().unwrap());
    let stage_attaches = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed_attaches = stage_attaches.clone();
    *store.batch_summary_listener.lock().unwrap() = Some(std::sync::Arc::new(move |event| {
        if let brokk_bifrost_core::cache_db::sql_profile::ListenerEvent::Statement { sql: Some(sql), .. } = event
            && sql.starts_with("ATTACH DATABASE ?1 AS rust_summary_staging")
        {
            observed_attaches.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }));
    // The currency certificate can skip the scheduler entirely on reopen.
    // Run the full staged turn to observe the actual candidate and barrier.
    let (probes_before, fills_before) = store.rust_pinned_selection_counts_for_test();
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let (probes_after, fills_after) = store.rust_pinned_selection_counts_for_test();
    assert_eq!((probes_after - probes_before, fills_after - fills_before), (1, 0));
    let events = take_s1_events_for_test(store);
    let [S1Event::Hit(unit)] = events.as_slice() else {
        panic!("expected a staged hit with no exporter or summary starts: {events:?}");
    };
    assert_eq!(stage_attaches.load(std::sync::atomic::Ordering::Relaxed), 0, "an attested turn must not attach a staging file");
    assert_eq!(brokk_bifrost_store::analyzer::store::rust_unit_summaries::stage_reservations_for_test(store.db_path().unwrap()), reservations, "an attested turn must not reserve a staging file");
    *store.batch_summary_listener.lock().unwrap() = None;
    assert_eq!(staged_rust_lookup(store), before);
    assert_eq!(export_answers(store), original);
    assert_eq!(definition(&reopened), original_definition);

    store
        .conn
        .execute_fixture(|conn| {
            conn.execute("DELETE FROM rust_content_frontiers", [])?;
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    assert_eq!(
        events,
        [S1Event::ExporterStarted(*unit), S1Event::Refused(*unit)]
    );
    assert_eq!(export_answers(store), original);
    assert_eq!(definition(&reopened), original_definition);
    assert_eq!(staged_rust_lookup(store), before);

    let file = project.file("src/lib.rs");
    file.write("pub struct Changed;\npub fn get() -> crate::Changed { Changed }")
        .unwrap();
    let changed = reopened.update(&BTreeSet::from([file]));
    prepare_rust_for_test(&changed);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        changed.store().unwrap().as_ref(),
    );
    let events = take_s1_events_for_test(store);
    assert!(
        events.contains(&S1Event::ExporterStarted(*unit)),
        "{events:?}"
    );
    assert!(
        events.contains(&S1Event::SummaryDeriveStarted(*unit)),
        "{events:?}"
    );
    assert!(!events.contains(&S1Event::Hit(*unit)), "{events:?}");
    assert_ne!(staged_rust_lookup(store), before);
    let edited = export_answers(store);
    assert_ne!(edited, original);
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    assert_eq!(
        edited,
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
    assert_ne!(definition(&changed), original_definition);
    assert_eq!(definition(&changed), definition(&fresh));
}

#[test]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn rust_scheduled_s1_declared_reads_match_the_worker_until_a_body_edit() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    use brokk_bifrost_store::analyzer::store::rust_unit_summaries::declared_input_key_for_test;

    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='s1_declared'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file("src/lib.rs", "mod child; pub use child::value;")
        .file("src/child.rs", "pub fn value() -> u8 { 1 }")
        .build();
    let workspace = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&workspace);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let before = staged_rust_lookup(store);
    take_s1_events_for_test(store);
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    let [S1Event::Hit(unit)] = events.as_slice() else {
        panic!("expected the writer to settle the early declaration without deriving: {events:?}");
    };
    assert_eq!(staged_rust_lookup(store), before);

    let fold_key = declared_input_key_for_test("rust-case-fold-candidates", unit);
    let fold_digest = |store: &ConcreteAnalyzerStore| -> Vec<u8> {
        store
            .read_conn()
            .unwrap()
            .query_row(
                "SELECT reads.digest FROM resolution_unit_summary_reads reads
             JOIN resolution_unit_summary_versions version USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL
               AND version.unit_key=?1 AND reads.key_digest=?2",
                rusqlite::params![unit.as_slice(), fold_key.as_slice()],
                |row| row.get(0),
            )
            .unwrap()
    };
    let old_fold_digest = fold_digest(store);

    let file = project.file("src/child.rs");
    file.write("pub fn value() -> u8 { 2 }").unwrap();
    let edited = workspace.update(&BTreeSet::from([file]));
    prepare_rust_for_test(&edited);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        edited.store().unwrap().as_ref(),
    );
    let events = take_s1_events_for_test(store);
    assert!(
        events.contains(&S1Event::ExporterStarted(*unit)),
        "{events:?}"
    );
    assert!(
        events.contains(&S1Event::SummaryDeriveStarted(*unit)),
        "{events:?}"
    );
    assert!(!events.contains(&S1Event::Hit(*unit)), "{events:?}");
    assert_ne!(fold_digest(store), old_fold_digest);
    assert_ne!(staged_rust_lookup(store), before);
}

#[test]
#[hardwon(
    "#11173: the summary barrier refused a detached hit after the Cargo retry loop had finished"
)]
fn rust_detached_s1_writer_refusal_retries_export_once() {
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};

    let project = InlineTestProject::new()
        .with_git()
        .file("detached.rs", "pub struct Original;")
        .build();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let (snapshot, unit) = store.conn.execute_fixture(|conn| -> Result<_> {
        let snapshot = conn.query_row(
            "SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'",
            [],
            |row| {
                Ok(WorkspaceSnapshotId {
                    workspace_id: brokk_bifrost_store::analyzer::store::WorkspaceId(row.get(0)?),
                    lang: "rust".into(),
                    generation: brokk_bifrost_store::analyzer::store::GenerationId::from_persisted(row.get(1)?),
                    revision: row.get(2)?,
                })
            },
        )?;
        let unit = conn.query_row(
            "SELECT f.consumer_unit FROM rust_content_frontiers f
             JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
             JOIN resolution_unit_summaries s USING(summary_id)
             WHERE t.target_kind='detached' AND s.complete=1",
            [],
            |row| row.get::<_, [u8; 32]>(0),
        )?;
        assert_eq!(conn.execute(
            "UPDATE rust_content_frontiers SET publication_context=zeroblob(32) WHERE consumer_unit=?1",
            [unit.as_slice()],
        )?, 1);
        Ok((snapshot, unit))
    }).unwrap();
    take_s1_events_for_test(store);

    let before = export_answers(store);
    let report = store.reconcile_rust_crates(&snapshot).unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    assert_eq!(
        take_s1_events_for_test(store),
        [S1Event::ReplayRefused(unit), S1Event::ExporterStarted(unit)]
    );
    assert_eq!(export_answers(store), before);

    let db_path = store
        .conn
        .execute_fixture(|conn| Ok::<_, rusqlite::Error>(conn.path().map(std::path::PathBuf::from)))
        .unwrap()
        .expect("the detached test store is file-backed");
    let reservations = brokk_bifrost_store::analyzer::store::rust_unit_summaries::stage_reservations_for_test(&db_path);
    let stage_attaches = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed_attaches = stage_attaches.clone();
    *store.batch_summary_listener.lock().unwrap() = Some(std::sync::Arc::new(move |event| {
        if let brokk_bifrost_core::cache_db::sql_profile::ListenerEvent::Statement { sql: Some(sql), .. } = event
            && sql.starts_with("ATTACH DATABASE ?1 AS rust_summary_staging")
        {
            observed_attaches.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }));
    let report = store.reconcile_rust_crates(&snapshot).unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    assert_eq!(take_s1_events_for_test(store), [S1Event::Hit(unit)]);
    *store.batch_summary_listener.lock().unwrap() = None;
    assert_eq!(stage_attaches.load(std::sync::atomic::Ordering::Relaxed), 0, "an attested detached turn must not attach a staging file");
    assert_eq!(brokk_bifrost_store::analyzer::store::rust_unit_summaries::stage_reservations_for_test(&db_path), reservations, "an attested detached turn must not reserve a staging file");
}

/// `units` crates in a dependency chain: `p0` declares `f`, each later crate re-exports it.
fn carried_chain_project(units: usize) -> BuiltInlineTestProject {
    let members = (0..units)
        .map(|index| format!("'p{index}'"))
        .collect::<Vec<_>>()
        .join(",");
    let mut project = InlineTestProject::new().with_git().file(
        "Cargo.toml",
        format!("[workspace]\nmembers=[{members}]\nresolver='2'\n"),
    );
    for index in 0..units {
        let dependency = if index > 0 {
            format!("[dependencies]\np{0}={{path='../p{0}'}}\n", index - 1)
        } else {
            String::new()
        };
        project = project
            .file(
                format!("p{index}/Cargo.toml"),
                format!(
                    "[package]\nname='p{index}'\nversion='0.1.0'\nedition='2021'\n{dependency}"
                ),
            )
            .file(
                format!("p{index}/src/lib.rs"),
                if index == 0 {
                    "pub fn f() -> u8 { 1 }\n".to_owned()
                } else {
                    format!("pub use p{}::f;\n", index - 1)
                },
            );
    }
    project.build()
}

/// Batch iterations and VM steps of the carried-reuse statement for a body edit at the
/// base of a chain, and whether the warm answers equal a fresh derive.
fn carried_reuse_chain_cost(units: usize) -> (u64, u64) {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_unit_summaries::take_carried_reuse_batch_stats_for_test;
    let project = carried_chain_project(units);
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let _ = take_carried_reuse_batch_stats_for_test(store_of(&workspace));
    let base = project.file("p0/src/lib.rs");
    base.write("pub fn f() -> u8 { 2 }\n").unwrap();
    let updated = workspace.update(&BTreeSet::from([base]));
    prepare_rust_for_test(&updated);
    let stats = take_carried_reuse_batch_stats_for_test(store_of(&updated));
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    assert_eq!(
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
    assert_eq!(
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        ),
        "an interface-preserving edit keeps every derived answer"
    );
    stats
}

#[test]
#[hardwon(
    "#14219: the carried-reuse batch re-evaluated every candidate and the blocked closure on each iteration, quadratic on a chain"
)]
fn carried_reuse_batch_cost_is_linear_in_chain_depth() {
    let (short_iterations, short_steps) = carried_reuse_chain_cost(12);
    let (long_iterations, long_steps) = carried_reuse_chain_cost(24);
    eprintln!(
        "CARRIED REUSE: 12 -> {short_iterations} iterations {short_steps} steps; 24 -> {long_iterations} iterations {long_steps} steps"
    );
    assert!(
        short_iterations >= 10,
        "the chain settles one consumer per iteration: {short_iterations}"
    );
    // Linear work doubles with the chain; quadratic work quadruples.
    assert!(
        long_steps < short_steps * 3,
        "work grew faster than linearly: 12 -> {short_steps}, 24 -> {long_steps}"
    );
}

#[test]
#[hardwon(
    "#14219: an edition-2015 head naming a local module was seeded as the same-named dependency"
)]
fn a_head_the_scope_binds_locally_does_not_seed_the_same_named_dependency() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    // `old` is edition 2015: `use facade::Item` names its own `mod facade`, though a
    // dependency of the same name re-exports `Item` from `leaf`. The dependency's route
    // must not seed `leaf`, which `old` never reads.
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['leaf','facade','old']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf/src/lib.rs", "pub struct Item;\n")
        .file("facade/Cargo.toml", "[package]\nname='facade'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf={path='../leaf'}\n")
        .file("facade/src/lib.rs", "pub use leaf::Item;\n")
        .file("old/Cargo.toml", "[package]\nname='old'\nversion='0.1.0'\nedition='2015'\n[dependencies]\nfacade={path='../facade'}\n")
        .file("old/src/lib.rs", "mod facade { pub struct Item; }\nuse facade::Item;\npub fn f(_: Item) {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let frontier = |workspace: &WorkspaceAnalyzer| {
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            ),
        )
        .into_iter()
        .find(|(name, ..)| name == "old:lib")
        .unwrap()
        .2
    };
    assert!(
        !frontier(&workspace).contains(&"leaf:lib".to_owned()),
        "{:?}",
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref()
            )
        )
    );
    let edit = project.file("facade/src/lib.rs");
    edit.write("pub use leaf::Item;\npub fn extra() {}\n")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([edit]));
    prepare_rust_for_test(&updated);
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    assert_eq!(
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
    assert_eq!(
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
}

#[test]
#[hardwon(
    "#14219: the frontier seed ran an import query per member blob for crates with no workspace dependency"
)]
fn a_crate_without_workspace_dependencies_has_no_foreign_frontier() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    // `solo` has no dependency and `detached` is a crate with its own workspace root.
    let standalone = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['solo']\nexclude=['detached']\nresolver='2'\n")
        .file("solo/Cargo.toml", "[package]\nname='solo'\nversion='0.1.0'\nedition='2021'\n")
        .file("solo/src/lib.rs", "use std::collections::HashMap;\npub mod inner { pub use std::fmt::Debug; }\npub fn f(_: HashMap<u8, u8>) {}\n")
        .file("detached/Cargo.toml", "[package]\nname='detached'\nversion='0.1.0'\nedition='2021'\n[workspace]\n")
        .file("detached/src/lib.rs", "use std::collections::HashSet;\npub fn g(_: HashSet<u8>) {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(standalone.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let events = take_derive_events_for_test(store);
    assert!(!events.is_empty(), "the standalone crates derive");
    assert!(
        events.iter().all(|event| event.restarts.is_empty()),
        "{events:?}"
    );
    let frontiers = recorded_frontiers(store);
    assert!(
        frontiers
            .iter()
            .all(|(_, _, providers)| providers.is_empty()),
        "{frontiers:?}"
    );
    let fresh = standalone.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    assert_eq!(export_answers(store), export_answers(store_of(&fresh)));
    assert_eq!(frontiers, recorded_frontiers(store_of(&fresh)));
}

#[test]
#[hardwon(
    "#14219: bootstrap-reader witnesses of seeded units made the recorded frontier depend on seeding"
)]
fn a_glob_consumer_naming_nothing_keeps_warm_and_cold_frontiers_equal() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    // `fnlocal` globs `hub` and names nothing from it. Whatever the seed admits, the
    // recorded frontier is what the derivation's own routes reach, so an edit to `left`
    // leaves the warm frontier equal to a cold derive.
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['left','hub','fnlocal']\nresolver='2'\n")
        .file("left/Cargo.toml", "[package]\nname='left'\nversion='0.1.0'\nedition='2021'\n")
        .file("left/src/lib.rs", "pub struct Wanted;\n")
        .file("hub/Cargo.toml", "[package]\nname='hub'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleft={path='../left'}\n")
        .file("hub/src/lib.rs", "pub use left::*;\n")
        .file("fnlocal/Cargo.toml", "[package]\nname='fnlocal'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nhub={path='../hub'}\n")
        .file("fnlocal/src/lib.rs", "use hub::*;\npub fn f() {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let edit = project.file("left/src/lib.rs");
    edit.write("pub struct Wanted;\npub struct Other;\n")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([edit]));
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        ),
        "warm and cold frontiers agree after an edit to the speculative unit"
    );
    assert_eq!(
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn rust_workspace_id(store: &ConcreteAnalyzerStore) -> String {
    store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT workspace_id FROM workspace_heads WHERE lang='rust'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// `pairs` providers `p{i}` declaring `f`, each re-exported by its own consumer `c{i}`.
fn certificate_pairs_project(pairs: usize) -> BuiltInlineTestProject {
    let members = (0..pairs)
        .flat_map(|index| [format!("'p{index}'"), format!("'c{index}'")])
        .collect::<Vec<_>>()
        .join(",");
    let mut project = InlineTestProject::new().with_git().file(
        "Cargo.toml",
        format!("[workspace]\nmembers=[{members}]\nresolver='2'\n"),
    );
    for index in 0..pairs {
        project = project
            .file(
                format!("p{index}/Cargo.toml"),
                format!("[package]\nname='p{index}'\nversion='0.1.0'\nedition='2021'\n"),
            )
            .file(format!("p{index}/src/lib.rs"), "pub fn f() -> u8 { 1 }\n")
            .file(
                format!("c{index}/Cargo.toml"),
                format!(
                    "[package]\nname='c{index}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\np{index}={{path='../p{index}'}}\n"
                ),
            )
            .file(format!("c{index}/src/lib.rs"), format!("pub use p{index}::f;\n"));
    }
    project.build()
}

/// Warm-path costs of one update that edits every provider's body, keeping its
/// interface: (certificates, membership VM steps) of the family shortcut and
/// (carried selection, proven owners) VM steps of the carried-reuse setup. The
/// warm result must equal a fresh derive.
fn family_certificate_cost(pairs: usize) -> ((u64, u64), (u64, u64)) {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::take_warm_path_stats_for_test;
    let project = certificate_pairs_project(pairs);
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    // The counters are kept per workspace, so parallel tests never mix samples.
    let workspace_id = rust_workspace_id(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    );
    let _ = take_warm_path_stats_for_test(&workspace_id);
    let files: BTreeSet<_> = (0..pairs)
        .map(|index| {
            let file = project.file(format!("p{index}/src/lib.rs"));
            file.write("pub fn f() -> u8 { 2 }\n").unwrap();
            file
        })
        .collect();
    let updated = workspace.update(&files);
    prepare_rust_for_test(&updated);
    let [certificates, membership, carried, proven, ..] =
        take_warm_path_stats_for_test(&workspace_id);
    let stats = ((certificates, membership), (carried, proven));
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    assert_eq!(
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        ),
        "pairs={pairs}: incremental vs fresh frontier rows and content keys"
    );
    assert_eq!(
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        ),
        "pairs={pairs}: an interface-preserving edit keeps every derived answer"
    );
    stats
}

#[test]
#[hardwon(
    "#14219: the family shortcut searched the whole certificate array for every changed provider-reader row, quadratic in changed providers"
)]
fn family_certificate_membership_is_linear_in_changed_providers() {
    let costs: Vec<_> = [1, 8, 64]
        .into_iter()
        .map(|pairs| (pairs, family_certificate_cost(pairs)))
        .collect();
    eprintln!("FAMILY CERTIFICATES (pairs, (certificates, membership VM steps)): {costs:?}");
    for &(pairs, ((certificates, steps), _)) in &costs {
        assert!(
            certificates >= pairs as u64 && steps > 0,
            "pairs={pairs}: every interface-preserving provider transition is certified: {costs:?}"
        );
    }
    let steps_8 = costs[1].1.0.1;
    let steps_64 = costs[2].1.0.1;
    // Eight times the providers: linear work measures about 8x; a per-row scan
    // measured 16.1x here, because the linear part still dominates at 8.
    assert!(
        steps_64 < steps_8 * 12,
        "membership work grew faster than linearly: {costs:?}"
    );
}

/// Family-comparison VM steps of one update that edits a function body in a
/// provider declaring `declarations` functions in one file, which moves every
/// export's blob coordinate and keeps the interface. The warm result must
/// equal a fresh derive.
fn body_edit_family_diff_cost(declarations: usize) -> (u64, u64) {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::take_warm_path_stats_for_test;
    let source = |first: u8| {
        (0..declarations)
            .map(|index| {
                let value = if index == 0 { first } else { 1 };
                format!("pub fn f{index}() -> u8 {{ {value} }}\n")
            })
            .collect::<String>()
    };
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['p','c']\nresolver='2'\n")
        .file("p/Cargo.toml", "[package]\nname='p'\nversion='0.1.0'\nedition='2021'\n")
        .file("p/src/lib.rs", source(1))
        .file("c/Cargo.toml", "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\np={path='../p'}\n")
        .file("c/src/lib.rs", "pub use p::*;\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let workspace_id = rust_workspace_id(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    );
    let _ = take_warm_path_stats_for_test(&workspace_id);
    let file = project.file("p/src/lib.rs");
    file.write(source(2)).unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    prepare_rust_for_test(&updated);
    let [certificates, _, _, _, steps, ..] = take_warm_path_stats_for_test(&workspace_id);
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    assert_eq!(
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        ),
        "declarations={declarations}: incremental vs fresh frontier rows and content keys"
    );
    assert_eq!(
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
        ),
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        ),
        "declarations={declarations}: a body edit keeps every derived answer"
    );
    (certificates, steps)
}

#[test]
#[hardwon(
    "#14219: certifying a body edit scanned every change bucket for every export selector, quadratic in a file's declarations"
)]
fn body_edit_family_comparison_is_linear_in_declarations() {
    let costs: Vec<_> = [1, 8, 64, 128]
        .into_iter()
        .map(|declarations| (declarations, body_edit_family_diff_cost(declarations)))
        .collect();
    eprintln!("BODY EDIT FAMILY DIFF (declarations, (certificates, VM steps)): {costs:?}");
    for &(declarations, (certificates, steps)) in &costs {
        assert!(
            certificates >= 1 && steps > 0,
            "declarations={declarations}: the interface-preserving body edit is compared and certified: {costs:?}"
        );
    }
    let [steps_8, steps_64, steps_128] = [1, 2, 3].map(|index| costs[index].1.1);
    // Eight times the declarations measures 7.0x when linear; scanning every
    // bucket per selector measured 15.7x. Doubling measures 2.0x when linear;
    // a name key that read its whole module measured 2.75x.
    assert!(
        steps_64 < steps_8 * 12 && steps_128 * 4 < steps_64 * 10,
        "family comparison work grew faster than linearly: {costs:?}"
    );
}

#[test]
#[hardwon(
    "#14219: carried-reuse setup scanned every staged pass read and every proof owner per carried unit, quadratic in the workspace"
)]
fn carried_reuse_setup_is_linear_in_carried_units() {
    let costs: Vec<_> = [1, 8, 64]
        .into_iter()
        .map(|pairs| (pairs, family_certificate_cost(pairs).1))
        .collect();
    eprintln!("CARRIED SETUP (pairs, (carried selection, proven owners) VM steps): {costs:?}");
    for &(pairs, (carried, proven)) in &costs {
        assert!(
            carried > 0 && proven > 0,
            "pairs={pairs}: both statements ran: {costs:?}"
        );
    }
    // Eight times the units: linear work measures about 8x; a per-unit scan
    // measured 15.8x and 16.4x here, because the linear part still dominates
    // at 8.
    let ((carried_8, proven_8), (carried_64, proven_64)) = (costs[1].1, costs[2].1);
    assert!(
        carried_64 < carried_8 * 12,
        "carried selection grew faster than linearly: {costs:?}"
    );
    assert!(
        proven_64 < proven_8 * 12,
        "proven owners grew faster than linearly: {costs:?}"
    );
}

fn seed_import_project(unrelated_modules: usize) -> BuiltInlineTestProject {
    let mut lib = String::from(
        "use hub as h;\nuse hub::*;\nuse hub::inner::Thing as Renamed;\nuse crate::h::Wanted;\npub mod local { pub use hub::Wanted; }\npub fn accept(_: Renamed) {}\npub fn wanted(_: Wanted) {}\n",
    );
    for index in 0..unrelated_modules {
        lib.push_str(&format!("mod m{index};\n"));
    }
    let mut project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['hub','solo']\nresolver='2'\n")
        .file("hub/Cargo.toml", "[package]\nname='hub'\nversion='0.1.0'\nedition='2021'\n")
        .file("hub/src/lib.rs", "pub struct Wanted;\npub mod inner { pub struct Thing; }\n")
        .file("solo/Cargo.toml", "[package]\nname='solo'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nhub={path='../hub'}\n")
        .file("solo/src/lib.rs", lib);
    for index in 0..unrelated_modules {
        project = project.file(
            format!("solo/src/m{index}.rs"),
            // Each module is its own blob: identical text would share one.
            format!(
                "use std::fmt::Debug;\nuse std::collections::HashMap;\npub fn f{index}() {{}}\n"
            ),
        );
    }
    project.build()
}

#[test]
#[hardwon("#14219: seed_imports LEFT JOIN materialized the import-segment view per blob")]
fn native_import_aliases_resolve_with_unrelated_modules() {
    let answers = |unrelated: usize| {
        let project = seed_import_project(unrelated);
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let result = crate::searchtools::get_definitions_by_location(
            workspace.analyzer(),
            crate::searchtools::GetDefinitionParams {
                references: [6, 7]
                    .into_iter()
                    .map(|line| crate::searchtools::DefinitionReferenceQuery {
                        path: "solo/src/lib.rs".into(),
                        line: Some(line),
                        column: Some(20),
                    })
                    .collect(),
            },
        );
        for answer in &result.results {
            assert_eq!(answer.status, "resolved", "{result:?}");
            assert!(answer.completion.is_complete(), "{result:?}");
        }
        serde_json::to_value(result).unwrap()
    };
    assert_eq!(answers(0), answers(16));
}

#[test]
#[hardwon(
    "#14219: `use facade; use facade::Item;` treated the head as shadowed and missed the dependency's re-export provider"
)]
fn a_self_binding_of_the_extern_crate_keeps_the_head_a_dependency() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    // `facade` re-exports `Item` from `leaf`, which `reader` does not depend on. `reader`
    // imports the crate itself (a binding of the extern-prelude name) and then an item
    // through it: a capture restart must reach `leaf`. `local` really shadows the name
    // with its own module and must not capture `leaf2`.
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['leaf','leaf2','facade','facade2','reader','local']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf/src/lib.rs", "pub struct Item;\n")
        .file("leaf2/Cargo.toml", "[package]\nname='leaf2'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf2/src/lib.rs", "pub struct Item;\n")
        .file("facade/Cargo.toml", "[package]\nname='facade'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf={path='../leaf'}\n")
        .file("facade/src/lib.rs", "pub use leaf::Item;\n")
        .file("facade2/Cargo.toml", "[package]\nname='facade2'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf2={path='../leaf2'}\n")
        .file("facade2/src/lib.rs", "pub use leaf2::Item;\n")
        .file("reader/Cargo.toml", "[package]\nname='reader'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade={path='../facade'}\n")
        .file("reader/src/lib.rs", "use facade;\nuse facade::Item;\npub fn f(_: Item) {}\n")
        .file("local/Cargo.toml", "[package]\nname='local'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade2={path='../facade2'}\n")
        .file("local/src/lib.rs", "mod facade2 { pub struct Item; }\nuse facade2::Item;\npub fn g(_: Item) {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let events = take_derive_events_for_test(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    );
    let text = describe(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
        &events,
    );
    let reader = events
        .iter()
        .find(|event| {
            crate_label(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    workspace.store().unwrap().as_ref(),
                ),
                &event.consumer,
            ) == "reader:lib"
        })
        .unwrap_or_else(|| panic!("reader derived: {text:#?}"));
    assert_eq!(
        (reader.passes, reader.restarts.len()),
        (1, 0),
        "the provider is captured by promotion: {text:#?}"
    );
    assert!(
        reader
            .frontier
            .iter()
            .any(|key| crate_label(store_of(&workspace), key) == "leaf:lib")
    );
    let local = recorded_frontiers(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        ),
    )
    .into_iter()
    .find(|(name, ..)| name == "local:lib")
    .unwrap();
    assert!(!local.2.contains(&"leaf2:lib".to_owned()), "{local:?}");
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    assert_eq!(
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref()
            )
        ),
        recorded_frontiers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
    assert_eq!(
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref()
            )
        ),
        export_answers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref()
            )
        )
    );
}

fn value_reexport_project() -> BuiltInlineTestProject {
    InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['consumer','hub','val_crate']\nresolver='2'\n")
        .file("val_crate/Cargo.toml", "[package]\nname='val_crate'\nversion='0.1.0'\nedition='2021'\n")
        .file("val_crate/src/lib.rs", "pub fn api() -> u32 { 1 }\n")
        .file("hub/Cargo.toml", "[package]\nname='hub'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nval_crate={path='../val_crate'}\n")
        .file("hub/src/lib.rs", "pub mod api { pub struct Thing; }\npub use val_crate::api;\n")
        .file("consumer/Cargo.toml", "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nhub={path='../hub'}\n")
        .file("consumer/src/lib.rs", "use hub::api::Thing;\npub fn consume(_: Thing) {}\n")
        .build()
}

fn value_reexport_definition(
    workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
) -> serde_json::Value {
    let answer = crate::searchtools::get_definitions_by_location(
        workspace.analyzer(),
        crate::searchtools::GetDefinitionParams {
            references: vec![crate::searchtools::DefinitionReferenceQuery {
                path: "consumer/src/lib.rs".into(),
                line: Some(2),
                column: Some(20),
            }],
        },
    );
    assert_eq!(answer.results[0].status, "resolved", "{answer:?}");
    assert_eq!(answer.results[0].definitions.len(), 1, "{answer:?}");
    serde_json::to_value(answer).unwrap()
}

#[test]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
#[hardwon(
    "#15125: a value re-export sharing a module's name widened a type-path consumer's frontier"
)]
fn a_value_reexport_does_not_supply_an_intermediate_module() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::derivation::take_foreign_verification_events_for_test;
    let project = value_reexport_project();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    let definition = value_reexport_definition(&workspace);
    let store = store_of(&workspace);
    let cold = recorded_frontiers(store);
    let found: bool = store
        .read_conn()
        .unwrap()
        .query_row(
            "SELECT EXISTS(
            SELECT 1 FROM rust_resolution_unit_summary_import_routes i
            JOIN resolution_unit_summary_versions v USING(summary_id)
            JOIN rust_resolution_unit_summary_contexts owner USING(summary_id)
            JOIN resolution_unit_summary_versions target_v ON target_v.unit_key=i.target_unit_key
              AND target_v.workspace_id=v.workspace_id AND target_v.generation=v.generation
              AND target_v.lang='rust' AND target_v.valid_until IS NULL
            JOIN rust_resolution_unit_summary_contexts target ON target.summary_id=target_v.summary_id
            WHERE v.lang='rust' AND v.valid_until IS NULL AND owner.crate_name='consumer' AND target.crate_name='hub'
              AND i.namespace='type' AND i.bound_name='Thing'
              AND i.target_module_path='crate::api' AND i.target_name='Thing')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(found, "the type path resolves to hub's Thing");
    let consumer = cold
        .iter()
        .find(|(name, ..)| name == "consumer:lib")
        .unwrap();
    let _ = take_derive_events_for_test(store);
    let _ = take_foreign_verification_events_for_test(store);
    let file = project.file("val_crate/src/lib.rs");
    file.write("pub fn api() -> u32 { 2 }\npub mod changed {}\n")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    let events = take_derive_events_for_test(store_of(&updated));
    let warm_text = describe(store_of(&updated), &events);
    let verification: Vec<_> = take_foreign_verification_events_for_test(store_of(&updated))
        .into_iter()
        .filter(|event| crate_label(store_of(&updated), &event.consumer) == "consumer:lib")
        .map(|event| {
            (
                crate_label(store_of(&updated), &event.consumed),
                event.reader,
                event.skipped_unchanged,
            )
        })
        .collect();
    assert_eq!(
        consumer.2,
        ["hub:lib"],
        "cold={cold:#?}, warm events={warm_text:#?}, consumer verification={verification:#?}"
    );
    assert!(
        verification
            .iter()
            .all(|(name, ..)| name != "val_crate:lib"),
        "{verification:#?}"
    );
    assert!(
        warm_text
            .iter()
            .all(|line| !line.starts_with("consumer:lib ")),
        "{warm_text:#?}"
    );
    let fresh = project.certified_workspace_analyzer(config);
    assert_eq!(value_reexport_definition(&updated), definition);
    assert_eq!(value_reexport_definition(&fresh), definition);
    assert_eq!(
        recorded_frontiers(store_of(&updated)),
        recorded_frontiers(store_of(&fresh))
    );
    assert_eq!(
        export_answers(store_of(&updated)),
        export_answers(store_of(&fresh))
    );
}

#[test]
#[hardwon("#15125: reached aliases must promote their provider even for an empty lookup or glob")]
fn reached_module_aliases_preserve_negative_lookups_and_globs() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['consumer','glob','hub','leaf','unrelated_crate']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf/src/lib.rs", "pub mod api { pub struct Existing; pub struct Hidden; }\n")
        .file("unrelated_crate/Cargo.toml", "[package]\nname='unrelated_crate'\nversion='0.1.0'\nedition='2021'\n")
        .file("unrelated_crate/src/lib.rs", "pub struct Hidden;\n")
        .file("hub/Cargo.toml", "[package]\nname='hub'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf={path='../leaf'}\nunrelated_crate={path='../unrelated_crate'}\n")
        .file("hub/src/lib.rs", "pub use leaf::api;\npub use leaf::api::*;\npub use unrelated_crate;\nuse unrelated_crate::Hidden;\n")
        .file("consumer/Cargo.toml", "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nhub={path='../hub'}\n")
        .file("consumer/src/lib.rs", "pub use hub::{api::Missing, Hidden};\n")
        .file("glob/Cargo.toml", "[package]\nname='glob'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nhub={path='../hub'}\n")
        .file("glob/src/lib.rs", "pub use hub::api::*;\n")
        .build();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let events = take_derive_events_for_test(store);
    let cold = recorded_frontiers(store);
    for name in ["consumer:lib", "glob:lib"] {
        let event = events
            .iter()
            .find(|event| crate_label(store, &event.consumer) == name)
            .unwrap();
        assert_eq!(
            (event.passes, event.restarts.len()),
            (1, 0),
            "{:#?}",
            describe(store, &events)
        );
        assert!(
            event
                .frontier
                .iter()
                .any(|key| crate_label(store, key) == "leaf:lib")
        );
        let (_, _, providers) = cold.iter().find(|(unit, ..)| unit == name).unwrap();
        assert_eq!(providers, &["hub:lib", "leaf:lib"], "{cold:#?}");
    }
    let rows = export_answers(store);
    let exports = |name: &str, rows: &[(String, Vec<String>)], prefix: &str| {
        rows.iter()
            .any(|(unit, rows)| unit == name && rows.iter().any(|row| row.starts_with(prefix)))
    };
    assert!(
        exports("glob:lib", &rows, "crate|type|Existing|"),
        "{rows:#?}"
    );
    assert!(
        !exports("consumer:lib", &rows, "crate|type|Missing|"),
        "{rows:#?}"
    );
    assert!(
        !exports("consumer:lib", &rows, "crate|type|Hidden|"),
        "{rows:#?}"
    );

    let file = project.file("leaf/src/lib.rs");
    file.write("pub mod api { pub struct Existing; pub struct Hidden; pub struct Missing; }\n")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    prepare_rust_for_test(&updated);
    let fresh = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&fresh);
    let updated_rows = export_answers(store_of(&updated));
    assert!(
        exports("consumer:lib", &updated_rows, "crate|type|Missing|"),
        "{updated_rows:#?}"
    );
    assert!(
        !exports("consumer:lib", &updated_rows, "crate|type|Hidden|"),
        "{updated_rows:#?}"
    );
    assert_eq!(
        recorded_frontiers(store_of(&updated)),
        recorded_frontiers(store_of(&fresh))
    );
    assert_eq!(updated_rows, export_answers(store_of(&fresh)));
}

/// The solver arena and read witness (`LoadedAttempt`) are released before the
/// captured-witness copy is charged, so the two never peak together (#20069).
#[test]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn the_loaded_attempt_is_released_before_the_witness_copy_is_charged() {
    use brokk_bifrost_store::analyzer::store::rust_crates::derivation::derive_exports_with_selected_units_for_test;

    let project = value_reexport_project();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    let _ = value_reexport_definition(&workspace);
    let store = store_of(&workspace);
    let snapshot = staged_rust_snapshot(store);
    let conn = store.read_conn().unwrap();
    let selected = |name: &str| -> ([u8; 32], i64) {
        conn.query_row(
            "SELECT v.unit_key,v.summary_id FROM resolution_unit_summary_versions v
             JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
             WHERE t.crate_name=?1 AND t.target_kind='lib' AND v.valid_until IS NULL",
            [name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    };
    let (consumer, topology) = selected("consumer");
    let hub = selected("hub");
    let root = conn
        .query_row(
            "SELECT p.module_path,m.blob_id,p.scope_ordinal,m.rel_path,a.placement,p.parent_module_path
             FROM temp.rust_unit_summary_placements p
             JOIN rust_resolution_unit_summary_placement_attributes_surface a USING(summary_id,module_path,member_ordinal)
             JOIN rust_resolution_unit_summary_container_attributes c USING(summary_id,module_path)
             JOIN resolution_unit_summary_members m USING(summary_id,member_ordinal)
             WHERE p.summary_id=?1 AND c.kind='module' AND p.module_path='crate'",
            [topology],
            |row| {
                Ok(Member {
                    module_path: row.get(0)?,
                    blob_id: row.get(1)?,
                    scope: row.get(2)?,
                    rel_path: row.get(3)?,
                    placement: row.get(4)?,
                    parent_path: row.get(5)?,
                })
            },
        )
        .unwrap();
    drop(conn);
    let _ = take_derive_events_for_test(store);
    derive_exports_with_selected_units_for_test(
        store,
        &snapshot,
        consumer,
        std::slice::from_ref(&root),
        vec![("hub".into(), "normal", Some(hub.0))],
        &[hub],
    )
    .unwrap();
    let events = take_derive_events_for_test(store);
    assert!(
        events.iter().any(|event| event.consumer == consumer),
        "{events:#?}"
    );
    for event in events.iter().filter(|event| event.consumer == consumer) {
        assert!(
            event.witness_evidence_count > 0,
            "the selected dependency must produce witness evidence to copy: {event:#?}"
        );
        assert!(
            event.owner_bytes_at_witness_copy < event.owner_bytes_before_loaded_release,
            "the loaded arena's charge must be gone before the witness copy takes its first charge: {event:#?}"
        );
    }
}

#[test]
#[hardwon(
    "#15125: a selected but unpublished seed must not become an unavailable frontier provider"
)]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn an_unpublished_speculative_provider_stays_out_of_the_frontier() {
    use brokk_bifrost_store::analyzer::store::rust_crates::derivation::{
        derive_exports_with_selected_units_for_test, resolve_publications_for_test,
        take_selected_publication_events_for_test,
    };

    let project = value_reexport_project();
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let definition = value_reexport_definition(&workspace);
    assert!(definition.is_object(), "{definition:?}");
    let store = store_of(&workspace);
    let snapshot = staged_rust_snapshot(store);
    let conn = store.read_conn().unwrap();
    let selected = |name: &str| -> ([u8; 32], i64) {
        conn.query_row(
            "SELECT v.unit_key,v.summary_id FROM resolution_unit_summary_versions v
             JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
             WHERE v.lang='rust' AND t.crate_name=?1 AND t.target_kind='lib' AND v.valid_until IS NULL",
            [name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    };
    let (consumer, summary) = selected("consumer");
    let hub = selected("hub");
    let value_crate = selected("val_crate");
    let root = conn
        .query_row(
            "SELECT member.blob_id,scope.ordinal,member.rel_path FROM resolution_unit_summary_placements placement
         JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
         JOIN source_rust_module_scopes scope ON scope.blob_id=member.blob_id AND scope.ordinal=0 AND scope.parent_ordinal IS NULL
         WHERE placement.summary_id=?1 AND placement.container_path='' LIMIT 1",
            [summary],
            |row| {
                Ok(Member {
                    module_path: "crate".into(),
                    blob_id: row.get(0)?,
                    scope: row.get(1)?,
                    rel_path: row.get(2)?,
                    placement: "root".into(),
                    parent_path: None,
                })
            },
        )
        .unwrap();
    drop(conn);
    let derive = |selected: &[([u8; 32], i64)]| {
        derive_exports_with_selected_units_for_test(
            store,
            &snapshot,
            consumer,
            std::slice::from_ref(&root),
            vec![("hub".into(), "normal", Some(hub.0))],
            selected,
        )
        .unwrap()
    };
    let baseline = derive(&[hub]);
    assert!(
        baseline.answers["imports"]
            .iter()
            .any(|row| row.contains("Thing"))
    );
    assert_eq!(baseline.providers, [hub.0]);
    assert_eq!(baseline.witness_providers, BTreeSet::from([hub.0]));
    let published = derive(&[hub, value_crate]);
    assert_eq!(published.content_key, baseline.content_key, "unused speculative seed identity");
    assert_eq!(published, baseline, "published speculative unit");
    store
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "DELETE FROM rust_resolution_unit_summary_versions WHERE unit_key=?1",
                [value_crate.0.as_slice()],
            )
        })
        .unwrap();
    let _ = take_selected_publication_events_for_test(store);
    let unpublished = derive(&[hub, value_crate]);
    let events = take_selected_publication_events_for_test(store);
    assert!(
        events.iter().any(|event| event.consumer == consumer
            && event
                .resolved
                .iter()
                .any(|(key, _, publication)| *key == hub.0 && publication.is_some())
            && event
                .resolved
                .iter()
                .all(|(key, _, _)| *key != value_crate.0)
            && event
                .selected_unpublished
                .contains(&(value_crate.0, value_crate.1))),
        "{events:#?}"
    );
    assert_eq!(unpublished, baseline, "unpublished speculative unit");
    // A missing eligible summary makes the roster Unpublished and keeps path
    // placements closed: #[path] and include can mount outside the manifest.
    let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let answer = crate::searchtools::get_definitions_by_location(
        workspace.analyzer(),
        crate::searchtools::GetDefinitionParams {
            references: vec![crate::searchtools::DefinitionReferenceQuery {
                path: "consumer/src/lib.rs".into(),
                line: Some(2),
                column: Some(20),
            }],
        },
    );
    assert!(scope.captured_rust_placement_stop().is_some());
    drop(scope);
    assert_eq!(answer.results.len(), 1);
    let result = &answer.results[0];
    assert_eq!(
        result.completion.incomplete_reason(),
        Some(crate::searchtools::DefinitionLookupIncompleteReason::AnalysisFailure),
        "{answer:?}"
    );
    assert_eq!(result.status, "incomplete", "{answer:?}");
    assert!(result.definitions.is_empty(), "{answer:?}");
    assert_eq!(
        result
            .diagnostics
            .iter()
            .map(|diagnostic| (
                diagnostic.kind.as_str(),
                diagnostic.message.as_str(),
                diagnostic.claim.as_ref(),
            ))
            .collect::<Vec<_>>(),
        [(
            "native_unavailable",
            "selected Rust point operation is unavailable: MissingDefinitionUnit { reason: RustPlacementUnpublished, storage_language: \"rust\", persisted_relative_path: \"consumer/src/lib.rs\" }",
            None
        ), (
            "analysis_incomplete",
            "structured semantic evidence was incomplete: rust_placement_unpublished",
            None
        )],
        "{answer:?}"
    );
    assert_eq!(
        resolve_publications_for_test(&store.read_conn().unwrap(), &snapshot, &[value_crate])
            .unwrap(),
        [(value_crate.0, None)],
        "the definition query must observe the unpublished state"
    );
}

#[test]
#[hardwon(
    "#15125: same-count valid footprint mutation on a changed provider passed the family shortcut instead of failing StoreError::corrupt"
)]
fn family_shortcut_detects_same_count_footprint_corruption_on_cold_reopen() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use brokk_bifrost_store::analyzer::store::rust_crates::take_warm_path_stats_for_test;

    let make_project = || {
        InlineTestProject::new()
            .with_git()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['p','c']\nresolver='2'\n",
            )
            .file(
                "p/Cargo.toml",
                "[package]\nname='p'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("p/src/lib.rs", "pub fn f() -> u8 { 1 }\n")
            .file(
                "c/Cargo.toml",
                "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\np={path='../p'}\n",
            )
            .file("c/src/lib.rs", "pub use p::f;\n")
            .build()
    };

    // Baseline control: untampered cold reopen after a body-only edit to `p`
    // takes the family shortcut and succeeds cleanly.
    {
        let project = make_project();
        let config = AnalyzerConfig::default();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
                .unwrap();
        prepare_rust_for_test(&workspace);
        let workspace_id = rust_workspace_id(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            ),
        );
        let _ = take_warm_path_stats_for_test(&workspace_id);
        drop(workspace);
        project
            .file("p/src/lib.rs")
            .write("pub fn f() -> u8 { 2 }\n")
            .unwrap();
        let reopened =
            WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config).unwrap();
        prepare_rust_for_test(&reopened);
        let [certificates, membership, ..] = take_warm_path_stats_for_test(&workspace_id);
        assert!(
            certificates >= 1 && membership > 0,
            "body-only edit on cold reopen must take the family shortcut: certificates={certificates} membership={membership}"
        );
        drop(reopened);
    }

    // Tampered case: mutate one footprint row of consumer `c`'s changed provider
    // `p` in place with a different schema-valid value (same row count and PK).
    let project = make_project();
    let config = AnalyzerConfig::default();
    let workspace =
        WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
            .unwrap();
    prepare_rust_for_test(&workspace);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let workspace_id = rust_workspace_id(store);
    let _ = take_warm_path_stats_for_test(&workspace_id);
    store
        .conn
        .execute_fixture(|conn| -> Result<()> {
            let (reader_set_id, family, module_any, module_path, name_any, name): (
                i64,
                String,
                i64,
                String,
                i64,
                String,
            ) = conn.query_row(
                "SELECT x.reader_set_id, x.family, x.module_any, x.module_path, x.name_any, x.name
                 FROM rust_frontier_footprints_v3 x
                 JOIN rust_frontier_readers_v2 r USING(reader_set_id)
                 JOIN rust_frontier_providers p USING(provider_id)
                 JOIN rust_content_frontiers f USING(frontier_id)
                 JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
                 WHERE t.crate_name = 'c' AND (x.module_any = 0 OR x.name_any = 0)
                 ORDER BY x.reader_set_id, x.family, x.module_any, x.module_path, x.name_any, x.name
                 LIMIT 1",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )?;
            let updated = if module_any == 0 {
                conn.execute(
                    "UPDATE rust_frontier_footprints_v3
                     SET module_path = ?1
                     WHERE (reader_set_id, family, module_any, module_path, name_any, name) = (?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![format!("{module_path}::__tampered"), reader_set_id, family, module_any, module_path, name_any, name],
                )?
            } else {
                assert_eq!(name_any, 0);
                conn.execute(
                    "UPDATE rust_frontier_footprints_v3
                     SET name = ?1
                     WHERE (reader_set_id, family, module_any, module_path, name_any, name) = (?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![format!("{name}__tampered"), reader_set_id, family, module_any, module_path, name_any, name],
                )?
            };
            assert_eq!(updated, 1);
            Ok(())
        })
        .unwrap();
    drop(workspace);

    project
        .file("p/src/lib.rs")
        .write("pub fn f() -> u8 { 2 }\n")
        .unwrap();
    let reopened = WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config).unwrap();
    let token = brokk_bifrost_core::CancellationToken::new();
    let error = reopened.ensure_resolution_for_languages(&[Language::Rust], &token, &token)
        .expect_err("same-count footprint corruption must fail on the family shortcut");
    assert!(
        error.is_corrupt(),
        "expected StoreError::corrupt on tampered shortcut footprint, got: {error}"
    );
}

#[test]
#[hardwon(
    "#15125: legacy v2 frontiers must miss and regenerate cleanly on reopen, while a current-producer reader set with a damaged footprint_digest must fail StoreError::corrupt"
)]
fn rust_frontier_legacy_producer_regenerates_and_damaged_set_digest_fails_corrupt() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    let make_project = || {
        InlineTestProject::new()
            .with_git()
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['p','c']\nresolver='2'\n",
            )
            .file(
                "p/Cargo.toml",
                "[package]\nname='p'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("p/src/lib.rs", "pub fn f() -> u8 { 1 }\n")
            .file(
                "c/Cargo.toml",
                "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\np={path='../p'}\n",
            )
            .file("c/src/lib.rs", "pub use p::f;\n")
            .build()
    };

    // Case 1: Populated upgrade/reopen with frontier rows under a legacy
    // producer identity -> misses cleanly (not corrupt!) and regenerates
    // current-producer rows whose reader sets carry a 32-byte `footprint_digest`.
    {
        let project = make_project();
        let config = AnalyzerConfig::default();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
                .unwrap();
        prepare_rust_for_test(&workspace);
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let legacy_producer = {
            let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"bifrost-rust-frontier-evidence:v2",
            );
            hash.field(
                "summary-producer",
                &brokk_bifrost_store::analyzer::store::rust_crates::derivation_identity(),
            );
            hash.finish()
        };
        let (initial_frontiers, initial_readers) = store
            .conn
            .execute_fixture(move |conn| -> Result<(i64, i64)> {
                let frontiers: i64 =
                    conn.query_row("SELECT count(*) FROM rust_content_frontiers", [], |row| {
                        row.get(0)
                    })?;
                let readers: i64 =
                    conn.query_row("SELECT count(*) FROM rust_frontier_readers_v2", [], |row| {
                        row.get(0)
                    })?;
                assert!(frontiers >= 1 && readers >= 1);
                // Simulate upgraded pre-migration legacy v2 rows: old derivation_identity.
                conn.execute(
                    "UPDATE rust_content_frontiers SET derivation_identity = ?1",
                    [legacy_producer.as_slice()],
                )?;
                Ok((frontiers, readers))
            })
            .unwrap();
        drop(workspace);

        // Edit provider body and reopen cold: legacy rows must miss cleanly
        // (no StoreError::corrupt) and regenerate with non-NULL 32-byte digests.
        project
            .file("p/src/lib.rs")
            .write("pub fn f() -> u8 { 2 }\n")
            .unwrap();
        let reopened =
            WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
                .expect("legacy v2 producer rows must miss and regenerate cleanly");
        prepare_rust_for_test(&reopened);
        let fresh = project.certified_workspace_analyzer(config);
        prepare_rust_for_test(&fresh);
        assert_eq!(
            export_answers(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    reopened.store().unwrap().as_ref()
                )
            ),
            export_answers(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    fresh.store().unwrap().as_ref()
                )
            )
        );
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(reopened
            .store()
            .unwrap().as_ref())
            .conn
            .execute_fixture(move |conn| -> Result<()> {
                let (non_null_readers, null_readers): (i64, i64) = conn.query_row(
                    "SELECT
                        count(*) FILTER (WHERE length(s.footprint_digest)=32),
                        count(*) FILTER (WHERE length(s.footprint_digest) IS NOT 32)
                     FROM rust_frontier_readers_v2 r
                     JOIN rust_frontier_reader_sets s USING(reader_set_id)
                     JOIN rust_frontier_providers p USING(provider_id)
                     JOIN rust_content_frontiers f USING(frontier_id)
                     WHERE f.derivation_identity <> ?1",
                    [legacy_producer.as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                assert!(
                    non_null_readers >= initial_readers && initial_frontiers >= 1,
                    "regenerated current-producer readers must carry 32-byte footprint_digest: non_null={non_null_readers}, initial={initial_readers}"
                );
                assert_eq!(
                    null_readers, 0,
                    "no regenerated current-producer reader may leave footprint_digest NULL"
                );
                Ok(())
            })
            .unwrap();
    }

    // Case 2: Current-producer reader set with a damaged footprint_digest ->
    // fails StoreError::corrupt on cold reopen (never treated as matching).
    {
        let project = make_project();
        let config = AnalyzerConfig::default();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config.clone())
                .unwrap();
        prepare_rust_for_test(&workspace);
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .conn
        .execute_fixture(|conn| -> Result<()> {
            let updated = conn.execute(
                "UPDATE rust_frontier_reader_sets SET footprint_digest = zeroblob(32)
                     WHERE reader_set_id = (
                         SELECT r.reader_set_id
                         FROM rust_frontier_readers_v2 r
                         JOIN rust_frontier_providers p USING(provider_id)
                         JOIN rust_content_frontiers f USING(frontier_id)
                         JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
                         WHERE t.crate_name = 'c'
                         ORDER BY r.reader_id
                         LIMIT 1
                     )",
                [],
            )?;
            assert_eq!(updated, 1);
            Ok(())
        })
        .unwrap();
        drop(workspace);

        project
            .file("p/src/lib.rs")
            .write("pub fn f() -> u8 { 2 }\n")
            .unwrap();
        let reopened = WorkspaceAnalyzer::build_persisted(project.certified_project_dyn(), config).unwrap();
        let token = brokk_bifrost_core::CancellationToken::new();
        let error = reopened.ensure_resolution_for_languages(&[Language::Rust], &token, &token)
            .expect_err("current-producer damaged footprint_digest must fail");
        assert!(
            error.is_corrupt(),
            "expected StoreError::corrupt on current-producer damaged footprint_digest, got: {error}"
        );
    }
}

fn public_container_project(body: &str) -> BuiltInlineTestProject {
    InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['consumer','facade','leaf','leaf2']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf2/Cargo.toml", "[package]\nname='leaf2'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf/src/lib.rs", "pub struct Item; fn private() -> u8 { 1 }\n")
        .file("leaf2/src/lib.rs", "pub struct Other;\n")
        .file("facade/Cargo.toml", "[package]\nname='facade'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nleaf={path='../leaf'}\nleaf2={path='../leaf2'}\n")
        .file("facade/src/lib.rs", "pub mod sub { pub use leaf::Item; pub mod inner { pub use leaf2::Other; } }\n")
        .file("consumer/Cargo.toml", "[package]\nname='consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nfacade={path='../facade'}\n")
        .file("consumer/src/lib.rs", body)
        .build()
}

#[test]
#[hardwon("#15548: canonical public surface demands must restart before authority spooling")]
fn rust_frontier_seed_public_container_flow_early_restart() {
    let project = public_container_project("pub use facade::sub;");
    let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let events = take_derive_events_for_test(store);
    let event = events
        .iter()
        .find(|e| crate_label(store, &e.consumer) == "consumer:lib")
        .unwrap();
    assert_eq!(event.early_restarts, 1, "{:#?}", describe(store, &events));
    assert_eq!(event.passes, 2);
    let frontiers = recorded_frontiers(store);
    let consumer = frontiers
        .iter()
        .find(|(name, ..)| name == "consumer:lib")
        .expect("consumer frontier");
    for provider in ["facade:lib", "leaf:lib"] {
        assert!(
            consumer.2.iter().any(|name| name == provider),
            "{frontiers:?}"
        );
    }
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&fresh);
    assert_eq!(
        recorded_frontiers(store),
        recorded_frontiers(store_of(&fresh))
    );
    assert_eq!(export_answers(store), export_answers(store_of(&fresh)));
    let _ = take_derive_events_for_test(store);
    let file = project.file("leaf/src/lib.rs");
    file.write("pub struct Item; fn private() -> u8 { 2 }")
        .unwrap();
    let updated = workspace.update(&BTreeSet::from([file]));
    prepare_rust_for_test(&updated);
    let events = take_derive_events_for_test(store_of(&updated));
    assert!(
        !events
            .iter()
            .any(|e| crate_label(store_of(&updated), &e.consumer) == "consumer:lib")
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&fresh);
    assert_eq!(
        recorded_frontiers(store_of(&updated)),
        recorded_frontiers(store_of(&fresh))
    );
    assert_eq!(
        export_answers(store_of(&updated)),
        export_answers(store_of(&fresh))
    );
    let file = project.file("leaf/src/lib.rs");
    file.write("pub struct Item; pub struct Added; fn private() -> u8 { 2 }")
        .unwrap();
    let updated = updated.update(&BTreeSet::from([file]));
    prepare_rust_for_test(&updated);
    let events = take_derive_events_for_test(store_of(&updated));
    assert!(
        events
            .iter()
            .any(|e| crate_label(store_of(&updated), &e.consumer) == "consumer:lib")
    );
    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&fresh);
    assert_eq!(
        recorded_frontiers(store_of(&updated)),
        recorded_frontiers(store_of(&fresh))
    );
    assert_eq!(
        export_answers(store_of(&updated)),
        export_answers(store_of(&fresh))
    );
}

#[test]
#[hardwon(
    "#15125+#15548: restarting before authority spooling must not admit shadowed glob providers"
)]
fn rust_frontier_seed_shadowed_glob_stays_out() {
    let consumer = "pub use facade::sub;";
    let facade = "pub mod sub { pub fn f() {} pub use leaf::*; }";
    {
        let project = public_container_project(consumer);
        project
            .file("leaf/src/lib.rs")
            .write("pub fn f() {}")
            .unwrap();
        project.file("facade/src/lib.rs").write(facade).unwrap();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        prepare_rust_for_test(&workspace);
        let store = store_of(&workspace);
        let frontiers = recorded_frontiers(store);
        let consumer_frontier = frontiers
            .iter()
            .find(|(name, ..)| name == "consumer:lib")
            .unwrap();
        assert!(
            !consumer_frontier.2.iter().any(|name| name == "leaf:lib"),
            "{facade}: {frontiers:?}"
        );
        let _ = take_derive_events_for_test(store);
        let file = project.file("leaf/src/lib.rs");
        file.write("pub fn f() { let _ = 1; }").unwrap();
        let updated = workspace.update(&BTreeSet::from([file]));
        prepare_rust_for_test(&updated);
        let events = take_derive_events_for_test(store_of(&updated));
        assert!(
            !events
                .iter()
                .any(|e| crate_label(store_of(&updated), &e.consumer) == "consumer:lib"),
            "{facade}: {:?}",
            describe(store_of(&updated), &events)
        );
        let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
        prepare_rust_for_test(&fresh);
        assert_eq!(
            recorded_frontiers(store_of(&updated)),
            recorded_frontiers(store_of(&fresh))
        );
        assert_eq!(
            export_answers(store_of(&updated)),
            export_answers(store_of(&fresh))
        );
    }
}

#[test]
#[hardwon(
    "#17224: review round 4 found a promoted speculative conflict target lost its declaration witness"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test-only frontier witness diagnostics, not selected answers"
)]
fn foreign_conflict_dropped_declaration_is_replayed_after_promotion() {
    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['leaf','other','facade','consumer']\nresolver='2'\n")
        .file("leaf/Cargo.toml", "[package]\nname='conflict_leaf'\nversion='0.1.0'\nedition='2021'\n")
        .file("leaf/src/lib.rs", "pub mod event { mod left { pub struct Item; } mod right { pub struct Item; } pub use left::*; pub use right::*; }\npub struct Unique;\n")
        .file("other/Cargo.toml", "[package]\nname='conflict_other'\nversion='0.1.0'\nedition='2021'\n")
        .file("other/src/lib.rs", "pub struct Item;\n")
        .file("facade/Cargo.toml", "[package]\nname='conflict_facade'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nconflict_leaf={path='../leaf'}\nconflict_other={path='../other'}\n")
        .file("facade/src/lib.rs", "pub use conflict_leaf::*;\npub use event::*;\n")
        .file("consumer/Cargo.toml", "[package]\nname='conflict_consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nconflict_facade={path='../facade'}\n")
        .file("consumer/src/lib.rs", "pub use conflict_facade::*;\npub use event::*;\n")
        .build();
    let solve = || {
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        prepare_rust_for_test(&workspace);
        let store = store_of(&workspace);
        let events = take_derive_events_for_test(store);
        let event = events
            .into_iter()
            .find(|event| crate_label(store, &event.consumer) == "conflict_consumer:lib")
            .unwrap();
        let answers = export_answers(store)
            .into_iter()
            .find(|(name, _)| name == "conflict_consumer:lib")
            .unwrap();
        let conn = store.read_conn().unwrap();
        let witnesses: Vec<(String, String, String, String, String)> = conn.prepare(
            "SELECT provider.crate_name, r.reader, json(s.keys), hex(s.footprint_digest), hex(r.expected_digest) FROM rust_content_frontiers f
             JOIN resolution_unit_summary_versions v ON v.lang='rust' AND v.unit_key=f.consumer_unit AND v.summary_id=f.summary_id AND v.workspace_id=f.workspace_id AND v.generation=f.generation AND v.valid_until IS NULL
             JOIN rust_resolution_unit_summary_contexts t ON t.summary_id=v.summary_id
             JOIN rust_frontier_providers p USING(frontier_id)
             JOIN resolution_unit_summary_versions pv ON pv.lang='rust' AND pv.unit_key=p.provider_unit AND pv.workspace_id=f.workspace_id AND pv.generation=f.generation AND pv.valid_until IS NULL
             JOIN rust_resolution_unit_summary_contexts provider ON provider.summary_id=pv.summary_id
             JOIN rust_frontier_readers_v2 r USING(provider_id)
             JOIN rust_frontier_reader_sets s USING(reader_set_id)
             WHERE t.crate_name='conflict_consumer'
             ORDER BY 1,2,3,4,5"
        ).unwrap().query_map([], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        (event, answers, witnesses)
    };
    let (event, answers, witnesses) = solve();
    assert_eq!(event.passes, 2, "{event:?}");
    assert!(
        event
            .restarts
            .iter()
            .any(|(_, cause)| *cause == "dropped_conflict_then_promoted"),
        "{event:?}"
    );
    assert!(
        witnesses
            .iter()
            .any(|(provider, reader, keys, _, _)| provider == "conflict_leaf"
                && reader.contains("foreign_conflict")
                && keys.contains("conflict_declaration")),
        "{witnesses:?}"
    );
    project.file("consumer/Cargo.toml").write("[package]\nname='conflict_consumer'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nconflict_facade={path='../facade'}\nconflict_leaf={path='../leaf'}\n").unwrap();
    let (_, admitted_answers, admitted_witnesses) = solve();
    assert_eq!(answers, admitted_answers);
    assert_eq!(witnesses, admitted_witnesses);
}

#[test]
#[hardwon("#18682: incomplete Rust summaries must not hide changed inputs")]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn incomplete_reexport_edit_rederives_and_matches_cold() {
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml", "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n[features]\ndefault=['x']\nx=[]\n")
        .file("src/lib.rs", "mod a; mod b; mod source; use a::*; use b::*; pub use missing::Unrelated;\npub fn run() { g(); }\n")
        .file("src/a.rs", "#[cfg(not(feature=\"x\"))] pub use crate::source::g;\n")
        .file("src/b.rs", "pub fn g() {}\n")
        .file("src/source.rs", "pub fn g() {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let first = project.certified_workspace_analyzer(config.clone());
        prepare_rust_for_test(&first);
    let store = store_of(&first);
    let summaries: Vec<(String, i64, bool, bool)> = store.read_conn().unwrap().prepare(
        "SELECT c.crate_name, s.summary_id, s.complete, EXISTS(SELECT 1 FROM rust_content_frontiers f WHERE f.summary_id=s.summary_id AND f.attested=1) FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id) JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL"
    ).unwrap().query_map([], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).unwrap().map(|row| row.unwrap()).collect();
    assert!(
        summaries
            .iter()
            .any(|(_, _, complete, attested)| !complete && *attested),
        "fixture must have attested incomplete summary"
    );
    let answer = |ws: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
        let result = crate::searchtools::get_definitions_by_location(
            ws.analyzer(),
            crate::searchtools::GetDefinitionParams {
                references: vec![crate::searchtools::DefinitionReferenceQuery {
                    path: "src/lib.rs".into(),
                    line: Some(2),
                    column: Some(16),
                }],
            },
        );
        serde_json::to_value(result).unwrap()
    };
    take_s1_events_for_test(store);
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let control = take_s1_events_for_test(store);
    assert!(
        control.iter().any(|e| matches!(e, S1Event::Hit(_))),
        "{control:?}"
    );
    take_s1_events_for_test(store);
    let file = project.file("src/a.rs");
    file.write("#[cfg(feature=\"x\")] pub use crate::source::g;\n")
        .unwrap();
    let warm = first.update(&BTreeSet::from([file]));
        prepare_rust_for_test(&warm);
    let store = store_of(&warm);
    let events = take_s1_events_for_test(store);
    assert!(
        !events.iter().any(|e| matches!(e, S1Event::Hit(_))),
        "affected unit hit: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, S1Event::ExporterStarted(_)))
            && events
                .iter()
                .any(|e| matches!(e, S1Event::SummaryDeriveStarted(_))),
        "{events:?}"
    );
    let warm_answer = answer(&warm);
    let fresh = project.certified_workspace_analyzer(config);
        prepare_rust_for_test(&fresh);
    let cold_answer = answer(&fresh);
    assert_eq!(warm_answer, cold_answer);
}

#[test]
#[hardwon("#18682: incomplete Rust summaries must not hide changed inputs")]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn incomplete_external_glob_edits_rederive_and_match_cold() {
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    for (label, initial, path, replacement) in [
        ("remove", "pub use std::io::*;", "src/bridge.rs", ""),
        (
            "local",
            "pub use std::io::*;",
            "src/bridge.rs",
            "pub use std::io::*; pub fn stdout() {}",
        ),
        (
            "nested",
            "pub use crate::a::*;",
            "src/a.rs",
            "pub fn stdout() {}",
        ),
    ] {
        let manifest = "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n[features]\ndefault=[]\nx=[]\n";
        let project = InlineTestProject::new()
            .with_git()
            .file("Cargo.toml", manifest)
            .file(
                "src/lib.rs",
                "mod bridge; mod a; pub fn run() { bridge::stdout(); }\n",
            )
            .file("src/bridge.rs", initial)
            .file("src/a.rs", "pub use std::io::*;")
            .build();
        let config = AnalyzerConfig::default();
        let first = project.certified_workspace_analyzer(config.clone());
        prepare_rust_for_test(&first);
        let store = store_of(&first);
        let summaries: Vec<(String, i64, bool, bool)> = store.read_conn().unwrap().prepare(
            "SELECT c.crate_name, s.summary_id, s.complete, EXISTS(SELECT 1 FROM rust_content_frontiers f WHERE f.summary_id=s.summary_id AND f.attested=1) FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id) JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL"
        ).unwrap().query_map([], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).unwrap().map(|row| row.unwrap()).collect();
        assert!(
            summaries
                .iter()
                .any(|(_, _, complete, attested)| !complete && *attested),
            "{summaries:?}"
        );
        let answer = |ws: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
            serde_json::to_value(crate::searchtools::get_definitions_by_location(
                ws.analyzer(),
                crate::searchtools::GetDefinitionParams {
                    references: vec![crate::searchtools::DefinitionReferenceQuery {
                        path: "src/lib.rs".into(),
                        line: Some(1),
                        column: Some(43),
                    }],
                },
            ))
            .unwrap()
        };
        take_s1_events_for_test(store);
        let file = project.file(path);
        file.write(replacement).unwrap();
        let warm = first.update(&BTreeSet::from([file]));
        prepare_rust_for_test(&warm);
        let events = take_s1_events_for_test(store_of(&warm));
        assert!(
            !events.iter().any(|e| matches!(e, S1Event::Hit(_))),
            "affected unit hit: {label}: {events:?}"
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, S1Event::ExporterStarted(_)))
                && events
                    .iter()
                    .any(|e| matches!(e, S1Event::SummaryDeriveStarted(_))),
            "{label}: {events:?}"
        );
        let warm_answer = answer(&warm);
        let fresh = project.certified_workspace_analyzer(config);
        prepare_rust_for_test(&fresh);
        let cold_answer = answer(&fresh);
        assert_eq!(warm_answer, cold_answer, "{label}");
    }
}

#[test]
#[hardwon("#18682: incomplete Rust summaries must not hide changed inputs")]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn incomplete_feature_activation_rederives_and_matches_cold() {
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    let manifest =
        "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n[features]\ndefault=[]\n";
    let edited_manifest = "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n[features]\ndefault=['x']\nx=[]\n";
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", manifest)
        .file(
            "src/lib.rs",
            "mod bridge; mod a; pub fn run() { bridge::stdout(); }\n",
        )
        .file(
            "src/bridge.rs",
            "pub use std::io::*; #[cfg(feature=\"x\")] pub use crate::a::stdout;\n",
        )
        .file("src/a.rs", "pub fn stdout() {}\n")
        .build();
    let config = AnalyzerConfig::default();
    let first = project.certified_workspace_analyzer(config.clone());
        prepare_rust_for_test(&first);
    let store = store_of(&first);
    let summaries: Vec<(String, i64, bool, bool)> = store.read_conn().unwrap().prepare(
        "SELECT c.crate_name, s.summary_id, s.complete, EXISTS(SELECT 1 FROM rust_content_frontiers f WHERE f.summary_id=s.summary_id AND f.attested=1) FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id) JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL"
    ).unwrap().query_map([], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).unwrap().map(|row| row.unwrap()).collect();
    assert!(
        summaries
            .iter()
            .any(|(_, _, complete, attested)| !complete && *attested),
        "{summaries:?}"
    );
    let answer = |ws: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer| {
        serde_json::to_value(crate::searchtools::get_definitions_by_location(
            ws.analyzer(),
            crate::searchtools::GetDefinitionParams {
                references: vec![crate::searchtools::DefinitionReferenceQuery {
                    path: "src/lib.rs".into(),
                    line: Some(1),
                    column: Some(43),
                }],
            },
        ))
        .unwrap()
    };
    let before = answer(&first);
    // #18560: the external `std::io::*` glob is an open boundary, so the
    // disabled local re-export cannot make this a proven miss.
    assert_eq!(
        before["results"][0]["status"],
        "unresolvable_import_boundary"
    );
    take_s1_events_for_test(store);
    let file = project.file("Cargo.toml");
    file.write(edited_manifest).unwrap();
    let warm = first.update(&BTreeSet::from([file]));
        prepare_rust_for_test(&warm);
    let events = take_s1_events_for_test(store_of(&warm));
    assert!(
        !events.iter().any(|e| matches!(e, S1Event::Hit(_))),
        "affected unit hit: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, S1Event::ExporterStarted(_)))
            && events
                .iter()
                .any(|e| matches!(e, S1Event::SummaryDeriveStarted(_))),
        "{events:?}"
    );
    let warm_answer = answer(&warm);
    let fresh = project.certified_workspace_analyzer(config);
        prepare_rust_for_test(&fresh);
    let cold_answer = answer(&fresh);
    assert_eq!(warm_answer["results"][0]["status"], "resolved");
    assert_eq!(warm_answer, cold_answer);
}

#[test]
#[hardwon("#18682+#21193: incomplete inventory must not certify an S1 shortcut or skip its unit fill")]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn incomplete_inventory_withholds_attestation_and_misses_s1() {
    const CHILD: &str = "BIFROST_18682_INVENTORY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "engine_tests::rust_crates::tests::incomplete_inventory_withholds_attestation_and_misses_s1", "--nocapture"])
            .env(CHILD, "1")
            .env("BIFROST_TIMING", "1")
            .output().unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("rust_unit_summaries.attestation_withheld reason=inventory_incomplete"),
            "{stderr}"
        );
        assert!(
            stderr.contains("rust_unit_summaries.attestation_withheld reason=reusable_incomplete"),
            "{stderr}"
        );
        return;
    }
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "mod absent; pub use missing::Unrelated; pub fn present() {}\n",
        )
        .build();
    let config = AnalyzerConfig::default();
    let first = project.certified_workspace_analyzer(config.clone());
    prepare_rust_for_test(&first);
    let store = store_of(&first);
    let (key, complete, attested): (Vec<u8>, bool, bool) = store.read_conn().unwrap().query_row(
        "SELECT v.unit_key, s.complete, EXISTS(SELECT 1 FROM rust_content_frontiers f WHERE f.summary_id=s.summary_id AND f.attested=1) FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id) JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND c.crate_name='probe'", [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).unwrap();
    assert!(!complete && !attested);
    take_s1_events_for_test(store);
    let before = store.rust_pinned_selection_counts_for_test();
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    let after = store.rust_pinned_selection_counts_for_test();
    assert_eq!((after.0 - before.0, after.1 - before.1), (1, 1), "one unattested incomplete unit needs one probe and one fill");
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, S1Event::Hit(k) if k.as_slice() == key.as_slice())),
        "{events:?}"
    );
    assert!(events.iter().any(|e| matches!(e, S1Event::ExporterStarted(k) | S1Event::LegacyTopologyVerified(k) if k.as_slice() == key.as_slice())), "{events:?}");
    assert_eq!(report.unchanged, 1, "{report:?}");
    let attested_after_reuse: bool = store.read_conn().unwrap().query_row(
        "SELECT EXISTS(SELECT 1 FROM rust_content_frontiers f JOIN resolution_unit_summary_versions v USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND v.unit_key=?1 AND f.attested=1)",
        [&key], |row| row.get(0)).unwrap();
    assert!(
        !attested_after_reuse,
        "reusing an incomplete row must not attest it"
    );
    let cold = project.certified_workspace_analyzer(config);
    prepare_rust_for_test(&cold);
    assert_eq!(export_answers(store), export_answers(store_of(&cold)));
}

#[test]
#[hardwon("#18682: an incomplete listing must not certify an S1 shortcut")]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn incomplete_listing_withholds_attestation_and_misses_s1() {
    use brokk_bifrost_store::analyzer::store::{
        rust_crates::{S1Event, take_s1_events_for_test},
        rust_source_listing_derivation_identity,
    };
    let project = InlineTestProject::new()
        .with_git()
        .file(
            "Cargo.toml",
            "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
        )
        .file(
            "src/lib.rs",
            "pub use missing::Unrelated; pub fn present() {}\n",
        )
        .build();
    let config = AnalyzerConfig::default();
    let workspace = project.certified_workspace_analyzer(config.clone());
    prepare_rust_for_test(&workspace);
    let store = store_of(&workspace);
    let snapshot = staged_rust_snapshot(store);
    overwrite_rust_listing_certificate(
        store,
        &snapshot,
        rust_source_listing_derivation_identity(),
        vec![(String::new(), "fixture omission".into())],
    );
    take_s1_events_for_test(store);
    let report = store.reconcile_rust_crates(&snapshot).unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    assert!(
        !events.iter().any(|event| matches!(event, S1Event::Hit(_))),
        "{events:?}"
    );
    let (complete, attested): (bool, bool) = store.read_conn().unwrap().query_row(
        "SELECT s.complete, EXISTS(SELECT 1 FROM rust_content_frontiers f WHERE f.summary_id=s.summary_id AND f.attested=1) FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id) JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND c.crate_name='probe'", [], |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
    assert!(!complete && !attested);
}

#[test]
#[hardwon("#18682: a pre-derivation deferral must not withhold content-only attestation")]
#[expect(clippy::disallowed_methods, reason = "#12820: fixture inspection only")]
fn incomplete_deferred_derivation_attests_and_reuses() {
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    let project = InlineTestProject::new()
        .with_git()
        .file("Cargo.toml", "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n[features]\ndefault=[]\nx=[]\n")
        .file("src/lib.rs", "mod bridge; mod a; pub fn run() { bridge::stdout(); }\n")
        .file("src/bridge.rs", "pub use std::io::*; #[cfg(feature=\"x\")] pub use crate::a::stdout;\n")
        .file("src/a.rs", "pub fn stdout() {}\n")
        .build();
    let first = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&first);
    let store = store_of(&first);
    take_s1_events_for_test(store);
    let manifest = project.file("Cargo.toml");
    manifest.write("[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n[features]\ndefault=['x']\nx=[]\n").unwrap();
    let warm = first.update(&BTreeSet::from([manifest]));
    prepare_rust_for_test(&warm);
    let store = store_of(&warm);
    let events = take_s1_events_for_test(store);
    let key = events
        .iter()
        .find_map(|e| match e {
            S1Event::ReplayRefused(key) => Some(*key),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected refused replay before fresh derivation: {events:?}"));
    assert!(
        events.contains(&S1Event::ExporterStarted(key))
            && events.contains(&S1Event::SummaryDeriveStarted(key)),
        "{events:?}"
    );
    let rows: Vec<(bool, bool)> = store.read_conn().unwrap().prepare("SELECT s.complete, EXISTS(SELECT 1 FROM rust_content_frontiers f WHERE f.summary_id=s.summary_id AND f.consumer_unit=v.unit_key AND f.attested=1) FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND v.unit_key=?1").unwrap().query_map([key.as_slice()], |r| Ok((r.get(0)?,r.get(1)?))).unwrap().map(|r| r.unwrap()).collect();
    assert_eq!(
        rows,
        vec![(false, true)],
        "fresh incomplete summary must be attested"
    );
    let report = store
        .reconcile_rust_crates(&staged_rust_snapshot(store))
        .unwrap();
    assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
    let events = take_s1_events_for_test(store);
    assert!(events.contains(&S1Event::Hit(key)), "{events:?}");
}

/// A unit's name, partial scope and publication digest.
type PartialUnitRow = (String, String, Vec<u8>);

/// Every live unit, and whether each roster receipt is complete.
#[expect(clippy::disallowed_methods, reason = "inspect persisted unit and roster state")]
fn partial_roster_state(store: &ConcreteAnalyzerStore) -> (Vec<PartialUnitRow>, Vec<(String, bool)>) {
    let conn = store.read_conn().unwrap();
    let units = conn.prepare(
        "SELECT t.crate_name, t.broad_partial_scope, r.digest FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id) JOIN resolution_unit_summary_reads r USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND r.kind='context_publication' ORDER BY 1"
    ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    let rosters = conn.prepare(
        "SELECT roster, discovery_complete FROM rust_unit_manifest_binding_receipts b JOIN workspace_heads h USING(workspace_id,lang,generation,revision) ORDER BY 1"
    ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    (units, rosters)
}

/// The names of the units whose exports were solved since the last call.
#[expect(clippy::disallowed_methods, reason = "name the units behind the derivation events")]
fn take_solved_units(store: &ConcreteAnalyzerStore) -> BTreeSet<String> {
    use brokk_bifrost_store::analyzer::store::rust_crates::{S1Event, take_s1_events_for_test};
    let events = take_s1_events_for_test(store);
    let conn = store.read_conn().unwrap();
    events.iter().filter_map(|event| match event {
        S1Event::ExporterStarted(key) => Some(conn.query_row(
            "SELECT DISTINCT t.crate_name FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id) WHERE v.lang='rust' AND v.unit_key=?1",
            [key.as_slice()], |row| row.get(0),
        ).unwrap()),
        _ => None,
    }).collect()
}

/// A workspace whose roster stays partial: `unlisted` belongs to no workspace, so its
/// inventory is incomplete and unattested, and `probe` names a non-Rust module file.
fn partial_roster_project(probe_dir: &str, module_file: &str) -> BuiltInlineTestProject {
    InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['crates/app','crates/other']\nresolver='2'\n")
        .file("crates/app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n")
        .file("crates/app/src/lib.rs", "pub fn app() {}\n")
        .file("crates/other/Cargo.toml", "[package]\nname='other'\nversion='0.1.0'\nedition='2021'\n")
        .file("crates/other/src/lib.rs", "pub fn other() {}\n")
        .file("fixtures/unlisted/Cargo.toml", "[package]\nname='unlisted'\nversion='0.1.0'\nedition='2021'\n")
        .file("fixtures/unlisted/src/lib.rs", "pub fn unlisted() {}\n")
        .file(format!("{probe_dir}/Cargo.toml"), "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n")
        .file(format!("{probe_dir}/src/lib.rs"), format!("#[path = \"{module_file}\"]\nmod gen;\npub fn probe() {{}}\n"))
        .build()
}

#[test]
#[hardwon("#15107: a refresh solved every unattested unit again because one partial crate made the whole roster unknown")]
fn refresh_over_a_partial_roster_solves_only_the_edited_unit() {
    let project = partial_roster_project("fixtures/probe", "gen.inc");
    // A manifest that does not parse keeps the Cargo roster partial as well.
    std::fs::create_dir_all(project.root().join("fixtures/broken/src")).unwrap();
    std::fs::write(project.root().join("fixtures/broken/Cargo.toml"), "[package\n").unwrap();
    std::fs::write(project.root().join("fixtures/broken/src/lib.rs"), "pub fn broken() {}\n").unwrap();
    let first = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&first);
    assert_eq!(
        partial_roster_state(store_of(&first)).1,
        [("cargo".to_owned(), false), ("detached".to_owned(), false)],
        "the fixture must publish a partial roster"
    );
    assert!(take_solved_units(store_of(&first)).contains("unlisted"));

    let unchanged = first.update_all();
    prepare_rust_for_test(&unchanged);
    assert_eq!(take_solved_units(store_of(&unchanged)), BTreeSet::new());

    project.file("crates/app/src/lib.rs").write("pub fn app() {}\npub fn added() {}\n").unwrap();
    let edited = unchanged.update_all();
    prepare_rust_for_test(&edited);
    assert_eq!(take_solved_units(store_of(&edited)), BTreeSet::from(["app".to_owned()]));

    let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
    prepare_rust_for_test(&fresh);
    assert_eq!(partial_roster_state(store_of(&edited)), partial_roster_state(store_of(&fresh)));
    assert_eq!(export_answers(store_of(&edited)), export_answers(store_of(&fresh)));
    let paths = ["crates/app/src/lib.rs", "crates/other/src/lib.rs", "fixtures/unlisted/src/lib.rs", "fixtures/probe/src/lib.rs", "fixtures/broken/src/lib.rs"];
    let render = crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers;
    assert_eq!(render(&edited, &paths), render(&fresh, &paths));
}

/// A non-Rust module file that changes without a file event still reaches its unit.
#[test]
fn refresh_over_a_partial_roster_reprobes_non_rust_module_files() {
    enum Change { Create, Delete, Ignore }
    // Stored probe keys are case folded and ignore rules need not be, so the spelling
    // matters. A file named `.rs` has no extension, so it is not a Rust source either.
    for (probe_dir, module_file) in
        [("fixtures/Probe", "gen.inc"), ("fixtures/probe", "Gen.inc"), ("fixtures/probe", ".rs")]
    {
        for (change, before, after) in [
            (Change::Create, "manifest", "global"),
            (Change::Delete, "global", "manifest"),
            (Change::Ignore, "manifest", "global"),
        ] {
            for unrelated_edit in [false, true] {
                let project = partial_roster_project(probe_dir, module_file);
                let target = project.root().join(probe_dir).join("src").join(module_file);
                let label = match change {
                    Change::Create => "create",
                    Change::Delete => { std::fs::write(&target, "pub fn gen() {}\n").unwrap(); "delete" }
                    Change::Ignore => "ignore",
                };
                let label = format!("{label} {probe_dir} {module_file}, unrelated edit: {unrelated_edit}");
                let scope = |store: &ConcreteAnalyzerStore| {
                    partial_roster_state(store).0.into_iter().find(|(name, ..)| name == "probe").unwrap().1
                };
                let first = project.certified_workspace_analyzer(AnalyzerConfig::default());
                prepare_rust_for_test(&first);
                assert_eq!(scope(store_of(&first)), before, "{label}");
                assert!(
                    partial_roster_state(store_of(&first)).1.contains(&("detached".to_owned(), false)),
                    "a partial unit alone keeps the roster from being certified: {label}"
                );
                take_solved_units(store_of(&first));
                match change {
                    Change::Create => std::fs::write(&target, "pub fn gen() {}\n").unwrap(),
                    Change::Delete => std::fs::remove_file(&target).unwrap(),
                    Change::Ignore => {
                        let info = project.root().join(".git/info");
                        std::fs::create_dir_all(&info).unwrap();
                        std::fs::write(info.join("exclude"), format!("{module_file}\n")).unwrap();
                    }
                }
                let mut solved = BTreeSet::from(["probe".to_owned()]);
                if unrelated_edit {
                    project.file("crates/app/src/lib.rs").write("pub fn app() {}\npub fn added() {}\n").unwrap();
                    solved.insert("app".to_owned());
                }
                let warm = first.update_all();
                prepare_rust_for_test(&warm);
                assert_eq!(scope(store_of(&warm)), after, "{label}");
                assert_eq!(take_solved_units(store_of(&warm)), solved, "{label}");
                let fresh = project.certified_workspace_analyzer(AnalyzerConfig::default());
                prepare_rust_for_test(&fresh);
                assert_eq!(partial_roster_state(store_of(&warm)), partial_roster_state(store_of(&fresh)), "{label}");
                assert_eq!(export_answers(store_of(&warm)), export_answers(store_of(&fresh)), "{label}");
            }
        }
    }
}
