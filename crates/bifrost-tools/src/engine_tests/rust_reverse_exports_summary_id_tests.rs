use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
use brokk_bifrost_analysis::analyzer::store::planner_statistics::pinned_plans::{
    pinned, prepare_pin_context,
};
use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;
use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_test_macros::hardwon;
use rusqlite::params;

fn fixture() -> BuiltInlineTestProject {
    InlineTestProject::new()
        .file(
            "Cargo.toml",
            "[workspace]
members=['api','barrel','client']
resolver='2'
",
        )
        .file(
            "api/Cargo.toml",
            "[package]
name='api'
version='0.1.0'
edition='2021'
",
        )
        .file(
            "barrel/Cargo.toml",
            "[package]
name='barrel'
version='0.1.0'
edition='2021'
[dependencies]
api={path='../api'}
",
        )
        .file(
            "client/Cargo.toml",
            "[package]
name='client'
version='0.1.0'
edition='2021'
[dependencies]
barrel={path='../barrel'}
",
        )
        .file("api/src/lib.rs", "pub fn target() {} pub fn body_edit() { let _value = 1; }")
        .file(
            "barrel/src/lib.rs",
            "pub use api::target as renamed; pub fn body_edit() { let _value = 1; }",
        )
        .file(
            "client/src/lib.rs",
            "pub use barrel::*; pub fn body_edit() { let _value = 1; } pub fn broken() { let @@@ renamed = 1; }",
        )
        .file("extra0.py", "def unrelated0(): pass")
        .file("extra1.py", "def unrelated1(): pass")
        .file("extra2.py", "def unrelated2(): pass")
        .file("extra3.py", "def unrelated3(): pass")
        .file("extra4.py", "def unrelated4(): pass")
        .file("extra5.py", "def unrelated5(): pass")
        .file("extra6.py", "def unrelated6(): pass")
        .file("extra7.py", "def unrelated7(): pass")
        .build()
}
fn select_units(conn: &rusqlite::Connection) {
    brokk_bifrost_analysis::analyzer::store::ensure_revisioned_workspace_views(conn).unwrap();
    conn.execute("DELETE FROM selected_workspace_revisions", [])
        .unwrap();
    conn.execute("INSERT INTO selected_workspace_revisions SELECT workspace_id,lang,generation,revision FROM workspace_heads WHERE lang='rust'", []).unwrap();
    brokk_bifrost_analysis::analyzer::store::fill_selected_rust_units(conn).unwrap();
}

fn advance_summary_ids(
    fixture: &BuiltInlineTestProject,
    mut analyzer: brokk_bifrost_analysis::WorkspaceAnalyzer,
    body_value: u8,
) -> brokk_bifrost_analysis::WorkspaceAnalyzer {
    for i in 0..3 {
        let file = fixture.file(format!("added{i}.py"));
        file.write(format!("def added{i}(): pass")).unwrap();
        analyzer = analyzer.update(&std::collections::BTreeSet::from([file]));
    }
    let api = format!("pub fn target() {{}} pub fn body_edit() {{ let _value = {body_value}; }}");
    let barrel = format!(
        "pub use api::target as renamed; pub fn body_edit() {{ let _value = {body_value}; }}"
    );
    let client = format!(
        "pub use barrel::*; pub fn body_edit() {{ let _value = {body_value}; }} pub fn broken() {{ let @@@ renamed = 1; }}"
    );
    let rust_files = [
        fixture.file("api/src/lib.rs"),
        fixture.file("barrel/src/lib.rs"),
        fixture.file("client/src/lib.rs"),
    ];
    rust_files[0].write(api).unwrap();
    rust_files[1].write(barrel).unwrap();
    rust_files[2].write(client).unwrap();
    analyzer.update(&std::collections::BTreeSet::from(rust_files))
}

fn prepare_reverse_export_pin_context(conn: &rusqlite::Connection) {
    prepare_pin_context(conn);
    conn.execute("DELETE FROM selected_resolution_mounts", [])
        .unwrap();
    conn.execute("INSERT INTO selected_resolution_mounts(mount_ordinal,blob_id,storage_language,semantic_language,producer_epoch,interior_digest,persisted_relative_path) SELECT row_number() OVER(), member.blob_id, 'rust', interior.semantic_language, interior.producer_epoch, interior.interior_digest, member.rel_path FROM (SELECT DISTINCT blob_id,rel_path FROM selected_rust_summary_placements) AS member JOIN resolution_fragment_interiors AS interior USING(blob_id)", []).unwrap();
    conn.execute_batch(brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_crate_context::SELECTED_MODULE_PLACEMENTS_FILL_SQL).unwrap();
}

/// The fixture now materializes a Python summary and Rust updates on the same
/// connection, and those reconciles run `ANALYZE`. The plan pin asserts its
/// statistics-free half starts from a database that never ran `ANALYZE`, so
/// clear the statistics this fixture's own preparation produced. An unqualified
/// `sqlite_stat1` read resolves TEMP before main, so both schemas are cleared.
fn clear_planner_statistics(conn: &rusqlite::Connection) {
    for (schema, table) in [
        ("temp", "sqlite_stat1"),
        ("main", "sqlite_stat1"),
        ("temp", "sqlite_stat4"),
        ("main", "sqlite_stat4"),
    ] {
        let exists: bool = conn
            .query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM {schema}.sqlite_schema \
                     WHERE type='table' AND name=?1)"
                ),
                [table],
                |row| row.get(0),
            )
            .unwrap();
        if exists {
            conn.execute(&format!("DELETE FROM {schema}.{table}"), [])
                .unwrap();
        }
    }
}

#[test]
#[hardwon(
    "#15539: a re-export gap must not fail open when summary and topology identities diverge"
)]
fn reverse_exports_summary_id_gap_is_incomplete() {
    let fixture = fixture();
    let mut analyzer = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::prepare_rust_resolution(&analyzer);
    // Python modules advance the shared summary allocator before Rust edits.
    analyzer = advance_summary_ids(&fixture, analyzer, 2);
    crate::engine_tests::prepare_rust_resolution(&analyzer);

    {
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        select_units(&conn);
        let selected: Vec<(String, i64)> = conn
            .prepare("SELECT t.crate_name,s.summary_id FROM selected_rust_unit_summaries s JOIN rust_resolution_unit_summary_contexts t USING(summary_id) ORDER BY t.crate_name")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            selected.len(),
            3,
            "all Rust units must be selected: {selected:?}"
        );
        let blob: i64 = conn.query_row("SELECT blob_id FROM selected_rust_summary_placements WHERE rel_path='client/src/lib.rs'", [], |r| r.get(0)).unwrap();
        let summary: i64 = conn.query_row("SELECT s.summary_id FROM selected_rust_unit_summaries s JOIN rust_resolution_unit_summary_contexts t USING(summary_id) WHERE t.crate_name='client'", [], |r| r.get(0)).unwrap();
        let malformed = brokk_bifrost_analysis::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
            brokk_bifrost_analysis::analyzer::resolution::LoweringGapOrigin::Extracted(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::MalformedSyntax
            )
        );
        let recovery: i64 = conn.query_row("SELECT count(*) FROM resolution_rust_reverse_gap_candidates c JOIN resolution_gap_reasons r ON r.blob_id=c.blob_id AND r.site=c.site WHERE c.blob_id=?1 AND c.candidate_name='*' AND c.namespace='*' AND r.origin=?2", params![blob,malformed], |r| r.get(0)).unwrap();
        let occurrences: i64 = conn.query_row("SELECT count(*) FROM rust_identifier_occurrences WHERE blob_id=?1 AND identifier='renamed' AND (context_mask & 1)<>0", [blob], |r| r.get(0)).unwrap();
        let references: i64 = conn.query_row("SELECT count(*) FROM resolution_reference_lookup_identities l JOIN resolution_identities i ON i.id=l.identity_id WHERE l.blob_id=?1 AND i.spelling='renamed'", [blob], |r| r.get(0)).unwrap();
        let globs: i64 = conn.query_row("SELECT count(*) FROM rust_resolution_unit_summary_glob_reexport_routes WHERE summary_id=?1", [summary], |r| r.get(0)).unwrap();
        assert!(
            recovery > 0 && occurrences > 0 && references == 0 && globs > 0,
            "fixture preconditions: recovery={recovery} occurrences={occurrences} references={references} globs={globs}"
        );
    }

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_rust_analysis::analyzer::rust::RustAnalyzer;
    use brokk_bifrost_rust_analysis::analyzer::rust::selected_reverse::{
        RustSelectedReverseOutcome, with_rust_selected_reverse_queries,
    };

    let rust = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<RustAnalyzer>(
        analyzer.analyzer(),
    )
    .unwrap();
    let target = rust
        .declarations(&fixture.file("api/src/lib.rs"))
        .into_iter()
        .find(|unit| unit.identifier() == "target")
        .expect("api target declaration");
    let result = with_rust_selected_reverse_queries(rust, &CancellationToken::new(), |queries| {
        queries.inverse_for(&[target])
    });
    let result = match result {
        RustSelectedReverseOutcome::Ready(Some(mut rows)) => {
            assert_eq!(rows.len(), 1, "one requested target: {rows:?}");
            rows.remove(0)
        }
        other => panic!("reverse query did not return one target row: {other:?}"),
    };
    assert!(
        matches!(result.completeness, EdgeCompleteness::Incomplete { .. }),
        "a glob re-export crate with a recovered gap naming the alias must be Incomplete: {:?}",
        result.completeness
    );
}

#[test]
#[hardwon(
    "#15539: export column zero must remain the owning summary for missed and cross-matched topology ids"
)]
fn reverse_exports_summary_id_sql_identity() {
    for natural_state in 0..2 {
        let fixture = fixture();
        let mut analyzer = fixture.workspace_analyzer(AnalyzerConfig::default());
        crate::engine_tests::prepare_rust_resolution(&analyzer);
        if natural_state == 0 {
            let barrel = fixture.file("barrel/src/lib.rs");
            barrel
                .write("pub use api::target as renamed; pub fn body_edit() { let _value = 2; }")
                .unwrap();
            analyzer = analyzer.update(&std::collections::BTreeSet::from([barrel]));
        } else {
            analyzer = advance_summary_ids(&fixture, analyzer, 2);
        }
        crate::engine_tests::prepare_rust_resolution(&analyzer);
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        );
        let conn = store.conn.lock().unwrap();
        select_units(&conn);
        prepare_reverse_export_pin_context(&conn);
        let selected_count: i64 = conn
            .query_row(
                "SELECT count(DISTINCT summary_id) FROM selected_rust_unit_summaries",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            selected_count, 3,
            "all units need distinct selected summaries"
        );
        let (blob, site): (i64, i64) = conn.query_row("SELECT selected.blob_id,bridge.source_site FROM selected_rust_summary_placements selected JOIN source_declaration_units declaration USING(blob_id) JOIN code_units unit USING(blob_id,unit_key) JOIN source_native_declaration_bridges bridge USING(blob_id,declaration_id) WHERE selected.rel_path='api/src/lib.rs' AND unit.identifier='target'", [], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
        clear_planner_statistics(&conn);
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let pin = pinned("rust_reverse_exports");
            let rows = conn
                .prepare(&pin.sql)
                .unwrap()
                .query_map(params![blob, site, "api/src/lib.rs"], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(4)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                rows.iter().any(|r| r.2 == "target"),
                "{state:?} natural state {natural_state}: {rows:?}"
            );
            assert!(
                rows.iter().any(|r| r.2 == "renamed"),
                "{state:?} natural state {natural_state}: {rows:?}"
            );
            for (actual, key, name) in rows {
                let expected: i64 = conn
                    .query_row(
                        "SELECT summary_id FROM selected_rust_unit_summaries WHERE unit_key=?1",
                        [key],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    actual, expected,
                    "{state:?} natural state {natural_state}: {name} column zero must be summary_id"
                );
            }
        }
    }
}
