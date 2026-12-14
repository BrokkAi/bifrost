#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#11173: inspect the published duplicate-placement membership"
)]
fn rust_summary_duplicate_placement_membership_is_exact() {
    let fixture = InlineTestProject::new()
        .file("Cargo.toml", "[package]\nname='top'\nversion='0.1.0'\nedition='2021'\n[workspace]\nmembers=['kernel']\n[dependencies]\nkernel={path='kernel'}\n")
        .file("src/lib.rs", "pub use kernel::*; pub struct Own; impl kernel::Marker for Own {}")
        .file("kernel/Cargo.toml", "[package]\nname='kernel'\nversion='0.1.0'\nedition='2021'\n")
        .file("kernel/src/lib.rs", "include!(\"event.rs\"); include!(\"twin.rs\"); pub trait Marker {}")
        .file("kernel/src/event.rs", "pub enum Event { Log, Metric }\n")
        .file("kernel/src/twin.rs", "pub enum Event { Log, Metric }\n")
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(workspace.analyzer());
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let conn = store.read_conn().unwrap();
    let rows: Vec<(String, String, String)> = conn.prepare(
        "SELECT p.container_path, a.rel_path, b.rel_path
         FROM rust_resolution_unit_summary_contexts c
         JOIN resolution_unit_summary_versions v USING(summary_id)
         JOIN resolution_unit_summary_placements p USING(summary_id)
         JOIN resolution_unit_summary_members a USING(summary_id,member_ordinal)
         JOIN resolution_unit_summary_placements q ON q.summary_id=p.summary_id AND q.container_path=p.container_path
         JOIN resolution_unit_summary_members b ON b.summary_id=q.summary_id AND b.member_ordinal=q.member_ordinal AND b.blob_id=a.blob_id AND a.rel_path<b.rel_path
         WHERE c.crate_name='kernel' AND v.valid_until IS NULL ORDER BY 1,2,3"
    ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert_eq!(
        rows,
        [(
            "".to_owned(),
            "kernel/src/event.rs".to_owned(),
            "kernel/src/twin.rs".to_owned()
        )]
    );
}
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn rust_feature_reads_survive_failed_close_and_standalone_retry() {
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::ephemeral_store_context;
    use brokk_bifrost_core::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};
    use brokk_bifrost_store::analyzer::store::rust_unit_summaries::RustUnitSummaries;
    use brokk_bifrost_store::analyzer::store::{GenerationId, WorkspaceSnapshotId};
    let fixture = walk_fixture(
        "pub use kernel::*;",
        "pub use mid::*;",
        "pub struct Item; pub trait Marker {}",
    );
    let context = ephemeral_store_context(fixture.project_dyn().as_ref()).unwrap();
    let store = context.store.clone();
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()).conn.execute(|conn| {
        let _fixture=brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
        conn.execute_batch("CREATE TRIGGER fail_feature_close BEFORE INSERT ON rust_feature_discoveries BEGIN SELECT RAISE(ABORT,'injected feature close failure'); END;")?;
        Ok::<_,brokk_bifrost_store::analyzer::store::StoreError>(())
    }).unwrap();
    let failed = WorkspaceAnalyzer::build_with_store_context_for_test(
        fixture.project_dyn(),
        AnalyzerConfig::default(),
        context.clone(),
    )
    .unwrap();
    let cancellation = brokk_bifrost_core::CancellationToken::default();
    assert!(failed.analyzer().ensure_resolution_for_tool(&cancellation, &cancellation).is_err());
    let snapshot = {
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
            .read_conn()
            .unwrap();
        let published:i64=conn.query_row("SELECT count(*) FROM resolution_unit_summary_versions WHERE lang='rust' AND valid_until IS NULL",[],|row|row.get(0)).unwrap();
        assert!(
            published > 0,
            "failure must follow a committed mid-wave summary"
        );
        let features: i64 = conn
            .query_row("SELECT count(*) FROM rust_feature_projections", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            features, 0,
            "close failure must leave missing persisted feature rows"
        );
        conn.query_row(
            "SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'",
            [],
            |row| {
                Ok(WorkspaceSnapshotId {
                    workspace_id: brokk_bifrost_store::analyzer::store::WorkspaceId(row.get(0)?),
                    lang: "rust".into(),
                    generation: GenerationId::from_persisted(row.get(1)?),
                    revision: row.get(2)?,
                })
            },
        )
        .unwrap()
    };
    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .conn
        .execute(|conn| {
            for table in [
                "rust_discovery_features",
                "rust_discovery_feature_packages",
                "rust_unit_feature_selection",
            ] {
                let count: i64 =
                    conn.query_row(&format!("SELECT count(*) FROM temp.{table}"), [], |row| {
                        row.get(0)
                    })?;
                assert_eq!(count, 0, "failed pass retained {table}");
            }
            let _fixture =
                brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute_batch("DROP TRIGGER fail_feature_close")?;
            Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
        })
        .unwrap();
    // Publish this store's own empty selection so its first discovery can
    // certify it and release the staging rows.
    let empty =
        brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap();
    let unavailable = empty
        .reconcile_unit_summaries(
            &snapshot,
            RustUnitSummaries,
            &brokk_bifrost_core::CancellationToken::default(),
        )
        .unwrap_err();
    assert!(unavailable.is_stale_generation(), "{unavailable}");
    empty
        .conn
        .execute(|conn| {
            let count: i64 = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name='rust_unit_feature_selection')",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(count, 0, "unavailable discovery must not stage any facts");
            let reads: i64 = conn.query_row(
                "SELECT count(*) FROM resolution_unit_summary_reads",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(reads, 0);
            Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
        })
        .unwrap();
    let report = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref())
        .reconcile_unit_summaries(
            &snapshot,
            RustUnitSummaries,
            &brokk_bifrost_core::CancellationToken::default(),
        )
        .unwrap();
    assert!(report.failed.is_empty(), "{report:?}");
    assert!(
        report.units > 0,
        "missing certification on a non-empty store must rediscover, not return complete-empty: {report:?}"
    );
    let retried = WorkspaceAnalyzer::build_with_store_context_for_test(
        fixture.project_dyn(),
        AnalyzerConfig::default(),
        context,
    )
    .unwrap();
    let fresh = fixture.workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::ensure_test_analyzer_resolution(fresh.analyzer());
    let outputs = |workspace: &WorkspaceAnalyzer| {
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .read_conn()
        .unwrap();
        let rows=conn.prepare("SELECT version.unit_key,version.summary_id,summary.output_digest FROM resolution_unit_summary_versions version JOIN resolution_unit_summaries summary USING(summary_id) WHERE version.lang='rust' AND version.valid_until IS NULL ORDER BY version.unit_key").unwrap().query_map([],|row|Ok((row.get::<_,[u8;32]>(0)?,row.get::<_,i64>(1)?,row.get::<_,Vec<u8>>(2)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert!(!rows.is_empty());
        rows.into_iter().map(|(key,summary,digest)| {
            let mut hash=CanonicalHasher::new(b"bifrost-unit-summary-read-key:v1");hash.field("name",b"rust-feature-projection");hash.field("key",lower_hex_string(&key).as_bytes());
            let recorded:Vec<u8>=conn.query_row("SELECT digest FROM resolution_unit_summary_reads WHERE summary_id=?1 AND kind='configuration' AND key_digest=?2",rusqlite::params![summary,hash.finish().as_slice()],|row|row.get(0)).unwrap();
            let persisted:Vec<u8>=conn.query_row("SELECT feature.projection_digest FROM rust_feature_projections feature JOIN rust_feature_discoveries head USING(workspace_id,generation,input_digest) WHERE feature.unit_key=?1",[key.as_slice()],|row|row.get(0)).unwrap();
            assert_eq!(recorded,persisted,"summary feature read differs after successful close");
            (key,digest,recorded)
        }).collect::<Vec<_>>()
    };
    assert_eq!(outputs(&retried), outputs(&fresh));
    // A current discovery head alone is insufficient after one projection is
    // lost: the certificate must be changed, routing only through topology.
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        retried.store().unwrap().as_ref(),
    );
    store.conn.execute(|conn| {
        let _fixture=brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
        let removed=conn.execute("DELETE FROM rust_feature_projections WHERE unit_key=(SELECT unit_key FROM rust_feature_projections ORDER BY unit_key LIMIT 1)",[])?;
        assert_eq!(removed,1);
        let heads:i64=conn.query_row("SELECT count(*) FROM rust_feature_discoveries",[],|row|row.get(0))?;
        assert!(heads>0,"projection loss must retain the current discovery head");
        Ok::<_,brokk_bifrost_store::analyzer::store::StoreError>(())
    }).unwrap();
    let report = store
        .reconcile_unit_summaries(
            &snapshot,
            RustUnitSummaries,
            &brokk_bifrost_core::CancellationToken::default(),
        )
        .unwrap();
    assert!(report.failed.is_empty(), "{report:?}");
    assert_eq!(outputs(&retried), outputs(&fresh));
}
