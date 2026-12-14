//! Exercise migrated readers throughout summary derivation over warm parsed
//! facts, then a provider-only incremental edit.
use std::collections::{BTreeMap, BTreeSet};

use crate::inline_project::InlineTestProject;
use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: inspect summary publication digests after guarded writer passes"
)]
fn summaries(workspace: &WorkspaceAnalyzer) -> BTreeMap<String, Vec<u8>> {
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    store
        .read_conn()
        .unwrap()
        .prepare(
            "SELECT c.crate_name,s.summary_digest FROM resolution_unit_summary_versions v
         JOIN resolution_unit_summaries s USING(summary_id)
         JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
         WHERE v.lang='rust' AND v.valid_until IS NULL ORDER BY c.crate_name",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn warm_summary_derivation_and_incremental_update() {
    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['dep','app']\nresolver='2'\n")
        .file("dep/Cargo.toml", "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\n")
        .file("dep/src/lib.rs", "pub mod shapes;\npub use shapes::Item;\npub trait Value { fn value(&self) -> u8; }\n")
        .file("dep/src/shapes.rs", "pub struct Item;\nimpl super::Value for Item { fn value(&self) -> u8 { 1 } }\n")
        .file("app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ndep={path='../dep'}\n")
        .file("app/src/lib.rs", "pub use dep::Item;\npub mod nested { pub use dep::Value; }\n")
        .build();
    let warm = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::prepare_rust_resolution(&warm);
    let initial = summaries(&warm);
    assert_eq!(
        initial.keys().map(String::as_str).collect::<Vec<_>>(),
        ["app", "dep"]
    );

    // Both units genuinely change, so this warm pass cannot succeed merely by
    // attesting their previous summaries. Keep unchanged module/trait inputs
    // warm while exercising the complete producer and consumer derivations.
    let dep = project.file("dep/src/shapes.rs");
    let app = project.file("app/src/lib.rs");
    dep.write("pub struct Item;\npub struct WarmDep;\nimpl super::Value for Item { fn value(&self) -> u8 { 2 } }\n").unwrap();
    app.write("pub use dep::Item;\npub struct WarmApp;\npub mod nested { pub use dep::Value; }\n")
        .unwrap();
    let warmed = warm.update(&BTreeSet::from([dep.clone(), app]));
    crate::engine_tests::prepare_rust_resolution(&warmed);
    let derived = summaries(&warmed);
    assert_eq!(derived.len(), 2);
    for name in ["app", "dep"] {
        assert_ne!(
            initial[name], derived[name],
            "the warm pass must publish {name}'s edited summary"
        );
    }

    dep.write("pub struct Item;\npub struct WarmDep;\npub struct Added;\nimpl super::Value for Item { fn value(&self) -> u8 { 3 } }\n").unwrap();
    let updated = warmed.update(&BTreeSet::from([dep]));
    crate::engine_tests::prepare_rust_resolution(&updated);
    let incremental = summaries(&updated);
    assert_eq!(incremental.len(), 2);
    assert_ne!(
        derived["dep"], incremental["dep"],
        "the incremental pass must publish the edited provider"
    );
}

/// Materialize a 0596 database from real workspace rows. The old topology
/// attachments and route input witnesses are reconstructed only for this
/// migration fixture; every surviving source and summary row is copied intact.
#[expect(
    clippy::disallowed_methods,
    reason = "migration fixture copies persisted rows"
)]
fn populate_0596_from_workspace(workspace: &WorkspaceAnalyzer, destination: &std::path::Path) {
    use brokk_bifrost_core::cache_db::test_connection_through_migration;
    use brokk_bifrost_store::analyzer::store::rust_unit_summaries::{
        rust_unit_summary_derivation_identity,
        rust_unit_summary_derivation_identity_before_last_token,
    };
    use rusqlite::{Connection, params};

    fn quoted(name: &str) -> String {
        format!("\"{}\"", name.replace('"', "\"\""))
    }
    fn columns(conn: &Connection, database: &str, table: &str) -> Vec<String> {
        conn.prepare("SELECT name FROM pragma_table_xinfo(?1,?2) WHERE hidden=0 ORDER BY cid")
            .unwrap()
            .query_map(params![table, database], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }
    let source = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let source_path = source.read_conn().unwrap().path().unwrap().to_owned();
    let old = test_connection_through_migration(596);
    old.execute("ATTACH DATABASE ?1 AS built", [&source_path])
        .unwrap();
    old.execute_batch("PRAGMA foreign_keys=OFF; BEGIN IMMEDIATE;")
        .unwrap();
    // Disable and restore the historical triggers while copying already
    // published rows, so counters are byte-for-byte copied rather than fired.
    let triggers: Vec<(String, String)> = old
        .prepare("SELECT name,sql FROM main.sqlite_schema WHERE type='trigger' ORDER BY name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    for (name, _) in &triggers {
        old.execute_batch(&format!("DROP TRIGGER {}", quoted(name)))
            .unwrap();
    }
    let tables: Vec<String> = old
        .prepare(
            "SELECT name FROM main.sqlite_schema AS old
             WHERE type='table' AND name NOT LIKE 'sqlite_%'
               AND EXISTS(SELECT 1 FROM built.sqlite_schema AS built WHERE built.type='table' AND built.name=old.name)
             ORDER BY name",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let special = [
        "rust_content_frontiers",
        "rust_package_route_unit_inputs",
        "rust_resolution_unit_summary_versions",
    ];
    for table in &tables {
        if special.contains(&table.as_str()) {
            continue;
        }
        let target = columns(&old, "main", table);
        let source = columns(&old, "built", table);
        let common = target
            .iter()
            .filter(|column| source.contains(column))
            .map(|column| quoted(column))
            .collect::<Vec<_>>()
            .join(",");
        old.execute_batch(&format!(
            "DELETE FROM main.{name}; INSERT INTO main.{name}({common}) SELECT {common} FROM built.{name};",
            name = quoted(table),
        ))
        .unwrap_or_else(|error| panic!("copying {table} into 0596: {error}"));
    }
    old.execute_batch(
        "INSERT INTO rust_crate_topologies(topology_id,topology_digest,crate_key,producer_epoch,
             target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,export_surface_digest,publication_state)
         SELECT DISTINCT s.summary_id,CAST(printf('%032x',s.summary_id) AS BLOB),s.unit_key,s.producer_epoch,
             c.target_kind,c.crate_name,c.edition,c.prelude,c.cfg_atoms,c.inventory_complete,zeroblob(32),'complete'
         FROM built.rust_resolution_unit_summary_versions AS v
         JOIN built.resolution_unit_summaries AS s USING(summary_id)
         JOIN built.rust_resolution_unit_summary_contexts AS c USING(summary_id);
         INSERT INTO rust_crate_containers(topology_id,container_path,kind,placement)
         SELECT topology_id,'crate','module','root' FROM rust_crate_topologies;
         INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id,manifest_file_version_id,topology_id)
         SELECT workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id,manifest_file_version_id,summary_id
         FROM built.rust_resolution_unit_summary_versions;
         INSERT INTO rust_crate_versions(workspace_id,lang,generation,crate_key,valid_from,valid_until,manifest_file_version_id,topology_id)
         SELECT r.workspace_id,r.lang,r.generation,r.unit_key,r.valid_from,v.valid_until,r.manifest_file_version_id,r.summary_id
         FROM built.rust_resolution_unit_summary_versions AS r
         JOIN built.resolution_unit_summary_versions AS v USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from);
         INSERT INTO rust_content_frontiers(frontier_id,workspace_id,generation,consumer_unit,topology_id,summary_id,raw_input,content_key,derivation_identity,captured_identities_digest,publication_context,provider_count,reader_count,key_count,footprint_count)
         SELECT frontier_id,workspace_id,generation,consumer_unit,summary_id,summary_id,raw_input,content_key,derivation_identity,captured_identities_digest,publication_context,provider_count,reader_count,key_count,footprint_count
         FROM built.rust_content_frontiers;
         INSERT INTO rust_package_route_unit_inputs(unit_input_id,input_set_id,workspace_id,generation,unit_key,configuration_digest,topology_id,walk_input_digest,input_kind)
         SELECT unit_input_id,input_set_id,workspace_id,generation,unit_key,configuration_digest,summary_id,walk_input_digest,
                CASE WHEN summary_id IS NULL THEN 'unavailable' ELSE 'healthy' END
         FROM built.rust_package_route_unit_inputs;",
    ).unwrap();
    let current = rust_unit_summary_derivation_identity();
    let prior = rust_unit_summary_derivation_identity_before_last_token();
    assert_ne!(current, prior);
    old.execute(
        "UPDATE resolution_unit_summaries SET derivation_identity=?1 WHERE lang='rust' AND derivation_identity=?2",
        params![prior.as_slice(), current.as_slice()],
    ).unwrap();
    // These rows were built by the current producer. Their old-token identities
    // must not retain current-token cache keys: a real old producer hashes its
    // identity into both keys. Give the surrogate keys deterministic distinct
    // values while preserving all product-built payload and version rows.
    let digests = old.prepare("SELECT summary_id,summary_digest,lookup_digest FROM resolution_unit_summaries WHERE lang='rust'")
        .unwrap().query_map([], |row| Ok((row.get::<_, i64>(0)?,row.get::<_, Vec<u8>>(1)?,row.get::<_, Vec<u8>>(2)?)))
        .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    for (id, summary, lookup) in digests {
        let mut summary_hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"p3-test-old-summary",
        );
        summary_hash.field("prior", &prior);
        summary_hash.field("current", &summary);
        let mut lookup_hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"p3-test-old-lookup",
        );
        lookup_hash.field("prior", &prior);
        lookup_hash.field("current", &lookup);
        old.execute("UPDATE resolution_unit_summaries SET summary_digest=?1,lookup_digest=?2 WHERE summary_id=?3",
            params![summary_hash.finish().as_slice(), lookup_hash.finish().as_slice(), id]).unwrap();
    }
    old.execute(
        "UPDATE rust_unit_manifest_binding_receipts SET derivation_identity=?1 WHERE lang='rust' AND derivation_identity=?2",
        params![prior.as_slice(), current.as_slice()],
    ).unwrap();
    for (_, sql) in &triggers {
        old.execute_batch(sql).unwrap();
    }
    old.execute_batch("COMMIT; DETACH DATABASE built; PRAGMA foreign_keys=ON;")
        .unwrap();
    assert_eq!(
        old.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        596
    );
    for table in [
        "rust_crate_topologies",
        "rust_crate_versions",
        "rust_crate_containers",
        "rust_content_frontiers",
        "resolution_unit_summaries",
        "rust_unit_manifest_binding_receipts",
    ] {
        let count: i64 = old
            .query_row(
                &format!("SELECT count(*) FROM {}", quoted(table)),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(count > 0, "0596 fixture did not populate {table}");
    }
    let violations: Vec<String> = old
        .prepare("SELECT printf('%s:%s:%s',\"table\",coalesce(rowid,'null'),parent) FROM pragma_foreign_key_check")
        .unwrap()
        .query_map([], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
    assert!(
        violations.is_empty(),
        "pre-upgrade foreign key violations: {violations:?}"
    );
    old.execute("VACUUM INTO ?1", [destination.to_str().unwrap()])
        .unwrap();
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "exercise the populated migration boundary"
)]
fn populated_0596_upgrade_reconciles_and_preserves_incremental_and_historical_behavior() {
    use brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_shared_store;
    use brokk_bifrost_store::analyzer::store::WorkspaceSnapshots;
    use std::sync::Arc;

    const A0: &str = "pub struct Item;\n";
    const A1: &str = "pub struct Item { pub value: u8 }\n";
    const A2: &str = "pub struct Item { pub value: u8 }\npub struct Other;\n";
    const B: &str = "pub use dep::*;\npub fn use_item(_: Item) {}\n";
    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml", "[workspace]\nmembers=['dep','app']\nresolver='2'\n")
        .file("dep/Cargo.toml", "[package]\nname='dep'\nversion='0.1.0'\nedition='2021'\n")
        .file("dep/src/lib.rs", A0)
        .file("app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\ndep={path='../dep'}\n")
        .file("app/src/lib.rs", B)
        .build();
    let old_workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::prepare_rust_resolution(&old_workspace);
    let historical = old_workspace
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .unwrap()["rust"]
        .clone();
    let a = project.file("dep/src/lib.rs");
    a.write(A1).unwrap();
    let old_head = old_workspace.update(&BTreeSet::from([a.clone()]));
    crate::engine_tests::prepare_rust_resolution(&old_head);
    let current = old_head
        .analyzer()
        .selected_workspace_snapshots_for_reads()
        .unwrap()["rust"]
        .clone();
    assert!(
        historical.revision < current.revision,
        "fixture needs a retained historical revision"
    );
    assert_eq!(summaries(&old_head).len(), 2);
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("retirement.db");
    populate_0596_from_workspace(&old_head, &database);
    drop(old_head);
    drop(old_workspace);

    let upgraded = Arc::new(ConcreteAnalyzerStore::open_persistent(&database).unwrap());
    {
        let conn = upgraded.read_conn().unwrap();
        assert_eq!(
            conn.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap(),
            brokk_bifrost_core::cache_db::cache_db_schema_version()
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM rust_content_frontiers", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    // An active candidate makes the earlier snapshot irreversible. The exact
    // stale error proves the reconcile guard ran instead of touching the
    // retired tables or writing under a historical candidate.
    let current_set = WorkspaceSnapshots::from_iter([("rust".into(), current.clone())]);
    let mut fence = upgraded
        .begin_pending_candidate_fence(&current.workspace_id, &current_set)
        .unwrap();
    let error = upgraded.reconcile_rust_crates(&historical).unwrap_err();
    assert!(
        error.is_stale_generation()
            && error
                .to_string()
                .contains("requires a new candidate revision"),
        "{error}"
    );
    let historical_set = WorkspaceSnapshots::from_iter([("rust".into(), historical.clone())]);
    let conn = upgraded.read_conn_for_workspace(&historical_set).unwrap();
    let state =
        brokk_bifrost_store::analyzer::store::rust_unit_summaries::rust_selected_units_known(
            &conn,
            &historical,
        )
        .unwrap();
    assert!(matches!(state, brokk_bifrost_store::analyzer::store::rust_unit_summaries::RustSelectedUnitsPublication::Unpublished(_)), "retired historical authority must fail closed: {state:?}");
    drop(conn);
    fence.discard().unwrap();

    // Reopen and reconcile without editing the fixture, then compare against a
    // clean build of the same source tree.
    let rooted = project.certified_project_dyn();
    let shared: Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore> = upgraded.clone();
    let context = store_context_from_shared_store(rooted.as_ref(), shared, false);
    let recovered = WorkspaceAnalyzer::build_with_store_context_for_test(
        rooted,
        AnalyzerConfig::default(),
        context,
    )
    .unwrap();
    let cold = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::prepare_rust_resolution(&recovered);
    crate::engine_tests::prepare_rust_resolution(&cold);
    fn lookup(
        workspace: &WorkspaceAnalyzer,
        file: brokk_bifrost_core::analyzer::ProjectFile,
    ) -> (String, Vec<String>) {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::{
            DefinitionLookupRequest, trace::resolve_definition_batch_with_trace,
        };
        let start = B.rfind("Item").unwrap();
        let result = resolve_definition_batch_with_trace(
            workspace.analyzer(),
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(start),
                end_byte: Some(start + 4),
            }],
            file,
            Arc::<str>::from(B),
            &brokk_bifrost_core::cancellation::CancellationToken::new(),
        );
        let answer = &result[0].0;
        (
            format!("{:?}", answer.status),
            answer
                .definitions
                .iter()
                .map(|definition| definition.fq_name().to_string())
                .collect(),
        )
    }
    fn outputs(workspace: &WorkspaceAnalyzer) -> BTreeMap<String, (Vec<u8>, Vec<u8>)> {
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        store.read_conn().unwrap().prepare(
            "SELECT c.crate_name,s.output_digest,s.interface_digest FROM resolution_unit_summary_versions v
             JOIN resolution_unit_summaries s USING(summary_id)
             JOIN rust_resolution_unit_summary_contexts c USING(summary_id)
             WHERE v.lang='rust' AND v.valid_until IS NULL ORDER BY c.crate_name",
        ).unwrap().query_map([], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))))
            .unwrap().collect::<rusqlite::Result<_>>().unwrap()
    }
    assert_eq!(
        outputs(&recovered),
        outputs(&cold),
        "no-op upgraded build must match fresh outputs"
    );
    let answer = lookup(&recovered, project.file("app/src/lib.rs"));
    assert!(
        !answer.1.is_empty(),
        "the re-export must resolve: {answer:?}"
    );
    assert_eq!(answer, lookup(&cold, project.file("app/src/lib.rs")));
    let b_summary: i64 = upgraded.read_conn().unwrap().query_row(
        "SELECT v.summary_id FROM resolution_unit_summary_versions AS v JOIN rust_resolution_unit_summary_contexts AS c USING(summary_id) WHERE c.crate_name='app' AND v.valid_until IS NULL",
        [], |row| row.get(0),
    ).unwrap();
    a.write(A2).unwrap();
    let edited = recovered.update(&BTreeSet::from([a]));
    crate::engine_tests::prepare_rust_resolution(&edited);
    let edited_b_summary: i64 = upgraded.read_conn().unwrap().query_row(
        "SELECT v.summary_id FROM resolution_unit_summary_versions AS v JOIN rust_resolution_unit_summary_contexts AS c USING(summary_id) WHERE c.crate_name='app' AND v.valid_until IS NULL",
        [], |row| row.get(0),
    ).unwrap();
    assert_ne!(b_summary, edited_b_summary, "dependent B must rederive");
    let rebuilt = project.certified_workspace_analyzer(AnalyzerConfig::default());
    crate::engine_tests::prepare_rust_resolution(&rebuilt);
    assert_eq!(
        lookup(&edited, project.file("app/src/lib.rs")),
        lookup(&rebuilt, project.file("app/src/lib.rs"))
    );
    assert_eq!(
        summaries(&edited),
        summaries(&rebuilt),
        "A-only edit must match fresh A+B summaries"
    );
}
