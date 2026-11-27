use crate::inline_project::InlineTestProject;
use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

#[test]
fn rust_topology_coordinate_census_enforces_each_endpoint_state() {
    let fixture = InlineTestProject::new()
        .file("Cargo.toml", "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[workspace]\n[dependencies]\ndep={path=\"dep\"}\n")
        .file("dep/Cargo.toml", "[package]\nname=\"dep\"\nversion=\"0.1.0\"\nedition=\"2021\"\n")
        .file("dep/src/lib.rs", "pub struct Remote; pub trait Foreign {} pub mod opaque { unknown!(); }\n")
        .file("src/lib.rs", "pub use dep::Remote as Alias; pub use dep::opaque::*; use crate as own_root; pub struct Local; pub trait Own {} impl Local {} impl dep::Remote {} impl Own for Local {} impl dep::Foreign for Local {} impl Own for dep::Remote {} impl Missing for Local {} impl Missing for dep::Remote {} mod opaque { unknown!(); } mod missing; macro_rules! generate { ($($item:item)*) => { $(#[cfg(all())] $item)* }; } mod generated; mod anchors { use self as own_root; use super as parent_root; }\n")
        .file("src/generated.rs", "generate! { pub struct Generated; }\n")
        .build();
    let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
    let store = workspace.store().unwrap();
    // The negative INSERT controls need the fixture-authorized writer connection.
    let mut conn = store.conn.lock().unwrap();
    let families = [
        (
            "rust_crate_exports",
            "target_crate_key",
            "declaration_blob_id IS NOT NULL OR declaration_site IS NOT NULL",
            "declaration_blob_id",
        ),
        (
            "rust_crate_binding_alternatives",
            "target_crate_key",
            "declaration_blob_id IS NOT NULL OR declaration_site IS NOT NULL OR generated_declaration_id IS NOT NULL",
            "declaration_blob_id",
        ),
        (
            "rust_crate_binding_blockers",
            "evidence_crate_key",
            "evidence_rel_path IS NOT NULL OR evidence_key IS NOT NULL",
            "evidence_key",
        ),
        (
            "rust_crate_inherent_impls",
            "subject_unit_key",
            "subject_declaration_blob_id IS NOT NULL OR subject_declaration_site IS NOT NULL OR subject_rel_path IS NOT NULL",
            "subject_declaration_blob_id",
        ),
        (
            "rust_crate_trait_impls",
            "subject_declaring_crate_key",
            "subject_declaration_blob_id IS NOT NULL OR subject_declaration_site IS NOT NULL OR subject_rel_path IS NOT NULL",
            "subject_declaration_blob_id",
        ),
        (
            "rust_crate_unresolved_trait_impls",
            "declaring_crate_key",
            "declaration_blob_id IS NOT NULL OR declaration_site IS NOT NULL OR declaration_rel_path IS NOT NULL",
            "declaration_blob_id",
        ),
    ];
    for (table, endpoint, coordinates, coordinate) in families {
        let count = |predicate: &str| -> i64 {
            conn.query_row(
                &format!("SELECT count(*) FROM {table} WHERE {predicate}"),
                [],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert!(
            count(&format!("{endpoint}<>owner_crate_key")) > 0,
            "missing foreign state: {table}"
        );
        assert!(
            count(&format!(
                "{endpoint}=owner_crate_key AND {coordinate} IS NOT NULL"
            )) > 0,
            "missing located own state: {table}"
        );
        assert_eq!(
            count(&format!("{endpoint}<>owner_crate_key AND ({coordinates})")),
            0,
            "foreign coordinates: {table}"
        );
        let columns = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let columns: Vec<_> = columns
            .into_iter()
            .filter(|column| column != "alternative_id")
            .collect();
        let projection = columns
            .iter()
            .map(|column| {
                if column == coordinate {
                    "1".to_owned()
                } else {
                    format!("\"{column}\"")
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        let names = columns
            .iter()
            .map(|column| format!("\"{column}\""))
            .collect::<Vec<_>>()
            .join(",");
        // Keep the real derived row and every other column intact. CHECK must
        // reject the coordinate before duplicate-key constraints are considered.
        brokk_bifrost_analysis::analyzer::store::sealed_families::fixture_rows(&mut conn, |conn| {
            let error = conn.execute(&format!("INSERT INTO {table}({names}) SELECT {projection} FROM {table} WHERE {endpoint}<>owner_crate_key LIMIT 1"), []).unwrap_err();
            assert_eq!(
                error.sqlite_error().unwrap().extended_code,
                rusqlite::ffi::SQLITE_CONSTRAINT_CHECK,
                "wrong rejection for {table}: {error}"
            );
        });
    }
    // Exact declaration export collection excludes crate/module root anchors:
    // they have no declaration site. Exercise this explicit schema-only state
    // directly. Missing module placements emit owner evidence (without a
    // source coordinate), not unplaced evidence. Probe unplaced separately:
    // it describes an own coordinate-bearing kind without a selected member.
    // Ordinary own declarations, generated alternatives, anchors, owner/local
    // blockers and mixed trait endpoints below come from the source fixture.
    for (state, admitted, rejected) in [(
        "own export anchor",
        "INSERT INTO rust_crate_exports(topology_id,module_path,namespace,name,origin,visibility,owner_crate_key,target_crate_key,target_module_path,target_name,target_kind)
         SELECT topology_id,module_path,'type','__schema_anchor','reexport','public',owner_crate_key,owner_crate_key,'crate','crate','module'
         FROM rust_crate_exports WHERE target_crate_key=owner_crate_key LIMIT 1",
        "UPDATE rust_crate_exports SET declaration_site=1 WHERE name='__schema_anchor'",
    ), (
        "unplaced own blocker",
        "INSERT INTO rust_crate_binding_blockers(owner_id,namespace,name,reason,boundary,evidence_crate_key,evidence_module_path,evidence_kind,owner_crate_key,evidence_form)
         SELECT owner_id,namespace,name,reason,boundary,owner_crate_key,evidence_module_path,evidence_kind,owner_crate_key,'unplaced'
         FROM rust_crate_binding_blockers WHERE evidence_form='local' LIMIT 1",
        "UPDATE rust_crate_binding_blockers SET evidence_key=1 WHERE rowid=last_insert_rowid()",
    )] {
        brokk_bifrost_analysis::analyzer::store::sealed_families::fixture_rows(&mut conn, |conn| {
            let tx=conn.transaction().unwrap();
            assert_eq!(tx.execute(admitted, []).unwrap(),1,"missing admitted state: {state}");
            let error=tx.execute(rejected, []).unwrap_err();
            assert_eq!(error.sqlite_error().unwrap().extended_code,rusqlite::ffi::SQLITE_CONSTRAINT_CHECK,"wrong rejection for {state}: {error}");
            tx.rollback().unwrap();
        });
    }
    let blocker_states = conn
        .prepare("SELECT evidence_form,evidence_kind,reason,evidence_rel_path,count(*) FROM rust_crate_binding_blockers GROUP BY 1,2,3,4 ORDER BY 1,2,3,4")
        .unwrap().query_map([], |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?,row.get::<_, String>(2)?,row.get::<_, Option<String>>(3)?,row.get::<_, i64>(4)?)))
        .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    let alternative_states = conn.prepare("SELECT target_form,target_kind,origin,count(*) FROM rust_crate_binding_alternatives GROUP BY 1,2,3 ORDER BY 1,2,3").unwrap().query_map([], |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?,row.get::<_, String>(2)?,row.get::<_, i64>(3)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    let mut missing_states = Vec::new();
    for (table, predicate) in [
        ("rust_crate_binding_alternatives", "target_form='anchor'"),
        (
            "rust_crate_binding_alternatives",
            "target_form='local_generated'",
        ),
        (
            "rust_crate_binding_blockers",
            "evidence_form='owner' AND reason='unplaced_module'",
        ),
        (
            "rust_crate_unresolved_trait_impls",
            "reason<>'resolved' AND declaring_crate_key IS NULL AND declaration_blob_id IS NULL AND declaration_site IS NULL AND declaration_rel_path IS NULL",
        ),
        (
            "rust_crate_trait_impls",
            "trait_declaring_crate_key<>owner_crate_key AND subject_declaring_crate_key=owner_crate_key AND trait_declaration_blob_id IS NULL AND trait_declaration_site IS NULL AND trait_rel_path IS NULL AND subject_declaration_blob_id IS NOT NULL",
        ),
        (
            "rust_crate_trait_impls",
            "trait_declaring_crate_key=owner_crate_key AND subject_declaring_crate_key<>owner_crate_key AND subject_declaration_blob_id IS NULL AND subject_declaration_site IS NULL AND subject_rel_path IS NULL AND trait_declaration_blob_id IS NOT NULL",
        ),
    ] {
        let count: i64 = conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE {predicate}"),
                [],
                |row| row.get(0),
            )
            .unwrap();
        if count == 0 {
            missing_states.push((table, predicate));
        }
    }
    assert!(
        missing_states.is_empty(),
        "missing states: {missing_states:?}; blocker states: {blocker_states:?}; alternatives: {alternative_states:?}"
    );
    let leaked_traits: i64 = conn.query_row("SELECT count(*) FROM rust_crate_trait_impls WHERE trait_declaring_crate_key<>owner_crate_key AND (trait_declaration_blob_id IS NOT NULL OR trait_declaration_site IS NOT NULL OR trait_rel_path IS NOT NULL)", [], |row| row.get(0)).unwrap();
    assert_eq!(leaked_traits, 0);
}
