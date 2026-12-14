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
    crate::engine_tests::prepare_rust_resolution(&workspace);
    let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
        workspace.store().unwrap().as_ref(),
    );
    let mut conn = store.conn.lock().unwrap();
    // Each foreign form must exist in real derived data, contain no local
    // coordinate, and reject the addition of one at the schema boundary.
    let families = [
        (
            "rust_resolution_unit_summary_exports_surface",
            "origin<>'declaration' AND target_unit_key<>(SELECT unit_key FROM resolution_unit_summaries WHERE summary_id=rust_resolution_unit_summary_exports_surface.summary_id)",
            "declaration_member_ordinal IS NOT NULL OR declaration_site_surface_ordinal IS NOT NULL",
            "declaration_member_ordinal",
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_form='foreign'",
            "target_member_ordinal IS NOT NULL OR target_site IS NOT NULL OR target_declaration_id IS NOT NULL",
            "target_member_ordinal",
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_form='foreign'",
            "evidence_member_ordinal IS NOT NULL OR evidence_declaration_id IS NOT NULL OR evidence_invocation_occurrence_id IS NOT NULL OR evidence_import_ordinal IS NOT NULL OR evidence_owner_handle IS NOT NULL",
            "evidence_member_ordinal",
        ),
        (
            "rust_resolution_unit_summary_inherent_impls_surface",
            "subject_form='foreign'",
            "subject_member_ordinal IS NOT NULL OR subject_site_surface_ordinal IS NOT NULL",
            "subject_member_ordinal",
        ),
        (
            "rust_resolution_unit_summary_trait_endpoints_surface",
            "endpoint_state='resolved' AND dependency_ordinal IS NOT NULL",
            "local_target_member_ordinal IS NOT NULL",
            "local_target_member_ordinal",
        ),
    ];
    for (table, foreign, coordinates, coordinate) in families {
        let count = |predicate: &str| -> i64 {
            conn.query_row(
                &format!("SELECT count(*) FROM {table} WHERE {predicate}"),
                [],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert!(count(foreign) > 0, "missing foreign state: {table}");
        assert_eq!(
            count(&format!("({foreign}) AND ({coordinates})")),
            0,
            "foreign coordinates: {table}"
        );
        brokk_bifrost_store::analyzer::store::sealed_families::fixture_rows(&mut conn, |conn| {
            let error = conn
                .execute(
                    &format!("UPDATE {table} SET {coordinate}=1 WHERE {foreign}"),
                    [],
                )
                .unwrap_err();
            assert_eq!(
                error.sqlite_error().unwrap().extended_code,
                rusqlite::ffi::SQLITE_CONSTRAINT_CHECK,
                "wrong rejection for {table}: {error}"
            );
        });
    }
    for (table, predicate) in [
        (
            "rust_resolution_unit_summary_exports_surface",
            "origin='declaration' AND declaration_member_ordinal IS NOT NULL AND declaration_site_surface_ordinal IS NOT NULL",
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_form='local_site' AND target_member_ordinal IS NOT NULL AND target_site IS NOT NULL",
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_form='anchor'",
        ),
        (
            "rust_resolution_unit_summary_binding_alternatives",
            "target_form='local_generated'",
        ),
        (
            "rust_resolution_unit_summary_binding_blockers",
            "evidence_form='owner' AND reason='unplaced_module'",
        ),
        (
            "rust_resolution_unit_summary_inherent_impls_surface",
            "subject_form='local_site' AND subject_member_ordinal IS NOT NULL AND subject_site_surface_ordinal IS NOT NULL",
        ),
        (
            "rust_resolution_unit_summary_trait_endpoints_surface",
            "endpoint_state='unresolved' AND target_unit_key IS NULL AND target_identity_id IS NULL AND local_target_member_ordinal IS NULL",
        ),
    ] {
        let count: i64 = conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE {predicate}"),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(count > 0, "missing state {table}: {predicate}");
    }
    // An unplaced own blocker has evidence but no selected member. It is a
    // valid schema state even when the fixture's missing module emits owner
    // evidence instead. A local coordinate must still be rejected.
    let columns = conn
        .prepare("PRAGMA table_info(rust_resolution_unit_summary_binding_blockers)")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(1))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    let names = columns
        .iter()
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(",");
    let projection = columns
        .iter()
        .map(|name| match name.as_str() {
            "evidence_form" => "'unplaced'".to_owned(),
            "blocker_ordinal" => "blocker_ordinal+1000000000".to_owned(),
            "evidence_member_ordinal"
            | "evidence_declaration_id"
            | "evidence_invocation_occurrence_id"
            | "evidence_import_ordinal"
            | "evidence_owner_handle" => "NULL".to_owned(),
            _ => format!("\"{name}\""),
        })
        .collect::<Vec<_>>()
        .join(",");
    brokk_bifrost_store::analyzer::store::sealed_families::fixture_rows(&mut conn, |conn| {
        let tx = conn.transaction().unwrap();
        assert_eq!(tx.execute(&format!("INSERT INTO rust_resolution_unit_summary_binding_blockers({names}) SELECT {projection} FROM rust_resolution_unit_summary_binding_blockers WHERE evidence_form='local' LIMIT 1"), []).unwrap(), 1);
        let error = tx.execute("UPDATE rust_resolution_unit_summary_binding_blockers SET evidence_member_ordinal=1 WHERE evidence_form='unplaced' AND blocker_ordinal>=1000000000", []).unwrap_err();
        assert_eq!(
            error.sqlite_error().unwrap().extended_code,
            rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
        );
        tx.rollback().unwrap();
    });
    let mixed: (i64, i64) = conn.query_row(
        "SELECT sum(subject.local_target_member_ordinal IS NOT NULL AND trait.dependency_ordinal IS NOT NULL),
                sum(subject.dependency_ordinal IS NOT NULL AND trait.local_target_member_ordinal IS NOT NULL)
         FROM rust_resolution_unit_summary_trait_endpoints_surface subject
         JOIN rust_resolution_unit_summary_trait_endpoints_surface trait
           USING(summary_id,member_ordinal,owner_module_path,relation_surface_ordinal)
         WHERE subject.endpoint_role='subject' AND trait.endpoint_role='trait'",
        [], |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert!(
        mixed.0 > 0 && mixed.1 > 0,
        "both mixed trait endpoint states: {mixed:?}"
    );
}
