//! Test support for Rust request readers over selected summary rows.
//! The fixture records module-prefix routes and crate-root import probes.
use std::collections::BTreeSet;
use std::fmt::Write as _;

use rusqlite::{Connection, params};

use super::rust_crate_context::PUBLISHED_MODULE_PREFIX_ROUTE;
use super::rust_crate_rows::ABSOLUTE_ROOT_IMPORTS;
use crate::analyzer::store::AnalyzerStore;

impl AnalyzerStore {
    /// Render summary-backed reader answers for every input the fixture offers.
    #[doc(hidden)]
    pub fn rust_request_path_readers_for_test(&self) -> String {
        self.conn.execute(|conn| {
            crate::analyzer::store::ensure_revisioned_workspace_views(conn)
                .expect("revisioned workspace views");
            crate::analyzer::store::rust_crates::derivation::register_export_functions(conn)
                .expect("cr_cfg");
            conn.execute_batch(
                "DELETE FROM selected_workspace_revisions;
                 INSERT INTO selected_workspace_revisions
                   SELECT workspace_id, lang, generation, revision FROM workspace_heads WHERE lang='rust';",
            )
            .expect("select the current Rust heads");
            crate::analyzer::store::fill_selected_rust_units(conn).expect("selected Rust units");
            compare(conn)
        })
    }
}

/// (summary_id, display name) of every selected unit.
fn units(conn: &Connection) -> Vec<(i64, String)> {
    conn.prepare_cached(
        "SELECT unit.summary_id, contexts.crate_name || ':' || contexts.target_kind
         FROM selected_rust_unit_summaries AS unit
         JOIN rust_resolution_unit_summary_contexts AS contexts USING(summary_id)
         ORDER BY contexts.crate_name, contexts.target_kind, unit.summary_id",
    )
    .expect("prepare units")
    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
    .expect("units")
    .collect::<rusqlite::Result<_>>()
    .expect("collect units")
}

fn compare(conn: &Connection) -> String {
    let units = units(conn);
    assert!(
        units.len() >= 2,
        "the fixture selects at least two Rust units: {units:?}"
    );
    let name_of = |summary: i64| {
        units
            .iter()
            .find(|(id, ..)| *id == summary)
            .map_or_else(|| format!("summary {summary}"), |(_, name)| name.clone())
    };
    let mut out = String::new();
    let (mut prefix_inputs, mut prefix_hits) = (0usize, 0usize);

    // Reader 1: for each selected unit's module owner and each name it binds in the type
    // namespace (plus `self`, and a name nothing binds), asked by the unit itself and by the
    // crate root of every selected unit, which varies the requester's visibility.
    writeln!(out, "# module-prefix route (summary reader)").unwrap();
    for (summary, _) in &units {
        let mut asks: BTreeSet<(String, String)> = BTreeSet::new();
        for row in conn
            .prepare_cached(
                "SELECT DISTINCT owner.module_path, alternative.name
                 FROM rust_resolution_unit_summary_binding_owners AS owner
                 JOIN rust_resolution_unit_summary_binding_alternatives AS alternative
                   ON alternative.summary_id=owner.summary_id AND alternative.owner_handle=owner.owner_handle
                 WHERE owner.summary_id=?1 AND owner.kind='module' AND alternative.namespace='type'",
            )
            .expect("prepare owner names")
            .query_map([summary], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
            .expect("owner names")
        {
            asks.insert(row.expect("owner name"));
        }
        asks.insert(("crate".to_owned(), "self".to_owned()));
        asks.insert(("crate".to_owned(), "NothingBindsThis".to_owned()));
        for (path, name) in &asks {
            let mut requesters: Vec<(i64, String)> = vec![(*summary, path.clone())];
            requesters.extend(
                units
                    .iter()
                    .filter(|(other, ..)| other != summary)
                    .map(|(other, ..)| (*other, "crate".to_owned())),
            );
            for (requester, requester_path) in requesters {
                let args = params![summary, path, "type", name, requester, requester_path];
                let production = rows(conn, PUBLISHED_MODULE_PREFIX_ROUTE, args);
                prefix_inputs += 1;
                if !production.is_empty() {
                    prefix_hits += 1;
                    let starts: Vec<String> = production
                        .iter()
                        .map(|(unit, container)| format!("{}:{container}", name_of(*unit)))
                        .collect();
                    writeln!(
                        out,
                        "{}:{path} {name} (asked from {}:{requester_path}) => {}",
                        name_of(*summary),
                        name_of(requester),
                        starts.join(" ")
                    )
                    .unwrap();
                }
            }
        }
    }
    writeln!(
        out,
        "# prefix inputs={prefix_inputs} answered={prefix_hits}"
    )
    .unwrap();
    assert!(
        prefix_hits > 0,
        "the fixture must make the module-prefix route answer"
    );

    // Reader 2: for each selected unit, every name a crate-root `use` binds, plus the prelude
    // names and one nothing binds. The answer is each import's cfg value and whether it binds
    // in the type or module namespace and at all.
    writeln!(out, "# crate-root import probe (summary reader)").unwrap();
    let (mut import_inputs, mut import_hits, mut import_binds) = (0usize, 0usize, 0usize);
    for (summary, display) in &units {
        let mut names: BTreeSet<String> = ["std", "core", "NothingBindsThis"]
            .map(str::to_owned)
            .into();
        for row in conn
            .prepare_cached(
                "SELECT DISTINCT import.bound_name
                 FROM selected_rust_unit_summaries AS unit
                 JOIN resolution_unit_summary_members AS member USING(summary_id)
                 JOIN source_rust_import_targets AS import ON import.blob_id=member.blob_id
                 WHERE unit.summary_id=?1 AND import.is_extern_crate=0 AND import.bound_name IS NOT NULL",
            )
            .expect("prepare import names")
            .query_map([summary], |row| row.get::<_, String>(0))
            .expect("import names")
        {
            names.insert(row.expect("import name"));
        }
        for name in &names {
            let args = params![summary, name];
            let production = import_rows(conn, ABSOLUTE_ROOT_IMPORTS, args);
            import_inputs += 1;
            if !production.is_empty() {
                import_hits += 1;
                import_binds += production.iter().filter(|(_, _, any)| *any).count();
                writeln!(
                    out,
                    "{display} {name} => {}",
                    production
                        .iter()
                        .map(|(cfg, types, any)| format!(
                            "(cfg={cfg} type_or_module={types} binds={any})"
                        ))
                        .collect::<Vec<_>>()
                        .join(" ")
                )
                .unwrap();
            }
        }
    }
    writeln!(
        out,
        "# import inputs={import_inputs} answered={import_hits} binding_rows={import_binds}"
    )
    .unwrap();
    assert!(
        import_hits > 0,
        "the fixture must make the crate-root import probe answer"
    );
    assert!(
        import_binds > 0,
        "the fixture must have a crate-root import that binds"
    );
    out
}

fn rows(conn: &Connection, sql: &str, args: impl rusqlite::Params + Copy) -> Vec<(i64, String)> {
    let mut rows = conn
        .prepare(sql)
        .expect("prepare prefix route")
        .query_map(args, |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })
        .expect("run prefix route")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect prefix route");
    rows.sort();
    rows
}

fn import_rows(
    conn: &Connection,
    sql: &str,
    args: impl rusqlite::Params + Copy,
) -> Vec<(i64, bool, bool)> {
    let mut rows = conn
        .prepare(sql)
        .expect("prepare import probe")
        .query_map(args, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, bool>(1)?,
                row.get::<_, bool>(2)?,
            ))
        })
        .expect("run import probe")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect import probe");
    rows.sort();
    rows
}
