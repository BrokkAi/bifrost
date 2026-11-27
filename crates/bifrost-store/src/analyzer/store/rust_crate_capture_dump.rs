//! Test-only rendering of the canonical rows that the generated-name and
//! binding-authority foreign readers capture (#11173 M5 lane 2).
//!
//! A reader that moves from topology rows onto summary rows must keep every
//! canonical row it captures byte-equal for the same key, because the retained
//! witness digest (and so the consumer's topology content key) hashes exactly
//! those rows. This renders them for every key a fixture's live crates can
//! demand, with unit keys replaced by crate names, so a checked-in expectation
//! shows per commit whether any canonical row moved.
use std::collections::BTreeSet;
use std::fmt::Write as _;

use rusqlite::{Connection, params};

use super::AnalyzerStore;
use super::rust_crates::derivation::foreign_capture::{LookupKey, Reader, capture_raw};

/// Readers whose capture SQL lane 2 converts, with the key shapes each accepts.
const READERS: [Reader; 5] = [
    Reader::BindingMacro,
    Reader::Unproven,
    Reader::Ambiguity,
    Reader::AuthorityBlockers,
    Reader::AuthorityAlternatives,
];

impl AnalyzerStore {
    /// Render the canonical captured rows of the lane-2 readers for every live
    /// Rust crate, plus absent keys. Panics when no key hits, so a fixture that
    /// exercises nothing cannot pass.
    #[doc(hidden)]
    pub fn rust_lane2_capture_dump_for_test(&self) -> String {
        self.conn.execute(|conn| {
            let dump = dump(conn).expect("render lane-2 capture rows");
            conn.execute_batch(
                "DROP TABLE IF EXISTS temp.cr_foreign; DROP TABLE IF EXISTS temp.cr_foreign_summary; DROP TABLE IF EXISTS temp.cr_capture_keys; DROP TABLE IF EXISTS temp.cr_identity;",
            )
            .expect("drop the dump's temporary selection");
            dump
        })
    }
}

fn dump(conn: &Connection) -> rusqlite::Result<String> {
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS cr_foreign(crate_key BLOB PRIMARY KEY,
            topology_id INTEGER NOT NULL, crate_name TEXT NOT NULL) WITHOUT ROWID, STRICT;
         CREATE TEMP TABLE IF NOT EXISTS cr_identity(crate_key BLOB PRIMARY KEY) WITHOUT ROWID;
         DELETE FROM temp.cr_foreign; DELETE FROM temp.cr_identity;
         INSERT INTO temp.cr_foreign
           SELECT DISTINCT versions.crate_key, versions.topology_id, ''
           FROM main.rust_crate_versions versions
           JOIN main.rust_crate_topologies topology USING(topology_id)
           WHERE versions.valid_until IS NULL AND topology.publication_state='complete';",
    )?;
    // The selected publication of every unit, through the production resolver statement.
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS cr_foreign_summary(crate_key BLOB PRIMARY KEY,
            summary_id INTEGER NOT NULL) WITHOUT ROWID, STRICT;
         CREATE TEMP TABLE IF NOT EXISTS cr_capture_keys(ordinal INTEGER PRIMARY KEY,
            crate_key BLOB NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL,
            namespace TEXT NOT NULL, name TEXT NOT NULL) STRICT;
         CREATE INDEX IF NOT EXISTS cr_capture_keys_kind ON cr_capture_keys(kind, ordinal);
         DELETE FROM temp.cr_foreign_summary;
         DELETE FROM temp.cr_capture_keys;",
    )?;
    let (workspace, generation, revision): (String, i64, i64) = conn
        .prepare_cached("SELECT heads.workspace_id, heads.generation, heads.revision
         FROM main.workspace_heads heads WHERE heads.lang='rust' ORDER BY heads.workspace_id LIMIT 1")?
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    conn.prepare_cached(super::rust_crates::derivation::SELECTED_PUBLICATION_SQL)?
        .execute(params![
            workspace,
            generation,
            revision,
            super::rust_unit_summaries::rust_unit_summary_derivation_identity().as_slice()
        ])?;
    let units: Vec<([u8; 32], i64, String)> = conn
        .prepare_cached(
            "SELECT foreign_unit.crate_key, foreign_unit.topology_id, topology.crate_name
             FROM temp.cr_foreign foreign_unit
             JOIN main.rust_crate_topologies topology USING(topology_id)
             ORDER BY topology.crate_name, topology.target_kind, foreign_unit.topology_id",
        )?
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?
                    .try_into()
                    .expect("32-byte crate key"),
                row.get(1)?,
                row.get(2)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let names_of_units = |text: String| {
        units.iter().fold(text, |text, (key, _, name)| {
            let hex = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(key);
            text.replace(&hex.to_ascii_uppercase(), &format!("<{name}>"))
                .replace(&hex, &format!("<{name}>"))
        })
    };
    // Keys come from the topology rows of each crate, plus keys no row can answer,
    // so that hit and absence are both rendered.
    let mut macro_names = BTreeSet::new();
    let mut modules = BTreeSet::new();
    let mut declared = BTreeSet::new();
    let mut subjects = BTreeSet::new();
    for (unit, topology, _) in &units {
        for row in conn
            .prepare_cached("SELECT DISTINCT module_path, namespace, name FROM main.rust_crate_macro_items WHERE topology_id=?1")?
            .query_map(params![topology], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)))?
        {
            let (module, namespace, name) = row?;
            modules.insert((*unit, module.clone()));
            macro_names.insert((*unit, module, namespace, name));
        }
        for row in conn
            .prepare_cached("SELECT DISTINCT module_path FROM main.rust_crate_binding_owners WHERE topology_id=?1 AND kind='module'")?
            .query_map(params![topology], |row| row.get::<_, String>(0))?
        {
            modules.insert((*unit, row?));
        }
        for row in conn
            .prepare_cached(
                "SELECT DISTINCT owner.module_path, alternative.namespace, alternative.name
                 FROM main.rust_crate_binding_owners owner
                 JOIN main.rust_crate_binding_alternatives alternative USING(owner_id)
                 WHERE owner.topology_id=?1 AND owner.kind='module'",
            )?
            .query_map(params![topology], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
        {
            let (module, namespace, name) = row?;
            declared.insert((*unit, module, namespace, name));
        }
        for row in conn
            .prepare_cached(
                "SELECT DISTINCT subject FROM main.rust_crate_gaps
                 WHERE topology_id=?1 AND gap_kind='open_export_inventory'",
            )?
            .query_map(params![topology], |row| row.get::<_, String>(0))?
        {
            subjects.insert((*unit, row?));
        }
        subjects.insert((*unit, "crate::AbsentSubject".to_owned()));
        modules.insert((*unit, "crate::absent_module".to_owned()));
        macro_names.insert((
            *unit,
            "crate".to_owned(),
            "type".to_owned(),
            "AbsentName".to_owned(),
        ));
        declared.insert((
            *unit,
            "crate".to_owned(),
            "type".to_owned(),
            "AbsentName".to_owned(),
        ));
    }
    let mut out = String::new();
    let mut hits = 0usize;
    for reader in READERS {
        let mut keys: Vec<LookupKey> = Vec::new();
        match reader {
            Reader::BindingMacro => {
                keys.extend(
                    modules
                        .iter()
                        .map(|(unit_key, module_path)| LookupKey::Module {
                            unit_key: *unit_key,
                            module_path: module_path.clone(),
                        }),
                );
                keys.extend(
                    macro_names
                        .iter()
                        .map(|(unit_key, module_path, namespace, name)| LookupKey::Name {
                            unit_key: *unit_key,
                            module_path: module_path.clone(),
                            namespace: namespace.clone(),
                            name: name.clone(),
                        }),
                );
            }
            Reader::AuthorityBlockers => {
                keys.extend(
                    modules
                        .iter()
                        .map(|(unit_key, module_path)| LookupKey::Module {
                            unit_key: *unit_key,
                            module_path: module_path.clone(),
                        }),
                );
            }
            Reader::AuthorityAlternatives => {
                keys.extend(
                    macro_names
                        .iter()
                        .map(|(unit_key, module_path, namespace, name)| LookupKey::Name {
                            unit_key: *unit_key,
                            module_path: module_path.clone(),
                            namespace: namespace.clone(),
                            name: name.clone(),
                        }),
                );
            }
            Reader::Unproven => {
                keys.extend(
                    declared
                        .iter()
                        .map(
                            |(unit_key, module_path, namespace, name)| LookupKey::Rankless {
                                unit_key: *unit_key,
                                module_path: module_path.clone(),
                                namespace: namespace.clone(),
                                name: name.clone(),
                            },
                        ),
                );
            }
            Reader::Ambiguity => {
                keys.extend(
                    declared
                        .iter()
                        .map(
                            |(unit_key, module_path, namespace, name)| LookupKey::Rankless {
                                unit_key: *unit_key,
                                module_path: module_path.clone(),
                                namespace: namespace.clone(),
                                name: name.clone(),
                            },
                        ),
                );
                keys.extend(subjects.iter().flat_map(|(unit_key, subject)| {
                    ["type", "value", "macro"].map(|namespace| LookupKey::BindingSubject {
                        unit_key: *unit_key,
                        subject: subject.clone(),
                        namespace: namespace.into(),
                    })
                }));
                keys.extend(
                    macro_names
                        .iter()
                        .map(|(unit_key, module_path, namespace, name)| {
                            LookupKey::DiagnosticMacro {
                                unit_key: *unit_key,
                                module_path: module_path.clone(),
                                namespace: namespace.clone(),
                                name: name.clone(),
                            }
                        }),
                );
            }
            _ => unreachable!("{reader:?} is not a lane-2 reader"),
        }
        let (captures, _) = capture_raw(
            conn,
            reader,
            &keys,
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap_or_else(|error| panic!("capture {reader:?}: {error}"));
        let mut lines = Vec::new();
        for capture in captures {
            hits += usize::from(!capture.rows.is_empty());
            let mut rows: Vec<String> = capture
                .rows
                .iter()
                .map(|row| format!("{:?}", row.canonical))
                .collect();
            rows.sort();
            let mut line = String::new();
            write!(line, "{} {} => ", reader.as_str(), render_key(&capture.key))
                .expect("write to String");
            if rows.is_empty() {
                line.push_str("absent");
            } else {
                write!(line, "{} row(s): {}", rows.len(), rows.join(" ; "))
                    .expect("write to String");
            }
            lines.push(names_of_units(line));
        }
        lines.sort();
        for line in lines {
            out.push_str(&line);
            out.push('\n');
        }
    }
    assert!(
        hits > 0,
        "the fixture must make at least one lane-2 key hit"
    );
    Ok(out)
}

/// A key without its unit digest, which `names_of_units` cannot tell apart from other bytes.
fn render_key(key: &LookupKey) -> String {
    let unit = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&key.unit_key());
    match key {
        LookupKey::Module { module_path, .. } => format!("module {unit} {module_path}"),
        LookupKey::Name {
            module_path,
            namespace,
            name,
            ..
        } => {
            format!("name {unit} {module_path} {namespace} {name}")
        }
        LookupKey::Rankless {
            module_path,
            namespace,
            name,
            ..
        } => {
            format!("rankless {unit} {module_path} {namespace} {name}")
        }
        LookupKey::BindingSubject {
            subject, namespace, ..
        } => format!("subject {unit} {subject} {namespace}"),
        LookupKey::DiagnosticMacro {
            module_path,
            namespace,
            name,
            ..
        } => {
            format!("diagnostic_macro {unit} {module_path} {namespace} {name}")
        }
        other => unreachable!("{other:?} is not a lane-2 key"),
    }
}
