//! Own bindings and their coverage, with logical source identities at publication.
//! Lexical inheritance, selected content and requester access remain query work.
use super::*;

pub(super) const INVENTORY_ONLY_COLUMN: usize = 16;

// The digest hashes name-level columns only, never a dense coordinate (a
// declaration or scope ordinal, an import ordinal, a row order): an edit that
// changes no name-level output must leave the digest equal so dependents keep
// their derivations (#11764). A row set is a multiset: its rows are sorted by
// their own encoded name-level cells, whatever order the SQL produced, and
// repeated rows keep their count.
//
// The rows are no longer held in memory. They are captured into the worker's
// spool, and SQLite sorts and streams them back into the SAME hash bytes:
//   cell tags   Null 0, Text 1, Blob 2, Integer 3 (then the payload);
//   integers    signed i64, BIG endian;
//   each cell   hashed with the u64 LITTLE endian length prefix (`hash_cell`);
//   family      name, then the u64 BIG endian row count, then the sorted rows;
//   sort        lexicographic over the encoded cells: tag, then payload bytes.
// The payload order is BINARY for Text and Blob, and for an Integer the
// big-endian bytes order every non-negative value before every negative one,
// each group ascending. A Real in any hashed cell is rejected, as before.
// The independent in-memory encoders below stay as the test oracle.
//
// An owner row is module-level when its scope identity (column 3 of owners, 2
// of the rest) is the empty blob. A scope identity that is not a blob is an
// invalid construction and is rejected BEFORE any scope filtering.
fn order_key(column: &str) -> String {
    format!(
        "CASE typeof({column}) WHEN 'null' THEN 0 WHEN 'text' THEN 1 WHEN 'blob' THEN 2 ELSE 3 END,\
         CASE WHEN typeof({column})='integer' AND {column}<0 THEN 1 ELSE 0 END,{column}"
    )
}

/// Hash one scalar exactly as `hash_cell(tag || payload)` would, streaming the
/// length prefix, type tag and payload straight from SQLite's value, so no
/// per-cell buffer (and no budget reservation) is needed. Tags: Null 0, Text 1,
/// Blob 2, Integer 3 (big-endian i64). Floating point is rejected.
fn hash_value(digest: &mut Sha256, value: rusqlite::types::ValueRef<'_>) -> Result<()> {
    use rusqlite::types::ValueRef;
    let (tag, payload): (u8, &[u8]) = match value {
        ValueRef::Null => (0, &[]),
        ValueRef::Text(text) => (1, text),
        ValueRef::Blob(blob) => (2, blob),
        ValueRef::Integer(number) => {
            let bytes = number.to_be_bytes();
            digest.update(((1 + bytes.len()) as u64).to_le_bytes());
            digest.update([3]);
            digest.update(bytes);
            return Ok(());
        }
        ValueRef::Real(_) => {
            return Err(StoreError::corrupt(
                "binding authority contains no floating point values",
            ));
        }
    };
    digest.update(((1 + payload.len()) as u64).to_le_bytes());
    digest.update([tag]);
    digest.update(payload);
    Ok(())
}

/// One hashed family: which spool relation, which columns, which rows.
struct HashedFamily<'a> {
    name: &'a str,
    table: &'static str,
    /// Ascending column indexes, as the former `module_level_rows` filtered.
    columns: &'a [usize],
    /// Column holding the scope identity, when only module-level rows count.
    scope: Option<usize>,
    /// Names only: the row must match an alternative or blocker.
    visible_only: bool,
}

const NAME_KEY: usize = 5;

fn count_where(spool: &OwnedRows, sql: &str) -> Result<i64> {
    spool.with_connection(|conn| {
        Ok(conn
            .prepare(&OwnedRows::sql(sql))?
            .query_row([], |row| row.get(0))?)
    })
}

fn typeof_real(alias: &str, columns: &[String], indexes: &[usize]) -> String {
    indexes
        .iter()
        .map(|index| format!("typeof({alias}.{})='real'", columns[*index]))
        .collect::<Vec<_>>()
        .join(" OR ")
}

/// NULL-safe typed equality of the five name-level key cells. Ordinary `=`
/// drops matching NULLs and equates 1 with 1.0; the encoded cells never did.
fn same_name_key(
    left: &str,
    left_columns: &[String],
    right: &str,
    right_columns: &[String],
) -> String {
    (0..NAME_KEY)
        .map(|index| {
            let (l, r) = (&left_columns[index], &right_columns[index]);
            format!("({left}.{l} IS {right}.{r} AND typeof({left}.{l})=typeof({right}.{r}))")
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

fn hash_spooled(digest: &mut Sha256, spool: &OwnedRows, family: &HashedFamily<'_>) -> Result<()> {
    hash_cell(digest, family.name.as_bytes());
    if !spool.has_family(family.table) {
        hash_cell(digest, &0u64.to_be_bytes());
        return Ok(());
    }
    let columns = spool.column_names(family.table);
    let table = format!("{} n", OwnedRows::table(family.table));
    let candidates = if family.visible_only {
        let mut sources = Vec::new();
        for other in ["binding_alternatives", "binding_blockers"] {
            if spool.has_family(other) {
                let other_columns = spool.column_names(other);
                let legacy = if other == "binding_blockers" {
                    format!(" AND o.{}=0", other_columns[INVENTORY_ONLY_COLUMN])
                } else {
                    String::new()
                };
                sources.push(format!(
                    "EXISTS(SELECT 1 FROM {} o WHERE {}{legacy})",
                    OwnedRows::table(other),
                    same_name_key("o", &other_columns, "n", &columns)
                ));
            }
        }
        if sources.is_empty() {
            "0".to_owned()
        } else {
            sources.join(" OR ")
        }
    } else if family.table == "binding_blockers" {
        format!("n.{}=0", columns[INVENTORY_ONLY_COLUMN])
    } else {
        "1".to_owned()
    };
    let mut selected = format!("({candidates})");
    if let Some(scope) = family.scope {
        let scope = &columns[scope];
        // Construction check first: the scope identity is always a blob.
        let invalid = count_where(
            spool,
            &format!(
                "SELECT count(*) FROM {table} WHERE ({candidates}) AND typeof(n.{scope})<>'blob'"
            ),
        )?;
        if invalid != 0 {
            return Err(StoreError::corrupt(format!(
                "a scope identity is a blob: {} rows of {} are not",
                invalid, family.name
            )));
        }
        selected = format!("({candidates}) AND n.{scope}=x''");
    }
    let reals = typeof_real("n", &columns, family.columns);
    if count_where(
        spool,
        &format!("SELECT count(*) FROM {table} WHERE ({selected}) AND ({reals})"),
    )? != 0
    {
        return Err(StoreError::corrupt(
            "binding authority contains no floating point values",
        ));
    }
    let rows = count_where(
        spool,
        &format!("SELECT count(*) FROM {table} WHERE {selected}"),
    )?;
    hash_cell(digest, &(rows as u64).to_be_bytes());
    let names: Vec<&str> = family
        .columns
        .iter()
        .map(|index| columns[*index].as_str())
        .collect();
    let keys: Vec<String> = names
        .iter()
        .map(|name| order_key(&format!("n.{name}")))
        .collect();
    spool.with_connection(|conn| {
        let mut statement = conn.prepare(&OwnedRows::sql(&format!(
            "SELECT {} FROM {table} WHERE {selected} ORDER BY {}",
            names
                .iter()
                .map(|name| format!("n.{name}"))
                .collect::<Vec<_>>()
                .join(","),
            keys.join(",")
        )))?;
        let mut sorted = statement.query([])?;
        while let Some(row) = sorted.next()? {
            for index in 0..names.len() {
                hash_value(digest, row.get_ref(index)?)?;
            }
        }
        Ok(())
    })
}

/// Hash binding owners, visible names, alternatives and blockers from the spool.
pub(in crate::analyzer::store) fn hash_authority(
    digest: &mut Sha256,
    spool: &OwnedRows,
) -> Result<()> {
    // Real cells in the five key columns were rejected when the key sets were
    // encoded in memory, for every row of the three name-keyed relations.
    for table in ["binding_names", "binding_alternatives", "binding_blockers"] {
        if spool.has_family(table) {
            let columns = spool.column_names(table);
            let reals = typeof_real("n", &columns, &[0, 1, 2, 3, 4]);
            if count_where(
                spool,
                &format!(
                    "SELECT count(*) FROM {} n WHERE {reals}",
                    OwnedRows::table(table)
                ),
            )? != 0
            {
                return Err(StoreError::corrupt(
                    "binding authority contains no floating point values",
                ));
            }
        }
    }
    // Name keys are matched many times; index the two probed relations once.
    for (table, index) in [
        ("binding_alternatives", "rust_owned_alternatives_key"),
        ("binding_blockers", "rust_owned_blockers_key"),
    ] {
        if spool.has_family(table) {
            let columns = spool.column_names(table);
            spool.with_connection(|conn| {
                conn.execute_batch(&OwnedRows::sql(&format!(
                    "CREATE INDEX main.{index} ON rust_owned_{table}({})",
                    columns[..NAME_KEY].join(",")
                )))?;
                Ok(())
            })?;
        }
    }
    hash_spooled(
        digest,
        spool,
        &HashedFamily {
            name: "binding-owners",
            table: "binding_owners",
            columns: &[0, 1, 6, 9],
            scope: Some(3),
            visible_only: false,
        },
    )?;
    hash_spooled(
        digest,
        spool,
        &HashedFamily {
            name: "binding-names",
            table: "binding_names",
            columns: &[0, 3, 4, 5],
            scope: Some(2),
            visible_only: true,
        },
    )?;
    hash_spooled(
        digest,
        spool,
        &HashedFamily {
            name: "binding-alternatives",
            table: "binding_alternatives",
            columns: &[
                0, 3, 4, 5, 6, 7, 8, 9, 13, 14, 15, 16, 17, 19, 20, 21, 23, 24, 25,
            ],
            scope: Some(2),
            visible_only: false,
        },
    )?;
    hash_spooled(
        digest,
        spool,
        &HashedFamily {
            name: "binding-blockers",
            table: "binding_blockers",
            columns: &[0, 3, 4, 5, 6, 7, 8, 10, 12, 13, 14, 15],
            scope: Some(2),
            visible_only: false,
        },
    )
}

/// Hash one digest-only projection captured into the spool: every column of
/// every row, as the former `encode_name_level_row` set did.
pub(in crate::analyzer::store) fn hash_surface_family(
    digest: &mut Sha256,
    spool: &OwnedRows,
    family: &str,
    table: &'static str,
) -> Result<()> {
    let width = spool.column_names(table).len();
    let columns: Vec<usize> = (0..width).collect();
    hash_spooled(
        digest,
        spool,
        &HashedFamily {
            name: family,
            table,
            columns: &columns,
            scope: None,
            visible_only: false,
        },
    )
}

// Independent in-memory encoders: the test oracle for the spooled hash.
#[cfg(test)]
pub(in crate::analyzer::store) fn encode_name_level_row<'a>(
    cells: impl Iterator<Item = &'a Value>,
) -> Vec<Vec<u8>> {
    cells
        .map(|value| {
            let mut cell = Vec::new();
            match value {
                Value::Null => cell.push(0),
                Value::Text(value) => {
                    cell.push(1);
                    cell.extend_from_slice(value.as_bytes());
                }
                Value::Blob(value) => {
                    cell.push(2);
                    cell.extend_from_slice(value);
                }
                Value::Integer(value) => {
                    cell.push(3);
                    cell.extend_from_slice(&value.to_be_bytes());
                }
                Value::Real(_) => {
                    unreachable!("binding authority contains no floating point values")
                }
            }
            cell
        })
        .collect()
}

#[cfg(test)]
pub(in crate::analyzer::store) fn hash_row_set(
    digest: &mut Sha256,
    family: &str,
    mut rows: Vec<Vec<Vec<u8>>>,
) {
    hash_cell(digest, family.as_bytes());
    hash_cell(digest, &(rows.len() as u64).to_be_bytes());
    rows.sort_unstable();
    for row in rows {
        for cell in row {
            hash_cell(digest, &cell);
        }
    }
}

/// The hashed columns of the module-level rows of one binding-authority family.
///
/// A row of a fn-local owner is omitted. A local owner's only key is a scope
/// ordinal, and no unit other than the crate itself reads one: a dependent
/// reads a foreign crate's module owners and module-level exports, and
/// summaries reject a lexical provider in another unit. The crate's own
/// derivations are reached by its own member blobs, not by this digest.
/// `scope_identity_column` is the dense scope column used to recognise a module
/// owner (empty for a module, per `cr_authority_owner_keys`).
#[cfg(test)]
pub(super) fn module_level_rows(
    rows: &[Vec<Value>],
    scope_identity_column: usize,
    columns: &[usize],
) -> Vec<Vec<Vec<u8>>> {
    rows.iter()
        .filter(|row| {
            let Value::Blob(scope) = &row[scope_identity_column] else {
                unreachable!(
                    "a scope identity is a blob: {:?}",
                    row[scope_identity_column]
                )
            };
            scope.is_empty()
        })
        .map(|row| {
            encode_name_level_row(
                row.iter()
                    .enumerate()
                    .filter(|(column, _)| columns.contains(column))
                    .map(|(_, value)| value),
            )
        })
        .collect()
}

#[cfg(test)]
mod spooled_hash_tests {
    use super::*;
    use crate::analyzer::store::cache_budget::StoreCacheBudget;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14160: undemanded cfg blockers need a summary proof without changing topology or foreign capture"
    )]
    fn inventory_only_blockers_preserve_topology_hash_and_foreign_capture() {
        use super::foreign_capture::{self, LookupKey, Reader};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
        conn.execute_batch("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,'building');
            INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path,source_role) VALUES(1,0,'src/a.rs','source');
            INSERT INTO rust_resolution_unit_summary_binding_owners(summary_id,owner_handle,module_path,kind,closed) VALUES(1,0,'crate','module',0);
            INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,evidence_owner_handle) VALUES(1,0,'value','','OpenBoundary','workspace_local',zeroblob(32),'crate','owner',0,'owner',0);").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut f = families(0);
        let before_hash = spooled(&spool_of(dir.path(), &f)).unwrap();
        let capture = || {
            let captured = foreign_capture::capture_direct_raw(
                &conn,
                Reader::AuthorityBlockers,
                &[LookupKey::Module {
                    unit_key: [0; 32],
                    module_path: "crate".into(),
                }],
                &[([0; 32], 1)],
                &RetentionBudget::retain_nothing(),
                &crate::CancellationToken::default(),
            )
            .unwrap();
            assert_eq!(captured.captures.len(), 1);
            foreign_capture::key_digest(Reader::AuthorityBlockers, &captured.captures[0])
        };
        let before_capture = capture();
        let mut inventory_only = f.blockers[0].clone();
        *inventory_only.last_mut().unwrap() = Value::Integer(1);
        f.blockers.push(inventory_only);
        conn.execute_batch("INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,reason,boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form,evidence_member_ordinal,evidence_import_ordinal,inventory_decision_count) VALUES(1,0,'value','maybe','unknown_activation','workspace_local',zeroblob(32),'crate','import',0,'local',0,2,1)").unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM rust_resolution_unit_summary_binding_blockers",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(spooled(&spool_of(dir.path(), &f)).unwrap(), before_hash);
        assert_eq!(capture(), before_capture);
    }
    use std::collections::BTreeSet;

    fn cell(seed: u64) -> Value {
        match seed % 9 {
            0 => Value::Null,
            1 => Value::Text(String::new()),
            2 => Value::Text("a\0b".into()),
            3 => Value::Text("é".into()),
            4 => Value::Blob(vec![]),
            5 => Value::Blob(vec![0, 255]),
            6 => Value::Integer(0),
            7 => Value::Integer(-1),
            _ => Value::Integer([i64::MIN, i64::MAX, 1][(seed / 9 % 3) as usize]),
        }
    }
    /// Rows whose first five (key) cells repeat every `period` rows, so keys
    /// collide across families and rows repeat exactly (multiplicity matters).
    fn rows(
        width: usize,
        scope: Option<usize>,
        count: usize,
        period: usize,
        salt: u64,
    ) -> Vec<Vec<Value>> {
        (0..count)
            .map(|r| {
                (0..width)
                    .map(|c| match (Some(c) == scope, c < 5) {
                        (true, _) => Value::Blob(if r % 3 == 0 { vec![] } else { vec![r as u8] }),
                        (false, true) => cell(((r % period) * 3 + c * 5) as u64),
                        (false, false) => cell(((r % 4) * 2) as u64 + c as u64 * 3 + salt),
                    })
                    .collect()
            })
            .collect()
    }
    struct Families {
        owners: Vec<Vec<Value>>,
        names: Vec<Vec<Value>>,
        alternatives: Vec<Vec<Value>>,
        blockers: Vec<Vec<Value>>,
    }
    fn families(salt: u64) -> Families {
        Families {
            owners: rows(10, Some(3), 24, 5, salt),
            names: rows(6, Some(2), 40, 7, salt),
            alternatives: rows(26, Some(2), 30, 5, salt),
            blockers: rows(16, Some(2), 18, 4, salt)
                .into_iter()
                .map(|mut row| {
                    row.push(Value::Integer(0));
                    row
                })
                .collect(),
        }
    }
    fn legacy(f: &Families) -> (Vec<u8>, usize) {
        let mut digest = Sha256::new();
        hash_row_set(
            &mut digest,
            "binding-owners",
            module_level_rows(&f.owners, 3, &[0, 1, 6, 9]),
        );
        let bound: BTreeSet<_> = f
            .alternatives
            .iter()
            .chain(&f.blockers)
            .map(|row| encode_name_level_row(row[..5].iter()))
            .collect();
        let visible: Vec<_> = f
            .names
            .iter()
            .filter(|row| bound.contains(&encode_name_level_row(row[..5].iter())))
            .cloned()
            .collect();
        let visible_count = visible.len();
        hash_row_set(
            &mut digest,
            "binding-names",
            module_level_rows(&visible, 2, &[0, 3, 4, 5]),
        );
        hash_row_set(
            &mut digest,
            "binding-alternatives",
            module_level_rows(
                &f.alternatives,
                2,
                &[
                    0, 3, 4, 5, 6, 7, 8, 9, 13, 14, 15, 16, 17, 19, 20, 21, 23, 24, 25,
                ],
            ),
        );
        hash_row_set(
            &mut digest,
            "binding-blockers",
            module_level_rows(&f.blockers, 2, &[0, 3, 4, 5, 6, 7, 8, 10, 12, 13, 14, 15]),
        );
        (digest.finalize().to_vec(), visible_count)
    }
    fn spool_of(directory: &Path, f: &Families) -> OwnedRows {
        let owner = RetentionBudget::new(64 * 1024 * 1024);
        let budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let spool =
            OwnedRows::create_in(directory, &budget, &crate::CancellationToken::default()).unwrap();
        for (family, rows) in [
            ("binding_owners", &f.owners),
            ("binding_names", &f.names),
            ("binding_alternatives", &f.alternatives),
            ("binding_blockers", &f.blockers),
        ] {
            spool.append(family, rows.iter().cloned().map(Ok)).unwrap();
        }
        spool
    }
    fn spooled(spool: &OwnedRows) -> Result<Vec<u8>> {
        let mut digest = Sha256::new();
        hash_authority(&mut digest, spool)?;
        Ok(digest.finalize().to_vec())
    }

    #[test]
    fn spooled_authority_hash_equals_the_in_memory_multiset_hash() {
        let directory = tempfile::tempdir().unwrap();
        for salt in [0, 1, 5, 11] {
            let f = families(salt);
            let (expected, visible) = legacy(&f);
            assert!(
                0 < visible && visible < f.names.len(),
                "the fixture must both admit and drop names (salt {salt}): {visible}"
            );
            let spool = spool_of(directory.path(), &f);
            assert_eq!(spooled(&spool).unwrap(), expected, "salt {salt}");
        }
    }

    #[test]
    fn spooled_surface_hash_orders_every_storage_class_like_the_encoded_cells() {
        let directory = tempfile::tempdir().unwrap();
        let rows: Vec<Vec<Value>> = [
            [Value::Integer(-1), Value::Text("a".into())],
            [Value::Integer(i64::MAX), Value::Blob(vec![1])],
            [Value::Integer(i64::MIN), Value::Null],
            [Value::Integer(0), Value::Text(String::new())],
            [Value::Text("b".into()), Value::Blob(vec![])],
            [Value::Blob(vec![0]), Value::Text("a\0".into())],
            [Value::Null, Value::Integer(7)],
            [Value::Text("a\0".into()), Value::Text("é".into())],
            [Value::Text("a".into()), Value::Text("a".into())],
            [Value::Text("a".into()), Value::Text("a".into())],
        ]
        .into_iter()
        .map(Vec::from)
        .collect();
        let f = families(0);
        let spool = spool_of(directory.path(), &f);
        spool.declare("surface_probe", &["left", "right"]);
        spool
            .append("surface_probe", rows.iter().cloned().map(Ok))
            .unwrap();
        let mut actual = Sha256::new();
        hash_surface_family(&mut actual, &spool, "probe", "surface_probe").unwrap();
        let mut expected = Sha256::new();
        hash_row_set(
            &mut expected,
            "probe",
            rows.iter()
                .map(|row| encode_name_level_row(row.iter()))
                .collect(),
        );
        assert_eq!(actual.finalize(), expected.finalize());
    }

    #[test]
    fn spooled_hash_rejects_real_cells_and_invalid_scope_identities_like_the_multiset_hash() {
        let directory = tempfile::tempdir().unwrap();
        let rejected = |mutate: &dyn Fn(&mut Families)| {
            let mut f = families(0);
            mutate(&mut f);
            let legacy = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| legacy(&f)));
            let spooled = spooled(&spool_of(directory.path(), &f));
            assert!(legacy.is_err(), "the multiset hash rejects this input");
            assert!(spooled.is_err(), "the spooled hash rejects this input");
        };
        // A hashed Real, a Real in a name key, and a scope that is not a blob.
        rejected(&|f| f.owners[0][0] = Value::Real(0.5));
        rejected(&|f| f.alternatives[0][1] = Value::Real(1.0));
        rejected(&|f| f.names[0][4] = Value::Real(2.0));
        rejected(&|f| f.blockers[1][2] = Value::Integer(3));
        rejected(&|f| f.owners[2][3] = Value::Null);
    }
}
