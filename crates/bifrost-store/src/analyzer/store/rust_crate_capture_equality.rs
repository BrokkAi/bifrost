//! Temporary migration oracle: paired B1 captures and their relational consumers.
//! Test-support only; delete this file in #11173 M6c-2 with the legacy SQL.
use super::foreign_capture::{self, LookupKey, Reader, Witness};
use super::summary_equality_probes::{Multiset, values, values_with_params};
use super::{Connection, Result};
use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};

#[path = "rust_crate_capture_legacy.rs"]
mod legacy;

static SESSIONS: LazyLock<Mutex<BTreeMap<String, BTreeMap<String, usize>>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));
thread_local! { static ORACLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
struct OracleGuard(bool);
impl Drop for OracleGuard {
    fn drop(&mut self) {
        ORACLE.with(|active| active.set(self.0));
    }
}
pub(in crate::analyzer::store::rust_crates) fn oracle_read_active() -> bool {
    ORACLE.with(|active| active.get())
}

pub(super) fn is_armed(conn: &Connection) -> bool {
    conn.path()
        .is_some_and(|path| SESSIONS.lock().unwrap().contains_key(path))
}

pub fn begin_capture(conn: &Connection) {
    assert!(
        SESSIONS
            .lock()
            .unwrap()
            .insert(conn.path().unwrap().to_owned(), BTreeMap::new())
            .is_none()
    );
}
pub fn finish_capture(conn: &Connection) -> BTreeMap<String, usize> {
    SESSIONS
        .lock()
        .unwrap()
        .remove(conn.path().unwrap())
        .expect("armed B1 capture")
}

pub(in crate::analyzer::store::rust_crates) fn record_reconcile_statement(path: &str, sql: &str) {
    let mut sessions = SESSIONS.lock().unwrap();
    if let Some(counts) = sessions.get_mut(path) {
        *counts.entry(format!("sql.shape:{sql}")).or_default() += 1;
    }
}

/// Count the actual production SQL within an explicit-name pass. Paired
/// oracle executions are excluded, so this also pins the late replay's cost.
pub(super) fn observe_explicit_name_pass(
    conn: &Connection,
) -> Option<brokk_bifrost_core::cache_db::sql_profile::TestStatementSubscription> {
    use brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements;
    let path = conn.path().unwrap_or("").to_owned();
    if !SESSIONS.lock().unwrap().contains_key(&path) {
        return None;
    }
    Some(subscribe_test_statements(
        conn,
        std::sync::Arc::new(move |sql| {
            if oracle_read_active() {
                return;
            }
            let sql = sql.trim();
            let metric = if sql == super::binding_relation::FOREIGN_OPEN_SQL.trim() {
                "cost.late_binding_open_sql"
            } else if sql == super::binding_authority::EXPLICIT_NAMES_SQL.trim() {
                "cost.explicit_names_sql"
            } else if sql.contains("SELECT DISTINCT 'open_export_inventory',owner.module_path,")
                || sql == super::binding_authority::BLOCKERS_SQL.trim()
            {
                "cost.damage_path_sql"
            } else {
                return;
            };
            let mut sessions = SESSIONS.lock().unwrap();
            let counts = sessions.get_mut(&path).expect("armed B1 capture");
            *counts.entry(metric.to_owned()).or_default() += 1;
        }),
    ))
}

fn legacy_sql(reader: Reader) -> Option<&'static str> {
    Some(match reader {
        Reader::BindingRoot => legacy::BINDING_ROOT,
        Reader::BindingOpen => legacy::BINDING_OPEN,
        Reader::ExplicitNames => legacy::EXPLICIT_NAMES,
        Reader::ForeignConflict => legacy::CONFLICT,
        Reader::Uncertain => legacy::UNCERTAIN,
        Reader::Pending => legacy::PENDING,
        Reader::GapNames => legacy::GAP_NAMES,
        _ => return None,
    })
}

fn paired(conn: &Connection, reader: Reader, json: &str, sql: &str) -> Result<String> {
    // Recover exactly the executed key set, including proved misses and secondary keys.
    let keys = foreign_capture::demand_keys_sql(
        conn,
        "SELECT DISTINCT unhex(json_extract(value,'$[0][0]')),json_extract(value,'$[0][1]'),json_extract(value,'$[0][2]'),json_extract(value,'$[0][3]'),json_extract(value,'$[0][4]') FROM json_each(?1)",
        [json],
    )?;
    let keys: Vec<LookupKey> = keys.into_iter().collect();
    let old = foreign_capture::legacy_capture(conn, reader, &keys, sql)?;
    let (new, _) = foreign_capture::capture_raw(
        conn,
        reader,
        &keys,
        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
        &crate::CancellationToken::default(),
    )?;
    assert_eq!(old.len(), new.len(), "{reader:?}: captured keys");
    for (old, new) in old.iter().zip(&new) {
        assert_eq!(old.key, new.key);
        let canonical = |rows: &foreign_capture::KeyCapture| {
            let mut values: Vec<_> = rows.rows.iter().map(|r| r.canonical.clone()).collect();
            values.sort();
            values
        };
        assert_eq!(canonical(old), canonical(new), "{reader:?}: {:?}", old.key);
        assert_eq!(
            foreign_capture::key_digest(reader, old),
            foreign_capture::key_digest(reader, new)
        );
    }
    {
        let mut sessions = SESSIONS.lock().unwrap();
        let counts = sessions
            .get_mut(conn.path().unwrap())
            .expect("armed B1 capture");
        for capture in &new {
            let outcome = if capture.rows.is_empty() {
                "miss"
            } else {
                "hit"
            };
            *counts
                .entry(format!("{}.{outcome}", reader.as_str()))
                .or_default() += 1;
        }
    }
    let consumer: Vec<u8> = conn
        .prepare_cached("SELECT crate_key FROM cr_identity")?
        .query_row([], |row| row.get(0))?;
    let consumer = Some(consumer.try_into().expect("consumer unit key"));
    let old = foreign_capture::normalize(reader, old, consumer)?;
    let new = foreign_capture::normalize(reader, new, consumer)?;
    assert_eq!(
        old.iter().map(|w| w.digest).collect::<Vec<_>>(),
        new.iter().map(|w| w.digest).collect::<Vec<_>>(),
        "{reader:?}: evidence digests"
    );
    let old_json = foreign_capture::execution_json(&old);
    let new_json = foreign_capture::execution_json(&new);
    // Compare typed execution rows; only the selected allocation locator changes.
    let normalized_old = if matches!(reader, Reader::BindingRoot | Reader::ForeignConflict) {
        let mut normalized: Vec<Witness> = old;
        for witness in &mut normalized {
            for capture in &mut witness.captures {
                if capture.rows.is_empty()
                    || matches!(capture.key, LookupKey::ConflictDeclaration { .. })
                {
                    continue;
                }
                let summary: i64 = conn
                    .prepare_cached("SELECT summary_id FROM cr_foreign_summary WHERE crate_key=?1")?
                    .query_row([witness.unit_key.as_slice()], |row| row.get(0))?;
                for row in &mut capture.rows {
                    row.execution[0] = summary.into();
                }
            }
        }
        foreign_capture::execution_json(&normalized)
    } else {
        old_json.clone()
    };
    let projection = "SELECT json_extract(value,'$[0]'),json_extract(value,'$[1]'),json_extract(value,'$[2]') FROM json_each(?1)";
    assert_eq!(
        values_with_params(conn, projection, [&normalized_old])?,
        values_with_params(conn, projection, [&new_json])?,
        "{reader:?}: normalized execution"
    );
    assert_eq!(
        values_with_params(conn, projection, [json])?,
        values_with_params(conn, projection, [&new_json])?,
        "{reader:?}: executed capture matches fresh capture"
    );
    Ok(old_json)
}

pub(super) fn compare_writer(
    conn: &Connection,
    reader: Reader,
    writer: &str,
    primary: &str,
    secondary: &str,
) -> Result<()> {
    let Some(sql) = legacy_sql(reader) else {
        return Ok(());
    };
    let path = conn.path().unwrap_or("");
    if !SESSIONS.lock().unwrap().contains_key(path) {
        return Ok(());
    }
    let _oracle = OracleGuard(ORACLE.with(|active| active.replace(true)));
    let old_primary = paired(conn, reader, primary, sql)?;
    let old_secondary = paired(conn, reader, secondary, sql)?;
    let table = match reader {
        Reader::BindingRoot | Reader::ForeignConflict => "cr_binding_targets",
        Reader::BindingOpen => "cr_binding_captured_openness",
        Reader::ExplicitNames => "cr_authority_explicit_names",
        Reader::Uncertain => "cr_binding_uncertain",
        Reader::Pending => "cr_gaps",
        Reader::GapNames => "cr_binding_open_names",
        _ => unreachable!(),
    };
    let oracle_writer = super::captured_writer_json_oracle_sql(reader, writer);
    let staged = |primary: &str, secondary: &str| -> Result<Multiset> {
        conn.execute_batch("SAVEPOINT b1_consumer_oracle")?;
        let result = (|| {
            let mut statement = conn.prepare(&oracle_writer)?;
            for (name, json) in [(":foreign_rows", primary), (":secondary_rows", secondary)] {
                if let Some(index) = statement.parameter_index(name)? {
                    statement.raw_bind_parameter(index, json)?;
                }
            }
            statement.raw_execute()?;
            Ok(values(conn, &format!("SELECT * FROM {table}"))?)
        })();
        conn.execute_batch("ROLLBACK TO b1_consumer_oracle; RELEASE b1_consumer_oracle")?;
        result
    };
    assert_eq!(
        staged(&old_primary, &old_secondary)?,
        staged(primary, secondary)?,
        "{reader:?}: downstream staged rows"
    );
    *SESSIONS
        .lock()
        .unwrap()
        .get_mut(path)
        .expect("armed B1 capture")
        .entry(reader.as_str().to_owned())
        .or_default() += 1;
    Ok(())
}
