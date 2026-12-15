//! Content-based schema currency for one connection.
//!
//! SQLite rolls `schema_version` back with transactional DDL: ROLLBACK, ROLLBACK
//! TO a savepoint, and an outer ROLLBACK that undoes released TEMP savepoints all
//! restore the earlier number. Two different schemas can therefore share a
//! version on one connection, so currency checks compare schema content.
use super::cache_budget::StoreCacheBudget;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::attribution::{ConnectionTag, classifier_statements};
use brokk_bifrost_core::cache_db::sql_profile::connection_tag;
use brokk_bifrost_core::retention_budget::RetainedBytes;
pub(crate) use brokk_bifrost_store_api::reader_binding::{MainSchema, SchemaLease};
use rusqlite::{Connection, MAIN_DB};
use std::collections::HashSet;
use std::sync::OnceLock;

/// Content-compared schema capture for both binding leases and selection-stable
/// read memos, derived from one `temp.sqlite_schema` scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct FullTempSchemaCapture {
    pub(super) lease: SchemaLease,
    pub(super) full_temp_digest: [u8; 32],
    /// True when any TEMP trigger is attached to one of the non-DDL-fenced DML
    /// scratch/context tables, which could mutate selected rows as a side effect
    /// of a scratch or context write.
    pub(super) has_scratch_trigger: bool,
    /// True when any TEMP table or view has the same name (ASCII
    /// case-insensitive) as a `main` table or view and could shadow an
    /// unqualified `main` reference.
    pub(super) has_temp_main_shadow: bool,
}

impl FullTempSchemaCapture {
    pub(super) const fn selection_memo_safe(&self) -> bool {
        !self.has_scratch_trigger && !self.has_temp_main_shadow
    }
}

/// Non-DDL-fenced TEMP tables written by scoped/gap/context DML helpers.
const NON_DDL_FENCED_TEMP_TABLES: &[&str] = &[
    "selected_resolution_scope_mounts",
    "selected_rust_reverse_gap_sites",
    "selected_resolution_contexts",
    "selected_resolution_context_paths",
];

/// The closed list of lazily created fixed TEMP schemas: the two generic-formal
/// batches. The digests of the rows they produce on a scratch connection are
/// the only TEMP rows a lease ignores. A row digest covers every byte of the
/// row, so only a byte-equal row matches.
fn fixed_rows() -> &'static HashSet<[u8; 32]> {
    static ROWS: OnceLock<HashSet<[u8; 32]>> = OnceLock::new();
    ROWS.get_or_init(|| {
        let scratch = Connection::open_in_memory().expect("scratch connection");
        for batch in [
            super::resolution_stage::generic_formals_schema_sql(),
            super::resolution_stage::generic_formal_defaults_schema_sql(),
        ] {
            scratch.execute_batch(batch).expect("fixed schema applies");
        }
        scan(&scratch, "temp")
            .expect("scratch TEMP rows")
            .row_digests()
            .into_iter()
            .collect()
    })
}

/// A schema's rows, each column length-prefixed, in a fixed order, with the
/// end offset of every row.
struct Scan {
    bytes: Vec<u8>,
    row_ends: Vec<usize>,
    has_scratch_trigger: bool,
}

impl Scan {
    fn row_digests(&self) -> Vec<[u8; 32]> {
        let mut start = 0;
        self.row_ends
            .iter()
            .map(|&end| {
                let mut hash = CanonicalHasher::new(b"bifrost-schema-lease-row:v1");
                hash.value(&self.bytes[start..end]);
                start = end;
                hash.finish()
            })
            .collect()
    }
}

#[cfg(test)]
thread_local! {
    static SCHEMA_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Full schema-content scans this thread ran since the last call.
#[cfg(test)]
pub fn take_schema_scans_for_test() -> usize {
    SCHEMA_SCANS.with(|count| count.replace(0))
}

fn scan(conn: &Connection, schema: &str) -> rusqlite::Result<Scan> {
    assert!(schema == "main" || schema == "temp");
    #[cfg(test)]
    SCHEMA_SCANS.with(|count| count.set(count.get() + 1));
    let mut statement = conn.prepare_cached(&format!(
        "SELECT type, name, tbl_name, sql FROM {schema}.sqlite_schema ORDER BY type, name"
    ))?;
    let mut rows = statement.query([])?;
    let mut scan = Scan {
        bytes: Vec::new(),
        row_ends: Vec::new(),
        has_scratch_trigger: false,
    };
    while let Some(row) = rows.next()? {
        let mut is_trigger = false;
        for column in 0..4 {
            match row.get_ref(column)?.as_str_or_null()? {
                Some(text) => {
                    if schema == "temp" {
                        if column == 0 && text.eq_ignore_ascii_case("trigger") {
                            is_trigger = true;
                        } else if column == 2
                            && is_trigger
                            && NON_DDL_FENCED_TEMP_TABLES
                                .iter()
                                .any(|table| text.eq_ignore_ascii_case(table))
                        {
                            scan.has_scratch_trigger = true;
                        }
                    }
                    scan.bytes.push(1);
                    scan.bytes
                        .extend_from_slice(&(text.len() as u64).to_le_bytes());
                    scan.bytes.extend_from_slice(text.as_bytes());
                }
                None => scan.bytes.push(0),
            }
        }
        scan.row_ends.push(scan.bytes.len());
    }
    Ok(scan)
}

fn temp_shadows_main_relation(conn: &Connection) -> rusqlite::Result<bool> {
    let mut temp_names = HashSet::new();
    {
        let mut statement = conn.prepare_cached(
            "SELECT name FROM temp.sqlite_schema WHERE type IN ('table', 'view')",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            temp_names.insert(row.get_ref(0)?.as_str()?.to_ascii_lowercase());
        }
    }
    if temp_names.is_empty() {
        return Ok(false);
    }
    let mut statement =
        conn.prepare_cached("SELECT name FROM main.sqlite_schema WHERE type IN ('table', 'view')")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let name: &str = row.get_ref(0)?.as_str()?;
        // SQLite's built-in lower() folds ASCII only, as does this comparison.
        if temp_names.contains(&name.to_ascii_lowercase()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn combine<'a>(domain: &[u8], rows: impl Iterator<Item = &'a [u8; 32]>) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(domain);
    for row in rows {
        hash.value(row);
    }
    hash.finish()
}

/// The TEMP schema a connection last showed, with its full and filtered
/// digests. A capture that scans byte-equal rows reuses the digests instead of
/// hashing the views' SQL again; the hit compares content, never a version
/// number. The entry lives in the store's cache budget, keyed by connection
/// tag. Tags are never reused, so a closed connection's entry cannot be found
/// again and is reclaimed by eviction; a missing entry costs one rehash.
pub(super) struct LastTemp {
    bytes: Vec<u8>,
    full: [u8; 32],
    filtered: [u8; 32],
    has_scratch_trigger: bool,
    shadow_main: MainSchema,
    has_temp_main_shadow: bool,
}

impl RetainedBytes for LastTemp {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + brokk_bifrost_core::allocation_size::allocation_size(self.bytes.capacity())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct LastTempKey(ConnectionTag);

impl RetainedBytes for LastTempKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

/// The full and filtered TEMP digests and safety predicates of `conn` now.
fn temp_digests(
    conn: &Connection,
    budget: &StoreCacheBudget,
    main: MainSchema,
) -> rusqlite::Result<([u8; 32], [u8; 32], bool, bool)> {
    let scan = scan(conn, "temp")?;
    let key = connection_tag(conn).map(LastTempKey);
    if let Some(key) = &key
        && let Some(last) = budget.last_temp_schema(key)
        && last.bytes == scan.bytes
    {
        let has_temp_main_shadow = if last.shadow_main == main {
            last.has_temp_main_shadow
        } else {
            let shadow = temp_shadows_main_relation(conn)?;
            budget.insert_last_temp_schema(
                *key,
                LastTemp {
                    bytes: scan.bytes,
                    full: last.full,
                    filtered: last.filtered,
                    has_scratch_trigger: last.has_scratch_trigger,
                    shadow_main: main,
                    has_temp_main_shadow: shadow,
                },
            );
            shadow
        };
        return Ok((
            last.full,
            last.filtered,
            last.has_scratch_trigger,
            has_temp_main_shadow,
        ));
    }
    let rows = scan.row_digests();
    let fixed = fixed_rows();
    let full = combine(b"bifrost-schema-lease-temp-full:v1", rows.iter());
    let filtered = combine(
        b"bifrost-schema-lease-temp:v1",
        rows.iter().filter(|row| !fixed.contains(*row)),
    );
    let has_scratch_trigger = scan.has_scratch_trigger;
    let has_temp_main_shadow = temp_shadows_main_relation(conn)?;
    if let Some(key) = key {
        budget.insert_last_temp_schema(
            key,
            LastTemp {
                bytes: scan.bytes,
                full,
                filtered,
                has_scratch_trigger,
                shadow_main: main,
                has_temp_main_shadow,
            },
        );
    }
    Ok((full, filtered, has_scratch_trigger, has_temp_main_shadow))
}

pub(crate) fn capture(
    conn: &Connection,
    budget: &StoreCacheBudget,
) -> rusqlite::Result<SchemaLease> {
    Ok(capture_with_full_temp(conn, budget)?.lease)
}

/// The lease, the digest of every TEMP row, and selection-memo safety
/// predicates from one scan. The full digest keys classification caches,
/// which must distinguish a lazily created fixed table from its absence
/// even though the lease does not.
pub(super) fn capture_with_full_temp(
    conn: &Connection,
    budget: &StoreCacheBudget,
) -> rusqlite::Result<FullTempSchemaCapture> {
    // Schema bookkeeping, not a read of the derivation's inputs.
    let _classifier = classifier_statements();
    let main = if conn.is_readonly(MAIN_DB)? {
        MainSchema::Version(
            conn.pragma_query_value(Some("main"), "schema_version", |row| row.get(0))?,
        )
    } else {
        MainSchema::Digest(combine(
            b"bifrost-schema-lease-main:v1",
            scan(conn, "main")?.row_digests().iter(),
        ))
    };
    let (full_temp_digest, filtered, has_scratch_trigger, has_temp_main_shadow) =
        temp_digests(conn, budget, main)?;
    Ok(FullTempSchemaCapture {
        lease: SchemaLease {
            main,
            temp: filtered,
        },
        full_temp_digest,
        has_scratch_trigger,
        has_temp_main_shadow,
    })
}

/// True when the connection's schema is the one `lease` captured. A
/// connection that cannot be read has no schema to match.
pub(crate) fn lease_matches(
    lease: &SchemaLease,
    conn: &Connection,
    budget: &StoreCacheBudget,
) -> bool {
    capture(conn, budget).is_ok_and(|current| current == *lease)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#21581: the unindexed lower() schema join scaled quadratically")]
    fn shadow_scan_first_open_vm_scales_linearly() {
        use rusqlite::StatementStatus::VmStep;
        fn measure(n: usize) -> (i32, i32) {
            let conn = Connection::open_in_memory().unwrap();
            for i in 0..n {
                conn.execute_batch(&format!(
                    "CREATE TABLE main.m{i}(x); CREATE TEMP TABLE t{i}(x);"
                ))
                .unwrap();
            }
            let temp_sql = "SELECT name FROM temp.sqlite_schema WHERE type IN ('table', 'view')";
            let main_sql = "SELECT name FROM main.sqlite_schema WHERE type IN ('table', 'view')";
            conn.prepare_cached(temp_sql).unwrap().reset_status(VmStep);
            conn.prepare_cached(main_sql).unwrap().reset_status(VmStep);
            assert!(!temp_shadows_main_relation(&conn).unwrap());
            let steps = conn.prepare_cached(temp_sql).unwrap().get_status(VmStep)
                + conn.prepare_cached(main_sql).unwrap().get_status(VmStep);
            let mut old = conn.prepare("SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema AS t JOIN main.sqlite_schema AS m ON lower(t.name) = lower(m.name) WHERE t.type IN ('table', 'view') AND m.type IN ('table', 'view'))").unwrap();
            assert!(!old.query_row([], |row| row.get::<_, bool>(0)).unwrap());
            (steps, old.get_status(VmStep))
        }
        let (small, old_small) = measure(100);
        let (large, old_large) = measure(200);
        assert!(small > 0 && large > small);
        assert!(large < small * 3, "{small} -> {large}");
        assert!(
            large < 10_000 && old_large > large * 20,
            "new={large}, old={old_large}"
        );
        assert!(old_large > old_small * 3, "{old_small} -> {old_large}");
    }

    #[test]
    #[hardwon("#21581: unchanged temp captures must not rebuild the shadow lookup")]
    fn warm_capture_skips_shadow_name_queries() {
        use rusqlite::StatementStatus::Run;
        let conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&conn);
        conn.execute_batch("CREATE TABLE main.base(x); CREATE TEMP TABLE other(x)")
            .unwrap();
        let temp_sql = "SELECT name FROM temp.sqlite_schema WHERE type IN ('table', 'view')";
        let main_sql = "SELECT name FROM main.sqlite_schema WHERE type IN ('table', 'view')";
        let budget = budget();
        assert!(
            !capture_with_full_temp(&conn, &budget)
                .unwrap()
                .has_temp_main_shadow
        );
        let temp_runs = conn.prepare_cached(temp_sql).unwrap().get_status(Run);
        let main_runs = conn.prepare_cached(main_sql).unwrap().get_status(Run);
        assert!(temp_runs > 0 && main_runs > 0);
        assert!(
            !capture_with_full_temp(&conn, &budget)
                .unwrap()
                .has_temp_main_shadow
        );
        assert_eq!(
            conn.prepare_cached(temp_sql).unwrap().get_status(Run),
            temp_runs
        );
        assert_eq!(
            conn.prepare_cached(main_sql).unwrap().get_status(Run),
            main_runs
        );
    }

    #[test]
    #[hardwon("#21581: replacing the quadratic shadow join must preserve SQLite name semantics")]
    fn shadow_names_match_builtin_lower_and_exclude_other_objects() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE main.foo(x); CREATE TABLE main.\"Ä\"(x); CREATE TABLE main.base(x); CREATE INDEX main.only_index ON base(x); CREATE TRIGGER main.only_trigger AFTER INSERT ON base BEGIN SELECT 1; END; ATTACH ':memory:' AS extra; CREATE TABLE extra.attached_only(x); CREATE TEMP TABLE \"ä\"(x); CREATE TEMP TABLE only_index(x); CREATE TEMP TABLE only_trigger(x); CREATE TEMP TABLE attached_only(x);").unwrap();
        let old = || {
            conn.query_row("SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema t JOIN main.sqlite_schema m ON lower(t.name)=lower(m.name) WHERE t.type IN ('table','view') AND m.type IN ('table','view'))", [], |r| r.get::<_, bool>(0)).unwrap()
        };
        let budget = budget();
        let capture = capture_with_full_temp(&conn, &budget).unwrap();
        assert!(!old());
        assert!(!capture.has_temp_main_shadow && capture.selection_memo_safe());
        assert_ne!(
            conn.query_row("SELECT lower('Ä') = lower('ä')", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        conn.execute_batch("CREATE TEMP VIEW Foo AS SELECT 1;")
            .unwrap();
        assert!(old());
        let capture = capture_with_full_temp(&conn, &budget).unwrap();
        assert!(capture.has_temp_main_shadow && !capture.selection_memo_safe());
        // The cached statement must be reset after the early match.
        assert!(
            capture_with_full_temp(&conn, &budget)
                .unwrap()
                .has_temp_main_shadow
        );
    }

    #[test]
    #[hardwon("#21581: malformed schema names must not turn shadow checks into false negatives")]
    fn malformed_schema_names_refuse_capture() {
        for schema in ["main", "temp"] {
            for value in ["CAST(x'80' AS TEXT)", "NULL"] {
                let conn = Connection::open_in_memory().unwrap();
                conn.execute_batch(&format!("CREATE TABLE {schema}.victim(x); CREATE TEMP TABLE IF NOT EXISTS other(x); PRAGMA writable_schema=ON; UPDATE {schema}.sqlite_schema SET name={value} WHERE name='victim';")).unwrap();
                let budget = budget();
                assert!(
                    capture_with_full_temp(&conn, &budget).is_err(),
                    "{schema} {value}"
                );
            }
        }
    }

    fn budget() -> StoreCacheBudget {
        StoreCacheBudget::new(&brokk_bifrost_core::retention_budget::RetentionBudget::for_tests())
    }

    #[test]
    fn a_cached_schema_hides_no_change_and_eviction_only_costs_a_rescan() {
        let budget = budget();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&conn);
        let key = LastTempKey(connection_tag(&conn).unwrap());
        conn.execute_batch("CREATE TEMP TABLE a(value)").unwrap();
        let lease = capture(&conn, &budget).unwrap();
        assert!(budget.last_temp_schema(&key).is_some());
        budget.evict_classifier_regions_for_test();
        assert!(budget.last_temp_schema(&key).is_none());
        assert!(
            lease_matches(&lease, &conn, &budget),
            "an evicted entry is rescanned"
        );
        assert!(budget.last_temp_schema(&key).is_some());
        conn.execute_batch("CREATE TEMP VIEW v AS SELECT value FROM a")
            .unwrap();
        assert!(
            !lease_matches(&lease, &conn, &budget),
            "a cached schema hides no change"
        );
    }
    use rusqlite::OpenFlags;

    fn schema_version(conn: &Connection) -> i64 {
        conn.pragma_query_value(Some("main"), "schema_version", |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn a_read_only_main_cannot_run_ddl_and_leases_by_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.sqlite");
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE a(value)")
            .unwrap();
        let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let error = conn
            .execute_batch("CREATE VIEW v AS SELECT value FROM a")
            .unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ReadOnly)
        );
        let budget = budget();
        let lease = capture(&conn, &budget).unwrap();
        assert_eq!(lease.main, MainSchema::Version(schema_version(&conn)));
        assert!(lease_matches(&lease, &conn, &budget));
    }

    #[test]
    fn a_writable_main_rolled_back_to_an_equal_version_no_longer_matches() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE a(value); CREATE TABLE b(value);")
            .unwrap();
        conn.execute_batch("BEGIN; CREATE VIEW v AS SELECT value FROM a;")
            .unwrap();
        let version = schema_version(&conn);
        let budget = budget();
        let lease = capture(&conn, &budget).unwrap();
        assert!(matches!(lease.main, MainSchema::Digest(_)));
        assert!(lease_matches(&lease, &conn, &budget));
        conn.execute_batch("ROLLBACK").unwrap();
        conn.execute_batch("BEGIN; CREATE VIEW v AS SELECT value FROM b;")
            .unwrap();
        assert_eq!(schema_version(&conn), version);
        assert!(!lease_matches(&lease, &conn, &budget));
        conn.execute_batch("ROLLBACK").unwrap();
    }
}
