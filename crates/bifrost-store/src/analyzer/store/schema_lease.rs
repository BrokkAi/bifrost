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
use rusqlite::{Connection, MAIN_DB};
use std::collections::HashSet;
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum MainSchema {
    /// A read-only main cannot run DDL, so no rollback can repeat a version
    /// for a different main schema.
    Version(i64),
    /// A writable main can roll its own DDL back to an equal version.
    Digest([u8; 32]),
}

/// What a connection's schema was: the main schema, and the TEMP schema without
/// the rows the store's closed fixed-schema list creates lazily. Equality is
/// currency; the full TEMP digest is only a cache key and lives beside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SchemaLease {
    main: MainSchema,
    temp: [u8; 32],
}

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
    let mut statement = conn.prepare_cached(
        "SELECT EXISTS(
             SELECT 1
             FROM temp.sqlite_schema AS t
             JOIN main.sqlite_schema AS m ON lower(t.name) = lower(m.name)
             WHERE t.type IN ('table', 'view')
               AND m.type IN ('table', 'view')
         )",
    )?;
    statement.query_row([], |row| row.get(0))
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

impl SchemaLease {
    pub(crate) fn capture(conn: &Connection, budget: &StoreCacheBudget) -> rusqlite::Result<Self> {
        Ok(Self::capture_with_full_temp(conn, budget)?.lease)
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
            lease: Self {
                main,
                temp: filtered,
            },
            full_temp_digest,
            has_scratch_trigger,
            has_temp_main_shadow,
        })
    }

    /// True when the connection's schema is the one this lease captured. A
    /// connection that cannot be read has no schema to match.
    pub(crate) fn matches(&self, conn: &Connection, budget: &StoreCacheBudget) -> bool {
        Self::capture(conn, budget).is_ok_and(|current| current == *self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let lease = SchemaLease::capture(&conn, &budget).unwrap();
        assert!(budget.last_temp_schema(&key).is_some());
        budget.evict_classifier_regions_for_test();
        assert!(budget.last_temp_schema(&key).is_none());
        assert!(
            lease.matches(&conn, &budget),
            "an evicted entry is rescanned"
        );
        assert!(budget.last_temp_schema(&key).is_some());
        conn.execute_batch("CREATE TEMP VIEW v AS SELECT value FROM a")
            .unwrap();
        assert!(
            !lease.matches(&conn, &budget),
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
        let lease = SchemaLease::capture(&conn, &budget).unwrap();
        assert_eq!(lease.main, MainSchema::Version(schema_version(&conn)));
        assert!(lease.matches(&conn, &budget));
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
        let lease = SchemaLease::capture(&conn, &budget).unwrap();
        assert!(matches!(lease.main, MainSchema::Digest(_)));
        assert!(lease.matches(&conn, &budget));
        conn.execute_batch("ROLLBACK").unwrap();
        conn.execute_batch("BEGIN; CREATE VIEW v AS SELECT value FROM b;")
            .unwrap();
        assert_eq!(schema_version(&conn), version);
        assert!(!lease.matches(&conn, &budget));
        conn.execute_batch("ROLLBACK").unwrap();
    }
}
