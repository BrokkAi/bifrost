//! Shared SQLite schema and connection setup for bifrost's rebuildable cache DB.

use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once, OnceLock, RwLock, RwLockReadGuard, Weak};
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use rusqlite::ffi::ErrorCode;
#[cfg(test)]
use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};

pub mod publication_lineage;
pub mod sql_profile;
mod staged_import;

use publication_lineage::mint_publication_nonce;
use staged_import::import_newest_older_store;

use sql_profile::ConnectionRole;

pub type Result<T> = std::result::Result<T, String>;

/// Read `BIFROST_UNSAFE_NO_FSYNC` once on first use.
/// Only `1` enables it. Analyzer caches and semantic-pack catalogs then skip
/// fsync and use SQLite synchronous=OFF. This is meant for disposable CI
/// machines: a host crash can corrupt those stores.
fn unsafe_no_fsync() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("BIFROST_UNSAFE_NO_FSYNC").as_deref() == Some(std::ffi::OsStr::new("1"))
    })
}

/// Whether this blob receives the full publication consistency checks (#6390).
/// Tests and test-support always validate; production samples one blob in 64.
/// The environment override is read once and shared with the SQL seal function.
pub fn seal_validates(blob_id: i64) -> bool {
    static ALL: OnceLock<bool> = OnceLock::new();
    cfg!(any(test, feature = "test-support"))
        || *ALL.get_or_init(|| {
            std::env::var_os("BIFROST_SEAL_VALIDATION").as_deref()
                == Some(std::ffi::OsStr::new("all"))
        })
        || blob_id % 64 == 0
}

/// Install `bifrost_seal_validates`, which the publication-state seal triggers
/// call. Store writers register it when they open; a harness that plans
/// production write SQL on another connection registers it the same way.
pub fn register_seal_validation(conn: &Connection) -> rusqlite::Result<()> {
    use rusqlite::functions::FunctionFlags;
    conn.create_scalar_function(
        "bifrost_seal_validates",
        1,
        FunctionFlags::SQLITE_UTF8
            | FunctionFlags::SQLITE_DETERMINISTIC
            | FunctionFlags::SQLITE_INNOCUOUS,
        |context| Ok(seal_validates(context.get::<i64>(0)?)),
    )
}

/// SQLite synchronous setting for cache stores; see `unsafe_no_fsync`.
pub fn sqlite_synchronous() -> &'static str {
    if unsafe_no_fsync() { "OFF" } else { "NORMAL" }
}

/// Sync a cache or catalog file; see `unsafe_no_fsync` for the unsafe CI override.
pub fn sync_file(file: &File) -> std::io::Result<()> {
    if unsafe_no_fsync() {
        Ok(())
    } else {
        file.sync_all()
    }
}

/// Shared stem of every cache store file name.
const CACHE_DB_STEM: &str = "bifrost_cache";
/// The pre-versioning store name. Builds older than version-keyed naming open
/// this file in place, so a current build imports from it and never writes it.
pub const LEGACY_CACHE_DB_FILE_NAME: &str = "bifrost_cache.db";
#[cfg(test)]
const LEGACY_SEMANTIC_DB_FILE_NAME: &str = "semantic_cache.db";
pub const LEGACY_ANALYZER_DB_FILE_NAME: &str = "analyzer_cache.db";
/// The store file and the SQLite sidecars that belong to it.
pub const STORE_FILE_SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];
pub(crate) const INITIAL_BUILD_LOCK_SUFFIX: &str = ".initial-build.lock";
/// Sidecar whose inode serializes summary passes across processes.
pub const SUMMARY_PASS_LOCK_SUFFIX: &str = ".summary-pass.lock";

// Ownership includes lock files, but SQLite copy/removal operations must keep
// using STORE_FILE_SUFFIXES: unlinking a live lock would split its authority.
fn open_store_file_suffixes() -> impl Iterator<Item = &'static str> {
    STORE_FILE_SUFFIXES.into_iter().chain([
        INITIAL_BUILD_LOCK_SUFFIX,
        crate::cache_gc::BUILD_LOCK_HOLDER_SUFFIX,
        crate::cache_gc::BUILD_LOCK_HOLDER_MARK_SUFFIX,
        SUMMARY_PASS_LOCK_SUFFIX,
    ])
}
/// Name prefix of a store copy staged for an upgrade, and of its SQLite
/// sidecars. Nothing else in a cache directory starts with it.
const STAGED_UPGRADE_PREFIX: &str = ".bifrost-cache-import";
/// The lock that one process in a cache directory holds while it stages an
/// upgrade. The file is never deleted, so every process locks the same inode.
const UPGRADE_LOCK_FILE_NAME: &str = ".bifrost-cache-upgrade.lock";
const ALLOW_NETWORK_CACHE_ENV: &str = "BIFROST_ALLOW_UNSAFE_NETWORK_CACHE";

/// The version the baseline script creates. Versions below it are gone: the
/// migrations that produced them were folded into the baseline, so a store
/// older than this cannot be carried forward and is refused.
const BASELINE_MIGRATION_VERSION: i64 = 125;
// Version 25 belonged to a rejected local relational-key experiment. Skipping
// it prevents an old experimental v25 store from being mistaken for this
// schema; the version sequence is intentionally monotonic, not contiguous.
/// #2771 starts the native cache lineage from an empty store. Schema 125
/// distinguishes nominal and receiver projection outputs on qualified routes.
/// Once #2771 lands, this floor must not advance for compatible migrations.
const FIRST_NATIVE_CACHE_VERSION: i64 = 125;
const CURRENT_MIGRATION_VERSION: i64 =
    POST_BASELINE_MIGRATIONS[POST_BASELINE_MIGRATIONS.len() - 1].version;
const _: () = assert!(CURRENT_MIGRATION_VERSION >= FIRST_NATIVE_CACHE_VERSION);
pub const OPTIONAL_FACT_KIND_CPP_CLASS_TEMPLATE: i64 = 1;
pub const OPTIONAL_FACT_KIND_RUBY_METHOD_DISPATCH_MODE: i64 = 2;
pub const OPTIONAL_FACT_KIND_SCALA_TRAIT: i64 = 3;
pub const OPTIONAL_FACT_KIND_SCALA_EXPORT: i64 = 4;
pub const OPTIONAL_FACT_KIND_MATERIALIZATION_RECORD: i64 = 5;
pub const OPTIONAL_FACT_KIND_SIGNATURE_METADATA_SIGNATURE: i64 = 6;
const BASELINE_CACHE_STATE_VERSIONS: (i64, i64, i64) = (1, 1, 10);
const BASELINE_SCHEMA_SQL: &str = include_str!("../migrations/cache/0125-baseline.sql");

#[derive(Clone, Copy, PartialEq, Eq)]
struct CacheMigration {
    version: i64,
    sql: &'static str,
}

/// Test-only fixture for exercising the real upgrade from the last schema without
/// configuration presence. Callers own the connection and may insert legacy rows.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_connection_through_262() -> Connection {
    test_connection_through_migration(262)
}

/// A populated migration test starts with the last schema before raw derivation identities.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_connection_through_405() -> Connection {
    test_connection_through_migration(405)
}

/// #12385 M2: the migration that clears the JVM external projection, so providers
/// keyed by their input artifact SHA re-project with method bounds. Tests name it
/// through this constant so a renumber at landing moves one line.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const JVM_METHOD_BOUNDS_MIGRATION_VERSION: i64 = 489;

/// Apply one registered migration's SQL to an open store, the step an upgrade across
/// that migration takes. Lowering `user_version` instead would replay every later
/// migration over a schema that already has them.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_apply_migration(conn: &Connection, version: i64) {
    let migration = POST_BASELINE_MIGRATIONS
        .iter()
        .find(|migration| migration.version == version)
        .expect("registered cache migration");
    conn.execute_batch(migration.sql)
        .expect("apply registered migration");
}

/// Real prerequisite schema for receiver-proof codec upgrade/downgrade tests.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_connection_through_490() -> Connection {
    test_connection_through_migration(490)
}

/// Pre-structural-trait-impl schema for populated admission upgrade tests.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_connection_before_structural_trait_impls() -> Connection {
    let previous = POST_BASELINE_MIGRATIONS
        .iter()
        .rfind(|migration| migration.version < 460)
        .unwrap()
        .version;
    test_connection_through_migration(previous)
}

/// Registered predecessor of #12385's generic-surface migration. A store at
/// this version holds JVM inventory rows without the generic-surface columns.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_pre_jvm_generic_surfaces_migration_version() -> i64 {
    let index = POST_BASELINE_MIGRATIONS
        .iter()
        .position(|migration| {
            migration
                .sql
                .contains("-- #12385: project external JVM generic declarations")
        })
        .expect("registered JVM generic-surface migration");
    POST_BASELINE_MIGRATIONS[index - 1].version
}

/// Registered predecessor of the JVM purge, the first of step 3d's two
/// migrations. A store at this version has the generic-surface JVM columns.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_pre_lookup_question_shapes_migration_version() -> i64 {
    let index = POST_BASELINE_MIGRATIONS
        .iter()
        .position(|migration| {
            migration
                .sql
                .contains("-- #9559 step 3d rotates the jvm-external-projection identity.")
        })
        .expect("registered JVM purge migration");
    POST_BASELINE_MIGRATIONS[index - 1].version
}

/// Registered predecessor of #13317's reloadable frontier evidence migration.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_pre_reloadable_frontier_evidence_migration_version() -> i64 {
    let index = POST_BASELINE_MIGRATIONS
        .iter()
        .position(|migration| {
            migration
                .sql
                .contains("CREATE TABLE rust_content_frontiers (")
        })
        .expect("registered reloadable frontier evidence migration");
    POST_BASELINE_MIGRATIONS[index - 1].version
}

#[cfg(any(test, feature = "test-support"))]
pub fn test_connection_through_migration(version: i64) -> Connection {
    disable_sqlite_memory_statistics();
    let mut conn = Connection::open_in_memory().expect("open test cache");
    configure_connection(&mut conn).expect("configure test cache");
    conn.execute_batch(BASELINE_SCHEMA_SQL)
        .expect("create baseline schema");
    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|m| m.version <= version)
    {
        conn.execute_batch(migration.sql)
            .expect("apply historical migration");
    }
    conn.pragma_update(None, "user_version", version)
        .expect("set historical schema version");
    conn
}

#[cfg(any(test, feature = "test-support"))]
type SchemaObjectSql = (String, String);

#[cfg(any(test, feature = "test-support"))]
type SchemaDefinitionsByType =
    std::collections::BTreeMap<String, std::collections::BTreeMap<String, SchemaObjectSql>>;

#[cfg(any(test, feature = "test-support"))]
fn schema_definitions_by_type(conn: &Connection) -> Result<SchemaDefinitionsByType> {
    let mut by_type = SchemaDefinitionsByType::new();
    for (object_type, name, raw_sql) in raw_schema_object_definitions(conn)? {
        let normalized = normalize_schema_sql(&raw_sql);
        by_type
            .entry(object_type)
            .or_default()
            .insert(name, (raw_sql, normalized));
    }
    Ok(by_type)
}

#[cfg(any(test, feature = "test-support"))]
fn table_columns(conn: &Connection, table: &str, include_generated: bool) -> Result<Vec<String>> {
    let sql = if include_generated {
        "SELECT name FROM pragma_table_xinfo(?1) WHERE hidden IN (0, 2, 3) ORDER BY cid"
    } else {
        "SELECT name FROM pragma_table_xinfo(?1) WHERE hidden = 0 ORDER BY cid"
    };
    let mut statement = conn
        .prepare(sql)
        .map_err(|err| format!("cache DB table_xinfo error for {table}: {err}"))?;
    statement
        .query_map([table], |row| row.get(0))
        .map_err(|err| format!("cache DB table_xinfo query error for {table}: {err}"))?
        .collect::<std::result::Result<Vec<String>, _>>()
        .map_err(|err| format!("cache DB table_xinfo row error for {table}: {err}"))
}

#[cfg(any(test, feature = "test-support"))]
fn table_is_without_rowid(conn: &Connection, table: &str) -> Result<bool> {
    conn.query_row(
        "SELECT wr != 0 FROM pragma_table_list(?1) WHERE schema = 'main' AND name = ?1",
        [table],
        |row| row.get(0),
    )
    .map_err(|err| format!("cache DB table_list error for {table}: {err}"))
}

#[cfg(any(test, feature = "test-support"))]
fn table_has_integer_primary_key(conn: &Connection, table: &str) -> Result<bool> {
    let mut statement = conn
        .prepare("SELECT type FROM pragma_table_xinfo(?1) WHERE pk > 0")
        .map_err(|err| format!("cache DB table_xinfo pk error for {table}: {err}"))?;
    let pk_types = statement
        .query_map([table], |row| row.get::<_, String>(0))
        .map_err(|err| format!("cache DB table_xinfo pk query error for {table}: {err}"))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| format!("cache DB table_xinfo pk row error for {table}: {err}"))?;
    Ok(pk_types.len() == 1 && pk_types[0].eq_ignore_ascii_case("INTEGER"))
}

#[cfg(any(test, feature = "test-support"))]
fn unshadowed_rowid_alias(
    target_columns: &[String],
    source_columns: &[String],
) -> Option<&'static str> {
    ["_rowid_", "rowid", "oid"].into_iter().find(|alias| {
        !target_columns
            .iter()
            .chain(source_columns.iter())
            .any(|col| col.eq_ignore_ascii_case(alias))
    })
}

#[cfg(any(test, feature = "test-support"))]
fn has_sqlite_sequence(conn: &Connection) -> Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence')",
        [],
        |row| row.get(0),
    )
    .map_err(|err| format!("cache DB sqlite_sequence check error: {err}"))
}

#[cfg(any(test, feature = "test-support"))]
fn create_table_sql_uses_autoincrement(create_table_sql: &str) -> Result<bool> {
    let probe = Connection::open_in_memory()
        .map_err(|err| format!("cache DB autoincrement probe open error: {err}"))?;
    probe
        .execute_batch(create_table_sql)
        .map_err(|err| format!("cache DB autoincrement probe create error: {err}"))?;
    has_sqlite_sequence(&probe)
}

#[cfg(any(test, feature = "test-support"))]
struct RewindPragmaGuard<'a> {
    conn: &'a mut Connection,
    prior_foreign_keys: bool,
    prior_legacy_alter_table: bool,
    restored: bool,
}

#[cfg(any(test, feature = "test-support"))]
impl<'a> RewindPragmaGuard<'a> {
    fn enter(conn: &'a mut Connection) -> Result<Self> {
        let prior_foreign_keys: bool = conn
            .pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .map_err(|err| format!("read foreign_keys pragma error: {err}"))?;
        let prior_legacy_alter_table: bool = conn
            .pragma_query_value(None, "legacy_alter_table", |row| row.get(0))
            .map_err(|err| format!("read legacy_alter_table pragma error: {err}"))?;
        let guard = Self {
            conn,
            prior_foreign_keys,
            prior_legacy_alter_table,
            restored: false,
        };
        guard
            .conn
            .pragma_update(None, "foreign_keys", false)
            .map_err(|err| format!("disable foreign_keys for schema rewind error: {err}"))?;
        guard
            .conn
            .pragma_update(None, "legacy_alter_table", true)
            .map_err(|err| format!("enable legacy_alter_table for schema rewind error: {err}"))?;
        Ok(guard)
    }

    fn restore(mut self) -> Result<()> {
        self.restored = true;
        let legacy_result = self
            .conn
            .pragma_update(None, "legacy_alter_table", self.prior_legacy_alter_table)
            .map_err(|err| format!("restore legacy_alter_table pragma error: {err}"));
        let fk_result = self
            .conn
            .pragma_update(None, "foreign_keys", self.prior_foreign_keys)
            .map_err(|err| format!("restore foreign_keys pragma error: {err}"));
        legacy_result.and(fk_result)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for RewindPragmaGuard<'_> {
    fn drop(&mut self) {
        if !self.restored {
            let _ =
                self.conn
                    .pragma_update(None, "legacy_alter_table", self.prior_legacy_alter_table);
            let _ = self
                .conn
                .pragma_update(None, "foreign_keys", self.prior_foreign_keys);
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
fn rewind_schema_in_transaction(
    conn: &mut Connection,
    target_conn: &Connection,
    target_version: i64,
) -> Result<()> {
    use rusqlite::OptionalExtension;
    use std::collections::BTreeSet;

    let target_defs = schema_definitions_by_type(target_conn)?;
    let current_defs = schema_definitions_by_type(conn)?;
    let tx = conn
        .transaction()
        .map_err(|err| format!("cache DB rewind transaction error: {err}"))?;

    // Drop added or modified dependent objects before tables: triggers, views, indexes.
    for (object_type, drop_keyword) in
        [("trigger", "TRIGGER"), ("view", "VIEW"), ("index", "INDEX")]
    {
        if let Some(current_objects) = current_defs.get(object_type) {
            let target_objects = target_defs.get(object_type);
            for (name, (_, current_norm)) in current_objects {
                let matches_target = target_objects
                    .and_then(|map| map.get(name))
                    .is_some_and(|(_, target_norm)| target_norm == current_norm);
                if !matches_target {
                    tx.execute_batch(&format!(
                        "DROP {drop_keyword} IF EXISTS {};",
                        quote_sqlite_identifier(name)
                    ))
                    .map_err(|err| {
                        format!("cache DB rewind drop {object_type} {name} error: {err}")
                    })?;
                }
            }
        }
    }

    // Drop tables introduced after target_version.
    if let Some(current_tables) = current_defs.get("table") {
        let target_tables = target_defs.get("table");
        for name in current_tables.keys() {
            if !target_tables.is_some_and(|map| map.contains_key(name)) {
                tx.execute_batch(&format!("DROP TABLE {};", quote_sqlite_identifier(name)))
                    .map_err(|err| format!("cache DB rewind drop table {name} error: {err}"))?;
            }
        }
    }

    // Rebuild tables whose definition changed (e.g., added columns or constraint edits),
    // preserving common ordinary target columns (copying from ordinary or generated
    // source columns), implicit rowids when applicable, and sqlite_sequence high-water marks.
    if let (Some(target_tables), Some(current_tables)) =
        (target_defs.get("table"), current_defs.get("table"))
    {
        let route_input_intervals = "rust_package_route_input_versions";
        let discard_route_input_witnesses = current_tables.contains_key(route_input_intervals)
            && !target_tables.contains_key(route_input_intervals);
        for (name, (target_raw, target_norm)) in target_tables {
            let Some((_, current_norm)) = current_tables.get(name) else {
                continue;
            };
            if current_norm == target_norm {
                continue;
            }
            let target_ordinary = table_columns(target_conn, name, false)?;
            let target_all = table_columns(target_conn, name, true)?;
            let current_selectable = table_columns(&tx, name, true)?;
            let current_selectable_set: BTreeSet<&str> =
                current_selectable.iter().map(String::as_str).collect();
            let common_columns: Vec<String> = target_ordinary
                .into_iter()
                .filter(|col| current_selectable_set.contains(col.as_str()))
                .collect();
            let implicit_rowid_alias = if !table_is_without_rowid(target_conn, name)?
                && !table_is_without_rowid(&tx, name)?
                && !table_has_integer_primary_key(target_conn, name)?
            {
                unshadowed_rowid_alias(&target_all, &current_selectable)
            } else {
                None
            };
            let saved_seq: Option<i64> = if has_sqlite_sequence(&tx)? {
                tx.query_row(
                    "SELECT seq FROM sqlite_sequence WHERE name = ?1",
                    [name],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|err| format!("cache DB read sqlite_sequence error for {name}: {err}"))?
            } else {
                None
            };
            let target_uses_autoincrement =
                saved_seq.is_some() && create_table_sql_uses_autoincrement(target_raw)?;

            let temp_name = format!("__bifrost_rewind_{name}");
            let quoted_name = quote_sqlite_identifier(name);
            let quoted_temp = quote_sqlite_identifier(&temp_name);
            tx.execute_batch(&format!(
                "ALTER TABLE {quoted_name} RENAME TO {quoted_temp};"
            ))
            .map_err(|err| format!("cache DB rewind rename table {name} error: {err}"))?;
            tx.execute_batch(target_raw)
                .map_err(|err| format!("cache DB rewind recreate table {name} error: {err}"))?;

            let mut col_exprs: Vec<String> = Vec::new();
            if let Some(rowid_alias) = implicit_rowid_alias {
                col_exprs.push(rowid_alias.to_string());
            }
            col_exprs.extend(
                common_columns
                    .iter()
                    .map(|col| quote_sqlite_identifier(col)),
            );
            // Independent route input intervals have no legacy route_set_id.
            // Their witnesses are disposable and the older writer rebuilds them.
            let discard_rows = discard_route_input_witnesses
                && matches!(
                    name.as_str(),
                    "rust_package_route_input_reads"
                        | "rust_package_route_source_inputs"
                        | "rust_package_route_unit_inputs"
                );
            if !discard_rows && !col_exprs.is_empty() {
                let cols_csv = col_exprs.join(", ");
                tx.execute_batch(&format!(
                    "INSERT INTO {quoted_name} ({cols_csv}) SELECT {cols_csv} FROM {quoted_temp};"
                ))
                .map_err(|err| format!("cache DB rewind copy table {name} error: {err}"))?;
            }

            if target_uses_autoincrement && let Some(saved_seq) = saved_seq {
                let current_seq: Option<i64> = tx
                    .query_row(
                        "SELECT seq FROM sqlite_sequence WHERE name = ?1",
                        [name],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|err| {
                        format!("cache DB read rebuilt sqlite_sequence error for {name}: {err}")
                    })?;
                match current_seq {
                    Some(current) => {
                        tx.execute(
                            "UPDATE sqlite_sequence SET seq = ?1 WHERE name = ?2",
                            rusqlite::params![saved_seq.max(current), name],
                        )
                        .map_err(|err| {
                            format!("cache DB update sqlite_sequence error for {name}: {err}")
                        })?;
                    }
                    None => {
                        tx.execute(
                            "INSERT INTO sqlite_sequence (name, seq) VALUES (?1, ?2)",
                            rusqlite::params![name, saved_seq],
                        )
                        .map_err(|err| {
                            format!("cache DB insert sqlite_sequence error for {name}: {err}")
                        })?;
                    }
                }
            }

            tx.execute_batch(&format!("DROP TABLE {quoted_temp};"))
                .map_err(|err| {
                    format!("cache DB rewind drop temp table {temp_name} error: {err}")
                })?;
        }
    }

    // Recreate tables that existed at target_version and were later dropped.
    if let Some(target_tables) = target_defs.get("table") {
        let current_tables = current_defs.get("table");
        for (name, (target_raw, _)) in target_tables {
            if !current_tables.is_some_and(|map| map.contains_key(name)) {
                tx.execute_batch(target_raw)
                    .map_err(|err| format!("cache DB rewind create table {name} error: {err}"))?;
            }
        }
    }

    // Recreate any missing indexes, views, and triggers from target_version (including
    // those dropped when their owning table was rebuilt).
    let after_tables = schema_definitions_by_type(&tx)?;
    for object_type in ["index", "view", "trigger"] {
        if let Some(target_objects) = target_defs.get(object_type) {
            let existing_objects = after_tables.get(object_type);
            for (name, (target_raw, _)) in target_objects {
                if !existing_objects.is_some_and(|map| map.contains_key(name)) {
                    tx.execute_batch(target_raw).map_err(|err| {
                        format!("cache DB rewind create {object_type} {name} error: {err}")
                    })?;
                }
            }
        }
    }

    tx.pragma_update(None, "user_version", target_version)
        .map_err(|err| format!("cache DB rewind set user_version error: {err}"))?;
    tx.commit()
        .map_err(|err| format!("cache DB rewind commit error: {err}"))
}

#[cfg(any(test, feature = "test-support"))]
fn rewind_schema_to_reference(
    conn: &mut Connection,
    target_conn: &Connection,
    target_version: i64,
) {
    assert!(
        conn.is_autocommit(),
        "test_rewind_schema_to_migration requires an autocommit connection (no active transaction)"
    );
    let current_version =
        cache_migration_version(conn).expect("read current cache DB user_version");
    assert!(
        current_version >= target_version,
        "cannot rewind cache DB from version {current_version} to newer version {target_version}"
    );

    let guard = RewindPragmaGuard::enter(conn).expect("configure pragmas for schema rewind");
    let rewind_result = rewind_schema_in_transaction(guard.conn, target_conn, target_version);
    guard
        .restore()
        .expect("restore pragmas after schema rewind");

    rewind_result.expect("rewind cache DB schema to target migration");
    assert_eq!(
        cache_migration_version(conn).expect("read rewound cache DB user_version"),
        target_version
    );
    assert_eq!(
        schema_object_definitions(conn).expect("read rewound cache DB schema"),
        schema_object_definitions(target_conn).expect("read target cache DB schema"),
        "rewound cache DB schema must match migration {target_version}"
    );
}

/// Rewind an open cache DB's schema back to registered migration `target_version`,
/// preserving rows in tables that existed at `target_version`.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_rewind_schema_to_migration(conn: &mut Connection, target_version: i64) {
    assert!(
        target_version == BASELINE_MIGRATION_VERSION
            || POST_BASELINE_MIGRATIONS
                .iter()
                .any(|migration| migration.version == target_version),
        "cache DB rewind target version {target_version} is not a registered migration"
    );
    let target_conn = test_connection_through_migration(target_version);
    rewind_schema_to_reference(conn, &target_conn, target_version);
}

/// Exercise registered forward SQL with FK enforcement still enabled, unlike normal upgrades.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_migrate_with_foreign_keys_enabled(conn: &mut Connection) {
    assert!(
        conn.pragma_query_value(None, "foreign_keys", |r| r.get::<_, bool>(0))
            .unwrap()
    );
    assert!(matches!(
        migrate_locked(conn, false).expect("upgrade with foreign keys enabled"),
        LockedMigrationOutcome::Complete
    ));
}

/// Forward migrations after the schema 125 import floor. Reader-breaking
/// additions are fenced by versioned store files and the user_version check.
const POST_BASELINE_MIGRATIONS: &[CacheMigration] = &[
    CacheMigration {
        version: 126,
        sql: include_str!("../migrations/cache/0126-policy-evaluation-per-policy.sql"),
    },
    CacheMigration {
        version: 127,
        sql: include_str!("../migrations/cache/0127-source-seal-validation-in-writer.sql"),
    },
    CacheMigration {
        version: 128,
        sql: include_str!("../migrations/cache/0128-structural-facts-jsonb.sql"),
    },
    CacheMigration {
        version: 129,
        sql: include_str!("../migrations/cache/0129-native-go-context.sql"),
    },
    CacheMigration {
        version: 130,
        sql: include_str!("../migrations/cache/0130-native-jvm-context.sql"),
    },
    CacheMigration {
        version: 131,
        sql: include_str!("../migrations/cache/0131-native-binding-admission.sql"),
    },
    CacheMigration {
        version: 132,
        sql: include_str!("../migrations/cache/0132-native-pointer-transfers.sql"),
    },
    CacheMigration {
        version: 133,
        sql: include_str!("../migrations/cache/0133-native-address-operands.sql"),
    },
    CacheMigration {
        version: 134,
        sql: include_str!("../migrations/cache/0134-native-go-membership-digest.sql"),
    },
    CacheMigration {
        version: 135,
        sql: include_str!("../migrations/cache/0135-go-external-package-provenance.sql"),
    },
    CacheMigration {
        version: 136,
        sql: include_str!("../migrations/cache/0136-native-type-components.sql"),
    },
    CacheMigration {
        version: 137,
        sql: include_str!("../migrations/cache/0137-go-source-package-authority.sql"),
    },
    CacheMigration {
        version: 138,
        sql: include_str!("../migrations/cache/0138-python-runtime-providers.sql"),
    },
    CacheMigration {
        version: 139,
        sql: include_str!("../migrations/cache/0139-native-declared-type-arguments.sql"),
    },
    CacheMigration {
        version: 140,
        sql: include_str!("../migrations/cache/0140-dependency-file-evidence.sql"),
    },
    CacheMigration {
        version: 141,
        sql: include_str!("../migrations/cache/0141-native-type-argument-fk-index.sql"),
    },
    CacheMigration {
        version: 142,
        sql: include_str!("../migrations/cache/0142-policy-unit-content-identity.sql"),
    },
    CacheMigration {
        version: 143,
        sql: include_str!("../migrations/cache/0143-parse-completeness.sql"),
    },
    CacheMigration {
        version: 144,
        sql: include_str!("../migrations/cache/0144-structural-recovered-regions.sql"),
    },
    CacheMigration {
        version: 145,
        sql: include_str!("../migrations/cache/0145-native-declared-type-arguments.sql"),
    },
    CacheMigration {
        version: 146,
        sql: include_str!("../migrations/cache/0146-native-kotlin-jvm-facts.sql"),
    },
    CacheMigration {
        version: 147,
        sql: include_str!("../migrations/cache/0147-resolved-file-import-edges.sql"),
    },
    CacheMigration {
        version: 148,
        sql: include_str!("../migrations/cache/0148-incremental-file-import-edges.sql"),
    },
    CacheMigration {
        version: 149,
        sql: include_str!("../migrations/cache/0149-structured-import-candidate-dependencies.sql"),
    },
    CacheMigration {
        version: 150,
        sql: include_str!("../migrations/cache/0150-import-ordinal-edge-facts.sql"),
    },
    CacheMigration {
        version: 151,
        sql: include_str!("../migrations/cache/0151-name-granular-import-dependencies.sql"),
    },
    CacheMigration {
        version: 152,
        sql: include_str!("../migrations/cache/0152-import-edge-pair-reconciliation.sql"),
    },
    CacheMigration {
        version: 153,
        sql: include_str!("../migrations/cache/0153-rust-import-input-digests.sql"),
    },
    CacheMigration {
        version: 154,
        sql: include_str!("../migrations/cache/0154-cpp-base-access.sql"),
    },
    CacheMigration {
        version: 155,
        sql: include_str!("../migrations/cache/0155-rust-crate-member-paths.sql"),
    },
    CacheMigration {
        version: 156,
        sql: include_str!("../migrations/cache/0156-target-scoped-rust-gap-candidates.sql"),
    },
    CacheMigration {
        version: 157,
        sql: include_str!("../migrations/cache/0157-resolution-unit-summaries.sql"),
    },
    CacheMigration {
        version: 158,
        sql: include_str!("../migrations/cache/0158-rust-module-self-imports.sql"),
    },
    CacheMigration {
        version: 159,
        sql: include_str!("../migrations/cache/0159-rust-generated-attribute-surfaces.sql"),
    },
    CacheMigration {
        version: 160,
        sql: include_str!("../migrations/cache/0160-kotlin-package-reference-choice.sql"),
    },
    CacheMigration {
        version: 161,
        sql: include_str!("../migrations/cache/0161-shared-package-reference-token.sql"),
    },
    CacheMigration {
        version: 162,
        sql: include_str!("../migrations/cache/0162-generic-formal-positions.sql"),
    },
    CacheMigration {
        version: 163,
        sql: include_str!("../migrations/cache/0163-kotlin-scala-named-argument-labels.sql"),
    },
    CacheMigration {
        version: 164,
        sql: include_str!("../migrations/cache/0164-php-include-path-kinds.sql"),
    },
    CacheMigration {
        version: 165,
        sql: include_str!("../migrations/cache/0165-semantic-ir-rows.sql"),
    },
    CacheMigration {
        version: 166,
        sql: include_str!("../migrations/cache/0166-rust-reason-owner-source-site-index.sql"),
    },
    CacheMigration {
        version: 167,
        sql: include_str!("../migrations/cache/0167-semantic-ir-partial-flows.sql"),
    },
    CacheMigration {
        version: 168,
        sql: include_str!("../migrations/cache/0168-rust-derive-helper-attributes.sql"),
    },
    CacheMigration {
        version: 169,
        sql: include_str!("../migrations/cache/0169-go-rename-import-declaration-range.sql"),
    },
    CacheMigration {
        version: 170,
        sql: include_str!("../migrations/cache/0170-go-package-unit-key.sql"),
    },
    CacheMigration {
        version: 171,
        sql: include_str!(
            "../migrations/cache/0171-semantic-ir-partial-flow-crossed-calls-and-relation-proof.sql"
        ),
    },
    CacheMigration {
        version: 172,
        sql: include_str!("../migrations/cache/0172-root-import-activation-ordinal.sql"),
    },
    CacheMigration {
        version: 173,
        sql: include_str!("../migrations/cache/0173-rust-unit-summary-rows.sql"),
    },
    CacheMigration {
        version: 174,
        sql: include_str!("../migrations/cache/0174-jvm-external-owner-inventory.sql"),
    },
    CacheMigration {
        version: 175,
        sql: include_str!("../migrations/cache/0175-contextual-callable-parameter-lists.sql"),
    },
    CacheMigration {
        version: 176,
        sql: include_str!("../migrations/cache/0176-policy-evaluation-completion-labels.sql"),
    },
    CacheMigration {
        version: 177,
        sql: include_str!("../migrations/cache/0177-resolution-member-owner-name.sql"),
    },
    CacheMigration {
        version: 178,
        sql: include_str!("../migrations/cache/0178-semantic-ir-residual-conversion.sql"),
    },
    CacheMigration {
        version: 179,
        sql: include_str!("../migrations/cache/0179-generic-formal-defaults.sql"),
    },
    CacheMigration {
        version: 180,
        sql: include_str!("../migrations/cache/0180-executable-scope-owners.sql"),
    },
    CacheMigration {
        version: 181,
        sql: include_str!("../migrations/cache/0181-type-constructor-productions.sql"),
    },
    CacheMigration {
        version: 182,
        sql: include_str!("../migrations/cache/0182-summary-profile-validity.sql"),
    },
    CacheMigration {
        version: 183,
        sql: include_str!("../migrations/cache/0183-go-struct-field-tags.sql"),
    },
    CacheMigration {
        version: 184,
        sql: include_str!("../migrations/cache/0184-rust-macro-input-cfg.sql"),
    },
    CacheMigration {
        version: 185,
        sql: include_str!("../migrations/cache/0185-static-type-object-transfers.sql"),
    },
    CacheMigration {
        version: 186,
        sql: include_str!("../migrations/cache/0186-jvm-alias-member-index.sql"),
    },
    CacheMigration {
        version: 187,
        sql: include_str!("../migrations/cache/0187-rust-crate-public-module-reachability.sql"),
    },
    CacheMigration {
        version: 188,
        sql: include_str!("../migrations/cache/0188-declaration-access-boundaries.sql"),
    },
    CacheMigration {
        version: 189,
        sql: include_str!("../migrations/cache/0189-root-import-publication.sql"),
    },
    CacheMigration {
        version: 190,
        sql: include_str!("../migrations/cache/0190-shared-summary-placements.sql"),
    },
    CacheMigration {
        version: 191,
        sql: include_str!("../migrations/cache/0191-policy-semantic-replay-jsonb.sql"),
    },
    CacheMigration {
        version: 192,
        sql: include_str!("../migrations/cache/0192-rust-macro-input-name.sql"),
    },
    CacheMigration {
        version: 193,
        sql: include_str!("../migrations/cache/0193-class-set-owner-storage-identity.sql"),
    },
    CacheMigration {
        version: 194,
        sql: include_str!("../migrations/cache/0194-rust-canonical-binding-targets.sql"),
    },
    CacheMigration {
        version: 195,
        sql: include_str!("../migrations/cache/0195-rust-binding-authority.sql"),
    },
    CacheMigration {
        version: 196,
        sql: include_str!("../migrations/cache/0196-python-environment-summaries.sql"),
    },
    CacheMigration {
        version: 197,
        sql: include_str!("../migrations/cache/0197-rust-expanding-attribute-contexts.sql"),
    },
    CacheMigration {
        version: 198,
        sql: include_str!("../migrations/cache/0198-jvm-package-private-visibility.sql"),
    },
    CacheMigration {
        version: 199,
        sql: include_str!("../migrations/cache/0199-temporal-binding-inputs.sql"),
    },
    CacheMigration {
        version: 200,
        sql: include_str!("../migrations/cache/0200-python-reverse-inputs.sql"),
    },
    CacheMigration {
        version: 201,
        sql: include_str!("../migrations/cache/0201-python-member-inputs.sql"),
    },
    CacheMigration {
        version: 202,
        sql: include_str!("../migrations/cache/0202-python-member-operations.sql"),
    },
    CacheMigration {
        version: 203,
        sql: include_str!("../migrations/cache/0203-csharp-compilation-membership.sql"),
    },
    CacheMigration {
        version: 204,
        sql: include_str!("../migrations/cache/0204-rust-inherent-impl-subjects.sql"),
    },
    CacheMigration {
        version: 205,
        sql: include_str!("../migrations/cache/0205-shared-package-member-names.sql"),
    },
    CacheMigration {
        version: 206,
        sql: include_str!("../migrations/cache/0206-go-domain-contexts.sql"),
    },
    CacheMigration {
        version: 207,
        sql: include_str!("../migrations/cache/0207-native-visibility-definition-kinds.sql"),
    },
    CacheMigration {
        version: 208,
        sql: include_str!("../migrations/cache/0208-workspace-source-refusals.sql"),
    },
    CacheMigration {
        version: 209,
        sql: include_str!("../migrations/cache/0209-python-environment-source-inputs.sql"),
    },
    CacheMigration {
        version: 210,
        sql: include_str!("../migrations/cache/0210-cpp-namespace-aliases.sql"),
    },
    CacheMigration {
        version: 211,
        sql: include_str!("../migrations/cache/0211-procedure-dispatch-site-ordinal.sql"),
    },
    CacheMigration {
        version: 212,
        sql: include_str!("../migrations/cache/0212-declaration-read-identity.sql"),
    },
    CacheMigration {
        version: 213,
        sql: include_str!("../migrations/cache/0213-drop-redundant-reverse-gap-site-index.sql"),
    },
    CacheMigration {
        version: 215,
        sql: include_str!("../migrations/cache/0215-sample-seal-validation.sql"),
    },
    CacheMigration {
        version: 216,
        sql: include_str!("../migrations/cache/0216-rust-unresolved-impl-half-declarations.sql"),
    },
    CacheMigration {
        version: 217,
        sql: include_str!("../migrations/cache/0217-csharp-compilation-metadata.sql"),
    },
    CacheMigration {
        version: 218,
        sql: include_str!("../migrations/cache/0218-policy-unit-snapshots.sql"),
    },
    CacheMigration {
        version: 219,
        sql: include_str!("../migrations/cache/0219-deferred-member-selection.sql"),
    },
    CacheMigration {
        version: 220,
        sql: include_str!("../migrations/cache/0220-workspace-fact-reads.sql"),
    },
    CacheMigration {
        version: 221,
        sql: include_str!("../migrations/cache/0221-compilation-imports.sql"),
    },
    CacheMigration {
        version: 222,
        sql: include_str!("../migrations/cache/0222-field-slot-exact-result-sources.sql"),
    },
    CacheMigration {
        version: 223,
        sql: include_str!("../migrations/cache/0223-overload-discriminator.sql"),
    },
    CacheMigration {
        version: 224,
        sql: include_str!("../migrations/cache/0224-csharp-compilation-symbols.sql"),
    },
    CacheMigration {
        version: 225,
        sql: include_str!("../migrations/cache/0225-blob-parse-variant.sql"),
    },
    CacheMigration {
        version: 226,
        sql: include_str!("../migrations/cache/0226-csharp-compilation-using-extent.sql"),
    },
    CacheMigration {
        version: 227,
        sql: include_str!("../migrations/cache/0227-csharp-open-membership.sql"),
    },
    CacheMigration {
        version: 228,
        sql: include_str!("../migrations/cache/0228-csharp-file-version-decisions.sql"),
    },
    CacheMigration {
        version: 229,
        sql: include_str!("../migrations/cache/0229-csharp-undecided-chains.sql"),
    },
    CacheMigration {
        version: 231,
        sql: include_str!("../migrations/cache/0231-policy-evaluation-replay-evidence.sql"),
    },
    CacheMigration {
        version: 233,
        sql: include_str!("../migrations/cache/0233-policy-unit-typed-partition.sql"),
    },
    CacheMigration {
        version: 236,
        sql: include_str!("../migrations/cache/0236-policy-unit-prefix-product.sql"),
    },
    CacheMigration {
        version: 240,
        sql: include_str!("../migrations/cache/0240-policy-unit-output-product.sql"),
    },
    // #9177 extends the declaration question family without retiring old keys.
    CacheMigration {
        version: 243,
        sql: include_str!("../migrations/cache/0243-declaration-candidates.sql"),
    },
    CacheMigration {
        version: 250,
        sql: include_str!("../migrations/cache/0250-resolution-reference-package-contexts.sql"),
    },
    CacheMigration {
        version: 252,
        sql: include_str!("../migrations/cache/0252-rust-copy-absence-census.sql"),
    },
    CacheMigration {
        version: 256,
        sql: include_str!("../migrations/cache/0256-directional-channel-components.sql"),
    },
    CacheMigration {
        version: 260,
        sql: include_str!("../migrations/cache/0260-python-import-module-operands.sql"),
    },
    CacheMigration {
        version: 261,
        sql: include_str!("../migrations/cache/0261-python-module-registry-writes.sql"),
    },
    CacheMigration {
        version: 262,
        sql: include_str!("../migrations/cache/0262-python-source-root-spellings.sql"),
    },
    CacheMigration {
        version: 264,
        sql: include_str!("../migrations/cache/0264-candidate-fq-publication-witness.sql"),
    },
    // #8870: Java reference execution contexts are part of resolution bundles.
    CacheMigration {
        version: 269,
        sql: include_str!("../migrations/cache/0269-java-reference-execution-contexts.sql"),
    },
    CacheMigration {
        version: 273,
        sql: include_str!("../migrations/cache/0273-structural-role-coverage.sql"),
    },
    CacheMigration {
        version: 274,
        sql: include_str!("../migrations/cache/0274-member-type-coverage.sql"),
    },
    // #9002 publishes each reference's root prefix on its site row.
    CacheMigration {
        version: 275,
        sql: include_str!("../migrations/cache/0275-resolution-site-prefix.sql"),
    },
    CacheMigration {
        version: 276,
        sql: include_str!("../migrations/cache/0276-configuration-input-presence.sql"),
    },
    CacheMigration {
        version: 277,
        sql: include_str!("../migrations/cache/0277-semantic-ir-footprint-coverage.sql"),
    },
    CacheMigration {
        version: 278,
        sql: include_str!("../migrations/cache/0278-semantic-ir-call-control-coverage.sql"),
    },
    CacheMigration {
        version: 279,
        sql: include_str!("../migrations/cache/0279-semantic-ir-publication-row-digest.sql"),
    },
    // #9559: sealed provider-publication certificates for the JVM external
    // inventory.
    CacheMigration {
        version: 280,
        sql: include_str!("../migrations/cache/0280-jvm-external-provider-publications.sql"),
    },
    CacheMigration {
        version: 281,
        sql: include_str!("../migrations/cache/0281-rust-route-question-lookups.sql"),
    },
    CacheMigration {
        version: 282,
        sql: include_str!("../migrations/cache/0282-resolution-identity-recipe-generation.sql"),
    },
    CacheMigration {
        version: 283,
        sql: include_str!("../migrations/cache/0283-csharp-compilation-open-reasons.sql"),
    },
    CacheMigration {
        version: 284,
        sql: include_str!("../migrations/cache/0284-rust-crate-inactive-placements.sql"),
    },
    CacheMigration {
        version: 285,
        sql: include_str!("../migrations/cache/0285-structural-role-name-inventory.sql"),
    },
    CacheMigration {
        version: 286,
        sql: include_str!("../migrations/cache/0286-g3-guarded-pattern-projections.sql"),
    },
    // Compatible: additive rows and columns; versioned filenames exclude mixed-version writers.
    CacheMigration {
        version: 290,
        sql: include_str!("../migrations/cache/0290-semantic-ir-static-type-classes.sql"),
    },
    // Compatible: only adds the crate derivation's reverse path-probe table.
    CacheMigration {
        version: 291,
        sql: include_str!("../migrations/cache/0291-rust-crate-path-probes.sql"),
    },
    // Compatible: nullable inventory columns read as unknown; versioned filenames exclude
    // mixed-version writers.
    CacheMigration {
        version: 292,
        sql: include_str!("../migrations/cache/0292-definition-index-inventory.sql"),
    },
    // Compatible: preserves compilation IDs and child rows in version-suffixed stores.
    CacheMigration {
        version: 295,
        sql: include_str!("../migrations/cache/0295-csharp-compilation-instances.sql"),
    },
    // Compatible: preserves all existing general-ledger rows and IDs.
    CacheMigration {
        version: 299,
        sql: include_str!("../migrations/cache/0299-rust-inventory-name-reads.sql"),
    },
    // Compatible upgrade: extern alias facts preserve all existing rows and IDs.
    CacheMigration {
        version: 302,
        sql: include_str!("../migrations/cache/0302-extern-alias-facts.sql"),
    },
    // Compatible: preserves existing symbol environments with an empty open set.
    CacheMigration {
        version: 303,
        sql: include_str!("../migrations/cache/0303-csharp-named-open-symbols.sql"),
    },
    // Compatible: indexes only; no rows or answer meanings change (#11173).
    CacheMigration {
        version: 311,
        sql: include_str!("../migrations/cache/0311-rust-unit-summary-context-lookups.sql"),
    },
    // Compatible: separate guarded rows leave all existing publications unchanged.
    CacheMigration {
        version: 314,
        sql: include_str!("../migrations/cache/0314-candidate-macro-semantic-ir.sql"),
    },
    // Rebuilds derived JVM inventories; source declaration facts remain intact.
    CacheMigration {
        version: 315,
        sql: include_str!("../migrations/cache/0315-jvm-external-member-abstract.sql"),
    },
    // Compatible: per-file surface products do not change sealed fact rows.
    CacheMigration {
        version: 316,
        sql: include_str!("../migrations/cache/0316-surface-relations.sql"),
    },
    CacheMigration {
        version: 323,
        sql: include_str!("../migrations/cache/0323-rust-summary-representations.sql"),
    },
    CacheMigration {
        version: 324,
        sql: include_str!("../migrations/cache/0324-csharp-compound-visibility.sql"),
    },
    CacheMigration {
        version: 325,
        sql: include_str!("../migrations/cache/0325-csharp-friend-attributes.sql"),
    },
    // #11183 M2: purges every unit summary (all are re-derived under new
    // derivation versions) and rebuilds the shared summary tables on surface
    // coordinates, without dense per-file coordinates.
    CacheMigration {
        version: 334,
        sql: include_str!("../migrations/cache/0334-unit-summary-surface-coordinates.sql"),
    },
    CacheMigration {
        version: 338,
        sql: include_str!("../migrations/cache/0338-cleanup-chains.sql"),
    },
    // Compatible: the four Rust binding-authority summary tables have no writer or reader
    // before this migration (empty, unread by any build); they are recreated with dense
    // child coordinates and name-form foreign references (#11173 M2b).
    CacheMigration {
        version: 345,
        sql: include_str!("../migrations/cache/0345-rust-binding-authority-dense-children.sql"),
    },
    // Compatible: adds a lookup digest equal to the existing summary digest and an
    // empty consumed-unit relation, so every existing summary stays reusable
    // (#11173).
    CacheMigration {
        version: 346,
        sql: include_str!("../migrations/cache/0346-unit-summary-consumed-units.sql"),
    },
    // Compatible: the topology column subject_rank was never filled or read by any build, and
    // the two inherent-impl summary tables have no writer or reader before this migration
    // (empty, unread by any build); they are recreated with dense child coordinates and the
    // name-form subject (#11173 M2b slice 3).
    CacheMigration {
        version: 361,
        sql: include_str!("../migrations/cache/0361-rust-inherent-impl-name-form.sql"),
    },
    // #11482: the selection-authority reads each aggregate evaluation consumed.
    CacheMigration {
        version: 369,
        sql: include_str!("../migrations/cache/0369-policy-evaluation-selection-reads.sql"),
    },
    // Compatible: recreates two derived Rust summary tables without the coordinates of
    // another unit's rows (a foreign `mod` declaration id, a foreign route counter); the
    // Rust derivation version moves with it, so every summary is derived again (#11173).
    CacheMigration {
        version: 379,
        sql: include_str!("../migrations/cache/0379-rust-summary-foreign-name-form.sql"),
    },
    // Compatible: adds two nullable member columns. Older binaries insert member
    // rows without a column list, but versioned filenames exclude mixed-version
    // writers, so none writes to a migrated store. Imported rows read NULL, which
    // never matches the liveness check, so their summaries re-derive (#11183
    // M2-key: Go/Python members record the consumed input, a surface fingerprint
    // or no-facts OID, so liveness can compare it with the selected blob's input).
    CacheMigration {
        version: 382,
        sql: include_str!("../migrations/cache/0382-unit-summary-member-inputs.sql"),
    },
    // Compatible: adds nullable columns to two derived Rust topology tables, naming the
    // item that declares each end of a trait impl; the Rust crate derivation version moves
    // with it, so every topology is derived again with them filled (#11173).
    CacheMigration {
        version: 396,
        sql: include_str!("../migrations/cache/0396-rust-trait-impl-declaring-names.sql"),
    },
    // Compatible: versioned store files exclude mixed-version writers. Rebuild
    // the parent without cascading child rows; legacy question columns stay empty.
    CacheMigration {
        version: 402,
        sql: include_str!("../migrations/cache/0402-policy-unit-operands.sql"),
    },
    // #11607: the view an evaluation's selection reads were taken over, and the
    // tree part of a JVM dependency selection.
    CacheMigration {
        version: 404,
        sql: include_str!("../migrations/cache/0404-evaluation-selection-tree-part.sql"),
    },
    // Compatible: a nullable source-fact column. Existing rows read NULL, which
    // leaves their derive surfaces open until the bumped Rust source-facts
    // version republishes them.
    CacheMigration {
        version: 405,
        sql: include_str!("../migrations/cache/0405-rust-builtin-derives.sql"),
    },
    CacheMigration {
        version: 409,
        sql: include_str!("../migrations/cache/0409-cleanup-owner-gap-subject.sql"),
    },
    // #11251: source-anchored candidate records (anchor, base call, realization).
    CacheMigration {
        version: 410,
        sql: include_str!("../migrations/cache/0410-candidate-macro-records.sql"),
    },
    // #11535: independent publication lineages for newly created stores.
    CacheMigration {
        version: 411,
        sql: include_str!("../migrations/cache/0411-store-publication-lineage.sql"),
    },
    CacheMigration {
        version: 414,
        sql: include_str!("../migrations/cache/0414-rust-unresolved-impl-reasons.sql"),
    },
    // COMPATIBLE: index-only; older readers are unaffected and SQLite maintains
    // the index for rows written by an older daemon. Working number: 0418.
    CacheMigration {
        version: 418,
        sql: include_str!("../migrations/cache/0418-python-member-any-writes.sql"),
    },
    // Compatible: discard derived certificates and their descendants before changing
    // equality-only versions to raw lever identities. Durable input rows survive.
    CacheMigration {
        version: 419,
        sql: include_str!("../migrations/cache/0419-derivation-identities.sql"),
    },
    // Reader-breaking discharge code 14; versioned files and transactional
    // user_version fencing exclude older readers. Existing rows remain intact.
    CacheMigration {
        version: 420,
        sql: include_str!("../migrations/cache/0420-rust-drop-inventory-read-keys.sql"),
    },
    // #12128: reader-breaking, fenced by user_version.
    CacheMigration {
        version: 421,
        sql: include_str!("../migrations/cache/0421-rust-async-body-execution.sql"),
    },
    // BREAKING: older Rust gap decoders reject the new typed cycle-edge cause.
    // user_version and rust-crate-derivation identity fence retained products.
    CacheMigration {
        version: 422,
        sql: include_str!("../migrations/cache/0422-rust-dev-cycle-gap.sql"),
    },
    // Compatible: independent per-unit discovery output; old readers ignore it.
    CacheMigration {
        version: 423,
        sql: include_str!("../migrations/cache/0423-rust-feature-projections.sql"),
    },
    // Compatible: existing candidates retain NULL and discharge nothing (#9925).
    CacheMigration {
        version: 424,
        sql: include_str!("../migrations/cache/0424-guarded-pattern-gap-link.sql"),
    },
    // COMPATIBLE: withdraw derived JVM projections and add nullable generic metadata.
    CacheMigration {
        version: 425,
        sql: include_str!("../migrations/cache/0425-jvm-external-generic-surfaces.sql"),
    },
    // #12413: compatible nullable scalar, fenced by evaluation engine v6.
    CacheMigration {
        version: 426,
        sql: include_str!("../migrations/cache/0426-policy-evaluation-cut-hint.sql"),
    },
    // Compatible additive runtime binary operations; old facts rederive by lever.
    CacheMigration {
        version: 427,
        sql: include_str!("../migrations/cache/0427-binary-operations.sql"),
    },
    // BREAKING: macro type candidates require selected identity certification.
    CacheMigration {
        version: 447,
        sql: include_str!("../migrations/cache/0447-rust-macro-type-candidates.sql"),
    },
    // COMPATIBLE: new tables only; older readers never read them.
    CacheMigration {
        version: 448,
        sql: include_str!("../migrations/cache/0448-ruby-workspace-signatures.sql"),
    },
    // Compatible-additive: older binaries ignore the new per-file table.
    CacheMigration {
        version: 460,
        sql: include_str!("../migrations/cache/0460-rust-structural-trait-impls.sql"),
    },
    // COMPATIBLE: additive certificate and invalidation triggers. Older binaries never
    // open this versioned file (filename plus TooFarAhead), so only this binary writes it.
    CacheMigration {
        version: 466,
        sql: include_str!("../migrations/cache/0466-selected-set-completeness.sql"),
    },
    // Compatible: clear derived JVM rows under the rotated projection identity (#12445, #12245).
    CacheMigration {
        version: 467,
        sql: include_str!("../migrations/cache/0467-clear-jvm-external-inventory.sql"),
    },
    // Compatible: shared lookup relaxation and JVM inventory generation.
    CacheMigration {
        version: 468,
        sql: include_str!("../migrations/cache/0468-summary-lookup-question-shapes.sql"),
    },
    // Compatible additive: bounded-tree listing record; older certificates read as no record.
    CacheMigration {
        version: 469,
        sql: include_str!("../migrations/cache/0469-rust-listing-bounded-tree.sql"),
    },
    // Compatible-additive: old readers ignore the counters; old writers fire
    // the persistent invalidation triggers, including across shared-cache processes.
    CacheMigration {
        version: 480,
        sql: include_str!("../migrations/cache/0480-workspace-selection-epochs.sql"),
    },
    // FINAL 0482 assigned after the pre-Ready master merge.
    // Compatible: preserve facts; installed triggers also cover older writers.
    CacheMigration {
        version: 482,
        sql: include_str!("../migrations/cache/0482-selected-publication-witnesses.sql"),
    },
    // COMPATIBLE: additive source-only rows, refreshed through the Rust salt.
    CacheMigration {
        version: 483,
        sql: include_str!("../migrations/cache/0483-rust-macro-argument-keys.sql"),
    },
    // Stores that already applied 0467 still hold projections without method
    // bounds, so M2 needs its own clear above that migration.
    // #12385 M2; COMPATIBLE: clears a derived cache. JAR-route providers are
    // keyed by input artifact SHA and are never re-projected, so this clear lets
    // an upgraded store receive known bounds just like a fresh store. Clear
    // publications first because inventory seal triggers guard the row deletes.
    CacheMigration {
        version: 489,
        sql: include_str!("../migrations/cache/0489-jvm-external-method-bounds.sql"),
    },
    CacheMigration {
        version: 490,
        sql: include_str!("../migrations/cache/0490-implicit-root-candidates.sql"),
    },
    CacheMigration {
        version: 491,
        sql: include_str!("../migrations/cache/0491-selected-receiver-proof-reads.sql"),
    },
    // #7314: raw visibility accounting must exclude retired producer interiors.
    CacheMigration {
        version: 492,
        sql: include_str!("../migrations/cache/0492-active-epoch-declaration-visibility.sql"),
    },
    // BREAKING: scoped JVM provider keys; user_version fences older readers.
    CacheMigration {
        version: 493,
        sql: include_str!("../migrations/cache/0493-jvm-provider-aliases.sql"),
    },
    // BREAKING: old guard predicate decoders reject tags 11/12; versioned
    // cache files and user_version fence old readers. The rebuild retains rows.
    CacheMigration {
        version: 496,
        sql: include_str!("../migrations/cache/0496-guard-value-comparisons.sql"),
    },
    // Impl enclosing scopes and include invocations (#11183).
    CacheMigration {
        version: 500,
        sql: include_str!("../migrations/cache/0500-rust-impl-scopes-and-include-invocations.sql"),
    },
    // Compatible additive actual-borrow columns (#13672); coordinated Ready migration.
    CacheMigration {
        version: 512,
        sql: include_str!("../migrations/cache/0512-actual-borrow-columns.sql"),
    },
    // Compatible additive: nullable macro path columns; older boundaries read as uncertifiable.
    CacheMigration {
        version: 514,
        sql: include_str!("../migrations/cache/0514-rust-census-macro-paths.sql"),
    },
    // BREAKING: creating-realization capture obligation, fenced by user_version.
    CacheMigration {
        version: 516,
        sql: include_str!("../migrations/cache/0516-creating-realization-captures.sql"),
    },
    // BREAKING: versioned store files and user_version exclude older writers.
    CacheMigration {
        version: 517,
        sql: include_str!("../migrations/cache/0517-rust-package-target-routes.sql"),
    },
    // BREAKING: function shapes carry the bound a closure parameter's type is read from.
    CacheMigration {
        version: 518,
        sql: include_str!("../migrations/cache/0518-rust-function-shapes.sql"),
    },
    // BREAKING: older writers do not maintain the per-unit claim projection.
    CacheMigration {
        version: 531,
        sql: include_str!("../migrations/cache/0531-rust-incremental-target-claims.sql"),
    },
    // COMPATIBLE: indexes and planner statistics only; existing writers can maintain them.
    CacheMigration {
        version: 532,
        sql: include_str!("../migrations/cache/0532-resolution-fragment-cascade-indexes.sql"),
    },
    // BREAKING #13639: older readers do not retain producer-attested AST point aliases.
    CacheMigration {
        version: 533,
        sql: include_str!("../migrations/cache/0533-program-point-source-sites.sql"),
    },
    // COMPATIBLE: bindings and receipts cascade on teardown by older binaries.
    // Missing receipts and stale manifest versions fail closed on selection.
    CacheMigration {
        version: 534,
        sql: include_str!("../migrations/cache/0534-rust-unit-manifest-bindings.sql"),
    },
    // COMPATIBLE #14451 (migration 0542): one additive column that defaults to open. An older
    // binary reads no new column; its topology inserts omit the column and so
    // read as open, which withholds Drop and Copy absence for qualified
    // standard macro roots (fail closed) until a current binary re-derives the
    // topology. Bifrost has no minimum-compatibility fence; this is the whole
    // older-binary behavior.
    CacheMigration {
        version: 542,
        sql: include_str!("../migrations/cache/0542-rust-topology-extern-prelude.sql"),
    },
    // COMPATIBLE (#11173 M5, 0543): two columns on derived Rust summary rows
    // (declaration_kind, exact_fqn/fqn_ambiguous). Old rows are withdrawn and rederived by
    // token. Fence: an older binary opens its own versioned cache file and refuses this
    // newer user_version as DatabaseTooFarAhead.
    CacheMigration {
        version: 543,
        sql: include_str!("../migrations/cache/0543-rust-summary-symbolic-facts.sql"),
    },
    // COMPATIBLE (0544): a covering reverse index and two nullable input-value
    // columns; old rows hold NULL and fail a carried-reuse check closed (#11173). Fence: an
    // older binary opens its own versioned cache file and refuses this newer user_version as
    // DatabaseTooFarAhead.
    CacheMigration {
        version: 544,
        sql: include_str!("../migrations/cache/0544-unit-summary-consumed-reverse.sql"),
    },
    // COMPATIBLE (0545): one defaulted column on the Rust summary export rows
    // and a swap of its two partial unique indexes; older INSERTs take the default and no key
    // collides. Fence: an older binary opens its own versioned cache file and refuses this
    // newer user_version as DatabaseTooFarAhead.
    CacheMigration {
        version: 545,
        sql: include_str!("../migrations/cache/0545-rust-summary-export-surface.sql"),
    },
    // BREAKING (#11187, 0546): withdraws every Rust unit summary (old gap
    // evidence cannot be translated), adds the gap reference relation, and rebuilds two
    // summary tables to add locality CHECKs (the export rebuild keeps 0543's declaration_kind,
    // 0545's surface column and its unique indexes). It also rebuilds policy_read_keys and
    // class_set_summary_reads to admit macro inventory decided keys, preserving legacy NULL
    // keys for unsupported-key decoding to reject on reuse. Older binaries open their own v<version>
    // cache file and refuse this one as DatabaseTooFarAhead. The Rust unit-summary derivation
    // version moves with it (no per-file product reads the rebuilt tables, so the resolution
    // bundle epoch does not).
    CacheMigration {
        version: 546,
        sql: include_str!("../migrations/cache/0546-rust-summary-gap-references.sql"),
    },
    // BREAKING user_version fence: old writers cannot populate Rust interfaces.
    // The Rust summary derivation lever excludes old NULL-interface summaries;
    // migration 0547 preserves all rows and other languages retain output_digest.
    CacheMigration {
        version: 547,
        sql: include_str!("../migrations/cache/0547-rust-unit-summary-interface.sql"),
    },
    // BREAKING: Rust topology foreign coordinates become nullable symbolic references.
    // All Rust derivations are withdrawn; old binaries refuse user_version 0548.
    CacheMigration {
        version: 548,
        sql: include_str!("../migrations/cache/0548-rust-symbolic-topology-references.sql"),
    },
    // COMPATIBLE (#13317): typed durable Rust frontier proofs reload after eviction/reopen.
    CacheMigration {
        version: 549,
        sql: include_str!("../migrations/cache/0549-rust-reloadable-frontier-evidence.sql"),
    },
    // COMPATIBLE #15006:
    // additive tables for never-reused workspace revision high-water marks,
    // explicit crash-recovery records for `update_to_revision` candidates, and
    // their Rust feature-projection backup rows. Older binaries ignore these
    // tables; on open, the high-water mark advances from max live
    // `workspace_revisions.revision` and recovery discards only explicit
    // `pending_candidate_revisions` rows whose OS owner lock is free.
    CacheMigration {
        version: 550,
        sql: include_str!("../migrations/cache/0550-update-to-revision-candidate-isolation.sql"),
    },
    // COMPATIBLE (#14196): persist partial-unit scope and workspace root dir on
    // `rust_crate_topologies` for path-scoped Rust route completeness.
    CacheMigration {
        version: 551,
        sql: include_str!("../migrations/cache/0551-rust-broad-partial-scope.sql"),
    },
    // COMPATIBLE (#11173): additive recipe; absent state is Unknown and forces full derivation.
    CacheMigration {
        version: 552,
        sql: include_str!("../migrations/cache/0552-rust-summary-walk-state.sql"),
    },
    // COMPATIBLE (#11173): additive walk evidence; missing receipts remain unavailable.
    CacheMigration {
        version: 553,
        sql: include_str!("../migrations/cache/0553-rust-summary-walk-rows.sql"),
    },
    // COMPATIBLE (#11173): additive durable Rust manifest-set digest; missing/never_computed is unavailable.
    CacheMigration {
        version: 554,
        sql: include_str!("../migrations/cache/0554-rust-summary-manifest-set.sql"),
    },
    // COMPATIBLE (#15280): legacy peak-bearing products are recomputed.
    CacheMigration {
        version: 556,
        sql: include_str!("../migrations/cache/0556-policy-unit-peak-tracked-bytes.sql"),
    },
    // BREAKING: route input intervals and exact publication coverage require a new writer.
    CacheMigration {
        version: 558,
        sql: include_str!("../migrations/cache/0558-rust-package-route-input-intervals.sql"),
    },
    // COMPATIBLE (#14875): additive nullable extern-crate macro_use scope columns; legacy NULL fails closed to All.
    CacheMigration {
        version: 560,
        sql: include_str!("../migrations/cache/0560-rust-extern-macro-use-scope.sql"),
    },
    // COMPATIBLE (#15125): additive nullable per-reader footprint digest;
    // legacy NULL rows miss and regenerate (never match), and current-producer
    // rows with NULL footprint_digest fail StoreError::corrupt.
    CacheMigration {
        version: 562,
        sql: include_str!("../migrations/cache/0562-rust-frontier-footprint-digest.sql"),
    },
    // BREAKING (#13570 slice b; migration 0563): reclaiming
    // header state, `workspace_revisions.retiring` and AUTOINCREMENT headers. Older binaries
    // open their own `v<version>` file and refuse this one as DatabaseTooFarAhead.
    CacheMigration {
        version: 563,
        sql: include_str!("../migrations/cache/0563-closed-version-reclaim.sql"),
    },
    // COMPATIBLE (#14160): the new Rust producer seals its own inventory decisions.
    CacheMigration {
        version: 564,
        sql: include_str!("../migrations/cache/0564-rust-summary-inventory-decisions.sql"),
    },
    // COMPATIBLE (#15545): drop the Rust gap reference endpoint index.
    CacheMigration {
        version: 567,
        sql: include_str!("../migrations/cache/0567-drop-rust-gap-references-endpoint-index.sql"),
    },
    // COMPATIBLE (#11173): additive placement products and revision coverage.
    CacheMigration {
        version: 568,
        sql: include_str!("../migrations/cache/0568-rust-per-placement-root-routes.sql"),
    },
    // COMPATIBLE (#15546): add the primary-key-ordered Rust frontier footprint table.
    CacheMigration {
        version: 569,
        sql: include_str!("../migrations/cache/0569-rust-frontier-footprints-pk-order.sql"),
    },
];

static CACHE_DB_FILE_NAME: Lazy<String> =
    Lazy::new(|| cache_db_file_name_for_version(CURRENT_MIGRATION_VERSION));

/// The generated final schema and migration-owned seeds for an empty store.
/// The baseline and compatible migration chain remain authoritative; the
/// generator and historical parity test reject a snapshot that drifts from them.
const CURRENT_FRESH_SCHEMA_SQL: &str = include_str!("../migrations/cache/current-schema.sql");

/// Expected objects for validating an upgraded store. Building this small,
/// schema-owned reference must not replay the historical ALTER TABLE chain.
static CURRENT_SCHEMA_OBJECTS: Lazy<Vec<(String, String, String)>> = Lazy::new(|| {
    let conn = Connection::open_in_memory().expect("open current schema connection");
    conn.execute_batch(CURRENT_FRESH_SCHEMA_SQL)
        .expect("create current fresh schema");
    schema_object_definitions(&conn).expect("read current schema objects")
});
// SHA-256 of `schema_object_definitions` for the schema produced by every
// migration above, after `normalize_schema_sql` canonicalizes SQL formatting.
// A current store validates its actual schema against this
// pinned identity without rebuilding all historical schemas in a second,
// in-memory database on every process start. The regression test below derives
// the value through SQLite and forces this constant to move with a migration.
pub(crate) const CURRENT_SCHEMA_OBJECTS_SHA256: [u8; 32] = [
    106, 16, 78, 207, 105, 136, 191, 239, 129, 250, 125, 241, 237, 251, 230, 208, 90, 37, 148, 118,
    211, 56, 228, 211, 249, 130, 192, 63, 2, 89, 79, 195,
];
pub const SQLITE_MIN_VERSION: (u32, u32, u32) = (3, 43, 0);
// One primary-repository cache is intentionally shared by every linked worktree.
// Large repositories can therefore have several independent analyzer/semantic
// processes queue behind one legitimate writer during evaluation or IDE fanout.
// Five seconds was shorter than observed write transactions and converted
// ordinary serialization into a permanently failed semantic index. Keep SQLite
// as the cross-process arbiter, but give queued writers enough time to take their
// turn instead of requiring per-worktree database copies.
pub(crate) const BUSY_TIMEOUT: Duration = Duration::from_secs(120);
/// What a collection's own connections wait for the store's write lock.
///
/// The timeout above is deliberately twice the 60-second MCP request budget,
/// which is right for a writer whose caller is waiting for its result and
/// wrong for opportunistic collection: a sweep that queues behind a live
/// writer for two minutes while holding the analyzer-cache build lock turns
/// ordinary SQLite serialization into an unexplained request timeout (#3170).
/// A collection has nothing to deliver and no caller to disappoint, so it
/// waits briefly and collects on the next cadence instead.
pub(crate) const COLLECTION_BUSY_TIMEOUT: Duration = Duration::from_secs(3);
/// Per-connection prepared-statement cache capacity. rusqlite defaults to 16,
/// which is far too small for our query surface: `format!`-spliced predicates
/// and (now fixed-arity) `IN` lists produce dozens of distinct SQL shapes, and
/// a 16-slot cache thrashes, re-preparing/finalizing hot statements inside the
/// critical section.
///
/// 256 covers the statements one Rust reverse request cycles through on a
/// reader. A reverse rename of tract's `TractResult` (3,512 references in 552
/// files, 2026-09-25) ran 189 distinct statement texts at least 552 times
/// each, as often as there were candidate files. Under the earlier 64
/// entries, 157 of those cached
/// statements were evicted and prepared again, 84,685 fresh preparations in
/// one request. The bound is per connection and does not depend on the
/// workspace.
const PREPARED_STATEMENT_CACHE_CAPACITY: usize = 256;
/// The writer prepares each hot table's insert at up to three row counts
/// (bifrost-store's `row_batch`), on top of the statements every reader also
/// uses, so its cache holds more. Still one bound per connection.
const WRITER_PREPARED_STATEMENT_CACHE_CAPACITY: usize = 1024;
/// The page size the cache store uses and upgrades to. Every hot fact table is
/// `WITHOUT ROWID` keyed by a random 40-char blob_oid, so bulk inserts scatter
/// across the b-tree: at the SQLite default 4 KiB a cold self-workspace build
/// issues ~1.03 M 4 KiB write syscalls. 32 KiB pages cut that syscall count
/// ~12x (issue #2326 writer-stage profile).
const CACHE_PAGE_SIZE_BYTES: i64 = 32 * 1024;
/// Writer page cache ceiling (negative = KiB). Raised from 64 MiB so the
/// enlarged persist batches below keep their dirty pages cached until commit
/// instead of spilling mid-transaction (issue #2326 measured configuration).
const WRITER_PAGE_CACHE_KIB: i64 = -524288;
/// Retain at most two auto-checkpoint intervals after a successful checkpoint.
const WAL_JOURNAL_SIZE_LIMIT_BYTES: i64 = 128 * 1024 * 1024;
const WRITER_PAGE_CACHE_ENV: &str = "BIFROST_SQLITE_WRITER_CACHE_KIB";
const INITIALIZATION_RETRY_DEADLINE: Duration = BUSY_TIMEOUT;
const INITIALIZATION_RETRY_BACKOFF: Duration = Duration::from_millis(5);
const INITIALIZATION_RETRY_MAX_BACKOFF: Duration = Duration::from_millis(100);
const GENERATED_CACHE_GITIGNORE: &[u8] = b"*\n";
const GENERATED_LEGACY_PROJECT_GITIGNORE: &[u8] = b"/.gitignore\n/bifrost_cache.db\n/bifrost_cache.db-wal\n/bifrost_cache.db-shm\n/bifrost_cache.db-journal\n";
// Persistent pragma setup and migration are serialized only among same-process
// openers for one canonical cache path. SQLite remains the cross-process lock.
static PROCESS_LOCAL_OPEN_GUARDS: Lazy<Mutex<std::collections::HashMap<PathBuf, Weak<Mutex<()>>>>> =
    Lazy::new(|| Mutex::new(std::collections::HashMap::new()));
static PROCESS_LOCAL_STARTUP_CLEANUP_ATTEMPTS: Lazy<Mutex<HashSet<PathBuf>>> =
    Lazy::new(|| Mutex::new(HashSet::new()));

/// How long the retained store from another schema version may go untouched
/// before collection removes it.
pub const VERSION_STORE_GRACE_SECS: i64 = 14 * 24 * 3600;
/// The store file this build owns: `bifrost_cache.v{schema version}.db`.
///
/// The schema version belongs in the name rather than only in the file's
/// `user_version`. A single shared file migrates in place, so the newest build
/// to touch it decides for every checkout of the repository, and older builds
/// then refuse the whole file (issue #1589). Naming the file by its schema
/// instead lets versions sit side by side: each build opens exactly its own,
/// and the row-level design already keys rather than migrates everything else.
/// Collection keeps at most one other versioned store, chosen by recent use,
/// so two stores can serve checkouts of different versions at a time.
pub fn cache_db_file_name() -> &'static str {
    &CACHE_DB_FILE_NAME
}

/// The store file name for an arbitrary schema `version`.
pub fn cache_db_file_name_for_version(version: i64) -> String {
    format!("{CACHE_DB_STEM}.v{version}.db")
}

/// The schema version this build reads and writes.
pub fn cache_db_schema_version() -> i64 {
    CURRENT_MIGRATION_VERSION
}

/// The schema version a store file name declares, or `None` when the name is
/// not one this scheme owns.
///
/// Deliberately strict: the cache directory also holds sidecars, hand-made
/// backups such as `bifrost_cache.db.schema14.bak`, and the legacy
/// unversioned store. None of those are candidates for import or collection,
/// and a loose match would put a developer's backup in reach of the sweeper.
pub fn store_file_version(name: &str) -> Option<i64> {
    let digits = name
        .strip_prefix(CACHE_DB_STEM)?
        .strip_prefix(".v")?
        .strip_suffix(".db")?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// `store` with `suffix` appended to its file name, for the SQLite sidecars in
/// [`STORE_FILE_SUFFIXES`].
pub fn store_file_with_suffix(store: &Path, suffix: &str) -> PathBuf {
    let mut name = store
        .file_name()
        .expect("a cache store path has a file name")
        .to_os_string();
    name.push(suffix);
    store.with_file_name(name)
}

/// Remove excess versioned stores and expire the retained alternate after the
/// grace period.
///
/// The current store is never a candidate. Among every other recognized store
/// at or above the baseline, the most recently used is the sole survivor while
/// within the grace period; ties go to the higher schema version. Sub-floor
/// stores and every other candidate go through idle-safe deletion regardless
/// of age. The newest mtime across the store and its sidecars represents use
/// because WAL activity may not update the main database file.
pub fn sweep_disused_version_stores(cache_dir: &Path) -> Result<Vec<PathBuf>> {
    let stores = version_store_paths_to_remove(cache_dir)?;
    remove_version_stores(&stores)
}

fn version_store_paths_to_remove(cache_dir: &Path) -> Result<Vec<PathBuf>> {
    let now = now_unix_seconds();
    let mut stores = Vec::new();
    let mut eligible = Vec::new();
    for entry in std::fs::read_dir(cache_dir).map_err(|err| format!("cache DB I/O error: {err}"))? {
        let entry = entry.map_err(|err| format!("cache DB I/O error: {err}"))?;
        let name = entry.file_name();
        let Some(version) = name.to_str().and_then(store_file_version) else {
            continue;
        };
        if name == std::ffi::OsStr::new(cache_db_file_name()) {
            continue;
        }
        let store = entry.path();
        if version < BASELINE_MIGRATION_VERSION {
            stores.push(store);
            continue;
        }
        let last_use = last_store_use_unix_seconds(&store)?;
        eligible.push((version, store, last_use));
    }

    // Each version names exactly one file, so (last use, version) is a total
    // order and the survivor is deterministic.
    let survivor_index = eligible
        .iter()
        .enumerate()
        .max_by_key(|(_, (version, _, last_use))| (*last_use, *version))
        .map(|(index, _)| index);
    for (index, (_, store, last_use)) in eligible.into_iter().enumerate() {
        if Some(index) != survivor_index || last_use + VERSION_STORE_GRACE_SECS <= now {
            stores.push(store);
        }
    }
    Ok(stores)
}

fn remove_version_stores(stores: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut removed = Vec::new();
    for store in stores {
        if delete_store_if_idle(store)? {
            removed.push(store.clone());
        }
    }
    Ok(removed)
}

fn last_store_use_unix_seconds(store: &Path) -> Result<i64> {
    let mut newest = 0;
    for suffix in STORE_FILE_SUFFIXES {
        let path = store_file_with_suffix(store, suffix);
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!(
                    "cache DB I/O error reading {}: {err}",
                    path.display()
                ));
            }
        };
        let modified = metadata
            .modified()
            .map_err(|err| format!("cache DB I/O error reading {}: {err}", path.display()))?
            .duration_since(std::time::UNIX_EPOCH)
            .map(|delta| delta.as_secs() as i64)
            .unwrap_or(0);
        newest = newest.max(modified);
    }
    Ok(newest)
}

/// Open the workspace's shared cache database, creating it if necessary.
///
/// The database is at the *primary* repository root (`gitblob::cache_db_path`),
/// so every linked worktree of a checkout writes the same oid-keyed file. A
/// process that cannot write there is misconfigured rather than out of options,
/// so a permission denial is reported with the ways out instead of SQLite's
/// bare `unable to open database file` (issue #1544).
/// The one door every analyzer-store connection in this process goes through.
/// It disables SQLite's memory statistics before the library can be
/// initialized by this connection.
///
/// SQLite's statement profile is installed per connection, so a second
/// `Connection::open_with_flags` on a store elsewhere in this file would be a
/// connection the ledger never sees. Keeping the open here makes that
/// impossible: the role is the open site's own, which is why it is an argument
/// rather than something the caller can forget.
fn open_store_connection(
    db_path: &Path,
    flags: OpenFlags,
    role: ConnectionRole,
) -> rusqlite::Result<Connection> {
    disable_sqlite_memory_statistics();
    let mut conn = open_owned_sqlite(db_path, flags)?;
    if !flags.contains(OpenFlags::SQLITE_OPEN_READ_ONLY) {
        register_seal_validation(&conn)?;
        conn.set_transaction_behavior(TransactionBehavior::Immediate);
    }
    sql_profile::install(&conn, role);
    Ok(conn)
}

/// The SQLite databases this process has opened through [`open_owned_sqlite`]:
/// analyzer stores and semantic-pack catalogs.
///
/// POSIX advisory locks belong to the process, and `close` on any descriptor
/// of a file releases every lock the process holds on it. SQLite's WAL
/// protocol keeps a read lock on `-shm` for the life of a connection, so one
/// stray `open` and `close` of a live store file by this process (hashing it
/// as a working-tree file, #13703) makes another process believe it is the
/// last connection. It then recovers the WAL and unlinks `-wal` and `-shm`
/// under this process's connection, which goes on writing to a deleted log.
/// Code that opens files by path therefore asks [`is_open_store_file`] and
/// leaves these files to SQLite. Hashing holds the read guard until its file
/// is closed, and registration precedes opening SQLite under the write guard.
///
/// Entries are never removed on close: a connection is a plain `rusqlite`
/// value with no close hook. The hazard runs one way only: an open connection
/// whose files are missing from this registry. A stale entry for a closed
/// store is harmless, because this process holds no locks on it and a cache
/// database is never source. An entry whose database file no longer exists is
/// ignored by queries and dropped at the next registration, so a reused inode
/// cannot be skipped by mistake.
static OPEN_STORES: RwLock<Vec<OpenStore>> = RwLock::new(Vec::new());

struct StagingDirEntry {
    dir: PathBuf,
    sidecars: [PathBuf; 3],
    /// Permanent once confirmed marked on disk (or reserved as primary on open).
    claimed: bool,
    /// Number of concurrent claim attempts currently probing/creating this path.
    in_flight: usize,
}

struct OpenStore {
    /// Canonical database path.
    db: PathBuf,
    /// Canonical paths of the database and each of its sidecars.
    files: Vec<PathBuf>,
    /// The whole revision-lease namespace, including staging files.
    lease_dir: PathBuf,
    /// File-name prefix `<db_name>.rust-summary-staging` used to spot marked
    /// staging directories and sidecars created by other processes after open
    /// without any syscall on ordinary workspace paths.
    staging_prefix: std::ffi::OsString,
    /// Owned Rust summary staging directories (primary and any marked/claimed
    /// numbered fallbacks) whose contents and lock sidecars belong to this store.
    staging_dirs: Vec<StagingDirEntry>,
}

/// Open a SQLite database that Bifrost owns and record it in [`OPEN_STORES`].
/// Every analyzer-store and semantic-pack catalog connection opens here, so
/// no live database of this process can be hashed or listed as a work-tree
/// file (#13703).
pub fn open_owned_sqlite(db_path: &Path, flags: OpenFlags) -> rusqlite::Result<Connection> {
    // Resolve a not-yet-created database through its existing parent, including
    // relative paths and symlinked directories, before SQLite creates it.
    let absolute = std::path::absolute(db_path)
        .map_err(|_| rusqlite::Error::InvalidPath(db_path.to_owned()))?;
    let file_name = absolute
        .file_name()
        .ok_or_else(|| rusqlite::Error::InvalidPath(db_path.to_owned()))?;
    let canonical = absolute
        .canonicalize()
        .or_else(|_| {
            absolute
                .parent()
                .expect("an absolute database path has a parent")
                .canonicalize()
                .map(|parent| parent.join(file_name))
        })
        .map_err(|_| rusqlite::Error::InvalidPath(db_path.to_owned()))?;
    // Wait for every hash that checked before registration to close its file.
    // Keep the write guard through open so another registration cannot prune
    // this entry before SQLite has created the database.
    let mut stores = OPEN_STORES.write().expect("open store registry poisoned");
    let added = register_open_store(&mut stores, &canonical);
    let conn = Connection::open_with_flags(db_path, flags);
    if added {
        match &conn {
            Err(_) => stores.retain(|store| store.db != canonical),
            Ok(_) => {
                // A dangling symlink resolves only once SQLite has created its
                // target, so register the file SQLite actually opened. The
                // write guard is still held, so no hash saw the interim name.
                let opened = absolute
                    .canonicalize()
                    .expect("a database SQLite just opened exists");
                if opened != canonical {
                    stores.retain(|store| store.db != canonical);
                    register_open_store(&mut stores, &opened);
                }
            }
        }
    }
    conn
}

fn register_open_store(stores: &mut Vec<OpenStore>, canonical: &Path) -> bool {
    stores.retain(|store| store.db.exists());
    if stores.iter().any(|store| store.db == canonical) {
        return false;
    }
    let files: Vec<PathBuf> = open_store_file_suffixes()
        .map(|suffix| store_file_with_suffix(canonical, suffix))
        .collect();
    let mut staging_dirs = Vec::new();
    for attempt in 0..=RUST_SUMMARY_STAGING_FALLBACK_LIMIT {
        let candidate = rust_summary_staging_directory_candidate(canonical, attempt);
        let owned = std::fs::symlink_metadata(&candidate).is_ok()
            && has_rust_summary_staging_marker(&candidate).unwrap_or(false);
        if !owned {
            continue;
        }
        let sidecars = rust_summary_staging_ownership_sidecar_paths(&candidate);
        staging_dirs.push(StagingDirEntry {
            dir: candidate,
            sidecars,
            claimed: true,
            in_flight: 0,
        });
    }
    let staging_prefix = rust_summary_staging_directory(canonical)
        .file_name()
        .expect("rust summary staging directory has a file name")
        .to_os_string();
    stores.push(OpenStore {
        db: canonical.to_owned(),
        files,
        lease_dir: crate::cache_leases::lease_dir(canonical),
        staging_prefix,
        staging_dirs,
    });
    true
}

/// A file's identity, so another spelling of a store file's path is still
/// that file. Unix locks are per inode; elsewhere the canonical path stands in.
#[cfg(unix)]
type FileIdentity = (u64, u64);
#[cfg(not(unix))]
type FileIdentity = PathBuf;

fn file_identity(path: &Path) -> Option<FileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::metadata(path).ok()?;
        Some((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        path.canonicalize().ok()
    }
}

/// Canonical artifact paths for each registered store whose database still
/// exists. The SQLite sidecars and entire lease directory may be absent.
pub fn open_store_file_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let stores = OPEN_STORES.read().expect("open store registry poisoned");
    for store in stores.iter().filter(|store| store.db.exists()) {
        paths.extend(store.files.iter().cloned());
        paths.push(store.lease_dir.clone());
        for entry in &store.staging_dirs {
            paths.push(entry.dir.clone());
            paths.extend(entry.sidecars.iter().cloned());
        }
        // Discover marked staging directories created by other processes after
        // this process opened the store so git status/diff never sees them.
        for attempt in 0..=RUST_SUMMARY_STAGING_FALLBACK_LIMIT {
            let candidate = rust_summary_staging_directory_candidate(&store.db, attempt);
            if store
                .staging_dirs
                .iter()
                .any(|entry| entry.dir == candidate)
            {
                continue;
            }
            if std::fs::symlink_metadata(&candidate).is_ok()
                && has_rust_summary_staging_marker(&candidate).unwrap_or(false)
            {
                let sidecars = rust_summary_staging_ownership_sidecar_paths(&candidate);
                paths.push(candidate);
                paths.extend(sidecars);
            }
        }
    }
    paths
}

/// Whether `path` belongs to a store this process has opened: its database,
/// SQLite sidecars, or revision-lease directory and everything beneath it.
///
/// The workspace walk asks this for every entry, so the first tests compare
/// names under a shared lock, with no system call: the leaf name for SQLite
/// files, and ancestor names for the lease directory. Only a name match needs
/// an identity check, so symlinked directories and relative paths are recognized
/// without hiding a same-named file elsewhere. A hard link or symlink to a store
/// file under a different name is not recognized; Bifrost never creates one.
pub fn is_open_store_file(path: &Path) -> bool {
    open_store_read_guard().is_open_store_file(path)
}

/// Keeps store registration excluded until a by-path read has closed its file.
/// This borrows the same registry as the ordinary membership query.
pub(crate) struct OpenStoreReadGuard(RwLockReadGuard<'static, Vec<OpenStore>>);

pub(crate) fn open_store_read_guard() -> OpenStoreReadGuard {
    OpenStoreReadGuard(OPEN_STORES.read().expect("open store registry poisoned"))
}

impl OpenStoreReadGuard {
    pub(crate) fn is_open_store_file(&self, path: &Path) -> bool {
        // Lease records, locks, and owned Rust staging directories change on
        // reads and reconciliation. Listing them as source can turn a one-file
        // edit into extra publications (#13570). The namespace belongs to the
        // same registered store, including not-yet-written staging paths; a
        // symlink spelling is checked by directory identity.
        if self.0.iter().any(|store| {
            std::iter::once(&store.lease_dir)
                .chain(store.staging_dirs.iter().map(|entry| &entry.dir))
                .any(|dir| {
                    path.ancestors()
                        .filter(|ancestor| ancestor.file_name() == dir.file_name())
                        .any(|ancestor| {
                            store.db.exists()
                                && (ancestor == dir.as_path()
                                    || file_identity(ancestor).is_some_and(|identity| {
                                        file_identity(dir).as_ref() == Some(&identity)
                                    }))
                        })
                })
        }) {
            return true;
        }
        let Some(name) = path.file_name() else {
            return false;
        };
        let mut matching_files = self
            .0
            .iter()
            .flat_map(|store| {
                store
                    .files
                    .iter()
                    .chain(
                        store
                            .staging_dirs
                            .iter()
                            .flat_map(|entry| entry.sidecars.iter()),
                    )
                    .map(move |file| (store, file))
            })
            .filter(|(_, file)| file.file_name() == Some(name))
            .peekable();
        if matching_files.peek().is_some()
            && let Some(candidate) = file_identity(path)
            && matching_files.any(|(store, file)| {
                store.db.exists() && file_identity(file).as_ref() == Some(&candidate)
            })
        {
            return true;
        }
        // Cross-process discovery: another process may create a marked primary
        // or numbered fallback staging directory after this process opened the
        // store. Keep ordinary workspace paths syscall-free by checking the
        // `<db_name>.rust-summary-staging` prefix in memory first.
        self.0.iter().any(|store| {
            let prefix = store.staging_prefix.as_encoded_bytes();
            let prefix_matches = path.ancestors().any(|ancestor| {
                ancestor
                    .file_name()
                    .is_some_and(|component| component.as_encoded_bytes().starts_with(prefix))
            });
            if !prefix_matches || !store.db.exists() {
                return false;
            }
            (0..=RUST_SUMMARY_STAGING_FALLBACK_LIMIT).any(|attempt| {
                let candidate = rust_summary_staging_directory_candidate(&store.db, attempt);
                let ancestor_match = path
                    .ancestors()
                    .filter(|ancestor| ancestor.file_name() == candidate.file_name())
                    .any(|ancestor| {
                        ancestor == candidate.as_path()
                            || file_identity(ancestor).is_some_and(|identity| {
                                file_identity(&candidate).as_ref() == Some(&identity)
                            })
                    });
                if ancestor_match {
                    return std::fs::symlink_metadata(&candidate).is_ok()
                        && has_rust_summary_staging_marker(&candidate).unwrap_or(false);
                }
                let sidecars = rust_summary_staging_ownership_sidecar_paths(&candidate);
                let sidecar_name_match = sidecars
                    .iter()
                    .any(|sidecar| sidecar.file_name() == Some(name));
                if !sidecar_name_match {
                    return false;
                }
                let Some(path_id) = file_identity(path) else {
                    return false;
                };
                sidecars
                    .iter()
                    .any(|sidecar| file_identity(sidecar).as_ref() == Some(&path_id))
                    && std::fs::symlink_metadata(&candidate).is_ok()
                    && has_rust_summary_staging_marker(&candidate).unwrap_or(false)
            })
        })
    }

    pub(crate) fn is_open_store_contained(
        &self,
        checkout: &crate::contained_read::ContainedRoot,
        rel_path: &Path,
        metadata: &cap_std::fs::Metadata,
    ) -> bool {
        let joined = checkout.root().join(rel_path);
        if self.0.iter().any(|store| {
            std::iter::once(&store.lease_dir)
                .chain(store.staging_dirs.iter().map(|entry| &entry.dir))
                .any(|dir| {
                    (joined.starts_with(dir) && store.db.exists())
                        || rel_path
                            .ancestors()
                            .filter(|ancestor| ancestor.file_name() == dir.file_name())
                            .any(|ancestor| {
                                store.db.exists()
                                    && contained_path_identity(checkout, ancestor).is_some_and(
                                        |identity| file_identity(dir).as_ref() == Some(&identity),
                                    )
                            })
                })
        }) {
            return true;
        }
        let Some(name) = rel_path.file_name() else {
            return false;
        };
        let contained_file_id = || -> Option<FileIdentity> {
            #[cfg(unix)]
            {
                use cap_std::fs::MetadataExt;
                Some((metadata.dev(), metadata.ino()))
            }
            #[cfg(not(unix))]
            {
                let _ = metadata;
                checkout.canonical_path(rel_path).ok()
            }
        };
        let mut matching_files = self
            .0
            .iter()
            .flat_map(|store| {
                store
                    .files
                    .iter()
                    .chain(
                        store
                            .staging_dirs
                            .iter()
                            .flat_map(|entry| entry.sidecars.iter()),
                    )
                    .map(move |file| (store, file))
            })
            .filter(|(_, file)| file.file_name() == Some(name))
            .peekable();
        if matching_files.peek().is_some()
            && let Some(candidate) = contained_file_id()
            && matching_files.any(|(store, file)| {
                store.db.exists() && file_identity(file).as_ref() == Some(&candidate)
            })
        {
            return true;
        }
        self.0.iter().any(|store| {
            let prefix = store.staging_prefix.as_encoded_bytes();
            let prefix_matches = rel_path.ancestors().any(|ancestor| {
                ancestor
                    .file_name()
                    .is_some_and(|component| component.as_encoded_bytes().starts_with(prefix))
            });
            if !prefix_matches || !store.db.exists() {
                return false;
            }
            (0..=RUST_SUMMARY_STAGING_FALLBACK_LIMIT).any(|attempt| {
                let candidate = rust_summary_staging_directory_candidate(&store.db, attempt);
                let ancestor_match = joined.starts_with(&candidate)
                    || rel_path
                        .ancestors()
                        .filter(|ancestor| ancestor.file_name() == candidate.file_name())
                        .any(|ancestor| {
                            contained_path_identity(checkout, ancestor).is_some_and(|identity| {
                                file_identity(&candidate).as_ref() == Some(&identity)
                            })
                        });
                if ancestor_match {
                    return std::fs::symlink_metadata(&candidate).is_ok()
                        && has_rust_summary_staging_marker(&candidate).unwrap_or(false);
                }
                let sidecars = rust_summary_staging_ownership_sidecar_paths(&candidate);
                let sidecar_name_match = sidecars
                    .iter()
                    .any(|sidecar| sidecar.file_name() == Some(name));
                if !sidecar_name_match {
                    return false;
                }
                let Some(path_id) = contained_file_id() else {
                    return false;
                };
                sidecars
                    .iter()
                    .any(|sidecar| file_identity(sidecar).as_ref() == Some(&path_id))
                    && std::fs::symlink_metadata(&candidate).is_ok()
                    && has_rust_summary_staging_marker(&candidate).unwrap_or(false)
            })
        })
    }
}

fn contained_path_identity(
    checkout: &crate::contained_read::ContainedRoot,
    rel_path: &Path,
) -> Option<FileIdentity> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        let metadata = checkout.metadata(rel_path).ok()?;
        Some((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        checkout.canonical_path(rel_path).ok()
    }
}

pub fn open_unified_connection(db_path: &Path) -> Result<Connection> {
    let template_dir = crate::sqlite_template::template_dir();
    open_unified_connection_with_template_dir(db_path, template_dir.as_deref())
}

/// Return the writer's data version before configuration loads its schema.
#[doc(hidden)]
pub fn open_unified_connection_with_initial_data_version(
    db_path: &Path,
) -> Result<(Connection, i64)> {
    let template_dir = crate::sqlite_template::template_dir();
    open_unified_connection_with_snapshot(db_path, template_dir.as_deref(), main_data_version)
}

#[doc(hidden)]
pub fn main_data_version(conn: &Connection) -> Result<i64> {
    conn.pragma_query_value(Some("main"), "data_version", |row| row.get(0))
        .map_err(|err| format!("cache DB SQLite error: {err}"))
}

/// [`open_unified_connection`] with the store-template directory as an
/// argument. A test that asserts what a fresh store looks like passes its own
/// empty directory: in the machine template directory, a template that another
/// run published would satisfy the test without running the fresh-build path.
fn open_unified_connection_with_template_dir(
    db_path: &Path,
    template_dir: Option<&Path>,
) -> Result<Connection> {
    open_unified_connection_with_snapshot(db_path, template_dir, |_| Ok(())).map(|(conn, ())| conn)
}

fn open_unified_connection_with_snapshot<T>(
    db_path: &Path,
    template_dir: Option<&Path>,
    snapshot: impl FnOnce(&Connection) -> Result<T>,
) -> Result<(Connection, T)> {
    let prepared = prepare_unified_cache_path(db_path)?;
    open_unified_connection_unclassified(prepared, template_dir, snapshot)
        .map_err(|error| cache_open_error(db_path, error))
}

fn cache_open_error(db_path: &Path, error: String) -> String {
    match cache_write_denial(db_path) {
        Some(denied) => cache_permission_denied_message(db_path, &denied),
        None => error,
    }
}

/// Prepare the same physical path and diagnostics for cold opens and writer reuse.
#[doc(hidden)]
pub fn prepare_unified_cache_path(db_path: &Path) -> Result<PathBuf> {
    {
        let _scope = crate::profiling::scope("cache_db.validate_filesystem");
        validate_writable_cache_filesystem(db_path)?;
    }
    prepare_unified_cache_path_unclassified(db_path)
        .map_err(|error| cache_open_error(db_path, error))
}

/// Open an existing, initialized cache for collection. Initialization,
/// migration, and rebuilding an unrecognized schema belong to the store owner.
pub(crate) fn open_collection_connection(
    db_path: &Path,
    timeout: Duration,
) -> std::result::Result<Connection, crate::cache_gc::ForceGcError> {
    ensure_safe_cache_path(db_path)?;
    validate_writable_cache_filesystem(db_path)?;
    let path = canonicalize_cache_db_parent(db_path)?;
    // A writable SQLite handle may recover a hot rollback journal on
    // its first read. Inspect the store read-only and hold the WAL
    // snapshot until the collection connection has opened it too.
    let mut probe = open_store_connection(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ConnectionRole::Reader,
    )?;
    probe.busy_timeout(timeout)?;
    let snapshot = probe.transaction_with_behavior(TransactionBehavior::Deferred)?;
    validate_collection_schema(&snapshot, &path)?;
    let journal: String = snapshot.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if journal != "wal" {
        return Err(format!("cache GC requires a WAL store at {}", path.display()).into());
    }
    let conn = open_store_connection(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ConnectionRole::Writer,
    )
    .map_err(|error| format!("cache DB SQLite error: {error}"))?;
    // GC does not own the store. Its last close must leave a refused store's
    // committed WAL frames alone, even if the original owner already exited.
    conn.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )?;
    conn.busy_timeout(timeout)
        .map_err(|error| format!("cache DB busy-timeout configuration SQLite error: {error}"))?;
    validate_collection_schema(&conn, &path)?;
    configure_writer_pragmas(&conn, writer_page_cache_kib()?)?;
    snapshot.commit()?;
    Ok(conn)
}

/// Recheck the recognized schema while claiming the store: another owner
/// may have initialized a different schema while collection was waiting.
pub(crate) fn validate_collection_schema(
    conn: &Connection,
    path: &Path,
) -> std::result::Result<(), crate::cache_gc::ForceGcError> {
    let version = cache_migration_version(conn)?;
    if version != CURRENT_MIGRATION_VERSION || !current_schema_shape_is_valid(conn)? {
        crate::profile_count!("cache_gc.refused.unrecognized_schema", 1);
        return Err(crate::cache_gc::ForceGcError::UnrecognizedStoreSchema {
            path: path.to_owned(),
            version,
        });
    }
    publication_lineage::require_publication_nonce(conn).map_err(|error| error.to_string())?;
    Ok(())
}

/// Set to `1` to leave SQLite's memory statistics on for this process.
pub const MEMORY_STATISTICS_ENV: &str = "BIFROST_SQLITE_MEMORY_STATISTICS";

/// Whether this process leaves the statistics on, from the opt-in's value.
///
/// Exactly `1` turns them on. Anything else, including an unset variable, an
/// empty one and `true`, leaves the default: an opt-in that a typo could half
/// enable would make a measured run's numbers unreadable.
fn keeps_sqlite_memory_statistics(opt_in: Option<&std::ffi::OsStr>) -> bool {
    opt_in == Some(std::ffi::OsStr::new("1"))
}

/// Turn SQLite's process-global memory statistics off, once, before this
/// process opens its first connection.
///
/// `libsqlite3-sys` bundles SQLite with memory statistics enabled, so every
/// `sqlite3Malloc` and `sqlite3_free` takes one process-global mutex that all
/// connections share. That mutex is what a wide analyzer query runs into: a warm
/// `scan_usages` over the exposed-kotlin corpus on a 120-core host spent 37% of
/// its samples in `pthread_mutex_lock`/`unlock` beneath `sqlite3_step`,
/// `sqlite3_column_*` and `sqlite3Malloc`/`free`, with no Bifrost symbol above
/// 1% (#2883). The counters that mutex protects are readable only through
/// `sqlite3_memory_used`, `sqlite3_memory_highwater`, `sqlite3_status` and the
/// soft/hard heap limits. Bifrost calls none of those and sets no heap limit, so
/// here the statistics are pure overhead. A future SQLite memory budget has to
/// turn them back on in this same place, ahead of the first connection.
///
/// `sqlite3_config` is legal only while the library is uninitialized, and the
/// first connection open initializes it. There is no single `main` to hold this
/// -- Bifrost runs as a CLI, an MCP server, an LSP server, a benchmark harness
/// and a Python extension -- but every one of those reaches SQLite through a
/// cache-DB opener here or through the semantic-pack catalog, so those entry
/// points call this first and the `Once` keeps it to a single call.
///
/// [`MEMORY_STATISTICS_ENV`] is the way back on, one diagnostic run at a time.
/// Attributing the memory of a warm whole-workspace request means reading
/// `sqlite3_memory_used`, and that counter reads zero with the statistics off,
/// so a run that has to say how much of a request's heap is SQLite's sets the
/// variable and pays for it. It costs throughput under wide parallelism --
/// every allocation and free in every connection takes the one process-global
/// mutex again, which is the 37% of samples #2883 measured -- so it is never
/// the default and a measured run that leaves it set is not comparable with one
/// that does not.
pub fn disable_sqlite_memory_statistics() {
    #[cfg(any(test, feature = "test-support"))]
    test_process_sqlite::keep_linked();

    static DISABLED: Once = Once::new();
    DISABLED.call_once(|| {
        if keeps_sqlite_memory_statistics(std::env::var_os(MEMORY_STATISTICS_ENV).as_deref()) {
            return;
        }
        // SAFETY: `sqlite3_config` is variadic, so it has no safe binding.
        // `SQLITE_CONFIG_MEMSTATUS` takes exactly one `c_int`. The call must not
        // race another SQLite call; `Once` serializes it, and every caller runs
        // it ahead of its own `Connection::open`.
        let code =
            unsafe { rusqlite::ffi::sqlite3_config(rusqlite::ffi::SQLITE_CONFIG_MEMSTATUS, 0) };
        if code != rusqlite::ffi::SQLITE_OK {
            // `SQLITE_MISUSE` is the only code this call returns, and it means
            // some other code in this process opened a raw SQLite connection
            // first, so the library is already initialized. Cache-DB connection
            // factories and the semantic-pack catalog call this before their
            // first open, and test processes call it from the constructor
            // below. If this code appears, a raw opener bypassed both paths.
            // Leaving the statistics on costs throughput, never correctness, so
            // report it and open the store.
            eprintln!(
                "Bifrost kept SQLite memory statistics on: \
                 sqlite3_config(SQLITE_CONFIG_MEMSTATUS, 0) returned {code}"
            );
        }
    });
}

/// Test processes must disable SQLite's memory statistics before libtest
/// dispatches any test. A test may open SQLite through a raw
/// `rusqlite::Connection` before it reaches a cache-DB opener, and then
/// `sqlite3_config` is too late: every allocation and free takes SQLite's
/// process-global `mem0.mutex` for the rest of the run.
///
/// `#[used]` keeps the constructor in its object file, but the linker still
/// extracts an rlib member only when something references it. The anchor in
/// [`disable_sqlite_memory_statistics`] lives beside the constructor and makes
/// every test binary that reaches a cache-DB opener pull this module in.
#[cfg(any(test, feature = "test-support"))]
mod test_process_sqlite {
    #[ctor::ctor(unsafe)]
    fn disable_memory_statistics_before_tests() {
        super::disable_sqlite_memory_statistics();
    }

    #[inline(never)]
    pub(super) fn keep_linked() {
        static LINKED: u8 = 0;
        let _ = std::hint::black_box(LINKED);
    }
}

/// The path the process cannot write, when a cache open failed on filesystem
/// permissions.
///
/// A denial reaches [`open_unified_connection`] in three different shapes --
/// `EACCES` from creating `.bifrost/cache`, `EACCES` from staging the
/// directory's `.gitignore`, and SQLite's cause-free `SQLITE_CANTOPEN` when the
/// directory exists but the database cannot be created in it -- so ask the
/// filesystem directly rather than interpreting any of the three messages.
/// Only ever called on an already-failed open.
fn cache_write_denial(db_path: &Path) -> Option<PathBuf> {
    if db_path.is_file() {
        // Closing any raw descriptor for SQLite's database inode releases this
        // process's POSIX record locks, including locks owned by live writers.
        // Inspect Unix permissions without opening the database at all.
        #[cfg(unix)]
        let denied = {
            use std::os::unix::ffi::OsStrExt;
            let path = std::ffi::CString::new(db_path.as_os_str().as_bytes())
                .expect("a filesystem path holds no NUL byte");
            // SAFETY: path is NUL-terminated and remains alive during access.
            (unsafe { libc::access(path.as_ptr(), libc::W_OK) }) != 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::PermissionDenied
        };
        // Windows locks belong to their handles; closing this probe cannot
        // release another SQLite handle's locks.
        #[cfg(not(unix))]
        let denied = matches!(
            std::fs::OpenOptions::new().write(true).open(db_path),
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied
        );
        if denied {
            return Some(db_path.to_path_buf());
        }
    }
    let existing_ancestor = db_path.ancestors().skip(1).find(|path| path.is_dir())?;
    match tempfile::NamedTempFile::new_in(existing_ancestor) {
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            Some(existing_ancestor.to_path_buf())
        }
        _ => None,
    }
}

/// Report a cache-write denial with its exits ordered by how well they preserve
/// the shared cache. `BIFROST_CACHE_DIR` comes last on purpose: it re-creates
/// exactly the per-root divergence issue #1544 removed.
fn cache_permission_denied_message(db_path: &Path, denied: &Path) -> String {
    format!(
        "cannot write the Bifrost analyzer cache {}: permission denied for {}.\n\
         The cache lives at the primary repository root, beside the Git object database the \
         analyzer must already read, and every linked worktree shares it.\n\
         1. Re-run with approved or elevated filesystem permissions for {}. In a sandboxed \
         shell this is the same escalation that writing `.git` needs.\n\
         2. For a durable machine-local cache, set BIFROST_CACHE_ROOT=<writable local root>. \
         Bifrost derives one repository-specific child and keeps linked worktrees sharing it.\n\
         3. If this run is deliberately transient, point BIFROST_CACHE_DIR at a throwaway \
         directory (`mktemp -d`) and delete it afterwards; nothing outlives the run.\n\
         4. Last resort: set BIFROST_CACHE_DIR=<writable dir> to relocate the cache. WARNING: \
         that cache is separate, so it neither benefits from nor contributes to the shared \
         one; every workspace using it re-extracts everything and the two drift apart. This is \
         usually the wrong choice.",
        db_path.display(),
        denied.display(),
        denied.display(),
    )
}

fn prepare_unified_cache_path_unclassified(db_path: &Path) -> Result<PathBuf> {
    ensure_safe_cache_path(db_path)?;
    // Project-layout preparation can migrate the tracked `.bifrost/.gitignore`.
    // Serialize it separately from the database open: the cache directory may
    // not exist yet, so `prepare_cache_db_path` must run before we can derive
    // the canonical database key used by the SQLite initialization lock below.
    // Canonicalizing the existing project directory also makes equivalent
    // spellings of the default cache path share the same preparation lock.
    let preparation_key = project_dir_for_cache(db_path)
        .and_then(|project_dir| project_dir.canonicalize().ok())
        .unwrap_or_else(|| db_path.to_path_buf());
    let process_local_preparation_lock = process_local_open_lock_cell(&preparation_key)?;
    let db_path = {
        let _process_local_preparation_guard =
            process_local_preparation_lock.lock().map_err(|_| {
                format!(
                    "cache DB process-local preparation guard poisoned for {}",
                    db_path.display()
                )
            })?;
        let _scope = crate::profiling::scope("cache_db.prepare_path");
        prepare_cache_db_path(db_path)?
    };
    ensure_safe_cache_path(&db_path)?;
    Ok(db_path)
}

fn open_unified_connection_unclassified<T>(
    db_path: PathBuf,
    template_dir: Option<&Path>,
    snapshot: impl FnOnce(&Connection) -> Result<T>,
) -> Result<(Connection, T)> {
    let process_local_open_lock = process_local_open_lock_cell(&db_path)?;
    let _process_local_open_guard = process_local_open_lock.lock().map_err(|_| {
        format!(
            "cache DB process-local open guard poisoned for {}",
            db_path.display()
        )
    })?;
    let disused_stores = startup_cleanup(&db_path);
    // #2771 is a mandatory cold start across FIRST_NATIVE_CACHE_VERSION.
    // Import selection and staging both reject older schemas before copying;
    // migrate() also replaces one found under this build's active filename.
    // Preserve this boundary when merging: historical bridges are test-only.
    // An older store is optional input. When it cannot be carried forward the
    // operator needs to know -- a cold start on an indexed corpus is hours of
    // re-embedding -- but a neighbouring file this build cannot read must not
    // be what stops the workspace from opening at all.
    let import_result = {
        let _scope = crate::profiling::scope("cache_db.import_older_store");
        import_newest_older_store(&db_path)
    };
    if let Err(error) = import_result {
        eprintln!("Bifrost cache upgrade skipped, starting a fresh store: {error}");
    }
    let seeded = {
        let _scope = crate::profiling::scope("cache_db.seed_from_template");
        seed_new_store_from_template(&db_path, template_dir)?
    };
    let mut conn = {
        let _scope = crate::profiling::scope("cache_db.sqlite_open");
        open_store_connection(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            ConnectionRole::Writer,
        )
        .map_err(|err| format!("cache DB SQLite error: {err}"))?
    };
    let loaded = {
        let _scope = crate::profiling::scope("cache_db.configure_writer");
        install_busy_timeout(&conn)?;
        let loaded = snapshot(&conn)?;
        configure_connection_after_busy_timeout(&mut conn)?;
        loaded
    };
    let initialized_before_open = {
        let _scope = crate::profiling::scope("cache_db.check_initialized");
        !seeded && unified_cache_initialized(&conn)?
    };
    {
        let _scope = crate::profiling::scope("cache_db.migrate");
        migrate(&mut conn)?;
    }
    publication_lineage::require_publication_nonce(&conn).map_err(|error| error.to_string())?;
    if !initialized_before_open {
        delete_legacy_cache_files(&db_path);
    }
    if let Some(stores) = disused_stores
        && let Err(error) = remove_version_stores(&stores)
    {
        eprintln!("Bifrost cache startup cleanup skipped: {error}");
    }
    Ok((conn, loaded))
}

/// Refuse SQLite WAL placement on a network filesystem before a persisted
/// workspace spends time discovering or parsing source files.
pub fn validate_writable_cache_filesystem(db_path: &Path) -> Result<()> {
    let allow_unsafe = std::env::var_os(ALLOW_NETWORK_CACHE_ENV)
        .is_some_and(|value| value == std::ffi::OsStr::new("1"));
    validate_network_cache_policy(db_path, network_filesystem_kind(db_path)?, allow_unsafe)
}

fn validate_network_cache_policy(
    db_path: &Path,
    filesystem_kind: Option<&str>,
    allow_unsafe: bool,
) -> Result<()> {
    let Some(filesystem_kind) = filesystem_kind else {
        return Ok(());
    };
    if allow_unsafe {
        return Ok(());
    }
    Err(format!(
        "refusing to place Bifrost SQLite WAL cache {} on {filesystem_kind}; SQLite WAL requires local filesystem locking and shared-memory semantics. Set {}=<local filesystem root> so each primary repository receives a machine-local cache. Set {ALLOW_NETWORK_CACHE_ENV}=1 only to accept the unsafe network-filesystem placement explicitly",
        db_path.display(),
        crate::gitblob::CACHE_ROOT_ENV,
    ))
}

#[cfg(target_os = "linux")]
fn network_filesystem_kind(path: &Path) -> Result<Option<&'static str>> {
    let existing = path
        .ancestors()
        .find(|candidate| candidate.is_dir())
        .ok_or_else(|| {
            format!(
                "cache DB path has no existing ancestor for filesystem inspection: {}",
                path.display()
            )
        })?;
    let filesystem_type = crate::content_digest::filesystem_type(existing).map_err(|error| {
        format!(
            "cache DB filesystem inspection failed for {}: {error}",
            existing.display()
        )
    })?;
    Ok(match filesystem_type {
        0x6969 => Some("NFS"),
        0xff53_4d42 => Some("CIFS/SMB"),
        _ => None,
    })
}

#[cfg(not(target_os = "linux"))]
fn network_filesystem_kind(_path: &Path) -> Result<Option<&'static str>> {
    Ok(None)
}

/// Once per process and cache directory, remove the copies interrupted
/// upgrades left behind, and return the disused version stores to remove after
/// this build's store has opened.
fn startup_cleanup(db_path: &Path) -> Option<Vec<PathBuf>> {
    if db_path.file_name() != Some(std::ffi::OsStr::new(cache_db_file_name())) {
        return None;
    }
    let cache_dir = db_path.parent()?;
    let should_attempt = PROCESS_LOCAL_STARTUP_CLEANUP_ATTEMPTS
        .lock()
        .expect("cache startup cleanup mutex poisoned")
        .insert(cache_dir.to_path_buf());
    if !should_attempt {
        return None;
    }
    if let Err(error) = collect_abandoned_staged_copies(cache_dir) {
        eprintln!("Bifrost cache cleanup of interrupted upgrades skipped: {error}");
    }
    match version_store_paths_to_remove(cache_dir) {
        Ok(stores) => Some(stores),
        Err(error) => {
            // Old stores are optional cache data. An unreadable old store must
            // not prevent the current store from opening. A later process can
            // retry the sweep.
            eprintln!("Bifrost cache startup cleanup skipped: {error}");
            None
        }
    }
}

/// Open a read-only connection to an already-initialized cache DB.
///
/// The writer connection (`open_unified_connection`) is responsible for
/// creating the file, running migrations, and establishing WAL mode — all of
/// which are persistent database properties. A reader therefore opens with
/// `SQLITE_OPEN_READ_ONLY` (making "a reader cannot write" a hard, SQLite-level
/// invariant) and applies only the read-relevant pragmas. Under WAL a read-only
/// connection still reads the writer's committed snapshots as long as the
/// process can access the `-wal`/`-shm` sidecars, which it can: the same process
/// created the DB and holds the writer open for the store's lifetime.
pub fn open_readonly_connection(db_path: &Path) -> Result<Connection> {
    let conn = open_readonly_store_connection(
        db_path,
        ConnectionRole::Reader,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        "cache DB read-only SQLite error",
    )?;
    configure_readonly_connection(&conn)?;
    Ok(conn)
}

/// SQLite's multi-thread mode, for a connection with exactly one owner at a
/// time.
///
/// The bundled SQLite is built `SQLITE_THREADSAFE=1` (serialized), so by default
/// every API call on a connection -- `sqlite3_step`, each `sqlite3_column_*`,
/// the finalize -- enters and leaves that connection's own mutex. That mutex
/// exists to let two threads share one connection, which Bifrost never does:
/// the analyzer store's reader pool moves a connection out of its idle vector to
/// hand it out and pushes it back on drop, so a checked-out reader has exactly
/// one owner for as long as it is out. Rust states the same invariant in the
/// type system, because `rusqlite::Connection` is `Send` and not `Sync`, which
/// is precisely SQLite's multi-thread contract. The pool has no way for two
/// guards to name one connection, so there is no concurrent-checkout state left
/// to assert against; ownership is the check.
///
/// This is a read-connection flag only. The writer stays serialized: it is
/// reached through a `Mutex` and a writer-actor thread, and proving the same
/// single-owner property for every path into it is a separate question (#2883).
const READER_THREADING: OpenFlags = OpenFlags::SQLITE_OPEN_NO_MUTEX;

fn open_readonly_store_connection(
    db_path: &Path,
    role: ConnectionRole,
    flags: OpenFlags,
    error_context: &str,
) -> Result<Connection> {
    ensure_safe_cache_path(db_path)?;
    let db_path = canonicalize_cache_db_parent(db_path)?;
    let conn = open_store_connection(&db_path, flags, role)
        .map_err(|err| format!("{error_context}: {err}"))?;
    install_busy_timeout(&conn)?;
    Ok(conn)
}

/// Open an initialized cache with a read-only main database and a writable
/// temporary schema.
///
/// The SQLite read-only flag prevents persistent writes, while a writable TEMP
/// schema permits connection-local membership and FTS tables.
pub fn open_readonly_temp_connection(db_path: &Path) -> Result<Connection> {
    let conn = open_readonly_store_connection(
        db_path,
        ConnectionRole::SessionReader,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW | READER_THREADING,
        "cache DB active-session SQLite error",
    )?;
    configure_readonly_page_cache(&conn)?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|err| format!("cache DB active-session SQLite error: {err}"))?;
    Ok(conn)
}

/// Open a read-only connection for a broad, disposable analyzer scan.
///
/// Streaming readers deliberately retain little SQLite state: unlike an
/// interactive reader, a sequential workspace scan is unlikely to reuse pages
/// after advancing to the next file group. Keeping these connections separate
/// prevents their page cache from displacing interactive analyzer queries.
pub fn open_streaming_readonly_connection(db_path: &Path) -> Result<Connection> {
    let conn = open_streaming_readonly_connection_before_query_only(db_path)?;
    enable_streaming_readonly_query_only(&conn)?;
    Ok(conn)
}

/// Open a dedicated, non-waiting reader for the persistent store's data version.
#[doc(hidden)]
pub fn open_data_version_witness_connection(db_path: &Path) -> Result<Connection> {
    ensure_safe_cache_path(db_path)?;
    let db_path = canonicalize_cache_db_parent(db_path)?;
    let conn = open_store_connection(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW | READER_THREADING,
        ConnectionRole::SessionReader,
    )
    .map_err(|err| format!("cache DB data version witness SQLite error: {err}"))?;
    conn.busy_timeout(Duration::ZERO)
        .map_err(|err| format!("cache DB data version witness SQLite error: {err}"))?;
    enable_streaming_readonly_query_only(&conn)?;
    Ok(conn)
}

/// Open a streaming reader before its connection is restricted to queries.
///
/// Store initialization registers SQL functions and the TEMP views they use
/// after opening the connection. TEMP DDL is rejected once `query_only` is on,
/// so the store arms the restriction with
/// [`enable_streaming_readonly_query_only`] after registration.
#[doc(hidden)]
pub fn open_streaming_readonly_connection_before_query_only(db_path: &Path) -> Result<Connection> {
    let conn = open_readonly_store_connection(
        db_path,
        ConnectionRole::StreamingReader,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW | READER_THREADING,
        "cache DB streaming read-only SQLite error",
    )?;
    conn.pragma_update(None, "temp_store", "MEMORY")
        .map_err(|err| format!("cache DB streaming read-only SQLite error: {err}"))?;
    conn.pragma_update(None, "cache_size", -2048)
        .map_err(|err| format!("cache DB streaming read-only SQLite error: {err}"))?;
    conn.pragma_update(None, "mmap_size", 0)
        .map_err(|err| format!("cache DB streaming read-only SQLite error: {err}"))?;
    conn.set_prepared_statement_cache_capacity(PREPARED_STATEMENT_CACHE_CAPACITY);
    Ok(conn)
}

/// Restrict an initialized streaming reader to queries.
#[doc(hidden)]
pub fn enable_streaming_readonly_query_only(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, "query_only", "ON")
        .map_err(|err| format!("cache DB streaming read-only SQLite error: {err}"))
}

fn canonicalize_cache_db_parent(db_path: &Path) -> Result<PathBuf> {
    let parent = db_path
        .parent()
        .ok_or_else(|| format!("cache DB path has no parent: {}", db_path.display()))?;
    let file_name = db_path
        .file_name()
        .ok_or_else(|| format!("cache DB path has no file name: {}", db_path.display()))?;
    let parent = parent
        .canonicalize()
        .map_err(|err| format!("cache DB I/O error: {err}"))?;
    Ok(parent.join(file_name))
}

/// Apply the pragmas that matter for a read-only WAL connection. Deliberately
/// omits every write/schema-mutating pragma the writer path runs
/// (`journal_mode`, `auto_vacuum`, `foreign_keys`, `wal_autocheckpoint`,
/// `synchronous`, …): those are either persistent file properties already
/// established by the writer or illegal to set on a read-only handle.
fn configure_readonly_connection(conn: &Connection) -> Result<()> {
    configure_readonly_page_cache(conn)?;
    conn.pragma_update(None, "query_only", "ON")
        .map_err(|err| format!("cache DB read-only SQLite error: {err}"))?;
    Ok(())
}

/// Page cache for one interactive reader connection, in KiB (negative = KiB,
/// SQLite's convention). Every pooled reader pays this, so the resident cost is
/// this value times the number of retained connections, not once per process.
///
/// 8 MiB is four times SQLite's ~2 MB default and holds the b-tree interior
/// pages and index roots that the post-campaign read mix (indexed point seeks
/// into `code_units` and the parsed-blob tables) touches repeatedly. The
/// previous value, 64 MiB, was chosen as if there were one reader; measured on
/// 2026-08-08 against 120 pooled readers it contributed 1.32-2.82 GB with a
/// 7.68 GB ceiling.
///
/// Both directions are measured on the same cell (2026-08-08). Holding the
/// other two knobs fixed, 64 MiB against 8 MiB is 225.3 against 218.4
/// CPU-seconds (`sys` 85.4 against 86.1) -- i.e. free -- and 8 MiB carries
/// 131 MB less private memory. Going further, to the streaming path's 2 MiB,
/// cost 20-30% more CPU on the larger tree the earlier ladder used (248.9
/// against 187.1 CPU-seconds), nearly all `sys`, from re-reading evicted pages.
const READER_PAGE_CACHE_KIB: i64 = -8192;

/// Memory-map window for interactive read-only connections, in bytes. A
/// mapping's file-backed pages are shared by pooled readers of the same
/// store, so those pages do not multiply with the reader count the way the
/// private page cache does. Each reader still pays for its own page tables.
/// The reasoning and measurements are in `configure_readonly_page_cache`.
#[doc(hidden)]
pub const READER_MMAP_SIZE_BYTES: i64 = 2 * 1024 * 1024 * 1024;

/// Mapping budget borrowed only for crate derivation, restored on pool checkin.
///
/// Measured 2026-10-22 on MinasMorgulWSL (120 logical CPUs, ZFS), deriving
/// all 31 root-package test/bin/example crates of the Bifrost workspace at 92f1099b31
/// concurrently against a copy of its finished 31.7 GB store. These are wave
/// replays, not full cold builds; timings include debugger pauses and host
/// contention. Cache/map columns are MiB/GiB; memory columns are GiB.
///   cache/map       wave s    bench bindings s    peak RSS    peak PSS
///     8/2           179.70          170.82            8.23        8.10
///     8/32          113.50           54.94           13.31        8.27
///     8/2 repeat    210.60          201.80            9.08        8.34
///     8/32 repeat    38.84           24.89           13.23        8.69
/// Wave read calls fell from about 52 million (1 TiB of logical reads) to
/// 3,500-3,700 (0.09 GiB); storage-read counters stayed near 2.1-2.3 GiB.
/// Whole-command system CPU fell from 3,862-4,435 to 85-122 seconds. SQLite's
/// direct overflow reads bypass its page cache, but its VFS serves in-window
/// reads from the mapping. Keep the page cache at 8 MiB: larger private caches
/// did not remove that traffic and added 1.7-5.9 GiB of anonymous residency.
///
/// File pages are shared, but every mapping has its own page tables. The
/// larger window added about 0.8 GiB of shared file residency and 0.13 GiB of
/// page tables in this wave. Applying it to up to 120 pooled interactive
/// readers of a 30 GB store could cost several GiB of page tables; that needs
/// its own measurement. Ordinary readers therefore keep their smaller map.
#[doc(hidden)]
pub const DERIVATION_MMAP_SIZE_BYTES: i64 = 32 * 1024 * 1024 * 1024;

fn configure_readonly_page_cache(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, "temp_store", "MEMORY")
        .map_err(|err| format!("cache DB read-only SQLite error: {err}"))?;
    conn.pragma_update(None, "cache_size", READER_PAGE_CACHE_KIB)
        .map_err(|err| format!("cache DB read-only SQLite error: {err}"))?;
    // Interactive readers map the store, up to READER_MMAP_SIZE_BYTES, and keep
    // the page cache above for pages the mapping does not serve. Mapping can
    // bypass pcache1's global LRU mutex when SQLite is built with
    // SQLITE_ENABLE_MEMORY_MANAGEMENT (BrokkAi/bifrost#21). Workspace builds
    // undefine that option through LIBSQLITE3_FLAGS in .cargo/config.toml, so
    // each page cache has a private reclamation group. Downstream Rust builds
    // do not inherit our Cargo configuration and must apply the build flags
    // themselves. Without SQLITE_MAX_MMAP_SIZE=68719476736LL, requests for
    // the larger derivation map silently clamp to SQLite's old ~2 GiB cap.
    //
    // Measured 2026-10-09 on Vector (2,796 files, 30.8 MB of source, 1.6 GB
    // store), whole-workspace cleartext-logging policy, one run per cell, host
    // load 17 to 118 from other work. Cold rows start from a fresh cache root,
    // warm rows reuse it. The 1 GiB row is a page cache of that size.
    //   cell             wall      user      sys    major faults  peak RSS
    //   8 MiB cold      4,656 s   2,180 s   2,182 s   420k       4.82 GB
    //   1 GiB cold      2,897 s   2,750 s     245 s   305k       5.05 GB
    //   2 GiB mmap cold 2,709 s   2,675 s     134 s   961k       6.00 GB
    //   8 MiB warm      4,688 s   1,971 s   2,309 s   320k       2.75 GB
    //   1 GiB warm      2,706 s   2,436 s     152 s   361k       3.52 GB
    //   2 GiB mmap warm 2,311 s   2,126 s      97 s   815k       4.42 GB
    // Against the 8 MiB cache, the mapping cut sys time by 94% (cold) and 96%
    // (warm) and wall time by 42% and 51%. Major faults rose 2.3x (cold) and
    // 2.5x (warm). Peak RSS counts shared file-backed pages, so it overstates
    // the private memory each reader holds. Proportional set size was not
    // measured. SQLite's default Linux mmap cap is 2,147,418,112 bytes;
    // Vector's 1.6 GB store fits, but large workspaces exceed it. Our build
    // raises the compiled cap to support the scoped derivation map above.
    //
    // Pool cost: every open reader keeps READER_PAGE_CACHE_KIB of private page
    // cache, so a 1 GiB cache would cost 1 GiB per pooled reader, up to 120 in
    // the MCP server. A mapping adds no private pages until a page is touched,
    // and touched pages are shared file-backed pages of one store file, which
    // the kernel can reclaim. The 1 GiB page cache also cut sys time in this
    // cell, so the mapping avoids private page-cache growth; each reader's
    // mapping still needs its own page tables.
    //
    // Latency, rust-mbx replay (2026-10-09, 10 repeats per case, three passes
    // per build, host load 17 to 150): definition and type p95 were lower with
    // the mapping in every pass, by 10 to 36 percent and 5 to 28 percent. The
    // heavy families (usages, call_relations, rename) moved with host load; in
    // the quietest pass each stayed within 6 percent of the master build.
    // Responses matched the master build after SegmentId values were
    // normalized.
    //
    // Contention, one MCP server with 32 and then 96 concurrent requests: p95
    // of admitted requests was within 6 percent of the master build. The server
    // runs 4 analyzer executions and queues 32, and refuses the rest with the
    // same error on both builds.
    conn.pragma_update(None, "mmap_size", READER_MMAP_SIZE_BYTES)
        .map_err(|err| format!("cache DB read-only SQLite error: {err}"))?;
    conn.set_prepared_statement_cache_capacity(PREPARED_STATEMENT_CACHE_CAPACITY);
    Ok(())
}

fn unified_cache_initialized(conn: &Connection) -> Result<bool> {
    let has_cache_state: bool = conn
        .query_row(
            "SELECT EXISTS(
           SELECT 1 FROM sqlite_master
           WHERE type = 'table' AND name = 'cache_state'
         )",
            [],
            |row| row.get(0),
        )
        .map_err(|err| format!("cache DB initialization-state query SQLite error: {err}"))?;
    if !has_cache_state {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM cache_state WHERE id = 1)",
        [],
        |row| row.get(0),
    )
    .map_err(|err| format!("cache DB initialization-state query SQLite error: {err}"))
}

/// The store files `BIFROST_CACHE_DIR` held directly before #13703 placed the
/// store in a `bifrost-store` child, when `db_path` is that child's store: every
/// versioned store file, of any schema version, still in the directory itself.
/// Bifrost never moves or deletes them: it is the user's directory. When the
/// variable names a directory that a run without it also uses, such as a
/// repository's `.bifrost/cache`, those files are that run's live stores, not
/// abandoned ones.
fn abandoned_cache_dir_stores(db_path: &Path) -> Result<Vec<PathBuf>> {
    let Some(store_dir) = db_path.parent() else {
        return Ok(Vec::new());
    };
    if store_dir.file_name() != Some(std::ffi::OsStr::new(crate::gitblob::CACHE_DIR_STORE_SUBDIR)) {
        return Ok(Vec::new());
    }
    let Some(cache_dir) = store_dir.parent() else {
        return Ok(Vec::new());
    };
    if crate::gitblob::is_store_dir_without_cache_dir_override(cache_dir) {
        return Ok(Vec::new());
    }
    let entries = match std::fs::read_dir(cache_dir) {
        Ok(entries) => entries,
        // A first run creates the directory; nothing was left there.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("listing {}: {err}", cache_dir.display())),
    };
    let mut stores = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|err| format!("listing {}: {err}", cache_dir.display()))?
            .path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(store_file_version)
            .is_some()
        {
            stores.push(path);
        }
    }
    stores.sort();
    Ok(stores)
}

/// Print the abandoned-store warning once per process and file, to stderr,
/// which the CLI shows and the MCP server logs. There is no persisted marker:
/// every run says it while a file remains. The scan is advisory: when the
/// directory cannot be listed, Bifrost says the check could not run and opens
/// the store anyway, as it did before the store moved into its child.
fn warn_about_abandoned_cache_dir_stores(db_path: &Path) {
    static WARNED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    let stores = match abandoned_cache_dir_stores(db_path) {
        Ok(stores) => stores,
        Err(err) => {
            eprintln!("Bifrost could not check for an abandoned BIFROST_CACHE_DIR store: {err}");
            return;
        }
    };
    let mut warned = WARNED
        .lock()
        .expect("abandoned store warning mutex poisoned");
    for old in stores {
        if warned.contains(&old) {
            continue;
        }
        eprintln!(
            "Bifrost no longer uses {}: BIFROST_CACHE_DIR now holds the store in {}. \
             The old file (and any {}-wal, -shm or -journal beside it) can be deleted, \
             as can any semantic-pack-catalog.v<N> directory an earlier version left \
             beside it.",
            old.display(),
            db_path
                .parent()
                .expect("a store path has a parent")
                .display(),
            old.display(),
        );
        warned.push(old);
    }
}

fn prepare_cache_db_path(db_path: &Path) -> Result<PathBuf> {
    warn_about_abandoned_cache_dir_stores(db_path);
    if let Some(project_dir) = project_dir_for_cache(db_path) {
        migrate_legacy_project_cache(project_dir)?;
    }
    if let Some(parent) = db_path.parent() {
        let parent = prepare_cache_dir(parent)?;
        if let Some(file_name) = db_path.file_name() {
            return Ok(parent.join(file_name));
        }
    }
    Ok(db_path.to_path_buf())
}

/// Create and canonicalize one generated-cache directory, ensuring the
/// repository-default location cannot leak live cache files into Git walks.
pub fn prepare_cache_dir(cache_dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(cache_dir).map_err(|err| format!("cache DB I/O error: {err}"))?;
    ensure_cache_dir_self_ignored(cache_dir)?;
    cache_dir
        .canonicalize()
        .map_err(|err| format!("cache DB I/O error: {err}"))
}

/// Open the file that serializes older-store selection and import.
fn open_upgrade_lock(cache_dir: &Path) -> Result<std::fs::File> {
    let lock_path = cache_dir.join(UPGRADE_LOCK_FILE_NAME);
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|err| format!("cache DB I/O error opening {}: {err}", lock_path.display()))
}

/// Remove staged upgrade copies when no upgrade is running in `cache_dir`.
///
/// A busy lock means a live upgrade, which removes abandoned copies itself
/// before it stages; a later open retries otherwise.
fn collect_abandoned_staged_copies(cache_dir: &Path) -> Result<()> {
    // Most opens find nothing, and need not create the lock file to say so.
    if staged_copy_paths(cache_dir)?.is_empty() {
        return Ok(());
    }
    let upgrade_lock = open_upgrade_lock(cache_dir)?;
    match upgrade_lock.try_lock() {
        Ok(()) => remove_abandoned_staged_copies(cache_dir),
        Err(std::fs::TryLockError::WouldBlock) => Ok(()),
        Err(std::fs::TryLockError::Error(err)) => {
            Err(format!("cache DB I/O error locking upgrades: {err}"))
        }
    }
}

/// Remove every staged upgrade copy and sidecar in `cache_dir`.
///
/// The caller holds the upgrade lock. Every upgrade stages only while it holds
/// that lock, and the operating system releases it when the holder exits, so
/// each staged file left now belongs to a process that died mid-upgrade. The
/// lock rather than the file's age is the proof: a large upgrade writes for
/// minutes, and a suspended one for as long as it stays suspended.
fn remove_abandoned_staged_copies(cache_dir: &Path) -> Result<()> {
    let mut removed = Vec::new();
    let mut outcome = Ok(());
    for path in staged_copy_paths(cache_dir)? {
        match std::fs::remove_file(&path) {
            Ok(()) => removed.push(path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                outcome = Err(format!(
                    "cache DB I/O error removing {}: {err}",
                    path.display()
                ));
                break;
            }
        }
    }
    if !removed.is_empty() {
        eprintln!("Bifrost cache removed copies left by interrupted upgrades: {removed:?}");
    }
    outcome
}

fn staged_copy_paths(cache_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(cache_dir).map_err(|err| format!("cache DB I/O error: {err}"))? {
        let entry = entry.map_err(|err| format!("cache DB I/O error: {err}"))?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(STAGED_UPGRADE_PREFIX.as_bytes())
        {
            continue;
        }
        let file_type = entry
            .file_type()
            .map_err(|err| format!("cache DB I/O error: {err}"))?;
        if !file_type.is_dir() {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}

/// Reject stores that predate the native schema migration chain.
fn refuse_pre_native_import(conn: &Connection, source: &Path) -> Result<()> {
    let version = cache_migration_version(conn)?;
    if version < FIRST_NATIVE_CACHE_VERSION {
        return Err(format!(
            "cache DB {} has pre-native schema version {version}; #2771 requires a fresh \
             native cache (first version {FIRST_NATIVE_CACHE_VERSION}), never an import",
            source.display(),
        ));
    }
    Ok(())
}

/// The upgraded copy must be indistinguishable from a store this build wrote.
///
/// A migration that merely does not raise is not proof. Version numbers are
/// per-lineage counters (as the historical foreign-store fixtures show), so a store can
/// declare a version whose migrations happen to apply without producing this
/// build's schema. Compare the whole schema, then let SQLite check the pages.
fn verify_upgraded_store(conn: &Connection, source: &Path) -> Result<()> {
    let version = cache_migration_version(conn)?;
    if version != CURRENT_MIGRATION_VERSION {
        return Err(format!(
            "cache DB upgrade of {} reached schema version {version}, not {CURRENT_MIGRATION_VERSION}",
            source.display()
        ));
    }
    let objects = schema_object_definitions(conn)?;
    if objects != *CURRENT_SCHEMA_OBJECTS {
        let migrated: HashSet<&str> = objects.iter().map(|(_, name, _)| name.as_str()).collect();
        let expected: HashSet<&str> = CURRENT_SCHEMA_OBJECTS
            .iter()
            .map(|(_, name, _)| name.as_str())
            .collect();
        return Err(format!(
            "cache DB upgrade of {} did not reproduce this build's schema; \
             objects only in the upgrade: {:?}; objects only in this build: {:?}",
            source.display(),
            migrated.difference(&expected).collect::<Vec<_>>(),
            expected.difference(&migrated).collect::<Vec<_>>(),
        ));
    }
    if !quick_check_is_ok(conn)? {
        return Err(format!(
            "cache DB upgrade of {} failed quick_check",
            source.display()
        ));
    }
    Ok(())
}

/// Whether `cache_dir` holds any file whose name could be an older store.
///
/// A name-only decision, so it can run before the upgrade lock: the version a
/// candidate really declares needs its `user_version`, which is the lock
/// holder's job. The false positive -- a name in range that turns out to be
/// pre-native, unreadable, or already current -- costs one uncontended lock
/// acquisition, and the probe behind it rejects the file.
fn has_importable_store_candidate(cache_dir: &Path) -> Result<bool> {
    for entry in std::fs::read_dir(cache_dir).map_err(|err| format!("cache DB I/O error: {err}"))? {
        let entry = entry.map_err(|err| format!("cache DB I/O error: {err}"))?;
        let name = entry.file_name();
        if name == std::ffi::OsStr::new(LEGACY_CACHE_DB_FILE_NAME) {
            return Ok(true);
        }
        let importable_version =
            name.to_str()
                .and_then(store_file_version)
                .is_some_and(|version| {
                    (FIRST_NATIVE_CACHE_VERSION..CURRENT_MIGRATION_VERSION).contains(&version)
                });
        if importable_version {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The newest store in `cache_dir` this build can migrate forward.
///
/// Candidates are the version-suffixed stores older than this build's, plus
/// the pre-versioning `bifrost_cache.db`. The legacy file carries no version
/// in its name, so its `user_version` decides: one written by a newer build
/// cannot be dragged backwards and is skipped. Everything else in the
/// directory -- a hand-made backup, another tool's database -- is not ours.
fn newest_importable_store(cache_dir: &Path) -> Result<Option<PathBuf>> {
    let mut newest: Option<(i64, PathBuf)> = None;
    for entry in std::fs::read_dir(cache_dir).map_err(|err| format!("cache DB I/O error: {err}"))? {
        let entry = entry.map_err(|err| format!("cache DB I/O error: {err}"))?;
        let name = entry.file_name();
        let Some(version) = name.to_str().and_then(store_file_version) else {
            continue;
        };
        if version < FIRST_NATIVE_CACHE_VERSION {
            eprintln!(
                "Bifrost cache reset: ignoring pre-native store {} (schema {version}); #2771 starts fresh at schema {FIRST_NATIVE_CACHE_VERSION}",
                entry.path().display()
            );
            continue;
        }
        if version >= CURRENT_MIGRATION_VERSION {
            continue;
        }
        if newest
            .as_ref()
            .is_none_or(|(newest_version, _)| version > *newest_version)
        {
            newest = Some((version, entry.path()));
        }
    }

    let legacy = cache_dir.join(LEGACY_CACHE_DB_FILE_NAME);
    if legacy.is_file() {
        let legacy_version = store_user_version(&legacy)?;
        if legacy_version < FIRST_NATIVE_CACHE_VERSION {
            eprintln!(
                "Bifrost cache reset: ignoring pre-native store {} (schema {legacy_version}); #2771 starts fresh at schema {FIRST_NATIVE_CACHE_VERSION}",
                legacy.display()
            );
        }
        if (FIRST_NATIVE_CACHE_VERSION..=CURRENT_MIGRATION_VERSION).contains(&legacy_version)
            && newest
                .as_ref()
                .is_none_or(|(newest_version, _)| legacy_version > *newest_version)
        {
            newest = Some((legacy_version, legacy));
        }
    }
    Ok(newest.map(|(_, path)| path))
}

fn store_user_version(path: &Path) -> Result<i64> {
    let conn = open_store_connection(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ConnectionRole::VersionProbe,
    )
    .map_err(|err| format!("cache DB SQLite error reading {}: {err}", path.display()))?;
    cache_migration_version(&conn)
}

fn project_dir_for_cache(db_path: &Path) -> Option<&Path> {
    if db_path.file_name() != Some(std::ffi::OsStr::new(cache_db_file_name())) {
        return None;
    }
    let cache_dir = db_path.parent()?;
    if cache_dir.file_name() != Some(std::ffi::OsStr::new(crate::gitblob::CACHE_SUBDIR_NAME)) {
        return None;
    }
    let project_dir = cache_dir.parent()?;
    (project_dir.file_name() == Some(std::ffi::OsStr::new(crate::gitblob::PROJECT_DIR_NAME)))
        .then_some(project_dir)
}

fn migrate_legacy_project_cache(project_dir: &Path) -> Result<()> {
    let project_dir = match project_dir.canonicalize() {
        Ok(project_dir) => project_dir,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("cache DB I/O error: {err}")),
    };
    let has_legacy_state = validate_legacy_project_cache_state(&project_dir)?;
    let ignore_path = project_dir.join(".gitignore");
    let metadata = match std::fs::symlink_metadata(&ignore_path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return if has_legacy_state {
                create_legacy_project_cache_ignore(&ignore_path)
            } else {
                Ok(())
            };
        }
        Err(err) => return Err(format!("cache DB I/O error: {err}")),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "refusing to migrate legacy cache ignore that is not a regular file: {}",
            ignore_path.display()
        ));
    }
    let content =
        std::fs::read(&ignore_path).map_err(|err| format!("cache DB I/O error: {err}"))?;
    if content == GENERATED_CACHE_GITIGNORE {
        // Never unlink the old database automatically. An older Bifrost process
        // can reopen the legacy path after any SQLite idleness check, so deleting
        // it and its sidecars would race a live writer. Narrow the exact generated
        // whole-directory ignore to the exact legacy filenames instead. The
        // compatibility ignore also ignores itself, leaving project-owned
        // `.bifrost` configuration visible without creating untracked noise.
        return replace_generated_legacy_project_ignore(&ignore_path);
    }
    if content != GENERATED_LEGACY_PROJECT_GITIGNORE {
        if gitignore_ignores_entire_directory(&content) {
            return Err(format!(
                "legacy {} still ignores all tracked .bifrost configuration; replace the whole-directory rule with cache/",
                ignore_path.display()
            ));
        }
        if has_legacy_state {
            return Err(format!(
                "legacy cache state beside tracked .bifrost configuration is not covered by the user-authored {}; stop older Bifrost processes, remove the legacy bifrost_cache.db files, or add exact ignore rules",
                ignore_path.display()
            ));
        }
        return Ok(());
    }
    Ok(())
}

fn stage_legacy_project_cache_ignore(
    ignore_path: &Path,
    description: &str,
) -> Result<tempfile::NamedTempFile> {
    let parent = ignore_path.parent().ok_or_else(|| {
        format!(
            "legacy cache ignore has no parent directory: {}",
            ignore_path.display()
        )
    })?;
    let mut replacement = tempfile::NamedTempFile::new_in(parent)
        .map_err(|err| format!("failed to stage {description}: {err}"))?;
    replacement
        .write_all(GENERATED_LEGACY_PROJECT_GITIGNORE)
        .and_then(|()| sync_file(replacement.as_file()))
        .map_err(|err| format!("failed to stage {description}: {err}"))?;
    Ok(replacement)
}

fn create_legacy_project_cache_ignore(ignore_path: &Path) -> Result<()> {
    let replacement = stage_legacy_project_cache_ignore(ignore_path, "legacy cache ignore")?;
    match replacement.persist_noclobber(ignore_path) {
        Ok(_) => Ok(()),
        Err(err) if err.error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_concurrent_legacy_project_ignore(ignore_path)
        }
        Err(err) => Err(format!(
            "failed to atomically publish legacy cache ignore {}: {}",
            ignore_path.display(),
            err.error
        )),
    }
}

fn replace_generated_legacy_project_ignore(ignore_path: &Path) -> Result<()> {
    let replacement =
        stage_legacy_project_cache_ignore(ignore_path, "narrowed legacy cache ignore")?;
    replacement.persist(ignore_path).map_err(|err| {
        format!(
            "failed to atomically narrow generated legacy cache ignore {}: {}",
            ignore_path.display(),
            err.error
        )
    })?;
    Ok(())
}

fn validate_concurrent_legacy_project_ignore(ignore_path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(ignore_path)
        .map_err(|err| format!("cache DB I/O error: {err}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "legacy cache ignore created concurrently is not a regular file: {}",
            ignore_path.display()
        ));
    }
    let content = std::fs::read(ignore_path).map_err(|err| format!("cache DB I/O error: {err}"))?;
    if content == GENERATED_LEGACY_PROJECT_GITIGNORE {
        Ok(())
    } else if content == GENERATED_CACHE_GITIGNORE {
        replace_generated_legacy_project_ignore(ignore_path)
    } else {
        Err(format!(
            "legacy cache ignore changed while it was being migrated: {}",
            ignore_path.display()
        ))
    }
}

fn is_whole_directory_gitignore_pattern(line: &str) -> bool {
    matches!(line, "*" | "/*" | "**" | "/**")
}

fn gitignore_ignores_entire_directory(content: &[u8]) -> bool {
    String::from_utf8_lossy(content)
        .lines()
        .any(|line| is_whole_directory_gitignore_pattern(line.trim()))
}

fn cache_gitignore_ignores_all_generated_state(content: &[u8]) -> bool {
    let mut ignores_all = false;
    for line in String::from_utf8_lossy(content).lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('!') {
            return false;
        }
        ignores_all |= is_whole_directory_gitignore_pattern(line);
    }
    ignores_all
}

fn validate_legacy_project_cache_state(project_dir: &Path) -> Result<bool> {
    let legacy = project_dir.join(LEGACY_CACHE_DB_FILE_NAME);
    let mut found = false;
    for suffix in STORE_FILE_SUFFIXES {
        let path = store_file_with_suffix(&legacy, suffix);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(format!(
                    "refusing legacy cache state that is not a regular file: {}",
                    path.display()
                ));
            }
            Ok(_) => found = true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("cache DB I/O error: {err}")),
        }
    }
    Ok(found)
}

pub fn is_legacy_project_cache_file_name(name: &std::ffi::OsStr) -> bool {
    STORE_FILE_SUFFIXES
        .iter()
        .any(|suffix| name == std::ffi::OsStr::new(&format!("{LEGACY_CACHE_DB_FILE_NAME}{suffix}")))
}

/// Make the generated cache directory ignore itself, the way `cargo` does for `target/`.
///
/// The unified SQLite cache lives at the primary repository root
/// (`<primary>/.bifrost/cache/`, shared by every linked worktree of that
/// checkout; a root outside any repository keeps its own), so its database plus
/// the WAL and shared-memory sidecars are live, continuously rewritten files
/// sitting in a working tree. Anything that walks the tree
/// through git therefore sees them, and anything that walks it while the cache
/// is being written can observe a file mutating mid-read: `analyze_diff` asks
/// libgit2 for untracked *content* (`show_untracked_content`), so it would try
/// to read `bifrost_cache.db-wal` as if it were a source hunk and fail the whole
/// request with `file changed before we could read it; class=Filesystem (30)`.
///
/// Writing `.gitignore` containing `*` into the cache directory removes the
/// whole class of problem at its source rather than per-consumer: git and
/// libgit2 then treat the directory as ignored, and every tree walk skips it
/// (diff already excludes ignored entries), as does `git status` for users.
/// `project_watcher` had to special-case this same directory for the same
/// underlying reason; this keeps the next such surface from needing one.
///
/// Existing safe content is left untouched so repeated opens neither rewrite it
/// nor churn its mtime. An existing file that does not ignore the generated
/// directory is an error rather than a silent source of live SQLite files.
fn ensure_cache_dir_self_ignored(cache_dir: &Path) -> Result<()> {
    // Only a directory Bifrost created gets the file: the default layout, the
    // `BIFROST_CACHE_ROOT` child and the `BIFROST_CACHE_DIR` store child. A
    // directory the caller chose may hold the caller's own files (#13703).
    if project_dir_for_cache(&cache_dir.join(cache_db_file_name())).is_none()
        && !crate::gitblob::is_bifrost_created_store_dir(cache_dir)
    {
        return Ok(());
    }
    let ignore_path = cache_dir.join(".gitignore");
    match std::fs::symlink_metadata(&ignore_path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(format!(
                "cache directory ignore is not a regular file: {}",
                ignore_path.display()
            ));
        }
        Ok(_) => return validate_cache_gitignore(&ignore_path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("cache DB I/O error: {err}")),
    }
    let mut replacement = tempfile::NamedTempFile::new_in(cache_dir)
        .map_err(|err| format!("failed to stage cache directory ignore: {err}"))?;
    replacement
        .write_all(GENERATED_CACHE_GITIGNORE)
        .and_then(|()| sync_file(replacement.as_file()))
        .map_err(|err| format!("failed to stage cache directory ignore: {err}"))?;
    match replacement.persist_noclobber(&ignore_path) {
        Ok(_) => Ok(()),
        Err(err) if err.error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_cache_gitignore(&ignore_path)
        }
        Err(err) => Err(format!(
            "failed to atomically publish cache directory ignore {}: {}",
            ignore_path.display(),
            err.error
        )),
    }
}

fn validate_cache_gitignore(ignore_path: &Path) -> Result<()> {
    let content = std::fs::read(ignore_path).map_err(|err| format!("cache DB I/O error: {err}"))?;
    if cache_gitignore_ignores_all_generated_state(&content) {
        Ok(())
    } else {
        Err(format!(
            "cache directory ignore does not ignore generated state: {}",
            ignore_path.display()
        ))
    }
}

fn process_local_open_lock_cell(db_path: &Path) -> Result<Arc<Mutex<()>>> {
    let mut guards = PROCESS_LOCAL_OPEN_GUARDS
        .lock()
        .map_err(|_| "cache DB process-local open guard mutex poisoned".to_string())?;
    guards.retain(|_, cell| cell.strong_count() > 0);
    if let Some(lock) = guards.get(db_path).and_then(Weak::upgrade) {
        return Ok(lock);
    }
    let lock = Arc::new(Mutex::new(()));
    guards.insert(db_path.to_path_buf(), Arc::downgrade(&lock));
    Ok(lock)
}

pub fn configure_connection(conn: &mut Connection) -> Result<()> {
    install_busy_timeout(conn)?;
    configure_connection_after_busy_timeout(conn)
}

fn install_busy_timeout(conn: &Connection) -> Result<()> {
    conn.busy_timeout(BUSY_TIMEOUT)
        .map_err(|err| format!("cache DB busy-timeout configuration SQLite error: {err}"))
}

fn configure_connection_after_busy_timeout(conn: &mut Connection) -> Result<()> {
    register_seal_validation(conn)
        .map_err(|err| format!("cache DB seal validation registration error: {err}"))?;
    let writer_page_cache_kib = writer_page_cache_kib()?;
    if conn.path().is_some_and(|path| !path.is_empty()) {
        // Page size is an optional performance tuning choice. Initialize it
        // before the first schema write, but do not rebuild an existing store
        // just to change its page size; VACUUM would block the synchronous open.
        if let Err(error) =
            retry_initialization_phase("page-size initialization", || ensure_cache_page_size(conn))
        {
            eprintln!("Bifrost cache page-size initialization skipped: {error}");
        }
        retry_initialization_phase("auto-vacuum initialization", || {
            ensure_incremental_auto_vacuum(conn)
        })?;
        retry_initialization_phase("journal-mode initialization", || {
            ensure_wal_journal_mode(conn)
        })?;
    }
    configure_writer_pragmas(conn, writer_page_cache_kib)
}

fn writer_page_cache_kib() -> Result<i64> {
    let kib = match std::env::var(WRITER_PAGE_CACHE_ENV) {
        Err(std::env::VarError::NotPresent) => WRITER_PAGE_CACHE_KIB,
        value => {
            let raw = value.map_err(|error| format!("{WRITER_PAGE_CACHE_ENV}: {error}"))?;
            let kib = raw.parse::<i32>().ok().filter(|kib| *kib > 0).ok_or_else(|| {
                format!(
                    "{WRITER_PAGE_CACHE_ENV} must be a positive integer in KiB (at most {}), got {raw:?}",
                    i32::MAX
                )
            })?;
            -i64::from(kib)
        }
    };
    Ok(kib)
}

fn configure_writer_pragmas(conn: &Connection, writer_page_cache_kib: i64) -> Result<()> {
    // Overwrite freed pages with zeros. This is not a privacy setting here; it
    // is what keeps a WAL checkpoint from failing with SQLITE_CORRUPT after a
    // transaction leaves a non-empty freelist under `auto_vacuum=INCREMENTAL`
    // -- see `drain_free_pages` for the mechanism (issue #2789).
    //
    // Spell the value, never number it. `PRAGMA secure_delete` parses its
    // argument as a boolean unless the argument is the literal word FAST, so
    // `secure_delete = 2` does not select FAST -- it sets full secure-delete
    // and reads back as 1.
    //
    // FAST would be the wrong choice anyway. It sets only `BTS_OVERWRITE`,
    // which clears deleted content inside pages that are being written and
    // leaves freelist leaf pages out of the WAL, so it costs 30 percent more
    // write bytes on a collection and still reproduces the checkpoint failure
    // at both page sizes.
    conn.pragma_update(None, "secure_delete", "ON")
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    conn.pragma_update(None, "ignore_check_constraints", "OFF")
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    conn.pragma_update(None, "recursive_triggers", "ON")
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    conn.pragma_update(None, "synchronous", sqlite_synchronous())
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    conn.pragma_update(None, "temp_store", "MEMORY")
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    conn.pragma_update(None, "cache_size", writer_page_cache_kib)
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    conn.pragma_update(None, "mmap_size", 268435456i64)
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    conn.pragma_update(None, "wal_autocheckpoint", 2000)
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    conn.pragma_update(None, "journal_size_limit", WAL_JOURNAL_SIZE_LIMIT_BYTES)
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    conn.set_prepared_statement_cache_capacity(WRITER_PREPARED_STATEMENT_CACHE_CAPACITY);
    Ok(())
}

/// A closing writer can leave committed WAL frames pinned by another reader.
#[derive(Debug, PartialEq, Eq)]
pub enum CloseCheckpoint {
    Complete,
    Deferred {
        log_frames: i64,
        checkpointed_frames: i64,
    },
}

/// Request WAL truncation at the owning writer's shutdown boundary.
/// Concurrent readers can retain their snapshots after this writer closes;
/// report that ordinary contention separately from a SQLite operation failure.
pub fn checkpoint_wal_for_close(conn: &Connection) -> Result<CloseCheckpoint> {
    let busy_timeout_millis: i64 = conn
        .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
        .map_err(|err| format!("cache DB close checkpoint SQLite error: {err}"))?;
    conn.busy_timeout(Duration::ZERO)
        .map_err(|err| format!("cache DB close checkpoint SQLite error: {err}"))?;
    let checkpoint = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .map_err(|err| format!("cache DB close checkpoint SQLite error: {err}"));
    debug_assert!(busy_timeout_millis >= 0);
    conn.busy_timeout(Duration::from_millis(
        u64::try_from(busy_timeout_millis).expect("SQLite busy_timeout is nonnegative"),
    ))
    .map_err(|err| format!("cache DB close checkpoint SQLite error: {err}"))?;
    let (busy, log_frames, checkpointed_frames) = checkpoint?;
    if busy == 0 {
        Ok(CloseCheckpoint::Complete)
    } else {
        Ok(CloseCheckpoint::Deferred {
            log_frames,
            checkpointed_frames,
        })
    }
}

enum InitializationPhaseError {
    Sqlite(rusqlite::Error),
    Verification(String),
}

impl From<rusqlite::Error> for InitializationPhaseError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

pub fn set_wal_journal_mode(conn: &Connection) -> rusqlite::Result<String> {
    let current: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if current.eq_ignore_ascii_case("wal") {
        return Ok(current);
    }
    conn.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
}

fn ensure_wal_journal_mode(conn: &Connection) -> std::result::Result<(), InitializationPhaseError> {
    let updated = set_wal_journal_mode(conn)?;
    if updated.eq_ignore_ascii_case("wal") {
        Ok(())
    } else {
        Err(InitializationPhaseError::Verification(format!(
            "requested WAL but SQLite reported {updated}"
        )))
    }
}

fn ensure_incremental_auto_vacuum(
    conn: &Connection,
) -> std::result::Result<(), InitializationPhaseError> {
    let current: i64 = conn.query_row("PRAGMA auto_vacuum", [], |row| row.get(0))?;
    if current == 2 {
        return Ok(());
    }
    let schema_is_empty: bool = conn.query_row(
        "SELECT NOT EXISTS(
           SELECT 1 FROM sqlite_schema WHERE substr(name, 1, 7) COLLATE NOCASE <> 'sqlite_'
         )",
        [],
        |row| row.get(0),
    )?;
    // SQLite cannot change a populated mode-0 database without VACUUM. Cache
    // compatibility wins over an implicit full rewrite; existing databases keep
    // their current mode, while fresh databases are configured before migration.
    if current == 0 && !schema_is_empty {
        return Ok(());
    }
    conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    let updated: i64 = conn.query_row("PRAGMA auto_vacuum", [], |row| row.get(0))?;
    if updated == 2 {
        Ok(())
    } else {
        Err(InitializationPhaseError::Verification(format!(
            "requested INCREMENTAL (2) but SQLite reported {updated}"
        )))
    }
}

/// Initialize fresh store files with [`CACHE_PAGE_SIZE_BYTES`] pages.
///
/// Page size is a persistent property of the database file, fixed in its
/// header. Changing it for an existing store requires a full `VACUUM` rebuild,
/// which is optional performance tuning and must not block a synchronous cache
/// open. Existing stores therefore retain their page size and continue through
/// the normal WAL and schema initialization phases.
fn ensure_cache_page_size(conn: &Connection) -> std::result::Result<(), InitializationPhaseError> {
    let current: i64 = conn.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    if current == CACHE_PAGE_SIZE_BYTES {
        return Ok(());
    }

    let schema_is_empty: bool = conn.query_row(
        "SELECT NOT EXISTS(
           SELECT 1 FROM sqlite_schema WHERE substr(name, 1, 7) COLLATE NOCASE <> 'sqlite_'
         )",
        [],
        |row| row.get(0),
    )?;
    if !schema_is_empty {
        return Ok(());
    }

    conn.pragma_update(None, "page_size", CACHE_PAGE_SIZE_BYTES)?;
    Ok(())
}

fn retry_initialization_phase<T>(
    phase: &str,
    operation: impl FnMut() -> std::result::Result<T, InitializationPhaseError>,
) -> Result<T> {
    retry_initialization_phase_with(
        phase,
        INITIALIZATION_RETRY_DEADLINE,
        std::thread::sleep,
        operation,
    )
}

fn retry_initialization_phase_with<T>(
    phase: &str,
    deadline: Duration,
    mut sleep: impl FnMut(Duration),
    mut operation: impl FnMut() -> std::result::Result<T, InitializationPhaseError>,
) -> Result<T> {
    let started = Instant::now();
    let mut backoff = INITIALIZATION_RETRY_BACKOFF;
    loop {
        match operation() {
            Ok(value) => return Ok(value),
            Err(InitializationPhaseError::Sqlite(error))
                if error.sqlite_error_code() == Some(ErrorCode::DatabaseBusy) =>
            {
                let elapsed = started.elapsed();
                if elapsed >= deadline {
                    return Err(format!(
                        "cache DB {phase} timed out after {elapsed:?}: {error}"
                    ));
                }
                sleep(backoff.min(deadline.saturating_sub(elapsed)));
                let elapsed = started.elapsed();
                if elapsed >= deadline {
                    return Err(format!(
                        "cache DB {phase} timed out after {elapsed:?}: {error}"
                    ));
                }
                backoff = backoff
                    .saturating_mul(2)
                    .min(INITIALIZATION_RETRY_MAX_BACKOFF);
            }
            Err(InitializationPhaseError::Sqlite(error)) => {
                return Err(format!("cache DB {phase} SQLite error: {error}"));
            }
            Err(InitializationPhaseError::Verification(error)) => {
                return Err(format!("cache DB {phase} verification failed: {error}"));
            }
        }
    }
}

fn ensure_safe_cache_path(db_path: &Path) -> Result<()> {
    if let Some(project_dir) = project_dir_for_cache(db_path) {
        reject_symlink(project_dir, "Bifrost project directory")?;
    }
    let Some(parent) = db_path.parent() else {
        return Ok(());
    };
    reject_symlink(parent, "cache directory")?;
    reject_symlink(db_path, "cache database")?;
    reject_symlink(&db_path.with_extension("db-wal"), "cache WAL")?;
    reject_symlink(&db_path.with_extension("db-shm"), "cache SHM")?;
    Ok(())
}

/// A pass lock must have its own inode, never an alias to another held lock.
#[doc(hidden)]
pub fn reject_lock_file_aliases(path: &Path, label: &str) -> Result<()> {
    reject_symlink(path, label)?;
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("cache lock I/O error: {error}")),
    };
    #[cfg(unix)]
    let links = {
        use std::os::unix::fs::MetadataExt;
        metadata.nlink()
    };
    #[cfg(windows)]
    let links = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let _ = metadata;
        let file =
            std::fs::File::open(path).map_err(|error| format!("cache lock I/O error: {error}"))?;
        // SAFETY: this structure consists of integer fields, so zero is valid.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: file keeps the handle alive, and info is writable output.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(format!(
                "cache lock I/O error: {}",
                std::io::Error::last_os_error()
            ));
        }
        u64::from(info.nNumberOfLinks)
    };
    #[cfg(not(any(unix, windows)))]
    let links = {
        let _ = metadata;
        return Err("cache lock link counts are unsupported on this platform".into());
    };
    if links > 1 {
        return Err(format!(
            "refusing to use {label} with multiple hard links {}",
            path.display()
        ));
    }
    Ok(())
}

fn reject_symlink(path: &Path, label: &str) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(format!(
            "refusing to use {label} symlink {}",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cache DB I/O error: {err}")),
    }
}

pub fn migrate(conn: &mut Connection) -> Result<()> {
    assert_sqlite_version(conn)?;
    let user_version = cache_migration_version(conn)?;
    if user_version == CURRENT_MIGRATION_VERSION && current_schema_shape_is_valid(conn)? {
        return Ok(());
    }

    // Migration 140 replaces the semantic catalog to widen its import-kind
    // CHECK constraint. Disable FK actions around the migration transaction
    // so dropping the old parent does not cascade-delete its child rows;
    // migrate_locked runs foreign_key_check before commit, then enforcement is
    // restored before the migrated store is returned.
    if user_version < CURRENT_MIGRATION_VERSION {
        conn.pragma_update(None, "foreign_keys", "OFF")
            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
        let migration = migrate_locked(conn, false);
        let restore = conn
            .pragma_update(None, "foreign_keys", "ON")
            .map_err(|err| format!("cache DB SQLite error: {err}"));
        let outcome = match (migration, restore) {
            (Err(error), _) => return Err(error),
            (Ok(_), Err(error)) => return Err(error),
            (Ok(outcome), Ok(())) => outcome,
        };
        if matches!(outcome, LockedMigrationOutcome::Complete) {
            return drain_free_pages(conn);
        }
    }

    if matches!(
        migrate_locked(conn, false)?,
        LockedMigrationOutcome::Complete
    ) {
        return drain_free_pages(conn);
    }

    // SQLite cannot change foreign-key enforcement within a transaction. The
    // first locked pass only detects a schema that needs replacement. Toggle
    // enforcement outside the transaction, then recheck while holding the
    // write lock before rebuilding it.
    conn.pragma_update(None, "foreign_keys", "OFF")
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    let migration = match migrate_locked(conn, true) {
        Ok(LockedMigrationOutcome::Complete) => drain_free_pages(conn),
        Ok(LockedMigrationOutcome::RebuildRequired) => {
            Err("cache DB schema rebuild was not applied".to_string())
        }
        Err(error) => Err(error),
    };
    let restore = conn
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(|err| format!("cache DB SQLite error: {err}"));
    migration.and(restore)
}

/// Return every page on the freelist to the filesystem.
///
/// `PRAGMA incremental_vacuum` is a loop in the VDBE that emits one result row
/// per page it moves, so a caller that steps the statement once -- which is
/// what `Connection::pragma_update` and `execute_batch` do -- frees exactly one
/// page and leaves the rest of the freelist where it was. Draining the rows is
/// what runs the loop to completion. Every caller that has just deleted rows
/// must come through here; a bare pragma call silently reclaims one page.
///
/// The outer loop is a safety net for a build where one pass cannot empty the
/// list: it stops as soon as the freelist is empty or stops shrinking.
pub fn drain_free_pages(conn: &Connection) -> Result<()> {
    let mut previous = i64::MAX;
    loop {
        let free: i64 = conn
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
        if free == 0 || free >= previous {
            return Ok(());
        }
        previous = free;
        let mut statement = conn
            .prepare("PRAGMA incremental_vacuum")
            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
        let mut pages = statement
            .query([])
            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
        while pages
            .next()
            .map_err(|err| format!("cache DB SQLite error: {err}"))?
            .is_some()
        {}
    }
}

enum LockedMigrationOutcome {
    Complete,
    RebuildRequired,
}

fn check_supported_migration_version(conn: &Connection, supported_version: i64) -> Result<()> {
    let user_version = cache_migration_version(conn)?;
    if user_version > supported_version {
        return Err(format!(
            "cache DB migration error: DatabaseTooFarAhead: user_version {user_version} exceeds {supported_version} in {}. \
             Each schema version has its own store file, so this file's contents contradict its name; \
             moving it aside is safe and this build will import the newest compatible older store or \
             start a fresh one.",
            conn.path().unwrap_or("<in-memory>"),
        ));
    }
    Ok(())
}

fn migrate_locked(
    conn: &mut Connection,
    rebuild_invalid_schema: bool,
) -> Result<LockedMigrationOutcome> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    let mut user_version = cache_migration_version(&tx)?;
    if user_version < 0 {
        return Err(format!(
            "cache DB migration user_version must not be negative: {user_version}"
        ));
    }
    check_supported_migration_version(&tx, CURRENT_MIGRATION_VERSION)?;

    let schema_objects = user_schema_objects(&tx)?;
    // A pre-publication F store already used schema version 325 for its C#
    // migrations. Later master migrations 0315, 0316 and 0323 sort below that
    // version, so repair the missing JVM, surface and summary schema before the
    // normal shape check. The public migrate path sees such a store at 325 on
    // the non-rebuild pass, before it applies 0334, so the repair cannot be
    // limited to the rebuild pass. Running it there is safe: migrate disables
    // foreign keys whenever user_version is below the current version, and a
    // store already at the current version is repaired on the rebuild pass,
    // which also disables them.
    // Migration 0315 invalidates its derived JVM inventory; all repairs leave
    // source facts and the independent C# friend-attribute family intact.
    let legacy_f_schema = if user_version >= 325
        && (user_version < CURRENT_MIGRATION_VERSION || rebuild_invalid_schema)
    {
        tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolution_csharp_friend_attributes')
                AND EXISTS(SELECT 1 FROM pragma_table_info('resolution_fragment_interiors') WHERE name='expected_csharp_friend_attribute_count')",
            [],
            |row| row.get::<_, bool>(0),
        )
        .map_err(|err| format!("cache DB SQLite error: {err}"))?
    } else {
        false
    };
    let legacy_f_schema_missing_jvm_abstract = legacy_f_schema
        && tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='jvm_external_owner_members')
                    AND NOT EXISTS(SELECT 1 FROM pragma_table_info('jvm_external_owner_members') WHERE name='is_abstract')",
                [],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    let legacy_f_schema_missing_surface_relations = legacy_f_schema
        && tx
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='surface_sets')
                    AND NOT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='surface_ids')",
                [],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    let legacy_f_schema_missing_summary_representations = legacy_f_schema
        && tx
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolution_unit_summary_input_files')",
                [],
                |row| row.get::<_, bool>(0),
            )
            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    if legacy_f_schema_missing_jvm_abstract {
        let migration = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| migration.version == 315)
            .expect("migration 0315 is registered");
        tx.execute_batch(migration.sql).map_err(|err| {
            format!("cache DB migration error applying legacy version 315: {err}")
        })?;
    }
    // F stores used user_version 325 before master introduced migration 0316.
    // Run the absent compatible migration in place so existing C# friend rows
    // survive instead of treating the lower-numbered schema addition as done.
    if legacy_f_schema_missing_surface_relations {
        let migration = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| migration.version == 316)
            .expect("migration 0316 is registered");
        tx.execute_batch(migration.sql).map_err(|err| {
            format!("cache DB migration error applying legacy version 316: {err}")
        })?;
    }
    if legacy_f_schema_missing_summary_representations {
        let migration = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| migration.version == 323)
            .expect("migration 0323 is registered");
        tx.execute_batch(migration.sql).map_err(|err| {
            format!("cache DB migration error applying legacy version 323: {err}")
        })?;
    }
    let below_floor = user_version < BASELINE_MIGRATION_VERSION
        && (user_version != 0 || !schema_objects.is_empty());
    let current_schema_invalid =
        user_version == CURRENT_MIGRATION_VERSION && !current_schema_shape_is_valid(&tx)?;
    if below_floor || current_schema_invalid {
        if !rebuild_invalid_schema {
            return Ok(LockedMigrationOutcome::RebuildRequired);
        }
        recreate_schema(&tx)?;
        user_version = 0;
    }

    if user_version == 0 && schema_objects.is_empty() {
        initialize_fresh_schema(&tx)?;
        mint_publication_nonce(&tx)?;
        tx.pragma_update(None, "user_version", CURRENT_MIGRATION_VERSION)
            .map_err(|err| format!("cache DB current-schema version error: {err}"))?;
        start_collection_cadence(&tx)?;
        user_version = CURRENT_MIGRATION_VERSION;
    } else if user_version == 0 {
        debug_assert!(user_schema_objects(&tx)?.is_empty());
        tx.execute_batch(BASELINE_SCHEMA_SQL)
            .map_err(|err| format!("cache DB baseline creation error: {err}"))?;
        tx.pragma_update(None, "user_version", BASELINE_MIGRATION_VERSION)
            .map_err(|err| format!("cache DB baseline version error: {err}"))?;
        start_collection_cadence(&tx)?;
        user_version = BASELINE_MIGRATION_VERSION;
    }

    for migration in POST_BASELINE_MIGRATIONS
        .iter()
        .filter(|migration| migration.version > user_version)
    {
        let version = migration.version;
        // Earlier M6a3 drafts assigned the friend-attribute schema to 0313.
        // Those stores report schema 313 but already contain both objects
        // added by 0325, so only advance the version for this duplicate step.
        let legacy_friend_attributes_already_present = if version == 325 {
            let has_table: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolution_csharp_friend_attributes')",
                    [],
                    |row| row.get(0),
                )
                .map_err(|err| format!("cache DB SQLite error: {err}"))?;
            let has_column: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('resolution_fragment_interiors') WHERE name='expected_csharp_friend_attribute_count')",
                    [],
                    |row| row.get(0),
                )
                .map_err(|err| format!("cache DB SQLite error: {err}"))?;
            has_table && has_column
        } else {
            false
        };
        if !legacy_friend_attributes_already_present {
            let _scope = crate::profiling::scope_with(|| format!("cache_db.migration.{version}"));
            tx.execute_batch(migration.sql).map_err(|err| {
                format!("cache DB migration error applying version {version}: {err}")
            })?;
            if version == 532 {
                sample_cascade_index_statistics(&tx)?;
            }
        }
        tx.pragma_update(None, "user_version", version)
            .map_err(|err| format!("cache DB migration error setting version {version}: {err}"))?;
    }

    validate_foreign_keys(&tx)?;
    if !current_schema_shape_is_valid(&tx)? {
        return Err("cache DB migration produced an unexpected schema".to_string());
    }
    tx.commit()
        .map_err(|err| format!("cache DB migration commit error: {err}"))?;
    Ok(LockedMigrationOutcome::Complete)
}

fn sample_cascade_index_statistics(conn: &Connection) -> Result<()> {
    // Partial statistics would suppress the full repair on writer open.
    if crate::cache_gc::planner_statistics_row_count(conn)? == 0 {
        return Ok(());
    }
    let previous_limit: i64 = conn
        .pragma_query_value(None, "analysis_limit", |row| row.get(0))
        .map_err(|err| format!("cache DB migration 532 analysis_limit: {err}"))?;
    conn.pragma_update(
        None,
        "analysis_limit",
        crate::cache_gc::PLANNER_ANALYSIS_LIMIT,
    )
    .map_err(|err| format!("cache DB migration 532 analysis_limit: {err}"))?;
    let sample = conn.execute_batch(
        "ANALYZE resolution_path_endpoint_headers_blob;
         ANALYZE rust_crate_root_references_blob;
         ANALYZE rust_crate_unresolved_trait_impls_impl;
         ANALYZE policy_units_seed_blob;
         ANALYZE rust_crate_binding_alternatives_declaration_blob;
         ANALYZE rust_crate_binding_owners_blob;
         ANALYZE rust_crate_binding_provenance_blob;
         ANALYZE rust_crate_container_members_blob;
         ANALYZE rust_crate_glob_imports_blob;
         ANALYZE rust_crate_imports_blob;
         ANALYZE rust_crate_inactive_placements_blob;",
    );
    let restore = conn.pragma_update(None, "analysis_limit", previous_limit);
    sample
        .and(restore)
        .map_err(|err| format!("cache DB migration 532 planner statistics: {err}"))
}

/// Start a new store's collection cadence at its creation time.
///
/// Collection becomes due when the store has grown and `GC_MIN_INTERVAL_SECS`
/// has passed since `last_gc_at` (`cache_gc::gc_due_tx`). The schema's own
/// `cache_state` row is written with `last_gc_at = 0`, which reads as the
/// epoch: permanently overdue. Every brand-new store therefore ran a full
/// sweep the moment its first build persisted a blob, over a store whose whole
/// content that build had just written and whose `blobs_at_last_gc` was zero
/// (issue #3170). That sweep held the analyzer-cache build lock, and the first
/// diff-derived MCP request behind it was reported as budget exhaustion.
///
/// A store created now is in the same position as one just collected -- there
/// is nothing in it to collect -- so its cadence starts here. This is not a
/// special case for `last_gc_at == 0`: a store that has genuinely never been
/// collected still becomes due on the ordinary time cadence, and an older
/// store migrated up to this schema keeps the value it recorded.
fn start_collection_cadence(conn: &Connection) -> Result<()> {
    let updated = conn
        .execute(
            "UPDATE cache_state SET last_gc_at = ?1 WHERE id = 1",
            [now_unix_seconds()],
        )
        .map_err(|err| format!("cache DB collection cadence error: {err}"))?;
    assert_eq!(
        updated, 1,
        "a created store has exactly one cache_state row to start the collection cadence on"
    );
    Ok(())
}

/// This build's empty-store template. The digest covers what decides the
/// bytes of an empty store: the fresh schema and its seed rows, the schema
/// version, and the page size.
static STORE_TEMPLATE: Lazy<crate::sqlite_template::Template> = Lazy::new(|| {
    crate::sqlite_template::Template::new(
        "store",
        CURRENT_MIGRATION_VERSION,
        &[
            CURRENT_FRESH_SCHEMA_SQL.as_bytes(),
            &CACHE_PAGE_SIZE_BYTES.to_le_bytes(),
        ],
    )
});

/// Create a store that does not exist yet from [`STORE_TEMPLATE`]; see
/// [`crate::sqlite_template`]. A copied store still goes through [`migrate`],
/// whose schema identity check rejects a template that does not match this
/// build.
fn seed_new_store_from_template(db_path: &Path, template_dir: Option<&Path>) -> Result<bool> {
    crate::sqlite_template::seed_missing_database_with_finalizer(
        db_path,
        template_dir,
        &STORE_TEMPLATE,
        build_store_template,
        finalize_new_store,
    )
}

/// Construct reusable, unminted material; normal migrate() mints new stores.
fn build_store_template(path: &Path) -> Result<()> {
    let mut conn = open_store_connection(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ConnectionRole::Writer,
    )
    .map_err(|error| format!("cache DB template SQLite error: {error}"))?;
    configure_connection(&mut conn)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("cache DB template transaction: {error}"))?;
    initialize_fresh_schema(&tx)?;
    tx.pragma_update(None, "user_version", CURRENT_MIGRATION_VERSION)
        .map_err(|error| format!("cache DB template version: {error}"))?;
    tx.commit()
        .map_err(|error| format!("cache DB template commit: {error}"))?;
    close_created_store(conn)
}

/// Mint only a private template destination, never an existing target path.
fn finalize_new_store(path: &Path) -> Result<()> {
    let mut conn = open_store_connection(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ConnectionRole::Writer,
    )
    .map_err(|error| format!("cache DB destination SQLite error: {error}"))?;
    install_busy_timeout(&conn)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("cache DB destination transaction: {error}"))?;
    if !current_schema_shape_is_valid(&tx)? {
        return Err("cache DB template does not match the current schema".to_owned());
    }
    mint_publication_nonce(&tx)?;
    start_collection_cadence(&tx)?;
    tx.commit()
        .map_err(|error| format!("cache DB destination commit: {error}"))?;
    close_created_store(conn)
}

fn close_created_store(conn: Connection) -> Result<()> {
    let checkpoint = checkpoint_wal_for_close(&conn)?;
    if checkpoint != CloseCheckpoint::Complete {
        return Err(format!(
            "private store checkpoint could not complete: {checkpoint:?}"
        ));
    }
    conn.close()
        .map_err(|(_, error)| format!("private store close failed: {error}"))
}

pub fn now_unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|delta| delta.as_secs() as i64)
        .unwrap_or(0)
}

fn delete_legacy_cache_files(db_path: &Path) {
    if db_path.file_name() != Some(std::ffi::OsStr::new(cache_db_file_name())) {
        return;
    }
    let Some(parent) = db_path.parent() else {
        return;
    };
    delete_legacy_cache_if_idle(&parent.join(LEGACY_ANALYZER_DB_FILE_NAME));
}

fn delete_legacy_cache_if_idle(legacy_path: &Path) {
    if let Err(error) = delete_store_if_idle(legacy_path) {
        eprintln!("Bifrost legacy cache cleanup skipped: {error}");
    }
}

/// Maximum numbered cache-filesystem sibling fallbacks (`<store>.rust-summary-staging.1`
/// through `.<N>`) tried when the primary sibling cannot be claimed.
///
/// The cap bounds fallback probing on a hostile or blocked parent directory
/// before falling back to a process-private temporary directory, keeps store
/// retirement (`remove_idle_rust_summary_staging`) O(1) without scanning
/// unrelated entries in the cache directory, and keeps fallback names short
/// (+2..3 bytes) so staging paths stay friendly to SQLite's 512-byte path limit.
pub const RUST_SUMMARY_STAGING_FALLBACK_LIMIT: usize = 16;

/// Directory for the disposable Rust summary databases of one file-backed store.
pub fn rust_summary_staging_directory(store: &Path) -> PathBuf {
    store_file_with_suffix(store, ".rust-summary-staging")
}

/// Candidate directory for attempt `0` (`<store>.rust-summary-staging`) or
/// numbered fallback sibling `1..=RUST_SUMMARY_STAGING_FALLBACK_LIMIT`
/// (`<store>.rust-summary-staging.<attempt>`).
pub fn rust_summary_staging_directory_candidate(store: &Path, attempt: usize) -> PathBuf {
    let base = rust_summary_staging_directory(store);
    if attempt == 0 {
        base
    } else {
        store_file_with_suffix(&base, &format!(".{attempt}"))
    }
}

/// Marker created with a Bifrost-owned Rust summary staging directory.
pub const RUST_SUMMARY_STAGING_MARKER: &str = ".bifrost-rust-staging";

/// An existing staging directory belongs to Bifrost only if it holds the marker.
pub fn has_rust_summary_staging_marker(directory: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(directory) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    }
    match std::fs::symlink_metadata(directory.join(RUST_SUMMARY_STAGING_MARKER)) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Sibling path used as the anchor for the staging directory's build lock.
pub fn rust_summary_staging_ownership_anchor(directory: &Path) -> PathBuf {
    store_file_with_suffix(directory, ".ownership")
}

/// Path of the cross-process lock file coordinating `directory`.
pub fn rust_summary_staging_ownership_lock_path(directory: &Path) -> PathBuf {
    store_file_with_suffix(
        &rust_summary_staging_ownership_anchor(directory),
        INITIAL_BUILD_LOCK_SUFFIX,
    )
}

/// The three sibling ownership files created by `AnalyzerCacheBuildLock` for
/// `directory`: lock, holder record, and holder mark lock.
pub fn rust_summary_staging_ownership_sidecar_paths(directory: &Path) -> [PathBuf; 3] {
    let anchor = rust_summary_staging_ownership_anchor(directory);
    [
        store_file_with_suffix(&anchor, INITIAL_BUILD_LOCK_SUFFIX),
        store_file_with_suffix(&anchor, crate::cache_gc::BUILD_LOCK_HOLDER_SUFFIX),
        store_file_with_suffix(&anchor, crate::cache_gc::BUILD_LOCK_HOLDER_MARK_SUFFIX),
    ]
}

/// Keeps a staging directory and its ownership sidecars registered in
/// [`OPEN_STORES`] while a claim is in flight so concurrent workspace walks
/// never observe newly created staging artifacts. Call [`Self::commit`] once
/// ownership is confirmed; dropping without committing rolls back only this
/// in-flight claim without disturbing concurrent or already-claimed entries.
pub struct RustSummaryStagingRegistrationGuard {
    canonical_store: Option<PathBuf>,
    directory: PathBuf,
    committed: bool,
}

impl RustSummaryStagingRegistrationGuard {
    /// Promote this in-flight staging claim to a permanent registration on the
    /// open store.
    pub fn commit(mut self) {
        self.committed = true;
        let Some(canonical_store) = self.canonical_store.as_ref() else {
            return;
        };
        let mut stores = OPEN_STORES.write().expect("open store registry poisoned");
        if let Some(store) = stores.iter_mut().find(|entry| &entry.db == canonical_store) {
            if let Some(existing) = store
                .staging_dirs
                .iter_mut()
                .find(|existing| existing.dir == self.directory)
            {
                existing.claimed = true;
                existing.in_flight = existing.in_flight.saturating_sub(1);
            } else {
                store.staging_dirs.push(StagingDirEntry {
                    sidecars: rust_summary_staging_ownership_sidecar_paths(&self.directory),
                    dir: self.directory.clone(),
                    claimed: true,
                    in_flight: 0,
                });
            }
        }
    }
}

impl Drop for RustSummaryStagingRegistrationGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let Some(canonical_store) = self.canonical_store.as_ref() else {
            return;
        };
        let Ok(mut stores) = OPEN_STORES.write() else {
            return;
        };
        if let Some(store) = stores.iter_mut().find(|entry| &entry.db == canonical_store)
            && let Some(index) = store
                .staging_dirs
                .iter()
                .position(|existing| existing.dir == self.directory)
        {
            let existing = &mut store.staging_dirs[index];
            existing.in_flight = existing.in_flight.saturating_sub(1);
            if !existing.claimed && existing.in_flight == 0 {
                store.staging_dirs.swap_remove(index);
            }
        }
    }
}

/// Tentatively register `directory` and its ownership sidecars on the matching
/// open store before creating lock files or the staging directory.
pub fn begin_rust_summary_staging_claim(
    store: &Path,
    directory: &Path,
) -> RustSummaryStagingRegistrationGuard {
    let Ok(canonical_store) = store.canonicalize() else {
        return RustSummaryStagingRegistrationGuard {
            canonical_store: None,
            directory: directory.to_path_buf(),
            committed: false,
        };
    };
    let mut stores = OPEN_STORES.write().expect("open store registry poisoned");
    let registered =
        if let Some(entry) = stores.iter_mut().find(|entry| entry.db == canonical_store) {
            if let Some(existing) = entry
                .staging_dirs
                .iter_mut()
                .find(|existing| existing.dir == directory)
            {
                existing.in_flight += 1;
            } else {
                entry.staging_dirs.push(StagingDirEntry {
                    dir: directory.to_path_buf(),
                    sidecars: rust_summary_staging_ownership_sidecar_paths(directory),
                    claimed: false,
                    in_flight: 1,
                });
            }
            Some(canonical_store)
        } else {
            None
        };
    RustSummaryStagingRegistrationGuard {
        canonical_store: registered,
        directory: directory.to_path_buf(),
        committed: false,
    }
}

/// Register an already-marked Rust summary staging directory (such as a
/// numbered fallback sibling) and its ownership sidecars on the matching open
/// store so workspace walks continue to exclude live staging artifacts.
pub fn register_rust_summary_staging_directory(store: &Path, directory: &Path) {
    let Ok(canonical_store) = store.canonicalize() else {
        return;
    };
    {
        let stores = OPEN_STORES.read().expect("open store registry poisoned");
        let Some(entry) = stores.iter().find(|entry| entry.db == canonical_store) else {
            return;
        };
        if entry
            .staging_dirs
            .iter()
            .any(|existing| existing.dir == directory && existing.claimed)
        {
            return;
        }
    }
    let mut stores = OPEN_STORES.write().expect("open store registry poisoned");
    if let Some(entry) = stores.iter_mut().find(|entry| entry.db == canonical_store) {
        if let Some(existing) = entry
            .staging_dirs
            .iter_mut()
            .find(|existing| existing.dir == directory)
        {
            existing.claimed = true;
        } else {
            entry.staging_dirs.push(StagingDirEntry {
                dir: directory.to_path_buf(),
                sidecars: rust_summary_staging_ownership_sidecar_paths(directory),
                claimed: true,
                in_flight: 0,
            });
        }
    }
}

/// Try to claim a staged SQLite file without waiting for its pass or spool.
/// The caller holds the directory's ownership lock and opens the probe without CREATE.
pub fn begin_rust_summary_staging_probe(probe: &Connection) -> rusqlite::Result<()> {
    probe.busy_timeout(Duration::ZERO)?;
    probe.pragma_update(None, "synchronous", sqlite_synchronous())?;
    probe.execute_batch("BEGIN EXCLUSIVE")
}

fn remove_idle_rust_summary_staging(store: &Path) -> Result<bool> {
    for attempt in 0..=RUST_SUMMARY_STAGING_FALLBACK_LIMIT {
        let directory = rust_summary_staging_directory_candidate(store, attempt);
        if !remove_idle_rust_summary_staging_directory(store, &directory)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn remove_idle_rust_summary_staging_directory(store: &Path, directory: &Path) -> Result<bool> {
    let cleanup_error = |error| format!("Rust summary staging cleanup at {directory:?}: {error}");
    if !has_rust_summary_staging_marker(directory).map_err(cleanup_error)? {
        return Ok(true);
    }
    let anchor = rust_summary_staging_ownership_anchor(directory);
    let lock_path = store_file_with_suffix(&anchor, INITIAL_BUILD_LOCK_SUFFIX);
    reject_lock_file_aliases(&lock_path, "Rust summary staging ownership lock")?;
    let ownership = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|error| format!("cache DB I/O error opening {lock_path:?}: {error}"))?;
    match ownership.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            eprintln!("Bifrost cache retirement deferred for {store:?}: busy {lock_path:?}");
            return Ok(false);
        }
        Err(std::fs::TryLockError::Error(error)) => {
            return Err(format!("cache DB I/O error locking {lock_path:?}: {error}"));
        }
    }

    let mut databases = std::collections::BTreeSet::new();
    let mut sidecars = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(cleanup_error)? {
        let entry = entry.map_err(cleanup_error)?;
        let name = entry.file_name();
        let is_db_or_sidecar = name.to_str().is_some_and(|name| {
            let base = STORE_FILE_SUFFIXES[1..]
                .iter()
                .find_map(|suffix| name.strip_suffix(suffix))
                .unwrap_or(name);
            (base.starts_with("pass-") || base.starts_with("unit-")) && base.ends_with(".sqlite")
        });
        if !is_db_or_sidecar {
            continue;
        }
        match entry.file_type() {
            Ok(kind) if kind.is_file() => {}
            Ok(_) => continue,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(cleanup_error(error)),
        }
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "sqlite")
        {
            databases.insert(path);
        } else {
            sidecars.push(path);
        }
    }

    let mut busy = Vec::new();
    for path in &databases {
        let probe = match open_owned_sqlite(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ) {
            Ok(probe) => probe,
            Err(_) if !path.try_exists().map_err(cleanup_error)? => continue,
            Err(error) => {
                return Err(format!("inspect Rust summary staging {path:?}: {error}"));
            }
        };
        match begin_rust_summary_staging_probe(&probe) {
            Ok(()) => probe.execute_batch("ROLLBACK"),
            Err(error) if sqlite_is_busy_or_locked(&error) => {
                busy.push(path.clone());
                Ok(())
            }
            // As in pass reclamation, SQLite tests the file lock before
            // reading page 1. A corrupt header can belong to a killed owner.
            Err(error)
                if matches!(
                    error.sqlite_error_code(),
                    Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt)
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
        .and_then(|()| probe.close().map_err(|(_, error)| error))
        .map_err(|error| format!("inspect Rust summary staging {path:?}: {error}"))?;
    }
    if !busy.is_empty() {
        eprintln!("Bifrost cache retirement deferred for {store:?}: busy Rust staging {busy:?}");
        return Ok(false);
    }
    // Unlink sidecars first. If one removal fails, a later sweep can
    // still probe the corresponding database before continuing retirement.
    for path in sidecars.into_iter().chain(databases) {
        remove_retired_cache_file(&path)?;
    }

    let unrelated_entries = || {
        std::fs::read_dir(directory)
            .map_err(cleanup_error)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .filter(|entry| !matches!(entry, Ok(name) if name == RUST_SUMMARY_STAGING_MARKER))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(cleanup_error)
    };
    let mut remaining = unrelated_entries()?;
    if remaining.is_empty() {
        let marker = directory.join(RUST_SUMMARY_STAGING_MARKER);
        remove_retired_cache_file(&marker)?;
        match std::fs::remove_dir(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                // An unrelated entry arrived after the scan. Keep ownership
                // so a later open can reuse this staging directory.
                File::create_new(marker).map_err(cleanup_error)?;
                remaining = unrelated_entries()?;
            }
            Err(error) => return Err(cleanup_error(error)),
        }
    }
    if !remaining.is_empty() {
        eprintln!(
            "Bifrost cache retirement left unrelated Rust staging entries at {directory:?}: {remaining:?}"
        );
    }

    // The caller holds the database's idle claim and any summary-pass lease.
    // With no live pass or spool able to reach this lock and with ownership
    // held here, unlinking the old inode cannot split staging ownership.
    for suffix in [
        crate::cache_gc::BUILD_LOCK_HOLDER_SUFFIX,
        crate::cache_gc::BUILD_LOCK_HOLDER_MARK_SUFFIX,
        INITIAL_BUILD_LOCK_SUFFIX,
    ] {
        remove_retired_cache_file(&store_file_with_suffix(&anchor, suffix))?;
    }
    Ok(true)
}

fn remove_retired_cache_file(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cache DB I/O error removing {path:?}: {error}")),
    }
}

/// Delete a store only while holding both its analyzer-build lock and an
/// exclusive SQLite claim. A busy lock leaves every file in place for a later
/// sweep; obsolete cache data must never interrupt a current-store open.
fn delete_store_if_idle(store: &Path) -> Result<bool> {
    if !store.exists() {
        return Ok(false);
    }
    // SQLITE_OPEN_NOFOLLOW refuses a symbolic link in any component of the
    // path, not only in the file name. Callers may name the cache directory
    // through one (macOS temp directories live under /var -> /private/var,
    // #3797), so resolve the directory first; the store file itself must
    // still not be a link.
    let store = &canonicalize_cache_db_parent(store)?;
    let lock_path = store_file_with_suffix(store, INITIAL_BUILD_LOCK_SUFFIX);
    let build_lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|err| format!("cache DB I/O error opening {}: {err}", lock_path.display()))?;
    match build_lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => return Ok(false),
        Err(std::fs::TryLockError::Error(error)) => {
            return Err(format!(
                "cache DB I/O error locking {}: {error}",
                lock_path.display()
            ));
        }
    }

    let mut connection = open_store_connection(
        store,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ConnectionRole::Cleanup,
    )
    .map_err(|error| format!("cache DB cleanup SQLite error: {error}"))?;
    connection
        .busy_timeout(Duration::ZERO)
        .map_err(|error| format!("cache DB cleanup SQLite error: {error}"))?;
    connection
        .pragma_update(None, "locking_mode", "EXCLUSIVE")
        .map_err(|error| format!("cache DB cleanup SQLite error: {error}"))?;
    let checkpoint_busy = match connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        row.get::<_, i64>(0)
    }) {
        Ok(busy) => busy,
        Err(error) if sqlite_is_busy_or_locked(&error) => return Ok(false),
        Err(error) => return Err(format!("cache DB cleanup SQLite error: {error}")),
    };
    if checkpoint_busy != 0 {
        return Ok(false);
    }
    let exclusive = match connection.transaction_with_behavior(TransactionBehavior::Exclusive) {
        Ok(exclusive) => exclusive,
        Err(error) if sqlite_is_busy_or_locked(&error) => return Ok(false),
        Err(error) => return Err(format!("cache DB cleanup SQLite error: {error}")),
    };

    #[cfg(windows)]
    let delete_claim = {
        // SQLite's Windows handles do not share DELETE access. Close our
        // verified-idle connection, then atomically claim DELETE access while
        // denying new readers and writers. A racing SQLite opener wins the
        // share check and leaves the complete store for a later sweep.
        drop(exclusive);
        drop(connection);
        match claim_windows_store_for_delete(store) {
            Ok(claim) => claim,
            Err(error) if windows_store_is_busy(&error) => return Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err(format!(
                    "cache DB I/O error claiming {} for deletion: {error}",
                    store.display()
                ));
            }
        }
    };

    // A summary pass keeps this lease even between main-database transactions
    // and while waiting for staging ownership. Keep the lease inode for any
    // callers already waiting on it, and hold the claim through database unlink.
    let summary_lock_path = store_file_with_suffix(store, SUMMARY_PASS_LOCK_SUFFIX);
    reject_lock_file_aliases(&summary_lock_path, "summary pass lock")?;
    let _summary_claim = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&summary_lock_path)
    {
        Ok(file) => match file.try_lock() {
            Ok(()) => Some(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                eprintln!(
                    "Bifrost cache retirement deferred for {store:?}: busy {summary_lock_path:?}"
                );
                return Ok(false);
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(format!(
                    "cache DB I/O error locking {summary_lock_path:?}: {error}"
                ));
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(format!(
                "cache DB I/O error opening {summary_lock_path:?}: {error}"
            ));
        }
    };
    if !remove_idle_rust_summary_staging(store)? {
        return Ok(false);
    }

    // On Unix, keep the SQLite claim live through unlink. On Windows, the
    // delete claim denies new reads and writes while permitting deletion.
    // Delete the database last so a sidecar error leaves authoritative data.
    crate::cache_gc::remove_gc_claim_release_markers(store).map_err(|error| {
        format!(
            "cache DB I/O error removing GC markers for {}: {error}",
            store.display()
        )
    })?;
    for suffix in [
        crate::cache_gc::BUILD_LOCK_HOLDER_SUFFIX,
        crate::cache_gc::BUILD_LOCK_HOLDER_MARK_SUFFIX,
        "-wal",
        "-shm",
        "-journal",
        "",
    ] {
        remove_retired_cache_file(&store_file_with_suffix(store, suffix))?;
    }
    remove_retired_cache_file(&lock_path)?;
    #[cfg(windows)]
    drop(delete_claim);
    #[cfg(not(windows))]
    drop(exclusive);
    #[cfg(not(windows))]
    drop(connection);
    build_lock.unlock().map_err(|error| {
        format!(
            "cache DB I/O error unlocking {}: {error}",
            lock_path.display()
        )
    })?;
    Ok(true)
}

#[cfg(windows)]
fn claim_windows_store_for_delete(store: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;

    const DELETE_ACCESS: u32 = 0x0001_0000;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    std::fs::OpenOptions::new()
        .access_mode(DELETE_ACCESS)
        .share_mode(FILE_SHARE_DELETE)
        .open(store)
}

#[cfg(windows)]
fn windows_store_is_busy(error: &std::io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    matches!(
        error.raw_os_error(),
        Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
    )
}

fn sqlite_is_busy_or_locked(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn recreate_schema(tx: &Transaction<'_>) -> Result<()> {
    for (object_type, name) in user_schema_objects(tx)? {
        let quoted = quote_sqlite_identifier(&name);
        tx.execute_batch(&format!("DROP {object_type} {quoted};"))
            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    }
    tx.pragma_update(None, "user_version", 0)
        .map_err(|err| format!("cache DB SQLite error: {err}"))
}

pub(crate) fn quote_sqlite_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

#[cfg(test)]
fn table_exists(conn: &Connection, table: &str) -> Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [table],
        |row| row.get(0),
    )
    .map_err(|err| format!("cache DB SQLite error: {err}"))
}

fn user_schema_objects(conn: &Connection) -> Result<Vec<(String, String)>> {
    let mut statement = conn
        .prepare(
            "SELECT type, name FROM sqlite_master
             WHERE substr(name, 1, 7) COLLATE NOCASE <> 'sqlite_'
               AND type IN ('view', 'trigger', 'table')
             ORDER BY CASE type
                 WHEN 'trigger' THEN 0
                 WHEN 'view' THEN 1
                 WHEN 'table' THEN 2
                 ELSE 3
             END, name",
        )
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .map_err(|err| format!("cache DB SQLite error: {err}"))?
        .collect::<std::result::Result<Vec<(String, String)>, _>>()
        .map_err(|err| format!("cache DB SQLite error: {err}"))
}

fn initialize_fresh_schema(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(CURRENT_FRESH_SCHEMA_SQL)
        .map_err(|err| format!("cache DB fresh-schema creation error: {err}"))
}

fn schema_object_definitions(conn: &Connection) -> Result<Vec<(String, String, String)>> {
    raw_schema_object_definitions(conn).map(|definitions| {
        definitions
            .into_iter()
            .map(|(object_type, name, sql)| (object_type, name, normalize_schema_sql(&sql)))
            .collect()
    })
}

fn raw_schema_object_definitions(conn: &Connection) -> Result<Vec<(String, String, String)>> {
    let mut statement = conn
        .prepare(
            "SELECT type, name, sql FROM sqlite_master
             WHERE substr(name, 1, 7) COLLATE NOCASE <> 'sqlite_' AND sql IS NOT NULL
             ORDER BY type, name",
        )
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .map_err(|err| format!("cache DB SQLite error: {err}"))?
        .collect::<std::result::Result<Vec<(String, String, String)>, _>>()
        .map_err(|err| format!("cache DB SQLite error: {err}"))
}

fn normalize_schema_sql(sql: &str) -> String {
    // Keep a separator between tokens that whitespace could otherwise fuse
    // (for example, INT EGER and INTEGER). These delimiters cannot combine
    // with neighboring tokens when outside quotes or comments.
    let punctuation = |character| matches!(character, '(' | ')' | ',' | ';');
    let mut normalized = String::with_capacity(sql.len());
    let mut characters = sql.chars().peekable();
    let mut pending_space = false;
    while let Some(character) = characters.next() {
        if character.is_ascii_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space
            && !punctuation(character)
            && normalized
                .chars()
                .next_back()
                .is_some_and(|previous| !punctuation(previous) && previous != '\n')
        {
            normalized.push(' ');
        }
        pending_space = false;
        let delimiter = match character {
            '\'' | '"' | '`' => character,
            '[' => ']',
            '-' if characters.next_if_eq(&'-').is_some() => {
                normalized.push_str("--");
                normalized.extend(characters.by_ref().take_while(|next| *next != '\n'));
                normalized.push('\n');
                continue;
            }
            '/' if characters.next_if_eq(&'*').is_some() => {
                normalized.push_str("/*");
                while let Some(next) = characters.next() {
                    normalized.push(next);
                    if next == '*' && characters.next_if_eq(&'/').is_some() {
                        normalized.push('/');
                        break;
                    }
                }
                continue;
            }
            _ => {
                normalized.push(character);
                continue;
            }
        };
        normalized.push(character);
        while let Some(next) = characters.next() {
            normalized.push(next);
            if next == delimiter {
                if delimiter != ']' && characters.next_if_eq(&delimiter).is_some() {
                    normalized.push(delimiter);
                } else {
                    break;
                }
            }
        }
    }
    normalized
}

fn cache_migration_version(conn: &Connection) -> Result<i64> {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|err| format!("cache DB SQLite error: {err}"))
}

fn schema_object_definitions_sha256(conn: &Connection) -> Result<[u8; 32]> {
    let definitions = schema_object_definitions(conn)?;
    let mut hasher = Sha256::new();
    for (object_type, name, sql) in definitions {
        for field in [object_type, name, sql] {
            hasher.update((field.len() as u64).to_le_bytes());
            hasher.update(field.as_bytes());
        }
    }
    Ok(hasher.finalize().into())
}

fn current_schema_shape_is_valid(conn: &Connection) -> Result<bool> {
    if schema_object_definitions_sha256(conn)? != CURRENT_SCHEMA_OBJECTS_SHA256 {
        return Ok(false);
    }
    let versions = conn.query_row(
        "SELECT schema_version, semantic_schema_version, analyzer_schema_version
         FROM cache_state WHERE id = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    );
    Ok(matches!(versions, Ok(versions) if versions == BASELINE_CACHE_STATE_VERSIONS))
}

#[cfg(test)]
fn current_schema_is_valid(conn: &Connection) -> Result<bool> {
    if !quick_check_is_ok(conn)? {
        return Ok(false);
    }
    current_schema_shape_is_valid(conn)
}

fn quick_check_is_ok(conn: &Connection) -> Result<bool> {
    let result: String = conn
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    Ok(result == "ok")
}

fn validate_foreign_keys(conn: &Connection) -> Result<()> {
    let violations: i64 = conn
        .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    if violations == 0 {
        Ok(())
    } else {
        Err(format!(
            "cache DB migration foreign key validation failed with {violations} violation(s)"
        ))
    }
}

fn assert_sqlite_version(conn: &Connection) -> Result<()> {
    let version: String = conn
        .query_row("SELECT sqlite_version()", [], |row| row.get(0))
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    let parsed = parse_sqlite_version(&version)
        .ok_or_else(|| format!("unable to parse sqlite_version() output: {version}"))?;
    if parsed < SQLITE_MIN_VERSION {
        return Err(format!(
            "cache DB requires sqlite >= {}.{}.{} but found {version}",
            SQLITE_MIN_VERSION.0, SQLITE_MIN_VERSION.1, SQLITE_MIN_VERSION.2
        ));
    }
    Ok(())
}

fn parse_sqlite_version(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.split('.');
    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fs;
    use std::path::Path;
    use std::sync::{Arc, Barrier};
    use std::thread;

    use super::*;
    use crate::path_normalization::NormalizePath;

    // These tests assert earlier migrations' data effects before 0419 deliberately
    // withdraws the derived families. Finish with migrate() after those assertions.
    fn apply_migrations_before_derivation_identities(conn: &Connection) {
        let version = cache_migration_version(conn).unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|m| m.version > version && m.version < 419)
        {
            conn.execute_batch(migration.sql).unwrap();
            conn.pragma_update(None, "user_version", migration.version)
                .unwrap();
        }
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        validate_foreign_keys(conn).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_deleted_store_does_not_hide_a_same_named_file_even_on_its_inode() {
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let db_path = root.join("gone.db");
        drop(open_unified_connection(&db_path).unwrap());
        let db_identity = std::fs::metadata(&db_path)
            .map(|metadata| (metadata.dev(), metadata.ino()))
            .unwrap();
        for suffix in STORE_FILE_SUFFIXES {
            let file = store_file_with_suffix(&db_path, suffix);
            if file.exists() {
                std::fs::remove_file(&file).unwrap();
            }
        }
        assert!(!db_path.exists());
        // The candidate has the deleted store's file name, so it passes the
        // name test and the identity check decides. Try to land it on the
        // store's freed inode too; most filesystems reuse one quickly.
        let other = root.join("other");
        std::fs::create_dir(&other).unwrap();
        let candidate = other.join("gone.db");
        let mut reused = false;
        for _ in 0..5000 {
            std::fs::write(&candidate, "not a store").unwrap();
            let metadata = std::fs::metadata(&candidate).unwrap();
            reused = (metadata.dev(), metadata.ino()) == db_identity;
            if reused {
                break;
            }
            std::fs::remove_file(&candidate).unwrap();
        }
        if !reused {
            std::fs::write(&candidate, "not a store").unwrap();
        }
        assert!(
            !is_open_store_file(&candidate),
            "a deleted store hid a same-named file (inode reused: {reused})"
        );
    }

    #[test]
    fn failed_store_open_removes_only_its_new_registration() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let path = root.join("failed-open.db");
        assert!(open_owned_sqlite(&path, OpenFlags::SQLITE_OPEN_READ_WRITE).is_err());
        assert!(
            !OPEN_STORES
                .read()
                .unwrap()
                .iter()
                .any(|store| store.db == path)
        );
        // The parent must exist, but the database need not. Canonicalizing the
        // parent must also recognize a new database through a symlinked path.
        #[cfg(unix)]
        let open_path = {
            std::os::unix::fs::symlink(&root, root.join("linked")).unwrap();
            root.join("linked").join("failed-open.db")
        };
        #[cfg(not(unix))]
        let open_path = path.clone();
        let _conn = open_owned_sqlite(&open_path, OpenFlags::default()).unwrap();
        assert!(is_open_store_file(&path));
        assert!(
            open_owned_sqlite(
                &path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_READ_WRITE,
            )
            .is_err()
        );
        assert!(is_open_store_file(&path));
        assert!(open_owned_sqlite(&root.join("missing").join("db"), OpenFlags::default()).is_err());
        // A dangling symlink is registered under the target SQLite creates,
        // so a hash of the target by its own name is still refused.
        #[cfg(unix)]
        {
            let target = root.join("created-target.db");
            let link = root.join("dangling-link.db");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let _linked = open_owned_sqlite(&link, OpenFlags::default()).unwrap();
            assert!(is_open_store_file(&target));
        }
    }

    #[test]
    #[hardwon(
        "#13703: the abandoned-store warning told users to delete a repository's default-layout store"
    )]
    fn an_old_store_that_a_default_run_still_uses_is_not_abandoned() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let name = cache_db_file_name();
        // An earlier build's store usually carries an older schema version.
        let older = cache_db_file_name_for_version(cache_db_schema_version() - 1);
        // A repository's .bifrost/cache is a default run's store directory
        // only when BIFROST_CACHE_ROOT does not take precedence.
        let cache_root_set =
            std::env::var_os(crate::gitblob::CACHE_ROOT_ENV).is_some_and(|value| !value.is_empty());
        for (cache_dir, abandoned) in [
            (root.join("repo/.bifrost/cache"), cache_root_set),
            (root.join("chosen-cache"), true),
        ] {
            let store_dir = cache_dir.join(crate::gitblob::CACHE_DIR_STORE_SUBDIR);
            std::fs::create_dir_all(&store_dir).unwrap();
            std::fs::write(cache_dir.join(&older), "old store").unwrap();
            std::fs::write(cache_dir.join("bifrost_cache.db.schema14.bak"), "backup").unwrap();
            let expected: Vec<PathBuf> = if abandoned {
                vec![cache_dir.join(&older)]
            } else {
                Vec::new()
            };
            assert_eq!(
                abandoned_cache_dir_stores(&store_dir.join(name)).unwrap(),
                expected,
                "{}",
                cache_dir.display()
            );
        }
    }

    #[test]
    #[hardwon("#14219: store lock sidecars escaped the owned-file registry")]
    fn open_store_files_are_recognized_by_identity_and_source_files_are_not() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let db_path = root.join("any-name.db");
        let _conn = open_unified_connection(&db_path).unwrap();
        for suffix in [
            "",
            "-wal",
            "-shm",
            INITIAL_BUILD_LOCK_SUFFIX,
            crate::cache_gc::BUILD_LOCK_HOLDER_SUFFIX,
            crate::cache_gc::BUILD_LOCK_HOLDER_MARK_SUFFIX,
            SUMMARY_PASS_LOCK_SUFFIX,
        ] {
            let file = store_file_with_suffix(&db_path, suffix);
            // Lock sidecars are created after the database was registered.
            if suffix.starts_with('.') {
                std::fs::write(&file, []).unwrap();
            }
            assert!(file.exists(), "{}", file.display());
            assert!(is_open_store_file(&file), "{}", file.display());
            assert!(
                open_store_file_paths().contains(&file),
                "{}",
                file.display()
            );
        }
        // Revision leases live in one directory of owner records, created
        // lazily after the first listing (#13570, #14219).
        let leases = crate::cache_leases::lease_dir(&db_path);
        std::fs::create_dir(&leases).unwrap();
        let lease = leases.join("owner.lock");
        std::fs::write(&lease, []).unwrap();
        for path in [&leases, &lease] {
            assert!(is_open_store_file(path), "{}", path.display());
        }
        assert!(
            open_store_file_paths().contains(&leases),
            "{}",
            leases.display()
        );
        // Another spelling of the same path, through a symlinked directory.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&root, root.join("linked")).unwrap();
            assert!(is_open_store_file(
                &root.join("linked").join("any-name.db-wal")
            ));
        }
        // The same name elsewhere is a different file.
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("any-name.db"), "not a store").unwrap();
        assert!(!is_open_store_file(&elsewhere.join("any-name.db")));
        std::fs::write(root.join("source.rs"), "fn main() {}\n").unwrap();
        assert!(!is_open_store_file(&root.join("source.rs")));
        assert!(!is_open_store_file(&root.join("missing")));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: revision lease records were discovered as workspace inputs"
    )]
    fn cache_leases_are_owned_store_artifacts() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        // Match the listing's canonical spelling: Windows canonicalize returns
        // a verbatim `\\?\` root, while ProjectFile stores the normalized root.
        let root = root.canonicalize().unwrap().normalize();
        let db = root.join("local.db");
        let _conn = open_unified_connection(&db).unwrap();
        let registry = crate::cache_leases::LeaseRegistry::new(&db);
        // Registry files are owned before the caller verifies its revision.
        let lease = registry
            .acquire([crate::cache_leases::RevisionKey {
                workspace_id: "a".repeat(64),
                lang: "rust".into(),
                generation: 0,
                revision: 1,
            }])
            .unwrap();
        let directory = crate::cache_leases::lease_dir(&db);
        assert!(is_open_store_file(&directory));
        let files = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert!(files.iter().any(|file| file.extension().unwrap() == "json"));
        assert!(files.iter().any(|file| file.extension().unwrap() == "lock"));
        for file in files {
            assert!(is_open_store_file(&file), "{}", file.display());
        }
        std::fs::create_dir(directory.join("nested")).unwrap();
        let nested = directory.join("nested/generated.rs");
        std::fs::write(&nested, "fn generated() {}\n").unwrap();
        assert!(is_open_store_file(&nested));
        let source = root.join("source.rs");
        std::fs::write(&source, "fn source() {}\n").unwrap();
        let elsewhere = root.join("elsewhere/local.db.leases");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let unrelated = elsewhere.join("real.rs");
        std::fs::write(&unrelated, "fn real() {}\n").unwrap();
        assert!(!is_open_store_file(&unrelated));
        let listing =
            crate::analyzer::project::collect_workspace_files_with_omissions(&root).unwrap();
        assert!(listing.files.iter().any(|file| file.abs_path() == source));
        assert!(
            listing
                .files
                .iter()
                .any(|file| file.abs_path() == unrelated)
        );
        assert!(
            !listing
                .files
                .iter()
                .any(|file| file.abs_path().starts_with(&directory))
        );
        assert!(listing.omissions.is_empty(), "{:?}", listing.omissions);
        #[cfg(unix)]
        {
            let alias = temp.path().join("alias");
            std::os::unix::fs::symlink(&root, &alias).unwrap();
            assert!(is_open_store_file(&alias.join("local.db.leases")));
            assert!(is_open_store_file(
                &alias.join("local.db.leases/nested/generated.rs")
            ));
        }
        drop(lease);
    }

    #[test]
    fn populated_jvm_provider_alias_migration_withdraws_inventory() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 493) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO jvm_external_owners(provider_id, owner_fqn, callables_complete, values_complete, types_complete, supertypes_complete, type_parameters_jsonb)
             VALUES('artifact', 'example.Owner', 1, 1, 1, 1, jsonb('[]'));
             INSERT INTO jvm_external_owner_supertypes(provider_id, owner_fqn, supertype_fqn, ordinal, type_arguments_jsonb)
             VALUES('artifact', 'example.Owner', 'java.lang.Object', 0, jsonb('[]'));
             INSERT INTO jvm_external_provider_publications VALUES('artifact', 'catalog', zeroblob(32), zeroblob(32), 1, 0, 1);",
        ).unwrap();
        conn.execute_batch(include_str!(
            "../migrations/cache/0493-jvm-provider-aliases.sql"
        ))
        .unwrap();
        validate_foreign_keys(&conn).unwrap();
        for table in [
            "jvm_external_provider_publications",
            "jvm_external_owners",
            "jvm_external_owner_members",
            "jvm_external_owner_supertypes",
        ] {
            let count: i64 = conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0, "{table}");
        }
        conn.execute_batch(
            "BEGIN;
             INSERT INTO jvm_external_owners(provider_id, owner_fqn, callables_complete, values_complete, types_complete, supertypes_complete, type_parameters_jsonb)
             VALUES('scoped', 'example.Owner', 1, 1, 1, 1, jsonb('[]'));
             INSERT INTO jvm_external_owner_supertypes(provider_id, owner_fqn, supertype_fqn, ordinal, type_arguments_jsonb)
             VALUES('scoped', 'example.Owner', 'java.lang.Object', 0, jsonb('[]'));
             INSERT INTO jvm_external_provider_publications(provider_id, semantic_sha256, source_identity, publication_state, projection_identity, projected_rows_sha256, owner_count, member_count, supertype_count)
             VALUES('scoped', 'artifact', 'catalog', 'sealed', zeroblob(32), zeroblob(32), 1, 0, 1);
             COMMIT;
             DELETE FROM jvm_external_provider_publications WHERE provider_id='scoped';",
        ).unwrap();
        validate_foreign_keys(&conn).unwrap();
        let remaining: i64 = conn
            .query_row(
                "SELECT count(*) FROM jvm_external_owner_supertypes",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
    }

    #[test]
    fn cut_hint_migration_preserves_populated_evaluation_rows() {
        for foreign_keys in [false, true] {
            let conn = create_current_baseline_without_migration();
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version < 426)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.pragma_update(None, "foreign_keys", foreign_keys)
                .unwrap();
            let hash = "a".repeat(64);
            conn.execute("INSERT INTO policy_evaluations(evaluation_id,base_tree_oid,options_digest,configuration_fingerprint,active_model_set_hash,engine_epoch,resolved_commit,published_at) VALUES(1,?1,?2,?2,?2,?2,?1,1)", rusqlite::params!["b".repeat(40), hash]).unwrap();
            conn.execute("INSERT INTO policy_evaluation_policies(evaluation_id,policy_id,source_hash,semantic_hash,completion,completion_detail,qualified,qualification_detail,diagnostics) VALUES(1,'test.cut-hint',?1,?1,'complete','\"complete\"',1,'','[]')", [&hash]).unwrap();
            conn.execute("INSERT INTO policy_evaluation_identities(evaluation_id,policy_id,finding_id) VALUES(1,'test.cut-hint',?1)", [[7_u8; 32].as_slice()]).unwrap();
            conn.execute_batch(
                POST_BASELINE_MIGRATIONS
                    .iter()
                    .find(|migration| migration.version == 426)
                    .unwrap()
                    .sql,
            )
            .unwrap();
            let row: (Option<Vec<u8>>, Vec<u8>) = conn.query_row("SELECT cut_hint_digest,finding_id FROM policy_evaluations JOIN policy_evaluation_identities USING(evaluation_id)", [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
            assert_eq!(row, (None, vec![7; 32]));
            conn.execute(
                "UPDATE policy_evaluations SET cut_hint_digest = ?1",
                [[9_u8; 32].as_slice()],
            )
            .unwrap();
            let digest: Vec<u8> = conn
                .query_row(
                    "SELECT cut_hint_digest FROM policy_evaluations",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(digest, [9; 32]);
            validate_foreign_keys(&conn).unwrap();
        }
    }

    #[test]
    fn post_baseline_migrations_are_ordered_and_match_their_filenames() {
        let mut seen_versions = HashSet::new();
        for pair in POST_BASELINE_MIGRATIONS.windows(2) {
            assert!(
                pair[0].version < pair[1].version,
                "migration versions are not strictly increasing: {} then {}",
                pair[0].version,
                pair[1].version
            );
        }

        // A migration file is named for its version, so a registered migration
        // finds its file by that version. Contents need not be unique: a repair
        // migration may repeat an earlier idempotent migration's SQL.
        let migration_directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations/cache");
        let mut files_by_version: std::collections::HashMap<i64, Vec<(String, String)>> =
            std::collections::HashMap::new();
        for entry in fs::read_dir(&migration_directory).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|extension| extension != "sql") {
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let Some(version) = name
                .split_once('-')
                .and_then(|(version, _)| version.parse::<i64>().ok())
            else {
                continue;
            };
            let sql = fs::read_to_string(&path).unwrap();
            files_by_version
                .entry(version)
                .or_default()
                .push((name, sql));
        }

        for migration in POST_BASELINE_MIGRATIONS {
            assert!(
                seen_versions.insert(migration.version),
                "duplicate registered migration version {}",
                migration.version
            );
            let files = files_by_version
                .get(&migration.version)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let names = files.iter().map(|(name, _)| name).collect::<Vec<_>>();
            assert_eq!(
                files.len(),
                1,
                "migration version {} must have exactly one file named for it, found {names:?}",
                migration.version
            );
            assert!(
                files[0].1 == migration.sql,
                "registered SQL for migration version {} differs from {}",
                migration.version,
                files[0].0
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11216: test processes opened SQLite before disabling memory statistics"
    )]
    fn sqlite_memory_statistics_are_disabled_before_a_raw_test_connection() {
        if keeps_sqlite_memory_statistics(std::env::var_os(MEMORY_STATISTICS_ENV).as_deref()) {
            return;
        }
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE allocation_probe(value INTEGER);
             INSERT INTO allocation_probe VALUES (1);",
        )
        .unwrap();
        // SAFETY: the connection above initialized SQLite, and this read-only
        // status call takes no borrowed pointers.
        let used = unsafe { rusqlite::ffi::sqlite3_memory_used() };
        assert_eq!(
            used, 0,
            "SQLite started before the test process disabled memory statistics; \
             every allocation then takes SQLite's global mem0 mutex"
        );
    }

    #[test]
    #[hardwon("#10952: Rust inventory Name reads were rejected by general ledger CHECKs")]
    fn migration_299_preserves_every_existing_read_family() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 299) {
            conn.execute_batch(migration.sql).unwrap();
        }
        // Isolate the rebuilt ledgers from owner setup, as in migration_279.
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        let fixtures = [
            (
                "lookup",
                "'derivation:rust_broad_file_units:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_call_site_resolution:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_crate_name_units:v2'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_file_units:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_forward_scope_witness:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_package_units:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_route_directory:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_route_index:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_selected_units_known:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_selection_content:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_selection_content:v2'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_target_reachability:v2'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_unit_dependents:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_unit_inputs:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_unit_inputs:v2'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_unit_naming:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_unit_package_rows:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_unit_routes:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:rust_unit_set:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'derivation:unit_summary:v1'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            ("index", "'definition_exact'", "index_key", "x'01'"),
            (
                "index",
                "'definition_normalized_tail'",
                "index_key",
                "x'01'",
            ),
            ("index", "'definition_identifier'", "index_key", "x'01'"),
            ("index", "'reference_identifier'", "index_key", "x'01'"),
            ("index", "'import_path_segment'", "index_key", "x'01'"),
            ("index", "'package_membership'", "index_key", "x'01'"),
            ("index", "'supertype'", "index_key", "x'01'"),
            ("index", "'supertype_lookup_path'", "index_key", "x'01'"),
            ("index", "'path_symbol'", "index_key", "x'01'"),
            (
                "lookup",
                "'certified_definition_answer'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'stored_semantic_ir_publication'",
                "languages,rel_path,subject,digest,parse_variant_kind",
                "'rust','a.rs',zeroblob(32),zeroblob(32),'empty'",
            ),
            (
                "lookup",
                "'resolved_name'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'definitions'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'identifier_candidates'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'short_name_candidates'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'declaration_facts'",
                "rel_path,name,digest,decl_kind",
                "'a.rs','Thing',zeroblob(32),'function'",
            ),
            (
                "lookup",
                "'declaration_candidates'",
                "rel_path,name,digest,decl_kind",
                "'a.rs','Thing',zeroblob(32),'function'",
            ),
            (
                "lookup",
                "'signature_metadata'",
                "rel_path,name,digest,decl_kind",
                "'a.rs','Thing',zeroblob(32),'function'",
            ),
            (
                "lookup",
                "'callers'",
                "rel_path,name,digest,decl_kind",
                "'a.rs','Thing',zeroblob(32),'function'",
            ),
            (
                "lookup",
                "'callees'",
                "rel_path,name,digest,decl_kind",
                "'a.rs','Thing',zeroblob(32),'function'",
            ),
            (
                "lookup",
                "'usages'",
                "rel_path,name,digest,decl_kind",
                "'a.rs','Thing',zeroblob(32),'function'",
            ),
            (
                "lookup",
                "'importers'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'reference_candidates'",
                "rel_path,name,digest,decl_kind",
                "'a.rs','Thing',zeroblob(32),'function'",
            ),
            (
                "lookup",
                "'descendants'",
                "rel_path,name,digest,decl_kind",
                "'a.rs','Thing',zeroblob(32),'function'",
            ),
            (
                "lookup",
                "'dispatch'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'procedure_dispatch'",
                "rel_path,subject,start_byte,end_byte,digest,site_ordinal",
                "'a.rs',zeroblob(32),0,1,zeroblob(32),0",
            ),
            (
                "lookup",
                "'procedure_summary'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'workspace_fact'",
                "languages,workspace_fact_family,digest",
                "'rust','test',zeroblob(32)",
            ),
            (
                "lookup",
                "'structural_name_inventory'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'structural_role_name_inventory'",
                "rel_path,name,digest,structural_role,structural_keyword",
                "'a.rs','Thing',zeroblob(32),'call',0",
            ),
            (
                "lookup",
                "'structural_recovered_inventory'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "lookup",
                "'rust_copy_absence'",
                "subject,digest,copy_owning_unit,copy_target_unit,copy_module_path,copy_target_identity_digest,copy_census_version,copy_config_digest,copy_producer_digest",
                "zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),'a',zeroblob(32),1,zeroblob(32),zeroblob(32)",
            ),
            (
                "lookup",
                "'external_selection'",
                "rel_path,name,digest",
                "'a.rs','Thing',zeroblob(32)",
            ),
            (
                "file",
                "NULL",
                "languages,rel_path,blob_oid",
                "'rust','a.rs','1111111111111111111111111111111111111111'",
            ),
            ("path_absent", "NULL", "languages,rel_path", "'rust','a.rs'"),
            ("scope", "NULL", "languages,digest", "'rust',zeroblob(32)"),
            ("models", "NULL", "digest", "zeroblob(32)"),
            ("configuration", "NULL", "digest", "zeroblob(32)"),
            ("epoch", "NULL", "digest", "zeroblob(32)"),
            (
                "policy",
                "NULL",
                "subject,digest",
                "zeroblob(32),zeroblob(32)",
            ),
            ("index", "'definitions'", "index_key", "x'01'"),
            ("artifact", "'semantic_ir'", "subject", "zeroblob(32)"),
        ];
        for table in ["policy_read_keys", "class_set_summary_reads"] {
            for (id, (kind, family, columns, values)) in fixtures.iter().enumerate() {
                if table == "class_set_summary_reads" && *family == "'rust_copy_absence'" {
                    continue; // This ledger has never admitted the Copy question.
                }
                let (ids, ids_values) = if table == "policy_read_keys" {
                    ("read_id", format!("{}", id + 100))
                } else {
                    ("summary_id,read_ordinal", format!("44,{id}"))
                };
                let sql = format!(
                    "INSERT INTO {table}({ids},key_digest,kind,family,{columns}) VALUES({ids_values},randomblob(32),'{kind}',{family},{values})"
                );
                conn.execute_batch(&sql)
                    .unwrap_or_else(|err| panic!("{sql}: {err}"));
            }
        }
        let rows = |table: &str| {
            let mut stmt = conn
                .prepare(&format!("SELECT * FROM {table} ORDER BY 1,2"))
                .unwrap();
            let width = stmt.column_count();
            stmt.query_map([], |row| {
                (0..width)
                    .map(|i| row.get::<_, rusqlite::types::Value>(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };
        let before = [rows("policy_read_keys"), rows("class_set_summary_reads")];
        conn.execute_batch(
            POST_BASELINE_MIGRATIONS
                .iter()
                .find(|m| m.version == 299)
                .unwrap()
                .sql,
        )
        .unwrap();
        assert_eq!(
            before,
            [rows("policy_read_keys"), rows("class_set_summary_reads")]
        );
    }

    #[test]
    #[hardwon("#10952: Rust inventory Name questions require aligned Rust-only ledger checks")]
    fn migration_299_inventory_name_checks_in_both_ledgers() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(CURRENT_FRESH_SCHEMA_SQL).unwrap();
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        for table in ["policy_read_keys", "class_set_summary_reads"] {
            let (ids, values) = if table == "policy_read_keys" {
                ("", "")
            } else {
                ("summary_id,read_ordinal,", "1,0,")
            };
            for bound_family in [
                "rust_bound_trait_impl_inventory",
                "rust_traits_implemented_by_inventory",
            ] {
                let bound = format!(
                    "INSERT INTO {table}({ids}key_digest,kind,family,languages,rel_path,blob_oid,start_byte,end_byte,digest) VALUES({values}randomblob(32),'lookup','{bound_family}','rust','a.rs','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',4294967295,4294967295,zeroblob(32))"
                );
                conn.execute_batch(&bound).unwrap();
                conn.execute_batch(&format!("DELETE FROM {table}")).unwrap();
                for malformed in [
                    bound.replace("'rust'", "'go'"),
                    bound.replace("'a.rs'", "NULL"),
                    bound.replace("4294967295", "4294967296"),
                    bound.replace("4294967295,4294967295", "0,1"),
                    bound.replace("'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'", "NULL"),
                ] {
                    assert!(
                        conn.execute_batch(&malformed).is_err(),
                        "{table}: {malformed}"
                    );
                }
            }
            for family in [
                "rust_unresolved_trait_impl_inventory",
                "rust_module_import_candidate_inventory",
                "rust_identifier_occurrence_inventory",
                "rust_alias_blob_inventory",
                "rust_macro_expansion_inventory",
            ] {
                let sql = format!(
                    "INSERT INTO {table}({ids}key_digest,kind,family,languages,name,digest) VALUES({values}randomblob(32),'lookup','{family}','rust','Trait',zeroblob(32))"
                );
                conn.execute_batch(&sql).unwrap();
                conn.execute_batch(&format!("DELETE FROM {table}")).unwrap();
                for malformed in [
                    sql.replace("'Trait'", "NULL"),
                    sql.replace("'rust'", "'java'"),
                    sql.replace("name,digest", "name,rel_path,digest")
                        .replace("'Trait',", "'Trait','a.rs',"),
                ] {
                    let err = conn.execute_batch(&malformed).unwrap_err();
                    assert!(
                        err.to_string().contains("CHECK constraint failed"),
                        "{table}: {err}"
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon("#9559: summary receipts rejected name-only provider inventory questions")]
    fn lookup_shape_migration_preserves_rows_and_admits_name_only_lookup() {
        let predecessor = test_pre_lookup_question_shapes_migration_version();
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|m| m.version <= predecessor)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        conn.execute_batch("INSERT INTO class_set_summary_reads(summary_id,read_ordinal,key_digest,kind,digest) VALUES(1,0,zeroblob(32),'models',zeroblob(32))").unwrap();
        let insert = "INSERT INTO class_set_summary_reads(summary_id,read_ordinal,key_digest,kind,family,name,digest) VALUES(1,1,randomblob(32),'lookup','derivation:jvm_external_provider_inventory:v1','provider',zeroblob(32))";
        assert!(conn.execute_batch(insert).is_err());
        conn.execute_batch(
            POST_BASELINE_MIGRATIONS
                .iter()
                .find(|m| {
                    m.sql
                        .contains("CREATE TABLE jvm_external_inventory_generation(")
                })
                .unwrap()
                .sql,
        )
        .unwrap();
        let generation: i64 = conn
            .query_row(
                "SELECT generation FROM jvm_external_inventory_generation WHERE id=0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(generation, 0);
        conn.execute_batch(insert).unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM class_set_summary_reads WHERE kind='models' AND digest=zeroblob(32)", [], |row| row.get(0)).unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn publication_read_columns_reject_malformed_rows_in_both_general_ledgers() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(CURRENT_FRESH_SCHEMA_SQL).unwrap();
        // These isolated CHECK probes have no owning summary row.
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        for table in ["policy_read_keys", "class_set_summary_reads"] {
            let prefix = if table == "policy_read_keys" {
                ""
            } else {
                "summary_id,read_ordinal,"
            };
            let values = if table == "policy_read_keys" {
                ""
            } else {
                "1,0,"
            };
            let insert = |extra_columns: &str, extra_values: &str| {
                format!(
                    "INSERT INTO {table}({prefix}key_digest,kind,family,languages,rel_path,subject,digest,parse_variant_kind{extra_columns}) VALUES({values}zeroblob(32),'lookup','stored_semantic_ir_publication','raw-go','src/a.go',zeroblob(32),zeroblob(32),'empty'{extra_values})"
                )
            };
            conn.execute_batch(&insert("", "")).unwrap();
            conn.execute_batch(&format!("DELETE FROM {table}")).unwrap();
            for (columns, values) in [
                (",parse_variant_digest", ",zeroblob(32)"),
                (",blob_oid", ",'0123456789012345678901234567890123456789'"),
                (",name", ",'unrelated'"),
            ] {
                assert!(
                    conn.execute_batch(&insert(columns, values)).is_err(),
                    "{table} {columns}"
                );
            }
            let other =
                insert("", "").replace("'stored_semantic_ir_publication'", "'procedure_summary'");
            assert!(conn.execute_batch(&other).is_err(), "{table} other family");
        }
    }

    #[test]
    fn migration_279_preserves_existing_general_ledger_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 279)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        // Preserve the ledger rows independently of their owners in this DDL test.
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        conn.execute_batch("INSERT INTO policy_read_keys(key_digest,kind,digest) VALUES(zeroblob(32),'models',zeroblob(32));
            INSERT INTO class_set_summary_reads(summary_id,read_ordinal,key_digest,kind,digest) VALUES(1,0,zeroblob(32),'models',zeroblob(32));").unwrap();
        conn.execute_batch(
            POST_BASELINE_MIGRATIONS
                .iter()
                .find(|migration| migration.version == 279)
                .unwrap()
                .sql,
        )
        .unwrap();
        for table in ["policy_read_keys", "class_set_summary_reads"] {
            let count: i64 = conn
                .query_row(
                    &format!(
                        "SELECT COUNT(*) FROM {table} WHERE kind='models' AND digest=zeroblob(32)"
                    ),
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "{table}");
        }
    }
    use brokk_bifrost_test_macros::hardwon;
    // The EXPLAIN QUERY PLAN pins below run their assertions once against a
    // database with no planner statistics and once with the statistics
    // captured from real corpus stores, because production carries the latter
    // (issue #3016).
    use crate::cache_gc::PlannerStatisticsState;

    #[test]
    #[hardwon("#11535: independent template destinations inherited one publication nonce")]
    fn a_store_seeded_from_the_template_matches_a_store_opened_without_one() {
        let temp = tempfile::tempdir().unwrap();
        // The template builders open with SQLITE_OPEN_NOFOLLOW, which rejects a
        // symlink anywhere in the path, and production passes canonical paths.
        // macOS temp directories live under /var -> /private/var (#4604).
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let template_dir = root.join("templates");
        // The reference never touches a template: the ordinary open configures
        // and migrates the new file itself. It gets its own directory so that
        // the open's neighbour-store import and cleanup see nothing else.
        let reference = root.join("untemplated").join(cache_db_file_name());
        drop(open_unified_connection_with_template_dir(&reference, None).unwrap());

        // The first store builds and publishes the template; the second copies it.
        let first = root.join("first.db");
        let second = root.join("second.db");
        assert!(seed_new_store_from_template(&first, Some(&template_dir)).unwrap());
        assert!(seed_new_store_from_template(&second, Some(&template_dir)).unwrap());
        assert!(!seed_new_store_from_template(&second, Some(&template_dir)).unwrap());
        let template_entries = std::fs::read_dir(&template_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            template_entries,
            vec![STORE_TEMPLATE.file_name().to_owned()]
        );

        let describe = |path: &Path| {
            let conn = Connection::open(path).unwrap();
            let pragmas =
                ["page_size", "auto_vacuum", "journal_mode", "user_version"].map(|pragma| {
                    conn.query_row(&format!("PRAGMA {pragma}"), [], |row| {
                        row.get::<_, Value>(0)
                    })
                    .unwrap()
                });
            let tables = user_schema_objects(&conn)
                .unwrap()
                .into_iter()
                .filter(|(object_type, _)| object_type == "table")
                .map(|(_, name)| {
                    let rows: i64 = conn
                        .query_row(
                            &format!("SELECT COUNT(*) FROM {}", quote_sqlite_identifier(&name)),
                            [],
                            |row| row.get(0),
                        )
                        .unwrap();
                    (name, rows)
                })
                .collect::<Vec<_>>();
            (
                pragmas,
                schema_object_definitions_sha256(&conn).unwrap(),
                tables,
            )
        };
        let expected = describe(&reference);
        // Fixed values, so that a defect both paths share still fails: 32 KiB
        // pages, incremental auto-vacuum, WAL.
        assert_eq!(
            expected.0[..3],
            [
                Value::Integer(32 * 1024),
                Value::Integer(2),
                Value::Text("wal".to_owned())
            ]
        );
        assert_eq!(expected.1, CURRENT_SCHEMA_OBJECTS_SHA256);
        for seeded in [&first, &second] {
            assert_eq!(describe(seeded), expected, "{}", seeded.display());
            let mut conn = Connection::open(seeded).unwrap();
            migrate(&mut conn).unwrap();
            assert!(current_schema_is_valid(&conn).unwrap());
        }
        let template = Connection::open(template_dir.join(STORE_TEMPLATE.file_name())).unwrap();
        assert!(matches!(
            publication_lineage::require_publication_nonce(&template),
            Err(publication_lineage::PublicationLineageError::Unminted)
        ));
        let mut nonces = HashSet::new();
        for path in [&reference, &first, &second] {
            let mut conn = Connection::open(path).unwrap();
            let nonce = publication_lineage::require_publication_nonce(&conn).unwrap();
            assert!(
                nonces.insert(nonce),
                "independent destinations shared lineage"
            );
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            assert!(
                mint_publication_nonce(&tx).is_err(),
                "mint must not be idempotent"
            );
            tx.commit().unwrap();
            conn.execute(
                "UPDATE blob_publication_witness_sequence SET next_witness = next_witness + 7",
                [],
            )
            .unwrap();
            drop(conn);
            let reopened = open_unified_connection_with_template_dir(path, None).unwrap();
            assert_eq!(
                publication_lineage::require_publication_nonce(&reopened).unwrap(),
                nonce
            );
            assert_eq!(
                reopened
                    .query_row(
                        "SELECT next_witness FROM blob_publication_witness_sequence",
                        [],
                        |row| row.get::<_, i64>(0)
                    )
                    .unwrap(),
                8
            );
        }
        let raced = root.join("raced.db");
        let winner_nonce =
            publication_lineage::require_publication_nonce(&Connection::open(&reference).unwrap())
                .unwrap();
        let published = crate::sqlite_template::seed_missing_database_with_finalizer(
            &raced,
            Some(&template_dir),
            &STORE_TEMPLATE,
            build_store_template,
            |stage| {
                finalize_new_store(stage)?;
                // A separate creator wins while this copy is still private.
                std::fs::copy(&reference, &raced).map_err(|error| error.to_string())?;
                Ok(())
            },
        )
        .unwrap();
        assert!(!published);
        assert_eq!(
            publication_lineage::require_publication_nonce(&Connection::open(&raced).unwrap())
                .unwrap(),
            winner_nonce
        );
    }

    #[test]
    fn residual_conversion_migration_preserves_gap_rows_and_bounds() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 178)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 177).unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'rust', 0)",
            ["a".repeat(40)],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO semantic_ir_publications(blob_id, lang, producer_epoch,
             content_digest, source_bytes, outcome, procedure_count, logical_rows,
             payload_bytes, go_predeclared_builtins, publication_state)
             VALUES(?1, 'rust', 'fixture', zeroblob(32), 0, 0, 1, 1, 0, jsonb('[]'), 'complete')",
            [blob_id],
        )
        .unwrap();
        let insert = "INSERT INTO semantic_ir_gaps(blob_id, procedure, gap, point,
             subject, capability, impacts, kind, discharge, detail, source, evidence)
             VALUES(?1, 0, ?2, 0, 0, 12, 1, 1, ?3, 0, 0, 0)";
        conn.execute(insert, rusqlite::params![blob_id, 0, 12])
            .unwrap();
        assert!(
            conn.execute(insert, rusqlite::params![blob_id, 1, 13])
                .is_err()
        );
        conn.execute_batch(include_str!(
            "../migrations/cache/0178-semantic-ir-residual-conversion.sql"
        ))
        .unwrap();
        conn.execute(insert, rusqlite::params![blob_id, 1, 13])
            .unwrap();
        assert!(
            conn.execute(insert, rusqlite::params![blob_id, 2, 14])
                .is_err()
        );
        let rows = conn
            .prepare("SELECT gap, discharge FROM semantic_ir_gaps ORDER BY gap")
            .unwrap()
            .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(rows, vec![(0, 12), (1, 13)]);
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0
        );
        conn.execute(
            "DELETE FROM semantic_ir_publications WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap();
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM semantic_ir_gaps", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn bounded_tree_listing_upgrade_keeps_exact_certificates() {
        // A store from before 0469 holds exact-rows certificates. The upgrade
        // reads them as certificates with no bounded-tree record.
        let conn = test_connection_through_migration(447);
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute(
            "INSERT INTO rust_source_listing_certificates
             (workspace_id,lang,generation,revision,derivation_identity,complete)
             VALUES ('w','rust',1,1,zeroblob(32),0)",
            [],
        )
        .unwrap();
        let migration = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| migration.version == 469)
            .expect("bounded-tree listing migration");
        conn.execute_batch(migration.sql).unwrap();
        let (tree, digest): (Option<Vec<u8>>, Option<Vec<u8>>) = conn
            .query_row(
                "SELECT bounded_tree_oid, materialized_digest
                 FROM rust_source_listing_certificates",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((tree, digest), (None, None));
        let materialized: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM rust_source_listing_materialized",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(materialized, 0);
        // The record's constraints: a 20-byte tree id and a 32-byte digest.
        assert!(
            conn.execute(
                "UPDATE rust_source_listing_certificates
                 SET bounded_tree_oid = zeroblob(7), materialized_digest = zeroblob(32)",
                [],
            )
            .is_err(),
            "a tree id is 20 or 32 bytes"
        );
        conn.execute(
            "UPDATE rust_source_listing_certificates
             SET bounded_tree_oid = zeroblob(20), materialized_digest = zeroblob(32)",
            [],
        )
        .unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        conn.execute(
            "INSERT INTO rust_source_listing_materialized
             VALUES ('w','rust',1,1,'materialized','src/lib.rs')",
            [],
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO rust_source_listing_materialized
                 VALUES ('w','rust',1,1,'nonsense','src/x.rs')",
                [],
            )
            .is_err(),
            "the role is one of the three kinds"
        );
    }

    #[test]
    #[hardwon("#9925: guarded-pattern migration omitted the candidate gap column")]
    fn guarded_pattern_gap_upgrade_preserves_both_namespaces() {
        // Start after the registered prerequisites, retaining raw identities
        // and the historical publication lineage through 0423.
        let conn = test_connection_through_migration(423);
        // The historical constructor mints in 0264; 0411 preserves that installed
        // lineage. A NULL-only constructor mint must not run on this existing store.
        let nonce = publication_lineage::require_publication_nonce(&conn).unwrap();
        for (table, column) in [
            ("csharp_compilation_sets", "derivation_identity"),
            ("go_context_selections", "derivation_identity"),
            ("jvm_context_revisions", "derivation_identity"),
            ("resolution_unit_summaries", "derivation_identity"),
            ("rust_source_listing_certificates", "derivation_identity"),
            ("jvm_external_provider_publications", "projection_identity"),
            ("rust_crate_reconciliations", "derivation_identity"),
        ] {
            assert_eq!(
                conn.query_row(
                    "SELECT type FROM pragma_table_info(?1) WHERE name = ?2",
                    rusqlite::params![table, column],
                    |row| row.get::<_, String>(0),
                )
                .unwrap(),
                "BLOB",
                "pre-422 raw identity in {table}"
            );
        }
        let before = schema_object_definitions(&conn).unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'rust', 0)",
            ["a".repeat(40)],
        )
        .unwrap();
        let blob = conn.last_insert_rowid();
        conn.execute("INSERT INTO semantic_ir_publications(blob_id, lang, producer_epoch, content_digest, source_bytes, outcome, procedure_count, logical_rows, payload_bytes, go_predeclared_builtins, publication_state) VALUES(?1, 'rust', 'fixture', zeroblob(32), 0, 0, 0, 2, 4, jsonb('[]'), 'complete')", [blob]).unwrap();
        let tables = [
            "semantic_ir_guarded_pattern_projections",
            "candidate_macro_semantic_ir_guarded_pattern_projections",
        ];
        for table in tables {
            for ordinal in [0, 1] {
                conn.execute(
                    &format!("INSERT INTO {table} VALUES(?1, 0, ?2, 0, 0, 0, 0, 0, 1, 0)"),
                    rusqlite::params![blob, ordinal],
                )
                .unwrap();
            }
        }
        let (migration_version, migration_sql) = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| migration.version == 424)
            .map(|migration| (migration.version, migration.sql))
            .expect("guarded-pattern gap migration");
        assert!(
            conn.pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
                .unwrap()
        );
        conn.execute_batch(migration_sql)
            .expect("apply guarded-pattern gap migration with foreign keys enabled");
        conn.pragma_update(None, "user_version", migration_version)
            .unwrap();
        assert_eq!(cache_migration_version(&conn).unwrap(), migration_version);
        assert_eq!(
            publication_lineage::require_publication_nonce(&conn).unwrap(),
            nonce
        );
        for table in tables {
            assert_eq!(
                conn.query_row(
                    &format!("SELECT count(*) FROM {table} WHERE gap IS NULL"),
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                2
            );
            conn.execute(&format!("UPDATE {table} SET gap = 7 WHERE ordinal = 0"), [])
                .unwrap();
            assert_eq!(
                conn.query_row(
                    &format!("SELECT gap FROM {table} WHERE ordinal = 0"),
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                7
            );
            assert!(
                conn.execute(&format!("UPDATE {table} SET gap = 7 WHERE ordinal = 1"), [])
                    .is_err()
            );
            assert!(
                conn.execute(
                    &format!("UPDATE {table} SET gap = -1 WHERE ordinal = 1"),
                    []
                )
                .is_err()
            );
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                2
            );
        }
        // Reverse in migration order, retaining the legacy rows and schema.
        for (table, index) in [
            (tables[1], "candidate_macro_semantic_ir_guarded_pattern_gap"),
            (tables[0], "semantic_ir_guarded_pattern_gap"),
        ] {
            conn.execute_batch(&format!(
                "DROP INDEX {index}; ALTER TABLE {table} DROP COLUMN gap;"
            ))
            .unwrap();
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                2
            );
        }
        assert_eq!(schema_object_definitions(&conn).unwrap(), before);
    }

    #[test]
    fn candidate_macro_migration_preserves_rows_and_publication_lifetime() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 314) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'rust', 0)",
            ["a".repeat(40)],
        )
        .unwrap();
        let blob = conn.last_insert_rowid();
        conn.execute("INSERT INTO semantic_ir_publications(blob_id, lang, producer_epoch, content_digest, source_bytes, outcome, procedure_count, logical_rows, payload_bytes, go_predeclared_builtins, publication_state) VALUES(?1, 'rust', 'fixture', zeroblob(32), 0, 0, 0, 2, 4, jsonb('[]'), 'complete')", [blob]).unwrap();
        conn.execute(
            "INSERT INTO semantic_ir_texts VALUES(?1, 0, 'base')",
            [blob],
        )
        .unwrap();
        let before = raw_schema_object_definitions(&conn).unwrap();
        let candidate_macro_migration = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| migration.version == 314)
            .unwrap();
        conn.execute_batch(candidate_macro_migration.sql).unwrap();
        let after = raw_schema_object_definitions(&conn).unwrap();
        for object in before {
            assert!(
                after.contains(&object),
                "existing object changed: {object:?}"
            );
        }
        assert_eq!(
            conn.query_row(
                "SELECT text FROM semantic_ir_texts WHERE blob_id=?1",
                [blob],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "base"
        );
        let guarded_tables = conn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'candidate_macro_semantic_ir_*' ORDER BY name").unwrap().query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert_eq!(guarded_tables.len(), 50);
        for guarded in &guarded_tables {
            if guarded == "candidate_macro_semantic_ir_candidates" {
                continue;
            }
            let base = guarded.strip_prefix("candidate_macro_").unwrap();
            let columns = |name: &str| {
                conn.prepare(&format!(
                    "SELECT name,type,\"notnull\",dflt_value,pk FROM pragma_table_info('{name}')"
                ))
                .unwrap()
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
            };
            assert_eq!(columns(guarded), columns(base), "{guarded}");
        }
        conn.execute(
            "INSERT INTO candidate_macro_semantic_ir_texts VALUES(?1, 0, 'alternate')",
            [blob],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM semantic_ir_publications WHERE blob_id=?1",
            [blob],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM candidate_macro_semantic_ir_texts",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        conn.execute("INSERT INTO semantic_ir_publications(blob_id, lang, producer_epoch, content_digest, source_bytes, outcome, procedure_count, logical_rows, payload_bytes, go_predeclared_builtins, publication_state) VALUES(?1, 'rust', 'fixture', zeroblob(32), 0, 0, 0, 1, 0, jsonb('[]'), 'complete')", [blob]).unwrap();
        conn.execute(
            "INSERT INTO candidate_macro_semantic_ir_texts VALUES(?1, 0, 'alternate')",
            [blob],
        )
        .unwrap();
        conn.execute("DELETE FROM blobs WHERE id=?1", [blob])
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM candidate_macro_semantic_ir_texts",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
                .get::<_, i64>(
                0
            ))
            .unwrap(),
            0
        );
    }

    fn current_rust_connection() -> Connection {
        let mut connection = Connection::open_in_memory().expect("open in-memory cache DB");
        configure_connection(&mut connection).expect("configure cache DB");
        migrate(&mut connection).expect("migrate cache DB");
        connection
    }

    fn seal_rust_source_manifest(conn: &Connection, blob_id: i64) -> rusqlite::Result<usize> {
        conn.execute(
            "UPDATE source_fact_manifests
                SET publication_state = 'complete'
              WHERE blob_id = ?1",
            [blob_id],
        )
    }

    #[cfg(unix)]
    fn assert_elevated_permission_advice(error: &str, path: &Path) {
        assert!(
            error.contains(&path.display().to_string())
                && error.contains("elevated filesystem permissions"),
            "{error}"
        );
    }

    /// Whether this process's own writes are constrained by the target
    /// directory's mode bits, probed exactly as [`cache_write_denial`] probes a
    /// denial. uid 0 and processes holding CAP_DAC_OVERRIDE bypass the 0o555
    /// injection the permission tests use, so the denial cannot be injected for
    /// them and those tests are not applicable (issue #5090).
    #[cfg(unix)]
    fn mode_bits_deny_writes(directory: &Path) -> bool {
        tempfile::NamedTempFile::new_in(directory).is_err()
    }

    #[path = "closed_version_reclaim_migration.rs"]
    mod closed_version_reclaim_migration;
    #[path = "cpp_class_templates.rs"]
    mod cpp_class_templates;
    #[path = "csharp_compilation_migration.rs"]
    mod csharp_compilation_migration;
    #[path = "foreign_key_lookup_plans.rs"]
    mod foreign_key_lookup_plans;
    #[path = "policy_unit_operands.rs"]
    mod policy_unit_operands;
    #[path = "resolution_schema.rs"]
    mod resolution_schema;
    #[path = "rust_crate_rows.rs"]
    mod rust_crate_rows;
    #[path = "rust_item_macros.rs"]
    mod rust_item_macros;
    #[path = "workspace_fact_family.rs"]
    mod workspace_fact_family;

    #[path = "rust_macro_contexts.rs"]
    mod rust_macro_contexts;
    #[path = "rust_type_forms.rs"]
    mod rust_type_forms;
    #[path = "source_import_path_availability.rs"]
    mod source_import_path_availability;

    /// A database with no Bifrost schema in it, in the store's own shape:
    /// incremental auto-vacuum, WAL, and one transaction that frees pages.
    fn synthetic_store_with_free_pages(path: &Path, page_size: u32) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "page_size", page_size).unwrap();
        conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")
            .unwrap();
        let journal_mode: String = conn
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .unwrap();
        assert_eq!(journal_mode, "wal");
        // The page size and auto-vacuum mode only take effect once the file has
        // a header to hold them.
        conn.execute_batch("VACUUM;").unwrap();
        populate_store_with_free_pages(&conn);
        conn
    }

    fn populate_store_with_free_pages(conn: &Connection) -> i64 {
        let filler = "x".repeat(2000);
        let mut sql = String::from("BEGIN;");
        for table in 0..40 {
            sql.push_str(&format!(
                "CREATE TABLE t{table}(a TEXT); INSERT INTO t{table}(a) VALUES('{filler}');"
            ));
        }
        for table in 0..40 {
            sql.push_str(&format!("DROP TABLE t{table};"));
        }
        sql.push_str("COMMIT;");
        conn.execute_batch(&sql).unwrap();
        let free: i64 = conn
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .unwrap();
        assert!(free > 0, "the workload must leave pages on the freelist");
        free
    }

    /// The tripwire for the upstream defect the store used to be exposed to. A
    /// bundled SQLite built without `SQLITE_SECURE_DELETE` cannot checkpoint a
    /// WAL database that has a non-empty freelist under incremental
    /// auto-vacuum, on every release from 3.45.0 through 3.53.4, and this
    /// connection is raw so it still meets that condition.
    ///
    /// If the first half of this test fails, the upstream condition is gone and
    /// the `secure_delete` pragma in `configure_connection_after_busy_timeout`
    /// is no longer load-bearing -- it can go back to being a free choice, and
    /// its own test with it. If the second half fails, draining no longer
    /// clears the state.
    ///
    /// `store_connection_configuration_checkpoints_a_store_with_free_pages` is
    /// the other half: it asserts that the store's own connections do not meet
    /// the condition at all.
    #[test]
    fn free_pages_under_incremental_auto_vacuum_still_break_wal_checkpoints() {
        let temp = tempfile::tempdir().unwrap();
        for (index, page_size) in [4096u32, 32768].into_iter().enumerate() {
            let undrained = temp.path().join(format!("undrained{index}.db"));
            let conn = synthetic_store_with_free_pages(&undrained, page_size);
            let blocked = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                row.get::<_, i64>(0)
            });
            let error = blocked.expect_err(&format!(
                "SQLite {} checkpointed a {page_size}-byte-page store with free pages: \
                 the defect drain_free_pages works around is fixed, so delete it",
                rusqlite::version()
            ));
            assert!(
                matches!(
                    error.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseCorrupt)
                ),
                "unexpected checkpoint failure: {error:?}"
            );

            let drained = temp.path().join(format!("drained{index}.db"));
            let conn = synthetic_store_with_free_pages(&drained, page_size);
            drain_free_pages(&conn).unwrap();
            let busy = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap();
            assert_eq!(busy, 0, "the drained store must checkpoint");
        }
    }

    /// The store's own write-connection configuration must not meet the
    /// condition the tripwire above pins: a transaction that leaves a
    /// non-empty freelist must still checkpoint, undrained (issue #2789).
    #[test]
    fn store_connection_configuration_checkpoints_a_store_with_free_pages() {
        let temp = tempfile::tempdir().unwrap();
        for (index, page_size) in [4096u32, 32768].into_iter().enumerate() {
            let path = temp.path().join(format!("configured{index}.db"));
            let mut conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "page_size", page_size).unwrap();
            configure_connection(&mut conn).unwrap();
            let secure_delete: i64 = conn
                .query_row("PRAGMA secure_delete", [], |row| row.get(0))
                .unwrap();
            assert_eq!(
                secure_delete, 1,
                "the store's connections must run full secure-delete, not OFF (0) or FAST (2)"
            );
            let auto_vacuum: i64 = conn
                .query_row("PRAGMA auto_vacuum", [], |row| row.get(0))
                .unwrap();
            assert_eq!(auto_vacuum, 2, "the workload needs incremental auto-vacuum");

            let free = populate_store_with_free_pages(&conn);

            let busy = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap_or_else(|error| {
                    panic!(
                        "a {page_size}-byte-page store configured the production way must \
                         checkpoint with {free} free pages, on SQLite {}: {error}",
                        rusqlite::version()
                    )
                });
            assert_eq!(busy, 0, "the checkpoint must complete");
        }
    }

    #[test]
    fn writer_policy_limits_and_truncates_the_wal() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(cache_db_file_name());
        let conn = open_unified_connection(&path).unwrap();
        assert_eq!(
            conn.query_row("PRAGMA journal_size_limit", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            WAL_JOURNAL_SIZE_LIMIT_BYTES
        );
        // A write burst rather than one row: the close boundary has to bound
        // the WAL a real build leaves behind, not only a single frame.
        conn.execute_batch("BEGIN").unwrap();
        {
            let mut insert = conn
                .prepare(
                    "INSERT INTO blobs(blob_oid, lang, generation)
                     VALUES(printf('%040x', ?1), 'rust', 0)",
                )
                .unwrap();
            for row in 0..5_000 {
                insert.execute([row]).unwrap();
            }
        }
        conn.execute_batch("COMMIT").unwrap();
        let wal = store_file_with_suffix(&path, "-wal");
        let burst_bytes = std::fs::metadata(&wal).unwrap().len();
        assert!(
            burst_bytes > 64 * 1024,
            "the burst must leave a multi-page WAL behind: {burst_bytes} bytes"
        );

        checkpoint_wal_for_close(&conn).unwrap();

        let closed_bytes = std::fs::metadata(wal).unwrap().len();
        assert!(
            closed_bytes <= u64::try_from(WAL_JOURNAL_SIZE_LIMIT_BYTES).unwrap(),
            "the close checkpoint must bound the WAL: {closed_bytes} bytes"
        );
        assert_eq!(closed_bytes, 0, "a TRUNCATE checkpoint empties the WAL");
    }

    #[test]
    fn close_checkpoint_reports_an_active_reader_and_succeeds_after_release() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(cache_db_file_name());
        let writer = open_unified_connection(&path).unwrap();
        writer
            .execute(
                "INSERT INTO blobs(blob_oid, lang, generation)
                 VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0)",
                [],
            )
            .unwrap();
        checkpoint_wal_for_close(&writer).unwrap();

        let reader = open_readonly_connection(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        assert_eq!(
            reader
                .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        writer
            .execute(
                "INSERT INTO blobs(blob_oid, lang, generation)
                 VALUES('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'rust', 0)",
                [],
            )
            .unwrap();

        let checkpoint = checkpoint_wal_for_close(&writer).unwrap();
        assert!(
            matches!(checkpoint, CloseCheckpoint::Deferred { .. }),
            "{checkpoint:?}"
        );
        assert_eq!(
            reader
                .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1,
            "deferring truncation preserves the active snapshot"
        );
        reader.execute_batch("ROLLBACK").unwrap();
        assert_eq!(
            checkpoint_wal_for_close(&writer).unwrap(),
            CloseCheckpoint::Complete
        );
    }

    #[test]
    #[hardwon(
        "52536713ff40: shutdown checkpoint contention must defer only truncation and restore the busy timeout"
    )]
    fn close_checkpoint_preserves_sqlite_errors_and_restores_busy_timeout() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(cache_db_file_name());
        let writer = open_unified_connection(&path).unwrap();
        writer.busy_timeout(Duration::from_millis(123)).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let error = checkpoint_wal_for_close(&writer).unwrap_err();
        assert!(error.contains("SQLite error"), "{error}");
        assert_eq!(
            writer
                .query_row("PRAGMA busy_timeout", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            123
        );
        writer.execute_batch("ROLLBACK").unwrap();
        assert_eq!(
            checkpoint_wal_for_close(&writer).unwrap(),
            CloseCheckpoint::Complete
        );
    }

    #[test]
    fn opening_current_store_removes_idle_subfloor_stores_and_build_locks() {
        let temp = tempfile::tempdir().unwrap();
        for version in [62, 116] {
            let store = temp.path().join(cache_db_file_name_for_version(version));
            let connection = Connection::open(&store).unwrap();
            connection
                .execute_batch("CREATE TABLE obsolete(value TEXT) STRICT;")
                .unwrap();
            connection
                .pragma_update(None, "user_version", version)
                .unwrap();
            drop(connection);
            std::fs::write(
                store_file_with_suffix(&store, INITIAL_BUILD_LOCK_SUFFIX),
                b"",
            )
            .unwrap();
            for suffix in [
                crate::cache_gc::BUILD_LOCK_HOLDER_SUFFIX,
                crate::cache_gc::BUILD_LOCK_HOLDER_MARK_SUFFIX,
            ] {
                std::fs::write(store_file_with_suffix(&store, suffix), b"").unwrap();
            }
        }

        let current = temp.path().join(cache_db_file_name());
        let connection = open_unified_connection(&current).unwrap();
        assert!(current_schema_is_valid(&connection).unwrap());
        for version in [62, 116] {
            let store = temp.path().join(cache_db_file_name_for_version(version));
            assert!(!store.exists(), "obsolete schema {version} survived open");
            assert!(!store_file_with_suffix(&store, INITIAL_BUILD_LOCK_SUFFIX).exists());
            for suffix in [
                crate::cache_gc::BUILD_LOCK_HOLDER_SUFFIX,
                crate::cache_gc::BUILD_LOCK_HOLDER_MARK_SUFFIX,
            ] {
                assert!(!store_file_with_suffix(&store, suffix).exists(), "{suffix}");
            }
        }
    }

    #[test]
    fn opening_current_store_preserves_a_locked_subfloor_store() {
        let temp = tempfile::tempdir().unwrap();
        let obsolete = temp.path().join(cache_db_file_name_for_version(116));
        Connection::open(&obsolete)
            .unwrap()
            .execute_batch("CREATE TABLE obsolete(value TEXT) STRICT;")
            .unwrap();
        let lock_path = store_file_with_suffix(&obsolete, INITIAL_BUILD_LOCK_SUFFIX);
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        lock.lock().unwrap();

        let current = temp.path().join(cache_db_file_name());
        let connection = open_unified_connection(&current).unwrap();

        assert!(current_schema_is_valid(&connection).unwrap());
        assert!(obsolete.exists());
        assert!(lock_path.exists());
        lock.unlock().unwrap();
    }

    #[test]
    #[hardwon(
        "33617a10c849: version-keyed cache databases orphaned their staging, and sharing one directory exposed caller-owned directories"
    )]
    fn delete_store_defers_busy_rust_staging_and_retires_it_on_retry() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().canonicalize().unwrap();
        let store = parent.join(cache_db_file_name_for_version(116));
        Connection::open(&store)
            .unwrap()
            .execute_batch("CREATE TABLE obsolete(value TEXT) STRICT;")
            .unwrap();
        let staging = rust_summary_staging_directory(&store);
        std::fs::create_dir(&staging).unwrap();
        let marker = staging.join(RUST_SUMMARY_STAGING_MARKER);
        File::create_new(&marker).unwrap();
        let abandoned = staging.join("pass-abandoned.sqlite");
        Connection::open(&abandoned)
            .unwrap()
            .execute_batch("CREATE TABLE staged(value);")
            .unwrap();
        let orphan_sidecar = staging.join("unit-abandoned.sqlite-journal");
        std::fs::write(&orphan_sidecar, b"abandoned").unwrap();
        let live = staging.join("unit-live.sqlite");
        let spool = Connection::open(&live).unwrap();
        spool
            .execute_batch("CREATE TABLE staged(value); BEGIN EXCLUSIVE;")
            .unwrap();
        let unrelated = parent.join("rust-summary-staging");
        std::fs::create_dir(&unrelated).unwrap();
        let unrelated_file = unrelated.join("pass-caller-owned.sqlite");
        std::fs::write(&unrelated_file, b"caller data").unwrap();

        let summary_path = store_file_with_suffix(&store, SUMMARY_PASS_LOCK_SUFFIX);
        let summary_lease = File::create(&summary_path).unwrap();
        summary_lease.try_lock().unwrap();
        let anchor = rust_summary_staging_ownership_anchor(&staging);
        let ownership = crate::cache_gc::AnalyzerCacheBuildLock::try_acquire(&anchor, "test")
            .unwrap()
            .unwrap();
        let lock = store_file_with_suffix(&anchor, INITIAL_BUILD_LOCK_SUFFIX);
        let assert_deferred = || {
            assert!(!delete_store_if_idle(&store).unwrap());
            for path in [
                &store,
                &staging,
                &marker,
                &abandoned,
                &orphan_sidecar,
                &live,
                &lock,
            ] {
                assert!(path.try_exists().unwrap(), "retirement removed {path:?}");
            }
        };
        // A pass that has started but has yet to reach the staging lock.
        assert_deferred();
        drop(summary_lease);
        // An active staging owner, then a spool that outlives lock ownership.
        assert_deferred();
        drop(ownership);
        assert_deferred();
        drop(spool);

        assert!(delete_store_if_idle(&store).unwrap());
        for path in [&store, &staging, &lock] {
            assert!(!path.try_exists().unwrap(), "retirement left {path:?}");
        }
        assert!(summary_path.try_exists().unwrap());
        assert_eq!(std::fs::read(unrelated_file).unwrap(), b"caller data");
    }

    #[test]
    #[hardwon(
        "9dde204c508d: staging retirement trusted a directory name and let an unrelated entry pin an expired store"
    )]
    fn delete_store_retires_only_marked_staging_files() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().canonicalize().unwrap();
        for (name, owned) in [("unmarked.db", false), ("marked.db", true)] {
            let store = parent.join(name);
            Connection::open(&store)
                .unwrap()
                .execute_batch("CREATE TABLE obsolete(value TEXT) STRICT;")
                .unwrap();
            let staging = rust_summary_staging_directory(&store);
            std::fs::create_dir(&staging).unwrap();
            let pass = staging.join("pass-abandoned.sqlite");
            Connection::open(&pass)
                .unwrap()
                .execute_batch("CREATE TABLE staged(value);")
                .unwrap();
            let marker = staging.join(RUST_SUMMARY_STAGING_MARKER);
            let unrelated = staging.join(".DS_Store");
            let anchor = rust_summary_staging_ownership_anchor(&staging);
            if owned {
                File::create_new(&marker).unwrap();
                std::fs::write(&unrelated, b"unrelated").unwrap();
                drop(
                    crate::cache_gc::AnalyzerCacheBuildLock::try_acquire(&anchor, "test")
                        .unwrap()
                        .unwrap(),
                );
            }

            assert!(delete_store_if_idle(&store).unwrap());
            assert!(!store.try_exists().unwrap());
            assert!(staging.is_dir());
            let mut remaining = std::fs::read_dir(&staging)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>();
            remaining.sort();
            if owned {
                assert_eq!(std::fs::read(&unrelated).unwrap(), b"unrelated");
                assert_eq!(remaining, [unrelated, marker]);
            } else {
                Connection::open_with_flags(&pass, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .unwrap()
                    .prepare("SELECT value FROM staged")
                    .unwrap();
                assert_eq!(remaining, [pass]);
            }
            for suffix in [
                INITIAL_BUILD_LOCK_SUFFIX,
                crate::cache_gc::BUILD_LOCK_HOLDER_SUFFIX,
                crate::cache_gc::BUILD_LOCK_HOLDER_MARK_SUFFIX,
            ] {
                assert!(
                    !store_file_with_suffix(&anchor, suffix)
                        .try_exists()
                        .unwrap()
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#15089: numbered fallback staging siblings must be registered on OPEN_STORES and retired with their store"
    )]
    fn delete_store_retires_numbered_rust_staging_fallback() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().canonicalize().unwrap();
        let store = parent.join(cache_db_file_name_for_version(116));
        {
            let conn = open_owned_sqlite(
                &store,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
            )
            .unwrap();
            conn.execute_batch("CREATE TABLE obsolete(value TEXT) STRICT;")
                .unwrap();
        }
        // Leave primary unmarked with a caller file that retirement must never touch.
        let primary = rust_summary_staging_directory(&store);
        std::fs::create_dir(&primary).unwrap();
        let caller_file = primary.join("pass-caller.sqlite");
        std::fs::write(&caller_file, b"caller").unwrap();

        // Create Bifrost-owned numbered fallback sibling `.1` with a live spool + ownership lock.
        let fallback = rust_summary_staging_directory_candidate(&store, 1);
        std::fs::create_dir(&fallback).unwrap();
        let marker = fallback.join(RUST_SUMMARY_STAGING_MARKER);
        File::create_new(&marker).unwrap();
        register_rust_summary_staging_directory(&store, &fallback);
        let anchor = rust_summary_staging_ownership_anchor(&fallback);
        let lock = rust_summary_staging_ownership_lock_path(&fallback);
        let ownership = crate::cache_gc::AnalyzerCacheBuildLock::try_acquire(&anchor, "test")
            .unwrap()
            .unwrap();
        assert!(is_open_store_file(&fallback));
        assert!(is_open_store_file(&lock));

        let live = fallback.join("unit-live.sqlite");
        let spool = Connection::open(&live).unwrap();
        spool
            .execute_batch("CREATE TABLE staged(value); BEGIN EXCLUSIVE;")
            .unwrap();

        // Busy ownership lock, then live spool, both defer retirement.
        assert!(!delete_store_if_idle(&store).unwrap());
        drop(ownership);
        assert!(!delete_store_if_idle(&store).unwrap());
        drop(spool);

        assert!(delete_store_if_idle(&store).unwrap());
        assert!(!store.try_exists().unwrap());
        assert!(!fallback.try_exists().unwrap());
        assert!(!lock.try_exists().unwrap());
        assert!(primary.is_dir());
        assert_eq!(std::fs::read(&caller_file).unwrap(), b"caller");
    }

    #[test]
    #[hardwon(
        "#15089: opening a store with an existing marked fallback staging sibling must immediately exclude its directory, spools, and locks"
    )]
    fn open_owned_sqlite_excludes_existing_marked_fallback_staging_and_contents() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().canonicalize().unwrap();
        let store = parent.join("fresh-open.sqlite");
        // Create store, unmarked primary, and marked fallback `.1` BEFORE
        // opening via `open_owned_sqlite` (simulating a fresh process).
        Connection::open(&store)
            .unwrap()
            .execute_batch("CREATE TABLE meta(value INTEGER);")
            .unwrap();
        let primary = rust_summary_staging_directory(&store);
        std::fs::create_dir(&primary).unwrap();
        let caller_file = primary.join("user.txt");
        std::fs::write(&caller_file, b"keep").unwrap();

        let fallback = rust_summary_staging_directory_candidate(&store, 1);
        std::fs::create_dir(&fallback).unwrap();
        File::create_new(fallback.join(RUST_SUMMARY_STAGING_MARKER)).unwrap();
        let abandoned_spool = fallback.join("pass-abandoned.sqlite");
        std::fs::write(&abandoned_spool, b"abandoned").unwrap();
        let fallback_lock = rust_summary_staging_ownership_lock_path(&fallback);
        std::fs::write(&fallback_lock, b"").unwrap();

        let _conn = open_owned_sqlite(&store, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
        let open_paths = open_store_file_paths();
        assert!(is_open_store_file(&fallback));
        assert!(is_open_store_file(&abandoned_spool));
        assert!(is_open_store_file(&fallback_lock));
        assert!(open_paths.contains(&fallback));
        assert!(open_paths.contains(&fallback_lock));
        assert!(
            !is_open_store_file(&primary),
            "unmarked primary directory must not be hidden"
        );
        assert!(
            !is_open_store_file(&caller_file),
            "files inside an unmarked primary directory must not be hidden"
        );
        assert!(
            !open_paths.contains(&primary),
            "unmarked primary directory must not enter git ignore rules"
        );
    }

    #[test]
    #[hardwon(
        "#15089: opening a store before primary staging exists must not hide a later user-created unmarked directory at that path"
    )]
    fn uncreated_primary_staging_path_remains_visible_if_user_creates_unmarked_directory() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().canonicalize().unwrap();
        let store = parent.join("fresh-no-staging.sqlite");
        let _conn = open_owned_sqlite(
            &store,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )
        .unwrap();

        let primary = rust_summary_staging_directory(&store);
        std::fs::create_dir(&primary).unwrap();
        let user_source = primary.join("src.rs");
        std::fs::write(&user_source, b"pub fn keep() {}\n").unwrap();

        let open_paths = open_store_file_paths();
        assert!(!is_open_store_file(&primary));
        assert!(!is_open_store_file(&user_source));
        assert!(!open_paths.contains(&primary));
    }

    #[test]
    #[hardwon(
        "#15089: marked staging directories created by another process after store open must be excluded from workspace walks and git status"
    )]
    fn cross_process_marked_staging_created_after_open_is_excluded() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().canonicalize().unwrap();
        let store = parent.join("shared-cross-proc.sqlite");
        let _conn = open_owned_sqlite(
            &store,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )
        .unwrap();

        // Simulate a second process creating marked primary and `.1` staging
        // directories and locks after this process already registered the store.
        let primary = rust_summary_staging_directory(&store);
        std::fs::create_dir(&primary).unwrap();
        File::create_new(primary.join(RUST_SUMMARY_STAGING_MARKER)).unwrap();
        let primary_spool = primary.join("pass-other.sqlite");
        std::fs::write(&primary_spool, b"spool").unwrap();
        let primary_lock = rust_summary_staging_ownership_lock_path(&primary);
        std::fs::write(&primary_lock, b"").unwrap();

        let fallback = rust_summary_staging_directory_candidate(&store, 1);
        std::fs::create_dir(&fallback).unwrap();
        File::create_new(fallback.join(RUST_SUMMARY_STAGING_MARKER)).unwrap();
        let fallback_spool = fallback.join("unit-other.sqlite");
        std::fs::write(&fallback_spool, b"spool").unwrap();
        let fallback_lock = rust_summary_staging_ownership_lock_path(&fallback);
        std::fs::write(&fallback_lock, b"").unwrap();

        // An unmarked `.2` directory created by a user must remain visible.
        let unmarked = rust_summary_staging_directory_candidate(&store, 2);
        std::fs::create_dir(&unmarked).unwrap();
        let user_file = unmarked.join("lib.rs");
        std::fs::write(&user_file, b"pub fn visible() {}\n").unwrap();

        let open_paths = open_store_file_paths();
        for excluded in [
            &primary,
            &primary_spool,
            &primary_lock,
            &fallback,
            &fallback_spool,
            &fallback_lock,
        ] {
            assert!(is_open_store_file(excluded), "{}", excluded.display());
        }
        assert!(open_paths.contains(&primary));
        assert!(open_paths.contains(&primary_lock));
        assert!(open_paths.contains(&fallback));
        assert!(open_paths.contains(&fallback_lock));
        assert!(!is_open_store_file(&unmarked));
        assert!(!is_open_store_file(&user_file));
        assert!(!open_paths.contains(&unmarked));
    }

    /// A store this build imports: the pre-versioning file, at this schema.
    fn create_importable_store(cache_dir: &Path) {
        let legacy = cache_dir.join(LEGACY_CACHE_DB_FILE_NAME);
        std::fs::File::create(&legacy).unwrap();
        drop(open_unified_connection_with_template_dir(&legacy, None).unwrap());
    }

    /// The files a process killed mid-upgrade leaves: the staged copy and its
    /// SQLite sidecars.
    fn leave_interrupted_upgrade(cache_dir: &Path, stem: &str) -> Vec<PathBuf> {
        STORE_FILE_SUFFIXES
            .iter()
            .map(|suffix| {
                let path = cache_dir.join(format!("{STAGED_UPGRADE_PREFIX}{stem}{suffix}"));
                std::fs::write(&path, b"interrupted upgrade").unwrap();
                path
            })
            .collect()
    }

    #[test]
    #[hardwon("#14766: importing a cache restored a GC lease that belonged only to the source")]
    fn version_store_import_keeps_collection_pending_without_the_source_lease() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        create_importable_store(&root);
        let source_path = root.join(LEGACY_CACHE_DB_FILE_NAME);
        let source = open_unified_connection_with_template_dir(&source_path, None).unwrap();
        let lease = now_unix_seconds() + 3600;
        source.execute(
            "UPDATE cache_state SET gc_claim_until = ?1, last_gc_at = 17, blobs_at_last_gc = 23",
            [lease],
        ).unwrap();

        let destination = root.join(cache_db_file_name());
        import_newest_older_store(&destination).unwrap();
        let imported = Connection::open(&destination).unwrap();
        let accounting = |conn: &Connection| -> (i64, i64, i64) {
            conn.query_row(
                "SELECT gc_claim_until, last_gc_at, blobs_at_last_gc FROM cache_state WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
        };
        assert_eq!(accounting(&source), (lease, 17, 23));
        assert_eq!(accounting(&imported), (1, 17, 23));
    }

    #[test]
    #[hardwon(
        "473825ed9b2c: concurrent openers each staged a full copy of the store for one upgrade"
    )]
    fn concurrent_upgrades_stage_one_copy_and_publish_one_store() {
        const UPGRADERS: usize = 8;

        let temp = tempfile::tempdir().unwrap();
        // Staging opens with SQLITE_OPEN_NOFOLLOW (#4604).
        let root = std::fs::canonicalize(temp.path()).unwrap();
        create_importable_store(&root);
        let source_path = root.join(LEGACY_CACHE_DB_FILE_NAME);
        let source = open_unified_connection_with_template_dir(&source_path, None).unwrap();
        let source_nonce = publication_lineage::require_publication_nonce(&source).unwrap();
        // Source facts publish after their parsed parent is complete, with
        // the visibility requirement matching the helper's facts_version=1.
        let kept = insert_visibility_blob_fixture(&source, "kept-import-publication", Some(1), 1);
        insert_empty_visibility_source(&source, kept);
        assert_eq!(
            source
                .query_row(
                    "SELECT meta.is_complete, meta.declaration_visibility_version,
                    marker.facts_version, facts.publication_state
             FROM blob_meta AS meta JOIN source_declaration_visibility_manifests AS marker
               ON marker.blob_id=meta.blob_id
             JOIN source_fact_manifests AS facts ON facts.blob_id=meta.blob_id
             WHERE meta.blob_id=?1",
                    [kept],
                    |row| Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?
                    )),
                )
                .unwrap(),
            (1, 1, 1, "complete".to_owned())
        );
        let retired =
            insert_visibility_blob_fixture(&source, "deleted-import-publication", None, 1);
        source
            .execute("DELETE FROM blobs WHERE id=?1", [retired])
            .unwrap();
        let source_next: i64 = source
            .query_row(
                "SELECT next_witness FROM blob_publication_witness_sequence",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let kept_witness: i64 = source
            .query_row(
                "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                [kept],
                |row| row.get(0),
            )
            .unwrap();
        let failed_destination = root.join("failed-creation.db");
        staged_import::assert_failed_creation_is_unpublished(
            &root,
            &source_path,
            &failed_destination,
        );
        assert_eq!(
            publication_lineage::require_publication_nonce(&source).unwrap(),
            source_nonce
        );
        let db_path = root.join(cache_db_file_name());
        let barrier = Barrier::new(UPGRADERS);
        let finished = std::sync::atomic::AtomicBool::new(false);

        // The threads call the import directly. `open_unified_connection`
        // already serializes openers of one path inside a process, so only the
        // upgrade lock stands between processes. That lock belongs to each
        // open file, not to the process, so threads contend for it the same
        // way processes do.
        let (results, staged_names) = thread::scope(|scope| {
            let watcher = scope.spawn(|| {
                let mut staged_names = HashSet::new();
                while !finished.load(std::sync::atomic::Ordering::SeqCst) {
                    for entry in std::fs::read_dir(&root).unwrap().flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name.starts_with(STAGED_UPGRADE_PREFIX)
                            && !STORE_FILE_SUFFIXES[1..]
                                .iter()
                                .any(|suffix| name.ends_with(suffix))
                        {
                            staged_names.insert(name);
                        }
                    }
                }
                staged_names
            });
            let upgraders = (0..UPGRADERS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        import_newest_older_store(&db_path)
                    })
                })
                .collect::<Vec<_>>();
            let results = upgraders
                .into_iter()
                .map(|handle| handle.join().expect("upgrade thread panicked"))
                .collect::<Vec<_>>();
            finished.store(true, std::sync::atomic::Ordering::SeqCst);
            (results, watcher.join().expect("watcher thread panicked"))
        });

        assert!(
            results.iter().all(Result::is_ok),
            "concurrent upgrades failed: {results:#?}"
        );
        // The first holder publishes; every waiter then finds the store and
        // stages nothing. The watcher can miss the one copy, never add one.
        assert!(
            staged_names.len() <= 1,
            "more than one upgrade staged a copy: {staged_names:?}"
        );
        let conn = Connection::open(&db_path).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(staged_copy_paths(&root).unwrap().is_empty());
        let imported_nonce = publication_lineage::require_publication_nonce(&conn).unwrap();
        assert_ne!(imported_nonce, source_nonce);
        assert_eq!(
            conn.query_row(
                "SELECT next_witness FROM blob_publication_witness_sequence",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            source_next
        );
        assert_eq!(
            conn.query_row(
                "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                [kept],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            kept_witness
        );
        assert!(
            conn.execute(
                "UPDATE blob_publication_witness_sequence SET store_nonce=randomblob(16)",
                []
            )
            .is_err()
        );
        let later = insert_visibility_blob_fixture(&source, "source-still-live", None, 1);
        assert_eq!(
            source
                .query_row(
                    "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                    [later],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            source_next
        );
        assert_eq!(
            conn.query_row(
                "SELECT next_witness FROM blob_publication_witness_sequence",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            source_next
        );
        drop(conn);
        let reopened = open_unified_connection_with_template_dir(&db_path, None).unwrap();
        assert_eq!(
            publication_lineage::require_publication_nonce(&reopened).unwrap(),
            imported_nonce
        );
        assert_eq!(
            publication_lineage::require_publication_nonce(&source).unwrap(),
            source_nonce
        );
        assert_eq!(
            reopened
                .query_row(
                    "SELECT publication_state FROM source_fact_manifests WHERE blob_id=?1",
                    [kept],
                    |row| row.get::<_, String>(0)
                )
                .unwrap(),
            "complete"
        );
        assert!(
            reopened
                .execute(
                    "UPDATE source_fact_manifests SET payload_bytes=1 WHERE blob_id=?1",
                    [kept]
                )
                .is_err()
        );
        // An exhausted imported clock remains exhausted; creation never resets
        // it to the empty template's counter or recomputes from live rows.
        let exhausted_dir = root.join("exhausted");
        std::fs::create_dir(&exhausted_dir).unwrap();
        create_importable_store(&exhausted_dir);
        let exhausted_source = open_unified_connection_with_template_dir(
            &exhausted_dir.join(LEGACY_CACHE_DB_FILE_NAME),
            None,
        )
        .unwrap();
        exhausted_source
            .execute(
                "UPDATE blob_publication_witness_sequence SET next_witness=9223372036854775807",
                [],
            )
            .unwrap();
        let exhausted_nonce =
            publication_lineage::require_publication_nonce(&exhausted_source).unwrap();
        let exhausted_target = exhausted_dir.join(cache_db_file_name());
        import_newest_older_store(&exhausted_target).unwrap();
        let exhausted = Connection::open(&exhausted_target).unwrap();
        assert_ne!(
            publication_lineage::require_publication_nonce(&exhausted).unwrap(),
            exhausted_nonce
        );
        assert_eq!(
            exhausted
                .query_row(
                    "SELECT next_witness FROM blob_publication_witness_sequence",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            i64::MAX
        );
    }

    #[test]
    #[hardwon(
        "473825ed9b2c: copies staged by killed upgrades were never removed and filled the disk"
    )]
    fn opening_removes_interrupted_upgrade_copies_and_nothing_else() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        create_importable_store(&root);
        let mut interrupted = leave_interrupted_upgrade(&root, "Ab12Cd");
        interrupted.extend(leave_interrupted_upgrade(&root, "Ef34Gh"));
        std::fs::create_dir(root.join("semantic-packs")).unwrap();
        let bystanders: Vec<(PathBuf, String)> = [
            ".gitignore",
            "bifrost_cache.v150.db",
            "bifrost_cache.v150.db-wal",
            "bifrost_cache.db.schema14.bak",
            "catalog.db",
            "catalog.db-wal",
            "semantic-packs/catalog.db",
            "bifrost_cache.v150.db.initial-build.lock",
            &format!("{}{INITIAL_BUILD_LOCK_SUFFIX}", cache_db_file_name()),
        ]
        .iter()
        .map(|name| {
            let path = root.join(name);
            let expected_contents = format!("bystander {name}");
            std::fs::write(&path, &expected_contents).unwrap();
            (path, expected_contents)
        })
        .collect();
        let legacy = root.join(LEGACY_CACHE_DB_FILE_NAME);
        let legacy_before = std::fs::read(&legacy).unwrap();

        let conn = open_unified_connection(&root.join(cache_db_file_name())).unwrap();

        assert!(current_schema_is_valid(&conn).unwrap());
        let left: Vec<&PathBuf> = interrupted.iter().filter(|path| path.exists()).collect();
        assert!(
            left.is_empty(),
            "interrupted upgrade files survived: {left:?}"
        );
        for (path, expected_contents) in &bystanders {
            let name = path.strip_prefix(&root).unwrap().display();
            assert_eq!(
                std::fs::read_to_string(path).unwrap(),
                *expected_contents,
                "cleanup touched {name}"
            );
        }
        assert_eq!(std::fs::read(&legacy).unwrap(), legacy_before);
    }

    #[test]
    fn opening_leaves_the_copy_of_a_live_upgrade_alone() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let live = leave_interrupted_upgrade(&root, "Ij56Kl");
        // A live upgrade holds the lock until it publishes.
        let upgrade_lock = open_upgrade_lock(&root).unwrap();
        upgrade_lock.lock().unwrap();

        let conn = open_unified_connection(&root.join(cache_db_file_name())).unwrap();

        assert!(current_schema_is_valid(&conn).unwrap());
        let gone: Vec<&PathBuf> = live.iter().filter(|path| !path.exists()).collect();
        assert!(gone.is_empty(), "removed files of a live upgrade: {gone:?}");
        upgrade_lock.unlock().unwrap();
    }

    #[test]
    #[hardwon(
        "#5150: the upgrade probe opened the older store before the upgrade lock, so eight Windows openers read one WAL store at once"
    )]
    fn upgrade_probe_opens_no_older_store_before_the_lock() {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        // The legacy candidate is the one the probe opens to read its
        // `user_version`, and SQLite cannot read these contents. A probe that
        // runs before the lock therefore fails here while the lock is held.
        std::fs::write(root.join(LEGACY_CACHE_DB_FILE_NAME), b"not a database").unwrap();
        let db_path = root.join(cache_db_file_name());
        let (probed, probes) = std::sync::mpsc::channel();
        let holder = open_upgrade_lock(&root).unwrap();
        holder.lock().unwrap();

        let importer = thread::spawn(move || {
            let outcome = import_newest_older_store(&db_path);
            let _ = probed.send(());
            outcome
        });

        assert!(
            probes.recv_timeout(Duration::from_millis(500)).is_err(),
            "the importer finished while another process held the upgrade lock"
        );
        holder.unlock().unwrap();
        // Holding the lock, it reaches the candidate and reports the probe
        // failure.
        let error = importer
            .join()
            .expect("importer thread panicked")
            .unwrap_err();
        assert!(error.contains("SQLite error"), "{error}");
    }

    #[test]
    fn persistent_writer_registers_seal_validation() {
        let dir = tempfile::tempdir().unwrap();
        let conn = open_unified_connection(&dir.path().join("seal.db")).unwrap();
        conn.execute_batch(
            "INSERT INTO blobs(id, blob_oid, lang, generation)
               VALUES(64, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'go', 0);
             INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest,
               expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             ) VALUES(64, 'go', 'go', 'seal-test', zeroblob(32), 0, 1, 0, 'building');",
        )
        .unwrap();
        assert_eq!(
            conn.execute(
                "UPDATE resolution_fragment_interiors SET publication_state = 'complete'
                 WHERE blob_id = 64",
                [],
            )
            .unwrap(),
            1,
        );
        let validates: bool = conn
            .query_row("SELECT bifrost_seal_validates(1)", [], |row| row.get(0))
            .unwrap();
        assert!(validates, "test builds validate even unsampled blobs");
        // A raw connection must fail loudly, including for an empty UPDATE.
        let raw = Connection::open(dir.path().join("seal.db")).unwrap();
        let error = raw
            .execute(
                "UPDATE resolution_fragment_interiors SET publication_state = 'complete'
             WHERE blob_id = 65",
                [],
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no such function: bifrost_seal_validates"),
            "{error}"
        );
    }

    fn open_in_memory_cache() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&mut conn).unwrap();
        migrate(&mut conn).unwrap();
        conn
    }

    fn insert_signature_metadata_pair_fixture(
        conn: &Connection,
        seed: &str,
        is_complete: i64,
    ) -> i64 {
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation)
             VALUES(?1, 'java', 0)",
            [seeded_oid(seed)],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO blob_meta(
               blob_id, lang, contains_tests, content_package,
               stored_unit_count, range_count, signature_count,
               signature_metadata_count, supertype_count, child_count,
               import_statement_count, type_identifier_count, is_complete
             ) VALUES(?1, 'java', 0, '', 1, 0, 1, 1, 0, 0, 0, 0, ?2)",
            rusqlite::params![blob_id, is_complete],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO code_units(
               blob_id, lang, unit_key, kind, short_name, identifier,
               content_qualifier, synthetic, is_type_alias,
               in_declarations, in_definition_lookup
             ) VALUES(?1, 'java', 1, 0, 'callable', 'callable', '', 0, 0, 1, 1)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO unit_signatures(
               blob_id, lang, unit_key, ordinal, text
             ) VALUES(?1, 'java', 1, 0, 'callable()')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO unit_signature_metadata(
               blob_id, lang, unit_key, ordinal, label, parameters
             ) VALUES(?1, 'java', 1, 0, 'callable', '[]')",
            [blob_id],
        )
        .unwrap();
        blob_id
    }

    fn insert_nested_source_fixture(conn: &Connection, depth: i64) -> i64 {
        let blob_id = insert_visibility_blob_fixture(conn, &format!("nested-{depth}"), None, 1);
        conn.execute(
            "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes, occurrence_count,
               declaration_count, declaration_unit_count, node_count, role_count,
               occurrence_role_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 1, ?2 * 2, ?2, 0, 0, ?2, 0, 0, 2 + ?2, 0, 'building')",
            rusqlite::params![blob_id, depth],
        )
        .unwrap();
        // Occurrence `n` spans [n, depth * 2 - n); the arena is that list, in
        // id order.
        let arena = (0..depth)
            .map(|node_id| format!("[{node_id},{},1,1,0]", depth * 2 - node_id))
            .collect::<Vec<_>>()
            .join(",");
        conn.execute(
            "INSERT INTO source_occurrence_arenas(blob_id, spans) VALUES(?1, jsonb(?2))",
            rusqlite::params![blob_id, format!("[{arena}]")],
        )
        .unwrap();
        // kind_code 14 is NormalizedKind::Identifier. Each node's name span is
        // its own, and node n nests inside node n - 1.
        let nodes = (0..depth)
            .map(|node_id| {
                let parent = if node_id > 0 {
                    (node_id - 1).to_string()
                } else {
                    "null".to_owned()
                };
                format!(
                    "[14,null,null,{node_id},{end},{node_id},{end},{parent},{depth},null,null,null]",
                    end = depth * 2 - node_id
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        conn.execute(
            "INSERT INTO source_structural_facts(blob_id, nodes, roles, occurrence_roles)
             VALUES(?1, jsonb(?2), jsonb('[]'), jsonb('[]'))",
            rusqlite::params![blob_id, format!("[{nodes}]")],
        )
        .unwrap();
        blob_id
    }

    fn insert_visibility_blob_fixture(
        conn: &Connection,
        seed: &str,
        declaration_visibility_version: Option<i64>,
        is_complete: i64,
    ) -> i64 {
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation)
             VALUES(?1, 'java', 0)",
            [seeded_oid(seed)],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO blob_meta(
               blob_id, lang, contains_tests, content_package,
               stored_unit_count, range_count, signature_count,
               signature_metadata_count, supertype_count, child_count,
               import_statement_count, type_identifier_count, is_complete,
               declaration_visibility_version
             ) VALUES(?1, 'java', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, ?2, ?3)",
            rusqlite::params![blob_id, is_complete, declaration_visibility_version],
        )
        .unwrap();
        blob_id
    }

    fn insert_empty_visibility_source(conn: &Connection, blob_id: i64) {
        conn.execute(
            "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes, occurrence_count,
               declaration_count, declaration_unit_count, node_count, role_count,
               occurrence_role_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 'building')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_occurrence_arenas(blob_id, spans) VALUES(?1, jsonb('[]'))",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declaration_visibility_manifests(
               blob_id, facts_version, visibility_count,
               native_bridge_count, metadata_bridge_count
             ) VALUES(?1, 1, 0, 0, 0)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete'
             WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap();
    }

    #[test]
    fn canonical_signature_parameters_are_relational_complete_and_sealed() {
        let conn = open_in_memory_cache();
        let blob_id = insert_visibility_blob_fixture(&conn, "signature-parameters", None, 0);
        conn.execute(
            "INSERT INTO code_units(blob_id, lang, unit_key, kind, short_name, identifier,
               content_qualifier, synthetic, is_type_alias, in_declarations, in_definition_lookup)
             VALUES(?1, 'java', 1, 0, 'Example', 'Example', '', 0, 0, 1, 1)",
            [blob_id],
        )
        .unwrap();
        let parameters = r#"[{"label":"value: T","name":"value","start_byte":3,"end_byte":11}]"#;
        conn.execute(
            "INSERT INTO unit_signature_metadata(blob_id, lang, unit_key, ordinal, label,
               parameters, class_like_kind) VALUES(?1, 'java', 1, 0, 'fn(value: T)', ?2, 'interface')",
            rusqlite::params![blob_id, parameters],
        ).unwrap();
        let stored: (String, i64, String) = conn
            .query_row(
                "SELECT metadata.parameters, metadata.parameter_count, parameter.name
             FROM unit_signature_metadata AS metadata JOIN unit_signature_parameters AS parameter
               ON parameter.blob_id = metadata.blob_id AND parameter.unit_key = metadata.unit_key
              AND parameter.metadata_ordinal = metadata.ordinal WHERE metadata.blob_id = ?1",
                [blob_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(stored, ("[]".to_string(), 1, "value".to_string()));
        let projected: (String, bool, bool) = conn
            .query_row(
                "SELECT parameters, class_like_is_interface, metadata_available
             FROM unit_signature_metadata_values WHERE blob_id = ?1",
                [blob_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(projected, (parameters.to_string(), true, true));
        conn.execute(
            "DELETE FROM unit_signature_parameters WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap();
        assert!(!conn.query_row(
            "SELECT metadata_available FROM unit_signature_metadata_values WHERE blob_id = ?1",
            [blob_id], |row| row.get::<_, bool>(0),
        ).unwrap(), "missing parameter publication cannot look like an empty parameter list");
        conn.execute(
            "INSERT INTO unit_signature_parameters(blob_id, unit_key, metadata_ordinal, ordinal,
               label, name, start_byte, end_byte) VALUES(?1, 1, 0, 0, 'value: T', 'value', 3, 11)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE blob_meta SET is_complete = 1 WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap();
        assert!(
            conn.execute(
                "UPDATE unit_signature_parameters SET name = 'other' WHERE blob_id = ?1",
                [blob_id]
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "DELETE FROM unit_signature_parameters WHERE blob_id = ?1",
                [blob_id]
            )
            .is_err()
        );
        conn.execute("DELETE FROM blobs WHERE id = ?1", [blob_id])
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM unit_signature_parameters WHERE blob_id = ?1",
                [blob_id],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn schema64_visibility_readiness_distinguishes_legacy_missing_and_empty() {
        let conn = open_in_memory_cache();
        let legacy_blob = insert_visibility_blob_fixture(&conn, "visibility-legacy", None, 1);
        let missing_blob = insert_visibility_blob_fixture(&conn, "visibility-missing", Some(1), 1);
        let empty_blob = insert_visibility_blob_fixture(&conn, "visibility-empty", Some(1), 1);

        assert_eq!(
            conn.query_row(
                "SELECT available FROM source_declaration_visibility_readiness
                 WHERE blob_id = ?1",
                [legacy_blob],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
        assert_eq!(
            conn.query_row(
                "SELECT available FROM source_declaration_visibility_readiness
                 WHERE blob_id = ?1",
                [missing_blob],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM live_parsed_blobs WHERE blob_id = ?1",
                [missing_blob],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0
        );

        insert_empty_visibility_source(&conn, empty_blob);
        assert_eq!(
            conn.query_row(
                "SELECT available FROM source_declaration_visibility_readiness
                 WHERE blob_id = ?1",
                [empty_blob],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1,
            "an explicitly published empty family is available"
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM live_parsed_blobs WHERE blob_id = ?1",
                [empty_blob],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );

        assert!(
            conn.execute(
                "UPDATE blob_meta SET declaration_visibility_version = NULL
                 WHERE blob_id = ?1",
                [empty_blob],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "UPDATE source_declaration_visibility_manifests
                    SET facts_version = 1
                  WHERE blob_id = ?1",
                [empty_blob],
            )
            .is_err()
        );

        conn.execute("DELETE FROM blobs WHERE id = ?1", [empty_blob])
            .unwrap();
        for table in [
            "source_declaration_visibility_manifests",
            "source_declaration_visibilities",
            "source_native_declaration_bridges",
            "source_declaration_metadata_bridges",
        ] {
            assert_eq!(
                conn.query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE blob_id = ?1"),
                    [empty_blob],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
                0,
                "whole-blob replacement must cascade {table}"
            );
        }
    }

    #[test]
    fn schema64_visibility_view_keeps_legacy_rows_and_canonical_rows_are_noop() {
        let conn = open_in_memory_cache();
        let legacy_blob = insert_visibility_blob_fixture(&conn, "visibility-view-legacy", None, 1);
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest, expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 'java', 'java', 'schema64-test', ?2, 0, 2, 0, 'building')",
            rusqlite::params![legacy_blob, vec![0_u8; 32]],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_declaration_visibility_properties(
               blob_id, definition_semantic_key, visibility
             ) VALUES(?1, 0, 'private')",
            [legacy_blob],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT visibility FROM resolution_declaration_visibility_properties
                 WHERE blob_id = ?1 AND definition_semantic_key = 0",
                [legacy_blob],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
            "private"
        );
        assert_eq!(
            conn.query_row(
                "SELECT type FROM sqlite_master
                 WHERE name = 'resolution_declaration_visibility_properties'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
            "view"
        );
        assert_eq!(
            conn.query_row(
                "SELECT type FROM sqlite_master
                 WHERE name = 'legacy_resolution_declaration_visibility_properties'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
            "table"
        );

        conn.execute("INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('java', 'schema64-test')", []).unwrap();
        let canonical_blob =
            insert_visibility_blob_fixture(&conn, "visibility-view-canonical", Some(1), 1);
        conn.execute(
            "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes, occurrence_count,
               declaration_count, declaration_unit_count, node_count, role_count,
               occurrence_role_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 1, 1, 1, 1, 0, 0, 0, 0, 6, 6, 'building')",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_occurrence_arenas(blob_id, spans)
                 VALUES(?1, jsonb('[[0,1,1,1,0]]'))",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declarations(
               blob_id, declaration_id, occurrence_id, name_occurrence_id,
               start_byte, end_byte, start_line, end_line,
               name_start_byte, name_end_byte, name_start_line, name_end_line,
               provenance)
             SELECT ?1, 0, 0, NULL, json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]'), json_extract(arena.spans, '$[0][2]'), json_extract(arena.spans, '$[0][3]'), NULL, NULL, NULL, NULL, json_extract(arena.spans, '$[0][4]') FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declaration_visibilities(blob_id, declaration_id, visibility)
             VALUES(?1, 0, 'public')",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_native_declaration_bridges(blob_id, source_site, declaration_id)
             VALUES(?1, 1, 0)",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declaration_visibility_manifests(
               blob_id, facts_version, visibility_count,
               native_bridge_count, metadata_bridge_count
             ) VALUES(?1, 1, 1, 1, 0)",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest, expected_semantic_site_count, expected_declaration_visibility_property_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 'java', 'java', 'schema64-test', ?2, 1, 1, 3, 0, 'building')",
            rusqlite::params![canonical_blob, vec![2_u8; 32]],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_semantic_sites(
               blob_id, source_site, namespace, semantic_role, semantic_key
             ) VALUES(?1, 1, 'value', 'definition', 0)",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete'
             WHERE blob_id = ?1",
            [canonical_blob],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT visibility FROM resolution_declaration_visibility_properties
                 WHERE blob_id = ?1 AND definition_semantic_key = 0",
                [canonical_blob],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
            "public"
        );
        conn.execute(
            "INSERT INTO resolution_declaration_visibility_properties(
               blob_id, definition_semantic_key, visibility
             ) VALUES(?1, 0, 'public')",
            [canonical_blob],
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO resolution_declaration_visibility_properties(
                   blob_id, definition_semantic_key, visibility
                 ) VALUES(?1, 0, 'private')",
                [canonical_blob],
            )
            .is_err()
        );
    }

    #[test]
    fn schema64_metadata_view_reports_exact_source_visibility_or_unavailable() {
        let conn = open_in_memory_cache();
        let canonical_blob =
            insert_visibility_blob_fixture(&conn, "visibility-metadata", Some(1), 1);
        conn.execute(
            "INSERT INTO code_units(
               blob_id, lang, unit_key, kind, short_name, identifier,
               content_qualifier, synthetic, is_type_alias,
               in_declarations, in_definition_lookup
             ) VALUES(?1, 'java', 1, 0, 'callable', 'callable', '', 0, 0, 1, 1)",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO unit_signature_metadata(
               blob_id, lang, unit_key, ordinal, label,
               parameters, callable_declared_visibility
             ) VALUES(?1, 'java', 1, 0, 'callable', '[]', 'private')",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes, occurrence_count,
               declaration_count, declaration_unit_count, node_count, role_count,
               occurrence_role_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 1, 1, 1, 1, 1, 0, 0, 0, 7, 6, 'building')",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_occurrence_arenas(blob_id, spans)
                 VALUES(?1, jsonb('[[0,1,1,1,0]]'))",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declarations(
               blob_id, declaration_id, occurrence_id, name_occurrence_id,
               start_byte, end_byte, start_line, end_line,
               name_start_byte, name_end_byte, name_start_line, name_end_line,
               provenance)
             SELECT ?1, 0, 0, NULL, json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]'), json_extract(arena.spans, '$[0][2]'), json_extract(arena.spans, '$[0][3]'), NULL, NULL, NULL, NULL, json_extract(arena.spans, '$[0][4]') FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declaration_visibilities(blob_id, declaration_id, visibility)
             VALUES(?1, 0, 'public')",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declaration_units(blob_id, declaration_id, unit_key)
             VALUES(?1, 0, 1)",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declaration_metadata_bridges(
               blob_id, declaration_id, unit_key, metadata_ordinal
             ) VALUES(?1, 0, 1, 0)",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declaration_visibility_manifests(
               blob_id, facts_version, visibility_count,
               native_bridge_count, metadata_bridge_count
             ) VALUES(?1, 1, 1, 0, 1)",
            [canonical_blob],
        )
        .unwrap();
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete'
             WHERE blob_id = ?1",
            [canonical_blob],
        )
        .unwrap();

        let (visibility, available): (String, i64) = conn
            .query_row(
                "SELECT callable_declared_visibility, metadata_available
                 FROM unit_signature_metadata_values
                 WHERE blob_id = ?1 AND unit_key = 1 AND ordinal = 0",
                [canonical_blob],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(visibility, "public");
        assert_eq!(available, 1);

        let incomplete_blob = insert_visibility_blob_fixture(&conn, "missing-metadata", Some(1), 1);
        conn.execute(
            "INSERT INTO code_units(
               blob_id, lang, unit_key, kind, short_name, identifier,
               content_qualifier, synthetic, is_type_alias,
               in_declarations, in_definition_lookup
             ) VALUES(?1, 'java', 1, 0, 'missing', 'missing', '', 0, 0, 1, 1)",
            [incomplete_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO unit_signature_metadata(
               blob_id, lang, unit_key, ordinal, label,
               parameters, callable_declared_visibility
             ) VALUES(?1, 'java', 1, 0, 'missing', '[]', 'private')",
            [incomplete_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes, occurrence_count,
               declaration_count, declaration_unit_count, node_count, role_count,
               occurrence_role_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 'building')",
            [incomplete_blob],
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO source_declaration_visibility_manifests(
                   blob_id, facts_version, visibility_count,
                   native_bridge_count, metadata_bridge_count
                 ) VALUES(?1, 1, 0, 0, 0)",
                [incomplete_blob],
            )
            .is_err(),
            "the family marker must reject an uncovered nonsynthetic metadata row"
        );
        let (visibility, available): (Option<String>, i64) = conn
            .query_row(
                "SELECT callable_declared_visibility, metadata_available
                 FROM unit_signature_metadata_values
                 WHERE blob_id = ?1 AND unit_key = 1 AND ordinal = 0",
                [incomplete_blob],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(visibility, None);
        assert_eq!(available, 0);

        let synthetic_blob =
            insert_visibility_blob_fixture(&conn, "synthetic-metadata", Some(1), 1);
        conn.execute(
            "INSERT INTO code_units(
               blob_id, lang, unit_key, kind, short_name, identifier,
               content_qualifier, synthetic, is_type_alias,
               in_declarations, in_definition_lookup
             ) VALUES(?1, 'java', 1, 0, 'synthetic', 'synthetic', '', 1, 0, 1, 1)",
            [synthetic_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO unit_signature_metadata(
               blob_id, lang, unit_key, ordinal, label,
               parameters, callable_declared_visibility
             ) VALUES(?1, 'java', 1, 0, 'synthetic', '[]', 'private')",
            [synthetic_blob],
        )
        .unwrap();
        insert_empty_visibility_source(&conn, synthetic_blob);
        let (visibility, available): (String, i64) = conn
            .query_row(
                "SELECT callable_declared_visibility, metadata_available
                 FROM unit_signature_metadata_values
                 WHERE blob_id = ?1 AND unit_key = 1 AND ordinal = 0",
                [synthetic_blob],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(visibility, "private");
        assert_eq!(
            available, 1,
            "synthetic metadata has no source visibility requirement"
        );
    }

    #[test]
    fn schema64_native_bridges_require_definition_sites_at_native_seal() {
        let conn = open_in_memory_cache();
        let blob_id = insert_visibility_blob_fixture(&conn, "visibility-native-seal", Some(1), 1);
        conn.execute(
            "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes, occurrence_count,
               declaration_count, declaration_unit_count, node_count, role_count,
               occurrence_role_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 1, 1, 1, 1, 0, 0, 0, 0, 6, 6, 'building')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_occurrence_arenas(blob_id, spans)
                 VALUES(?1, jsonb('[[0,1,1,1,0]]'))",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declarations(
               blob_id, declaration_id, occurrence_id, name_occurrence_id,
               start_byte, end_byte, start_line, end_line,
               name_start_byte, name_end_byte, name_start_line, name_end_line,
               provenance)
             SELECT ?1, 0, 0, NULL, json_extract(arena.spans, '$[0][0]'), json_extract(arena.spans, '$[0][1]'), json_extract(arena.spans, '$[0][2]'), json_extract(arena.spans, '$[0][3]'), NULL, NULL, NULL, NULL, json_extract(arena.spans, '$[0][4]') FROM source_occurrence_arenas AS arena WHERE arena.blob_id = ?1",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declaration_visibilities(blob_id, declaration_id, visibility)
             VALUES(?1, 0, 'public')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_native_declaration_bridges(blob_id, source_site, declaration_id)
             VALUES(?1, 9, 0)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_declaration_visibility_manifests(
               blob_id, facts_version, visibility_count,
               native_bridge_count, metadata_bridge_count
             ) VALUES(?1, 1, 1, 1, 0)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state = 'complete'
             WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest, expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 'java', 'java', 'schema64-test', ?2, 0, 1, 0, 'building')",
            rusqlite::params![blob_id, vec![5_u8; 32]],
        )
        .unwrap();
        assert!(
            conn.execute(
                "UPDATE resolution_fragment_interiors SET publication_state = 'complete'
                 WHERE blob_id = ?1",
                [blob_id],
            )
            .is_err(),
            "native completion must reject a bridge whose source site is absent"
        );
    }

    #[test]
    fn java_type_constructor_shape_columns_reject_partial_or_invalid_values() {
        let conn = open_in_memory_cache();
        let blob_id = insert_signature_metadata_pair_fixture(&conn, "constructor-checks", 0);
        let update = "UPDATE unit_signature_metadata
            SET java_constructor_shape = ?2, java_constructor_arity_required = ?3,
                java_constructor_arity_total = ?4, java_constructor_arity_repeated = ?5
            WHERE blob_id = ?1";
        for (kind, required, total, repeated) in [
            (None, Some(0), Some(0), Some(0)),
            (Some(0), Some(0), Some(0), Some(0)),
            (Some(1), None, Some(0), None),
            (Some(2), None, None, None),
            (Some(2), Some(0), Some(0), None),
            (Some(2), Some(2), Some(1), Some(0)),
            (Some(2), Some(0), Some(1), Some(2)),
            (Some(2), Some(-1), Some(1), Some(1)),
            (Some(3), None, None, None),
        ] {
            assert!(
                conn.execute(
                    update,
                    rusqlite::params![blob_id, kind, required, total, repeated]
                )
                .is_err(),
                "invalid Java constructor tuple was accepted: {:?}",
                (kind, required, total, repeated)
            );
        }
        for (kind, required, total, repeated) in [
            (None, None, None, None),
            (Some(0), None, None, None),
            (Some(1), None, None, None),
            (Some(2), Some(1), Some(2), Some(1)),
        ] {
            conn.execute(
                update,
                rusqlite::params![blob_id, kind, required, total, repeated],
            )
            .unwrap();
        }
        assert!(
            conn.execute(
                "UPDATE code_units SET kind = 1 WHERE blob_id = ?1",
                [blob_id]
            )
            .is_err()
        );
        conn.execute(
            update,
            rusqlite::params![
                blob_id,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<i64>::None
            ],
        )
        .unwrap();
        conn.execute(
            "UPDATE code_units SET kind = 1 WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap();
        assert!(
            conn.execute(
                update,
                rusqlite::params![
                    blob_id,
                    1,
                    Option::<i64>::None,
                    Option::<i64>::None,
                    Option::<i64>::None
                ]
            )
            .is_err(),
            "constructor shape cannot be attached to a function"
        );
    }

    #[test]
    fn signature_metadata_pairs_require_exact_fks_and_cascade_as_one_family() {
        let conn = open_in_memory_cache();
        let blob_id = insert_signature_metadata_pair_fixture(&conn, "pair-laws", 0);

        conn.execute_batch("BEGIN").unwrap();
        conn.execute(
            "INSERT INTO unit_signature_metadata_signatures(
               blob_id, unit_key, metadata_ordinal, signature_ordinal
             ) VALUES(?1, 1, 0, 9)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE blob_meta SET is_complete = 1 WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blob_optional_fact_manifest(blob_id, fact_kind, row_count)
             VALUES(?1, 6, 1)",
            [blob_id],
        )
        .unwrap();
        let invalid_signature_commit = conn.execute_batch("COMMIT");
        assert!(
            invalid_signature_commit.is_err(),
            "a nonexistent signature ordinal must fail at the deferred FK boundary"
        );
        conn.execute_batch("ROLLBACK").unwrap();

        let missing_marker_blob_id =
            insert_signature_metadata_pair_fixture(&conn, "pair-missing-marker", 0);
        conn.execute_batch("BEGIN").unwrap();
        conn.execute(
            "INSERT INTO unit_signature_metadata_signatures(
               blob_id, unit_key, metadata_ordinal, signature_ordinal
             ) VALUES(?1, 1, 0, 0)",
            [missing_marker_blob_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE blob_meta SET is_complete = 1 WHERE blob_id = ?1",
            [missing_marker_blob_id],
        )
        .unwrap();
        let missing_marker_commit = conn.execute_batch("COMMIT");
        assert!(
            missing_marker_commit.is_err(),
            "a pair without the family marker must fail at its deferred FK boundary"
        );
        conn.execute_batch("ROLLBACK").unwrap();

        conn.execute_batch("BEGIN").unwrap();
        conn.execute(
            "INSERT INTO unit_signature_metadata_signatures(
               blob_id, unit_key, metadata_ordinal, signature_ordinal
             ) VALUES(?1, 1, 0, 0)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE blob_meta SET is_complete = 1 WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blob_optional_fact_manifest(blob_id, fact_kind, row_count)
             VALUES(?1, 6, 1)",
            [blob_id],
        )
        .unwrap();
        conn.execute_batch("COMMIT").unwrap();

        assert!(
            conn.execute(
                "INSERT OR REPLACE INTO blob_optional_fact_manifest(blob_id, fact_kind, row_count)
                 VALUES(?1, 6, 1)",
                [blob_id],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "UPDATE unit_signature_metadata_signatures
                    SET signature_ordinal = 0
                  WHERE blob_id = ?1 AND unit_key = 1 AND metadata_ordinal = 0",
                [blob_id],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "DELETE FROM unit_signature_metadata_signatures
                  WHERE blob_id = ?1 AND unit_key = 1 AND metadata_ordinal = 0",
                [blob_id],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "UPDATE unit_signatures SET text = 'changed'
                  WHERE blob_id = ?1 AND unit_key = 1 AND ordinal = 0",
                [blob_id],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "UPDATE unit_signature_metadata SET label = 'changed'
                  WHERE blob_id = ?1 AND unit_key = 1 AND ordinal = 0",
                [blob_id],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO unit_signature_metadata(
                   blob_id, lang, unit_key, ordinal, label, parameters
                 ) VALUES(?1, 'java', 1, 1, 'extra', '[]')",
                [blob_id],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "UPDATE blob_meta SET signature_metadata_count = 2
                  WHERE blob_id = ?1",
                [blob_id],
            )
            .is_err()
        );

        conn.execute("DELETE FROM blobs WHERE id = ?1", [blob_id])
            .unwrap();
        for table in [
            "unit_signature_metadata_signatures",
            "unit_signature_metadata",
            "unit_signatures",
            "blob_optional_fact_manifest",
        ] {
            assert_eq!(
                conn.query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE blob_id = ?1"),
                    [blob_id],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
                0,
                "blob replacement must cascade {table}"
            );
        }
    }

    #[test]
    fn signature_metadata_pair_marker_is_insert_only_and_requires_complete_header() {
        let conn = open_in_memory_cache();

        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation)
             VALUES(?1, 'java', 0)",
            [seeded_oid("pair-no-header")],
        )
        .unwrap();
        let no_header_blob_id = conn.last_insert_rowid();
        assert!(
            conn.execute(
                "INSERT INTO blob_optional_fact_manifest(blob_id, fact_kind, row_count)
                 VALUES(?1, 6, 1)",
                [no_header_blob_id],
            )
            .is_err()
        );

        let blob_id = insert_signature_metadata_pair_fixture(&conn, "pair-kind-update", 0);
        conn.execute(
            "INSERT INTO blob_optional_fact_manifest(blob_id, fact_kind, row_count)
             VALUES(?1, 5, 1)",
            [blob_id],
        )
        .unwrap();
        assert!(
            conn.execute(
                "UPDATE blob_optional_fact_manifest
                    SET fact_kind = 6
                  WHERE blob_id = ?1 AND fact_kind = 5",
                [blob_id],
            )
            .is_err()
        );
    }

    #[test]
    #[hardwon("#5664: Go summary retirement left members and containers orphaned during upgrades")]
    fn go_domain_migration_withdraws_v1_contexts_and_summary_rows() {
        // #6291: later compatible migrations must not move this regression's
        // starting schema past 0206 or replace the Go upgrade it exercises.
        let go_domain_migration = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| migration.version == 206)
            .expect("Go domain migration remains in the compatible chain");
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < go_domain_migration.version)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch("INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(printf('%064d',0),'go',0,1);
          INSERT INTO go_context_selections VALUES(1,printf('%064d',0),'go',0,1,zeroblob(32),1);
          INSERT INTO go_context_publications VALUES(1,1,zeroblob(32),0,jsonb('[]'));
          INSERT INTO go_context_heads VALUES(1,1);
          INSERT INTO go_package_instances(context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key)
            VALUES(1,'example.test/root','root','','',zeroblob(32),0,jsonb('[]'),randomblob(32));
          INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_version,complete,publication_state)
            VALUES(1,'go','go_package',randomblob(32),randomblob(32),'test',1,0,'building');
          INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id,profile_digest)
            VALUES(printf('%064d',0),'go',0,randomblob(32),1,1,zeroblob(32));").unwrap();
        conn.execute_batch("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,printf('%040d',1),'go',0);
          INSERT INTO resolution_unit_summary_members VALUES(1,0,1,'main.go','source');
          INSERT INTO resolution_unit_summary_containers VALUES(1,'',NULL);
          INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal,scope_ordinal) VALUES(1,'',0,0);
          INSERT INTO resolution_unit_summary_dependencies VALUES(1,0,zeroblob(32),zeroblob(32),'external',NULL);
          INSERT INTO resolution_unit_summary_dependency_names VALUES(1,'normal','dep',0);
          INSERT INTO resolution_unit_summary_imports(summary_id,blob_id,import_id,kind,import_definition_key,dependency_ordinal,state) VALUES(1,1,0,'named',0,0,'resolved');
          INSERT INTO resolution_unit_summary_reads VALUES(1,0,'epoch',zeroblob(32),zeroblob(32));
          INSERT INTO resolution_unit_summary_gaps VALUES(1,'test','',jsonb('{}'));").unwrap();
        validate_foreign_keys(&conn).unwrap();
        // Match migrate(): historical DDL cannot rely on cascading FK actions.
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute_batch(go_domain_migration.sql).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        for table in [
            "go_context_selections",
            "go_context_publications",
            "go_package_instances",
            "go_package_files",
            "go_package_imports",
            "go_context_domain_modules",
            "resolution_unit_summary_versions",
            "resolution_unit_summaries",
            "resolution_unit_summary_members",
            "resolution_unit_summary_containers",
            "resolution_unit_summary_placements",
            "resolution_unit_summary_dependencies",
            "resolution_unit_summary_dependency_names",
            "resolution_unit_summary_imports",
            "resolution_unit_summary_reads",
            "resolution_unit_summary_gaps",
        ] {
            let count: i64 = conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0, "migration must withdraw v1 {table}");
        }
        validate_foreign_keys(&conn).unwrap();
    }

    #[test]
    fn shared_summary_placement_migration_and_foreign_keys() {
        let mut conn = create_current_baseline_without_migration();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 190)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        let header = "INSERT INTO resolution_unit_summaries(summary_id, lang, unit_kind, unit_key, summary_digest, producer_epoch, derivation_version, complete, publication_state) VALUES(?1,?2,?3,zeroblob(32),?4,'test',1,0,'building')";
        conn.execute(
            header,
            rusqlite::params![1, "go", "go_package", [1u8; 32].as_slice()],
        )
        .unwrap();
        conn.execute(
            header,
            rusqlite::params![2, "rust", "rust_crate", [2u8; 32].as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'rust',0)",
            [seeded_oid("shared-summary-member")],
        )
        .unwrap();
        let blob = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO resolution_unit_summary_members VALUES(2,0,?1,'src/lib.rs','declared')",
            [blob],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO rust_resolution_unit_summary_containers VALUES(2,'crate','module','root');
            INSERT INTO rust_resolution_unit_summary_placements VALUES(2,'crate',0,'declared',0,NULL,NULL);
            INSERT INTO rust_resolution_unit_summary_root_routes(summary_id,member_ordinal,module_path,route_key,reference_source_site,target_unit_key,target_module_path,target_name) VALUES(2,0,'crate',1,1,zeroblob(32),'crate','Item');").unwrap();
        conn.pragma_update(
            None,
            "user_version",
            POST_BASELINE_MIGRATIONS
                .iter()
                .rfind(|migration| migration.version < 190)
                .unwrap()
                .version,
        )
        .unwrap();
        // Preserve the Go row through the placement migration and its successors.
        // Migration 0206 deliberately withdraws the old Go summary family.
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| (190..206).contains(&migration.version))
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 205).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT group_concat(lang) FROM resolution_unit_summaries",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "go"
        );
        for old in [
            "rust_resolution_unit_summary_containers",
            "rust_resolution_unit_summary_placements",
            "rust_resolution_unit_summary_dependency_names",
        ] {
            assert!(
                !conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name=?1)",
                        [old],
                        |row| row.get::<_, bool>(0)
                    )
                    .unwrap()
            );
        }
        conn.execute(
            header,
            rusqlite::params![2, "rust", "rust_crate", [2u8; 32].as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_members VALUES(2,0,?1,'src/lib.rs','declared')",
            [blob],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO resolution_unit_summary_containers VALUES(2,'',NULL);
            INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal,scope_ordinal) VALUES(2,'',0,0);
            INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind) VALUES(2,'','module');
            INSERT INTO rust_resolution_unit_summary_placement_attributes(summary_id,container_path,member_ordinal,placement,source_kind) VALUES(2,'',0,'root','declared');
            INSERT INTO resolution_unit_summary_dependencies VALUES(2,0,zeroblob(32),zeroblob(32),'external',NULL);
            INSERT INTO rust_resolution_unit_summary_root_routes(summary_id,member_ordinal,module_path,route_key,reference_source_site,target_unit_key,target_module_path,target_name) VALUES(2,0,'crate',1,1,zeroblob(32),'crate','Item');
            INSERT INTO resolution_unit_summary_dependency_names VALUES(2,'normal','first',0),(2,'normal','alias',0),(2,'dev','first',NULL);").unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT module_path FROM rust_unit_summary_containers WHERE summary_id=2",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "crate"
        );
        assert!(
            conn.execute(
                "INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal,scope_ordinal) VALUES(2,'missing',0,0)",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO resolution_unit_summary_placements(summary_id,container_path,member_ordinal,scope_ordinal) VALUES(2,'',1,0)",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO resolution_unit_summary_containers VALUES(2,'child',NULL)",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO resolution_unit_summary_dependency_names VALUES(2,'normal','first',1)",
                []
            )
            .is_err()
        );
        conn.execute(
            "DELETE FROM resolution_unit_summary_containers WHERE summary_id=2",
            [],
        )
        .unwrap();
        for table in [
            "resolution_unit_summary_placements",
            "rust_resolution_unit_summary_container_attributes",
            "rust_resolution_unit_summary_placement_attributes",
            "rust_resolution_unit_summary_root_routes",
        ] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
        conn.execute(
            "DELETE FROM resolution_unit_summaries WHERE summary_id=2",
            [],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summary_dependency_names",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        validate_foreign_keys(&conn).unwrap();
        migrate(&mut conn).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summaries WHERE lang='go'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        validate_foreign_keys(&conn).unwrap();
    }

    #[test]
    fn executable_scope_owner_migration_preserves_children_and_scope_kinds() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 180)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute(
            "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'rust',0)",
            [seeded_oid("executable-scope-migration")],
        )
        .unwrap();
        let blob = conn.last_insert_rowid();
        conn.execute("INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(?1,'rust','rust','test',zeroblob(32),0,1,0,'building')", [blob]).unwrap();
        conn.execute(
            "INSERT INTO resolution_member_scope_properties VALUES(?1,1,10)",
            [blob],
        )
        .unwrap();
        conn.execute("INSERT INTO resolution_member_owner_properties(blob_id,definition_semantic_key,owner_definition_semantic_key,owner_scope_head_node_key,member_kind,member_access,qualifier_compatibility) VALUES(?1,2,1,10,'method','instance','runtime_only')", [blob]).unwrap();
        conn.pragma_update(None, "user_version", 179).unwrap();
        migrate(&mut conn).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT scope_kind FROM resolution_member_scope_properties WHERE blob_id=?1",
                [blob],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "type_body"
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_member_owner_properties WHERE blob_id=?1",
                [blob],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        conn.execute("INSERT INTO resolution_member_scope_properties VALUES(?1,2,11,'executable'),(?1,2,12,'executable')", [blob]).unwrap();
        assert!(
            conn.execute(
                "INSERT INTO resolution_member_scope_properties VALUES(?1,1,13,'type_body')",
                [blob]
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO resolution_member_scope_properties VALUES(?1,3,11,'executable')",
                [blob]
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO resolution_member_scope_properties VALUES(?1,3,14,'block')",
                [blob]
            )
            .is_err()
        );
        validate_foreign_keys(&conn).unwrap();
        conn.execute("DELETE FROM blobs WHERE id=?1", [blob])
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_member_scope_properties",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_member_owner_properties",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert!(current_schema_is_valid(&conn).unwrap());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5141: semantic language was incorrectly constrained to the owner blob dialect"
    )]
    fn class_set_storage_identity_migration_preserves_owned_rows_and_constraints() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 193)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 192).unwrap();
        let blob_id = insert_visibility_blob_fixture(&conn, "class-set-owner-migration", None, 1);
        conn.execute_batch(&format!(
            "INSERT INTO class_set_root_result_generations VALUES(
               41, 'java', zeroblob(32), zeroblob(32), zeroblob(32),
               zeroblob(32), zeroblob(32), 1, 0);
             INSERT INTO class_set_finding_free_root_results VALUES(
               42, 41, zeroblob(32), 'Owner.java', {blob_id}, 'java',
               'complete', 0, 1, 17, zeroblob(32), 0);
             INSERT INTO class_set_finding_free_root_rows(
               result_id, row_ordinal, rel_path, start_byte, start_line,
               start_byte_column, end_byte, end_line, end_byte_column,
               member, atom_kind, class_name, class_set_status
             ) VALUES(42, 0, 'Owner.java', 0, 0, 0, 1, 0, 1,
                      'member', 'workspace', 'Owner', 'known');
             INSERT INTO class_set_procedure_surfaces(
               surface_id, surface_digest, procedure_lineage, owner_rel_path,
               owner_blob_id, lang, artifact_public_identity, artifact_content_identity,
               schema_version, local_structure_digest, behavior_read_digest,
               carrier_semantics_digest, direct_calls_digest, call_count, binding_count,
               entered_count, lexical_child_count, read_count, completion, published_at,
               exact_behavior_digest, exact_provenance_digest
             ) VALUES(43, zeroblob(32), zeroblob(32), 'Owner.java', {blob_id}, 'java',
                      zeroblob(32), zeroblob(32), 1, zeroblob(32), zeroblob(32),
                      zeroblob(32), zeroblob(32), 0, 0, 0, 1, 0, 'complete', 0,
                      zeroblob(32), zeroblob(32));
             INSERT INTO class_set_procedure_surface_lexical_children VALUES(
               43, 0, zeroblob(32), 'Owner.java', 'java',
               zeroblob(32), zeroblob(32), zeroblob(32));
             INSERT INTO class_set_summaries(
               summary_id, lookup_digest, procedure_lineage, owner_rel_path, owner_blob_id,
               lang, artifact_public_identity, artifact_content_identity, schema_version,
               semantics_digest, context_digest, behavior_read_digest, dependency_digest,
               carrier_digest, field_slots_digest, entry_fact_ordinal, fact_count,
               exit_count, reached_count, dependency_count, read_count, charge_count,
               completion, budget_mode, output_digest, content_digest, published_at,
               root_surface_digest, direct_calls_digest
             ) VALUES(44, zeroblob(32), zeroblob(32), 'Owner.java', {blob_id}, 'java',
                      zeroblob(32), zeroblob(32), 1, zeroblob(32), zeroblob(32),
                      zeroblob(32), zeroblob(32), zeroblob(32), zeroblob(32),
                      0, 1, 1, 0, 0, 0, 1, 'complete', 'exhaustive',
                      zeroblob(32), zeroblob(32), 0, zeroblob(32), zeroblob(32));
             INSERT INTO class_set_summary_charges VALUES(44, 'fact', 1);"
        ))
        .unwrap();

        // Migration 211 discards every class-set summary and surface, so the
        // rows this test follows stop at the chain before it. As in `migrate`,
        // a rebuilt parent must not cascade into its children.
        conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| (193..211).contains(&migration.version))
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "foreign_keys", "ON").unwrap();

        for (table, key, id) in [
            ("class_set_finding_free_root_results", "result_id", 42),
            ("class_set_procedure_surfaces", "surface_id", 43),
            ("class_set_summaries", "summary_id", 44),
        ] {
            let owner: (i64, String) = conn
                .query_row(
                    &format!("SELECT owner_blob_id, lang FROM {table} WHERE {key} = ?1"),
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(owner, (blob_id, "java".into()));
        }
        assert_eq!(
            conn.query_row(
                "SELECT payload_text_bytes FROM class_set_finding_free_root_results WHERE result_id = 42",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            21
        );
        for table in [
            "class_set_finding_free_root_rows",
            "class_set_procedure_surface_lexical_children",
            "class_set_summary_charges",
        ] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
                1
            );
        }
        assert!(
            conn.execute(
                "UPDATE class_set_summaries SET root_surface_digest = NULL",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "UPDATE class_set_summaries SET direct_calls_digest = NULL",
                []
            )
            .is_err()
        );

        // A dialect-specific physical owner must coexist with a coarse semantic
        // language. The root generation still enforces its semantic language.
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'typescript:ts', 0)",
            [seeded_oid("class-set-typescript-owner")],
        )
        .unwrap();
        let ts_blob_id = conn.last_insert_rowid();
        conn.execute(
            "UPDATE class_set_procedure_surfaces SET owner_blob_id = ?1, lang = 'typescript'",
            [ts_blob_id],
        )
        .unwrap();
        conn.execute(
            "UPDATE class_set_summaries SET owner_blob_id = ?1, lang = 'typescript'",
            [ts_blob_id],
        )
        .unwrap();
        assert!(conn
            .execute(
                "UPDATE class_set_finding_free_root_results SET owner_blob_id = ?1, lang = 'typescript'",
                [ts_blob_id],
            )
            .is_err());
        conn.execute(
            "UPDATE class_set_root_result_generations SET lang = 'typescript'",
            [],
        )
        .expect_err("a live result must keep its generation language");
        conn.execute_batch(
            "DELETE FROM class_set_finding_free_root_results;
             UPDATE class_set_root_result_generations SET lang = 'typescript';",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO class_set_finding_free_root_results VALUES(
               42, 41, zeroblob(32), 'subject.ts', ?1, 'typescript',
               'complete', 0, 0, 13, zeroblob(32), 0)",
            [ts_blob_id],
        )
        .unwrap();
        validate_foreign_keys(&conn).unwrap();
        conn.execute("DELETE FROM blobs WHERE id = ?1", [ts_blob_id])
            .unwrap();
        for table in [
            "class_set_finding_free_root_results",
            "class_set_finding_free_root_rows",
            "class_set_procedure_surfaces",
            "class_set_procedure_surface_lexical_children",
            "class_set_summaries",
            "class_set_summary_charges",
        ] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
                0
            );
        }
        validate_foreign_keys(&conn).unwrap();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version >= 211)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        assert!(current_schema_is_valid(&conn).unwrap());
    }

    #[test]
    fn rust_summary_export_surface_migration_preserves_populated_exports() {
        let mut conn = create_current_baseline_without_migration();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 545) {
            conn.execute_batch(migration.sql).unwrap();
        }
        let summary = 71;
        conn.execute(
            "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(71,?1,'rust',0)",
            [seeded_oid("rust")],
        )
        .unwrap();
        conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,member_count,output_digest,publication_state) VALUES(71,'rust','rust_crate',?1,?1,'preserved',?1,1,1,?1,'complete')",
            [[71u8; 32].as_slice()]).unwrap();
        // Two exports share every column but their origin: a declaration (unique on its
        // placement) and an alias (unique on its target), the two partial unique keys.
        conn.execute_batch("INSERT INTO resolution_unit_summary_members VALUES(71,0,71,'src/lib.rs','source',NULL,NULL);
            INSERT INTO resolution_unit_summary_containers VALUES(71,'',NULL);
            INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind) VALUES(71,'','module');
            INSERT INTO resolution_unit_summary_dependencies VALUES(71,0,zeroblob(32),zeroblob(32),'workspace',NULL);
            INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32)),(2,x'0100000000000000000000000000000000000000000000000000000000000000');
            INSERT INTO rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,identity_id,visibility,origin,declaration_member_ordinal,declaration_site,declaration_kind)
              VALUES(71,'crate','type','Item',1,'public','declaration',0,10,'struct');
            INSERT INTO rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,identity_id,visibility,origin,alias_dependency_ordinal,target_unit_key,alias_identity_id,target_module_path,target_name)
              VALUES(71,'crate','type','Alias',2,'public','reexport',0,zeroblob(32),1,'crate','Item');").unwrap();
        validate_foreign_keys(&conn).unwrap();
        let rows = |conn: &Connection| -> Vec<(i64, String, String, i64)> {
            conn.prepare("SELECT rowid,name,origin,identity_id FROM rust_resolution_unit_summary_exports ORDER BY rowid").unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))).unwrap()
                .collect::<rusqlite::Result<_>>().unwrap()
        };
        let before = rows(&conn);
        assert_eq!(before.len(), 2);
        let migration = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|m| m.version == 545)
            .expect("0545 is registered");
        // Applied like the real upgrade: in one transaction with foreign keys checked after.
        let tx = conn.transaction().unwrap();
        tx.execute_batch(migration.sql).unwrap();
        validate_foreign_keys(&tx).unwrap();
        tx.commit().unwrap();
        assert_eq!(
            rows(&conn),
            before,
            "row ids and values survive the column and index swap"
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM rust_resolution_unit_summary_exports WHERE surface = 'test'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            2,
            "existing rows take the default surface"
        );
        // An older writer names no surface and still writes the test surface.
        conn.execute("INSERT INTO rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,identity_id,visibility,origin,declaration_member_ordinal,declaration_site,declaration_kind) VALUES(?1,'crate','value','older',1,'public','declaration',0,11,'function')", [summary]).unwrap();
        // The key still rejects a duplicate on one surface and admits the same placement on another.
        conn.execute("INSERT INTO rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,identity_id,visibility,origin,declaration_member_ordinal,declaration_site,declaration_kind) VALUES(?1,'crate','type','Item',1,'public','declaration',0,10,'struct')", [summary]).expect_err("a duplicate declaration on the test surface");
        conn.execute("INSERT INTO rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,identity_id,visibility,origin,declaration_member_ordinal,declaration_site,surface,declaration_kind) VALUES(?1,'crate','type','Item',1,'public','declaration',0,10,'production','struct')", [summary]).expect("the same declaration on the production surface");
        conn.execute("INSERT INTO rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,identity_id,visibility,origin,alias_dependency_ordinal,target_unit_key,alias_identity_id,target_module_path,target_name,surface) VALUES(?1,'crate','type','Alias',2,'public','reexport',0,zeroblob(32),1,'crate','Item','production')", [summary]).expect("the same alias on the production surface");
        conn.execute("INSERT INTO rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,identity_id,visibility,origin,declaration_member_ordinal,declaration_site,surface,declaration_kind) VALUES(?1,'crate','type','Other',1,'public','declaration',0,12,'other','struct')", [summary]).expect_err("the surface is a closed set");
        validate_foreign_keys(&conn).unwrap();
        // The store is at 0545; the schema check is against the chain's end, so apply the
        // later migrations (0546 withdraws these Rust rows) before comparing.
        for later in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version > 545) {
            conn.execute_batch(later.sql).unwrap();
        }
        assert!(current_schema_is_valid(&conn).unwrap());
    }

    #[test]
    fn python_environment_migration_preserves_existing_summary_family() {
        let mut conn = create_current_baseline_without_migration();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 196) {
            conn.execute_batch(migration.sql).unwrap();
        }
        for (id, lang, kind, path, profile) in [
            (71, "rust", "rust_crate", "src/lib.rs", [0u8; 32]),
            (93, "go", "go_package", "main.go", [9u8; 32]),
        ] {
            conn.execute(
                "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(?1,?2,?3,0)",
                rusqlite::params![id, seeded_oid(lang), lang],
            )
            .unwrap();
            conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_version,complete,member_count,output_digest,publication_state) VALUES(?1,?2,?3,?4,?4,'preserved',3,1,1,?4,'complete')",
                rusqlite::params![id,lang,kind,[id as u8;32].as_slice()]).unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_members VALUES(?1,0,?1,?2,'source')",
                rusqlite::params![id, path],
            )
            .unwrap();
            conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,valid_until,summary_id) VALUES(?1,?2,4,?3,?4,7,NULL,?5)",
                rusqlite::params!["w".repeat(64),lang,[id as u8;32].as_slice(),profile.as_slice(),id]).unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_containers VALUES(?1,'',NULL)",
                [id],
            )
            .unwrap();
        }
        // Exercise the transitive FK to versions, a generated column, and rowid tables.
        conn.execute_batch("INSERT INTO rust_crate_topologies VALUES(17,zeroblob(32),zeroblob(32),'preserved','lib','example','2021','std',jsonb('[]'),1,zeroblob(32),'complete');
            INSERT INTO rust_resolution_unit_summary_contexts VALUES(71,'lib','example','2021','std',jsonb('[]'),1,0);
            INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind) VALUES(71,'','module');
            INSERT INTO rust_resolution_unit_summary_binding_completeness VALUES(71,0,1,'complete','');").unwrap();
        conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id,topology_id) VALUES(?1,'rust',4,?2,7,71,17)",
            rusqlite::params!["w".repeat(64),[71u8;32].as_slice()]).unwrap();
        validate_foreign_keys(&conn).unwrap();
        // Compare every old relation, including generated values and implicit rowids.
        let tables = conn.prepare("SELECT name,sql FROM sqlite_master WHERE type='table' AND substr(name, 1, 7) COLLATE NOCASE <> 'sqlite_' ORDER BY name").unwrap()
            .query_map([], |row| Ok((row.get::<_,String>(0)?, row.get::<_,String>(1)?))).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap();
        let read = |connection: &Connection, name: &str, definition: &str| {
            let fields = if definition.contains("WITHOUT ROWID") {
                "*"
            } else {
                "rowid,*"
            };
            let mut statement = connection
                .prepare(&format!("SELECT {fields} FROM {name} ORDER BY 1,2"))
                .unwrap();
            let columns = statement.column_count();
            statement
                .query_map([], |row| {
                    (0..columns)
                        .map(|i| row.get::<_, Value>(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let before: Vec<_> = tables
            .iter()
            .map(|(name, sql)| read(&conn, name, sql))
            .collect();
        let indexes = conn.prepare("SELECT name,sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL ORDER BY name").unwrap()
            .query_map([], |row| Ok((row.get::<_,String>(0)?, row.get::<_,String>(1)?))).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap();
        conn.pragma_update(None, "user_version", 195).unwrap();
        conn.execute_batch("SAVEPOINT python_environment_preservation")
            .unwrap();
        // Check preservation at the Python environment migration boundary.
        // Later migration 0206 deliberately retires the Go rows seeded above.
        let migration = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|m| m.version == 196)
            .unwrap();
        conn.execute_batch(migration.sql).unwrap();
        for ((name, sql), expected) in tables.iter().zip(before) {
            assert_eq!(
                read(&conn, name, sql),
                expected,
                "changed rows or ids in {name}"
            );
        }
        for (name, expected) in indexes {
            let actual: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type='index' AND name=?1",
                    [&name],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(actual, expected, "changed index {name}");
        }
        validate_foreign_keys(&conn).unwrap();
        // Restore the 0195 fixture so the production upgrader also exercises
        // the entire populated-store path through 0206 in its own transaction.
        conn.execute_batch(
            "ROLLBACK TO python_environment_preservation; RELEASE python_environment_preservation",
        )
        .unwrap();
        migrate(&mut conn).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summaries WHERE lang='go'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summary_members WHERE summary_id=71",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            // Migration 0334 withdraws every unit summary so the surface-coordinate
            // family is re-derived under the new derivation versions.
            0
        );
        validate_foreign_keys(&conn).unwrap();
        assert!(current_schema_is_valid(&conn).unwrap());
        // Exactly the approved new kind and profile authority are admitted.
        conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state) VALUES(101,'python','python_environment',zeroblob(32),?1,'native',zeroblob(32),0,'building')", [[101u8;32].as_slice()]).unwrap();
        conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id) VALUES(?1,'python',4,zeroblob(32),?2,7,101)",rusqlite::params!["w".repeat(64),[5u8;32].as_slice()]).unwrap();
        for lang in ["rust", "java", "kotlin", "scala"] {
            assert!(conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id) VALUES(?1,?2,4,zeroblob(32),?3,7,101)",rusqlite::params!["w".repeat(64),lang,[5u8;32].as_slice()]).is_err());
        }
        validate_foreign_keys(&conn).unwrap();
    }

    #[test]
    fn csharp_compilation_metadata_migration_withdraws_old_sets_and_selections() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 217)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
             VALUES(printf('%064d',0),'csharp',1,1);
             INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,
                 derivation_version,input_digest,output_digest,membership_complete,gaps)
             VALUES(1,printf('%064d',0),'csharp',1,1,zeroblob(32),zeroblob(32),1,jsonb('[]'));
             INSERT INTO csharp_compilations(compilation_id,set_id,project_path,references_complete,transitive_flow)
             VALUES(1,1,'App.csproj',1,1),(2,1,'Lib.csproj',1,1);
             INSERT INTO csharp_compilation_items(compilation_id,ordinal,set_id,kind,rel_path)
             VALUES(1,0,1,'include','App.cs');
             INSERT INTO csharp_project_references(from_compilation_id,target_compilation_id) VALUES(1,2);
             INSERT INTO csharp_compilation_selections(workspace_id,lang,generation,revision,set_id)
             VALUES(printf('%064d',0),'csharp',1,1,1);"
        ).unwrap();
        conn.execute_batch(
            POST_BASELINE_MIGRATIONS
                .iter()
                .find(|migration| migration.version == 217)
                .unwrap()
                .sql,
        )
        .unwrap();
        for table in [
            "csharp_compilation_sets",
            "csharp_compilations",
            "csharp_compilation_items",
            "csharp_project_references",
            "csharp_compilation_selections",
        ] {
            let count: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0, "withdraw v1 relation {table}");
        }
        validate_foreign_keys(&conn).unwrap();
        // The assertions above isolate migration 217. The current-schema check
        // also needs every migration added after it.
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version > 217)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        assert!(current_schema_shape_is_valid(&conn).unwrap());
    }

    #[test]
    fn unresolved_impl_declaration_migration_rebuilds_and_constrains_resolved_halves() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 216) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute(
            "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,?1,'rust',0)",
            [seeded_oid("unresolved-impl-declaration-migration")],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
             VALUES(1,'rust','rust','test',zeroblob(32),0,1,0,'building');
             INSERT INTO rust_crate_topologies VALUES(1,zeroblob(32),zeroblob(32),'test','lib','example','2021','std',jsonb('[]'),1,zeroblob(32),'complete');
             INSERT INTO rust_crate_unresolved_trait_impls VALUES(1,'subject','Alias',1,1,'src/lib.rs',NULL,'resolved','crate');",
        )
        .unwrap();
        conn.execute_batch(
            POST_BASELINE_MIGRATIONS
                .iter()
                .find(|m| m.version == 216)
                .unwrap()
                .sql,
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM rust_crate_unresolved_trait_impls",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0,
            "legacy halves lack declaration identities and must be re-derived"
        );
        let mut insert = conn.prepare(
            "INSERT INTO rust_crate_unresolved_trait_impls VALUES(1,'subject','Alias',1,1,'src/lib.rs',NULL,?1,'crate',?2,?3,?4,'crate')",
        ).unwrap();
        for (reason, blob, site, path) in [
            ("resolved", None, None, None),
            ("resolved", Some(1), None, Some("src/lib.rs")),
            ("resolved", Some(1), Some(1), None),
            ("unbound", Some(1), Some(1), Some("src/lib.rs")),
            ("unbound", None, Some(1), None),
            ("bound_without_declaration", None, None, Some("src/lib.rs")),
            ("resolved", Some(1), Some(-1), Some("src/lib.rs")),
            (
                "resolved",
                Some(1),
                Some(4_294_967_296_i64),
                Some("src/lib.rs"),
            ),
            ("resolved", Some(1), Some(1), Some("")),
        ] {
            let error = insert
                .execute(rusqlite::params![reason, blob, site, path])
                .unwrap_err();
            assert!(
                error.to_string().contains("CHECK constraint failed"),
                "{reason:?}, {blob:?}, {site:?}, {path:?}: {error}"
            );
        }
        let error = insert
            .execute(rusqlite::params!["resolved", 2, 1, "src/lib.rs"])
            .unwrap_err();
        assert!(
            error.to_string().contains("FOREIGN KEY constraint failed"),
            "{error}"
        );
        insert
            .execute(rusqlite::params![
                "resolved",
                1,
                4_294_967_295_i64,
                "src/lib.rs"
            ])
            .unwrap();
        insert
            .execute(rusqlite::params![
                "unbound",
                None::<i64>,
                None::<i64>,
                None::<&str>
            ])
            .unwrap();
        validate_foreign_keys(&conn).unwrap();
    }

    #[test]
    fn prefix_product_upgrade_rebuilds_policy_units() {
        // A store at 0233, before 0236 paired prefix partitions with the
        // prefix product, holds a prefix unit that stored rows.
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 236) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 233).unwrap();
        conn.execute_batch(
            "INSERT INTO policy_units(policy_semantic_hash,family,partition_kind,seed_rel_path,seed_blob_oid,configuration_fingerprint,active_model_set_hash,engine_epoch,completion,budget_mode,product_kind,product,read_set_digest,published_at,prefix_cut_digest,prefix_input_digest)
             VALUES(hex(zeroblob(32)),'match','prefix','a.java','1111111111111111111111111111111111111111',hex(zeroblob(32)),hex(zeroblob(32)),hex(zeroblob(32)),'complete','exhaustive','rows',jsonb('{}'),zeroblob(32),1,hex(zeroblob(32)),hex(zeroblob(32)));
             INSERT INTO policy_units(policy_semantic_hash,family,partition_kind,seed_rel_path,seed_blob_oid,configuration_fingerprint,active_model_set_hash,engine_epoch,completion,budget_mode,product_kind,product,read_set_digest,published_at)
             VALUES(hex(zeroblob(32)),'match','seed','b.java','2222222222222222222222222222222222222222',hex(zeroblob(32)),hex(zeroblob(32)),hex(zeroblob(32)),'complete','exhaustive','rows',jsonb('{\"retained\":true}'),zeroblob(32),1);
             INSERT INTO policy_read_keys(key_digest,kind,languages,rel_path,blob_oid) VALUES(zeroblob(32),'file','java','a.java','1111111111111111111111111111111111111111');
             INSERT INTO policy_unit_reads(unit_id,read_id) VALUES(1,1),(2,1);
             INSERT INTO policy_unit_snapshots(unit_id,content_identity,attestation) VALUES(1,zeroblob(32),1),(2,zeroblob(32),1);
             INSERT INTO policy_evaluations(base_tree_oid,policy_set_digest,options_digest,configuration_fingerprint,active_model_set_hash,engine_epoch,resolved_commit,published_at,effective_grant,census_files,census_bytes,evidence_complete)
             VALUES('3333333333333333333333333333333333333333',hex(zeroblob(32)),hex(zeroblob(32)),hex(zeroblob(32)),hex(zeroblob(32)),hex(zeroblob(32)),'4444444444444444444444444444444444444444',1,'{\"files\":7}',3,4,1);
             INSERT INTO policy_evaluation_policies(evaluation_id,policy_id,source_hash,semantic_hash,completion,completion_detail,qualified,qualification_detail,diagnostics,effective_grant,census_files,census_bytes)
             VALUES(1,'test',hex(zeroblob(32)),hex(zeroblob(32)),'complete','\"complete\"',1,'','[]','{\"files\":5}',2,9);
             INSERT INTO policy_evaluation_units(evaluation_id,policy_id,unit_id) VALUES(1,'test',1),(1,'test',2);
             INSERT INTO policy_evaluation_identities(evaluation_id,policy_id,finding_id) VALUES(1,'test',zeroblob(32));"
        ).unwrap();
        let original_product: Vec<u8> = conn
            .query_row(
                "SELECT product FROM policy_units WHERE unit_id = 2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        migrate(&mut conn).unwrap();
        validate_foreign_keys(&conn).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert_eq!(
            conn.query_row("SELECT unit_id FROM policy_units", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM policy_units WHERE unit_id = 1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row("SELECT product FROM policy_units", [], |r| r
                .get::<_, Vec<u8>>(0))
                .unwrap(),
            original_product
        );
        for table in [
            "policy_unit_reads",
            "policy_unit_snapshots",
            "policy_evaluation_units",
        ] {
            assert_eq!(
                conn.query_row(&format!("SELECT unit_id FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                2,
                "{table}"
            );
        }
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM policy_evaluation_identities",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        assert_eq!(
            conn.query_row("SELECT effective_grant FROM policy_evaluations", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap(),
            "{\"files\":7}"
        );
        conn.execute_batch(
            "INSERT INTO policy_units(policy_semantic_hash,family,partition_kind,seed_rel_path,seed_blob_oid,configuration_fingerprint,active_model_set_hash,engine_epoch,completion,budget_mode,product_kind,product,read_set_digest,published_at,prefix_cut_digest,prefix_input_digest)
             VALUES(hex(zeroblob(32)),'match','prefix','a.java','1111111111111111111111111111111111111111',hex(zeroblob(32)),hex(zeroblob(32)),hex(zeroblob(32)),'complete','exhaustive','prefix',jsonb('{}'),zeroblob(32),1,hex(zeroblob(32)),hex(zeroblob(32)));"
        ).unwrap();
    }

    fn seed_classset_and_policy_receipts(conn: &Connection) {
        let blob_id =
            insert_visibility_blob_fixture(conn, "declaration-candidate-upgrade", None, 1);
        conn.execute_batch(&format!(
            "INSERT INTO class_set_procedure_surfaces(
               surface_id, surface_digest, procedure_lineage, owner_rel_path,
               owner_blob_id, lang, artifact_public_identity, artifact_content_identity,
               schema_version, local_structure_digest, behavior_read_digest,
               carrier_semantics_digest, direct_calls_digest, call_count, binding_count,
               entered_count, lexical_child_count, read_count, completion, published_at,
               exact_behavior_digest, exact_provenance_digest
             ) VALUES(43, zeroblob(32), zeroblob(32), 'Owner.java', {blob_id}, 'java',
                      zeroblob(32), zeroblob(32), 1, zeroblob(32), zeroblob(32),
                      zeroblob(32), zeroblob(32), 0, 0, 0, 0, 0, 'complete', 0,
                      zeroblob(32), zeroblob(32));
             INSERT INTO class_set_summaries(
               summary_id, lookup_digest, procedure_lineage, owner_rel_path, owner_blob_id,
               lang, artifact_public_identity, artifact_content_identity, schema_version,
               semantics_digest, context_digest, behavior_read_digest, dependency_digest,
               carrier_digest, field_slots_digest, entry_fact_ordinal, fact_count,
               exit_count, reached_count, dependency_count, read_count, charge_count,
               completion, budget_mode, output_digest, content_digest, published_at,
               root_surface_digest, direct_calls_digest
             ) VALUES(44, zeroblob(32), zeroblob(32), 'Owner.java', {blob_id}, 'java',
                      zeroblob(32), zeroblob(32), 1, zeroblob(32), zeroblob(32),
                      zeroblob(32), zeroblob(32), zeroblob(32), zeroblob(32),
                      0, 1, 1, 0, 0, 1, 1, 'complete', 'exhaustive',
                      zeroblob(32), zeroblob(32), 0, zeroblob(32), zeroblob(32));
             INSERT INTO class_set_summary_reads(
               summary_id, read_ordinal, key_digest, kind, languages, rel_path, blob_oid
             ) VALUES(44, 0, zeroblob(32), 'file', 'java', 'Owner.java',
                      '1111111111111111111111111111111111111111');
             INSERT INTO policy_read_keys(
               read_id, key_digest, kind, languages, rel_path, blob_oid
             ) VALUES(55, zeroblob(32), 'file', 'java', 'Owner.java',
                      '1111111111111111111111111111111111111111');
             INSERT INTO policy_units(
               unit_id, policy_semantic_hash, family, partition_kind, seed_rel_path,
               seed_blob_oid, configuration_fingerprint, active_model_set_hash,
               engine_epoch, completion, budget_mode, product_kind, product,
               read_set_digest, published_at
             ) VALUES(66, hex(zeroblob(32)), 'match', 'seed', 'Owner.java',
                      '1111111111111111111111111111111111111111', hex(zeroblob(32)),
                      hex(zeroblob(32)), hex(zeroblob(32)), 'complete', 'exhaustive',
                      'rows', jsonb('{{}}'), zeroblob(32), 0);
             INSERT INTO policy_unit_reads(unit_id, read_id) VALUES(66, 55);"
        ))
        .unwrap();
        validate_foreign_keys(conn).unwrap();
    }

    #[test]
    fn declaration_candidate_family_upgrade_preserves_both_read_tables() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 243) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 242).unwrap();
        seed_classset_and_policy_receipts(&conn);
        let rows = |conn: &Connection, table: &str, order: &str| {
            let mut statement = conn
                .prepare(&format!("SELECT * FROM {table} ORDER BY {order}"))
                .unwrap();
            let width = statement.column_count();
            statement
                .query_map([], |row| {
                    (0..width)
                        .map(|index| row.get::<_, rusqlite::types::Value>(index))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let rows_with_columns = |conn: &Connection, table: &str, order: &str, columns: &str| {
            let mut statement = conn
                .prepare(&format!("SELECT {columns} FROM {table} ORDER BY {order}"))
                .unwrap();
            let width = statement.column_count();
            statement
                .query_map([], |row| {
                    (0..width)
                        .map(|index| row.get::<_, rusqlite::types::Value>(index))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let old_columns = [
            "class_set_summary_reads",
            "policy_read_keys",
            "policy_unit_reads",
        ]
        .map(|table| {
            conn.prepare(&format!("SELECT * FROM {table} LIMIT 0"))
                .unwrap()
                .column_names()
                .join(", ")
        });
        let before = [
            rows(&conn, "class_set_summary_reads", "summary_id, read_ordinal"),
            rows(&conn, "policy_read_keys", "read_id"),
            rows(&conn, "policy_unit_reads", "unit_id, read_id"),
        ];
        migrate(&mut conn).unwrap();
        validate_foreign_keys(&conn).unwrap();
        let after = [
            rows(&conn, "class_set_summary_reads", "summary_id, read_ordinal"),
            rows(&conn, "policy_read_keys", "read_id"),
            rows(&conn, "policy_unit_reads", "unit_id, read_id"),
        ];
        for (index, (old_table, new_table)) in before.iter().zip(&after).enumerate() {
            assert_eq!(old_table.len(), new_table.len());
            let table = [
                "class_set_summary_reads",
                "policy_read_keys",
                "policy_unit_reads",
            ][index];
            let order = ["summary_id, read_ordinal", "read_id", "unit_id, read_id"][index];
            let retained = rows_with_columns(&conn, table, order, &old_columns[index]);
            assert_eq!(old_table, &retained);
            if index < 2 {
                assert_eq!(conn.query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE structural_role IS NOT NULL OR structural_keyword IS NOT NULL"),
                    [], |row| row.get::<_, i64>(0)).unwrap(), 0);
            }
        }
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        for (table, id_column, id) in [
            ("class_set_summary_reads", "summary_id", 44),
            ("policy_read_keys", "read_id", 55),
            ("policy_unit_reads", "read_id", 55),
        ] {
            assert_eq!(
                conn.query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE {id_column} = ?1"),
                    [id],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
                1,
                "{table} lost its read row or link"
            );
        }
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM class_set_summary_reads AS reads
                 JOIN class_set_summaries AS owners USING(summary_id)
                 WHERE reads.summary_id = 44",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM policy_unit_reads AS membership
                 JOIN policy_read_keys AS keys USING(read_id)
                 JOIN policy_units AS owners USING(unit_id)
                 WHERE membership.unit_id = 66 AND membership.read_id = 55",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
        conn.execute_batch(
            "INSERT INTO class_set_summary_reads(
               summary_id, read_ordinal, key_digest, kind, family, rel_path,
               name, digest, decl_kind
             ) VALUES(44, 1, randomblob(32), 'lookup', 'declaration_candidates',
                      'Owner.java', 'Owner.run', zeroblob(32), 'function');
             INSERT INTO policy_read_keys(
               read_id, key_digest, kind, family, rel_path, name, digest, decl_kind
             ) VALUES(56, randomblob(32), 'lookup', 'declaration_candidates',
                      'Owner.java', 'Owner.run', zeroblob(32), 'function');",
        )
        .unwrap();
        assert!(current_schema_is_valid(&conn).unwrap());
    }

    #[test]
    fn typed_policy_unit_keys_and_upgrade_clear_dependents() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 233) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 231).unwrap();
        conn.execute_batch(
            "INSERT INTO policy_units(policy_semantic_hash, family, partition_kind, seed_rel_path,
               seed_blob_oid, partition_digest, configuration_fingerprint, active_model_set_hash,
               engine_epoch, completion, budget_mode, product_kind, product, read_set_digest, published_at)
             VALUES(hex(zeroblob(32)), 'match', 'seed', 'a.java',
               '1111111111111111111111111111111111111111', '', hex(zeroblob(32)),
               hex(zeroblob(32)), hex(zeroblob(32)), 'complete', 'exhaustive', 'rows', jsonb('{}'), zeroblob(32), 1);
             INSERT INTO policy_read_keys(key_digest, kind, languages, rel_path, blob_oid)
               VALUES(zeroblob(32), 'file', 'java', 'a.java', '1111111111111111111111111111111111111111');
             INSERT INTO policy_unit_reads(unit_id, read_id) VALUES(1, 1);
             INSERT INTO policy_unit_snapshots(unit_id, content_identity, attestation)
               VALUES(1, zeroblob(32), 1);
             INSERT INTO policy_evaluations(base_tree_oid, policy_set_digest, options_digest,
               configuration_fingerprint, active_model_set_hash, engine_epoch, resolved_commit, published_at,
               effective_grant, census_files, census_bytes, evidence_complete)
               VALUES('2222222222222222222222222222222222222222', hex(zeroblob(32)),
               hex(zeroblob(32)), hex(zeroblob(32)), hex(zeroblob(32)), hex(zeroblob(32)),
               '3333333333333333333333333333333333333333', 1, '{\"files\":7}', 3, 4, 1);
             INSERT INTO policy_evaluation_policies(evaluation_id, policy_id, source_hash,
               semantic_hash, completion, completion_detail, qualified, qualification_detail, diagnostics,
               effective_grant, census_files, census_bytes)
               VALUES(1, 'test', hex(zeroblob(32)), hex(zeroblob(32)), 'complete',
                 '\"complete\"', 1, '', '[]', '{\"files\":5}', 2, 9);
             INSERT INTO policy_evaluation_units(evaluation_id, policy_id, unit_id) VALUES(1, 'test', 1);
             INSERT INTO policy_evaluation_identities(evaluation_id, policy_id, finding_id)
               VALUES(1, 'test', zeroblob(32));",
        ).unwrap();
        // The production path: a populated 0231 store migrates to the
        // current schema, which validates foreign keys and the schema hash.
        migrate(&mut conn).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert_eq!(
            conn.query_row(
                "SELECT effective_grant, census_files, census_bytes, evidence_complete
                 FROM policy_evaluations",
                [],
                |r| Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?
                )),
            )
            .unwrap(),
            ("{\"files\":7}".to_owned(), 3, 4, 1)
        );
        assert_eq!(
            conn.query_row(
                "SELECT effective_grant, census_files, census_bytes FROM policy_evaluation_policies",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
            )
            .unwrap(),
            ("{\"files\":5}".to_owned(), 2, 9)
        );
        for table in [
            "policy_units",
            "policy_unit_reads",
            "policy_unit_snapshots",
            "policy_evaluation_units",
        ] {
            let count: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 0, "{table}");
        }
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM policy_evaluations", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM policy_evaluation_identities",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        // Each typed partition stores its own product kind (0240 pairs an
        // output partition with the output product).
        for (kind, field1, field2, product) in [
            ("root", "root_locator", "root_compilation", "root"),
            (
                "prefix",
                "prefix_cut_digest",
                "prefix_input_digest",
                "prefix",
            ),
            ("output", "anchor_locator", "compilation_digest", "output"),
        ] {
            let sql = format!(
                "INSERT INTO policy_units(policy_semantic_hash,family,partition_kind,seed_rel_path,seed_blob_oid,configuration_fingerprint,active_model_set_hash,engine_epoch,completion,budget_mode,product_kind,product,read_set_digest,published_at,{field1},{field2}) VALUES(hex(zeroblob(32)),'match',?1,'a.java','1111111111111111111111111111111111111111',hex(zeroblob(32)),hex(zeroblob(32)),hex(zeroblob(32)),'complete','exhaustive',?2,jsonb('{{}}'),zeroblob(32),1,?3,?4)"
            );
            for value in ["a".repeat(64), "b".repeat(64)] {
                conn.execute(
                    &sql,
                    rusqlite::params![kind, product, "c".repeat(64), value],
                )
                .unwrap();
            }
            assert!(
                conn.execute(
                    &sql,
                    rusqlite::params![kind, product, "c".repeat(64), "b".repeat(64)]
                )
                .is_err()
            );
            assert!(
                conn.execute(&sql, rusqlite::params![kind, product, "", "d".repeat(64)])
                    .is_err()
            );
            assert!(
                conn.execute(
                    &sql,
                    rusqlite::params![kind, product, "C".repeat(64), "d".repeat(64)]
                )
                .is_err()
            );
        }
        for (kind, field, product) in [
            ("seed", "", "rows"),
            ("binding", "binding_digest", "rows"),
            ("assert_file", "subjects_digest", "assert_file"),
            ("selector", "selector_digest", "selector"),
            ("whole", "", "rows"),
        ] {
            let field_sql = if field.is_empty() {
                String::new()
            } else {
                format!(",{field}")
            };
            let value_sql = if field.is_empty() {
                String::new()
            } else {
                format!(",'{}'", "a".repeat(64))
            };
            let (path, oid) = if kind == "whole" {
                ("", "")
            } else {
                ("other.java", "1111111111111111111111111111111111111111")
            };
            let sql = format!(
                "INSERT INTO policy_units(policy_semantic_hash,family,partition_kind,seed_rel_path,seed_blob_oid,configuration_fingerprint,active_model_set_hash,engine_epoch,completion,budget_mode,product_kind,product,read_set_digest,published_at{field_sql}) VALUES(hex(zeroblob(32)),'match',?1,?2,?3,hex(zeroblob(32)),hex(zeroblob(32)),hex(zeroblob(32)),'complete','exhaustive',?4,jsonb('{{}}'),zeroblob(32),1{value_sql})"
            );
            conn.execute(&sql, rusqlite::params![kind, path, oid, product])
                .unwrap();
            let invalid = if kind == "binding" {
                "subjects_digest"
            } else {
                "binding_digest"
            };
            let bad = conn
                .execute(
                    &format!(
                        "UPDATE policy_units SET {invalid} = ?1 WHERE unit_id = last_insert_rowid()"
                    ),
                    ["b".repeat(64)],
                )
                .unwrap_err();
            assert!(
                bad.to_string().contains("CHECK constraint failed"),
                "{kind}: {bad}"
            );
        }
    }

    #[test]
    fn rust_inactive_placement_key_keeps_candidate_paths_and_mount_sites() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(CURRENT_FRESH_SCHEMA_SQL).unwrap();
        conn.execute_batch(
            "INSERT INTO rust_crate_topologies(
            topology_id, topology_digest, crate_key, producer_epoch, target_kind,
            crate_name, edition, prelude, cfg_atoms, inventory_complete,
            export_surface_digest, publication_state)
            VALUES(1,zeroblob(32),zeroblob(32),'test','lib','fixture',
                   '2021','std',jsonb('[]'),0,zeroblob(32),'complete');",
        )
        .unwrap();
        let insert = "INSERT INTO rust_crate_inactive_placements VALUES
            (1,'crate::foo',?1,'mod_declaration',?2,?3,0,NULL,?4)
            ON CONFLICT(topology_id,module_path,rel_path,placement,mount_blob_id,mount_start_byte,scope_ordinal)
            DO UPDATE SET activation = CASE WHEN activation=-1 OR excluded.activation=-1 THEN -1 ELSE 0 END";
        for (path, mount, start, activation) in [
            ("src/foo.rs", 10, 20, 0),
            ("src/foo/mod.rs", 10, 20, 0),
            ("src/foo.rs", 10, 21, 0),
            ("src/foo.rs", 10, 20, -1),
        ] {
            conn.execute(insert, rusqlite::params![path, mount, start, activation])
                .unwrap();
        }
        let rows: Vec<(String, i64, i64)> = conn
            .prepare(
                "SELECT rel_path,mount_start_byte,activation
             FROM rust_crate_inactive_placements ORDER BY rel_path,mount_start_byte",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        assert_eq!(
            rows,
            vec![
                ("src/foo.rs".into(), 20, -1),
                ("src/foo.rs".into(), 21, 0),
                ("src/foo/mod.rs".into(), 20, 0),
            ]
        );
        let broad_count: i64 = conn
            .query_row(
                "SELECT count(*) FROM rust_crate_broad_placements WHERE topology_id=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(broad_count, 3);
    }

    #[test]
    #[hardwon("#9871: populated version-272 structural facts made migration 273 discard the cache")]
    fn structural_role_coverage_upgrades_populated_and_empty_272_stores() {
        for populated in [true, false] {
            let mut conn = create_current_baseline_without_migration();
            for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version <= 272) {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.pragma_update(None, "user_version", 272).unwrap();
            if populated {
                let blob_id =
                    insert_visibility_blob_fixture(&conn, "role-coverage-upgrade", Some(1), 1);
                insert_empty_visibility_source(&conn, blob_id);
                conn.execute(
                    "INSERT INTO source_structural_facts(blob_id,nodes,roles,occurrence_roles)
                     VALUES(?1,jsonb('[]'),jsonb('[]'),jsonb('[]'))",
                    [blob_id],
                )
                .unwrap();
            }
            migrate(&mut conn).unwrap();
            assert_eq!(
                cache_migration_version(&conn).unwrap(),
                CURRENT_MIGRATION_VERSION
            );
            assert!(current_schema_shape_is_valid(&conn).unwrap());
            assert_eq!(
                schema_object_definitions_sha256(&conn).unwrap(),
                CURRENT_SCHEMA_OBJECTS_SHA256
            );
            verify_upgraded_store(&conn, Path::new("version-272-fixture")).unwrap();
            let rows: Vec<(String, String, String, bool)> = conn
                .prepare(
                    "SELECT nodes,roles,occurrence_roles,role_coverage='[]'
                 FROM structural_source_facts",
                )
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            assert_eq!(
                rows,
                if populated {
                    vec![("[]".into(), "[]".into(), "[]".into(), true)]
                } else {
                    vec![]
                }
            );
            let byte_identical: bool = conn.query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM source_structural_facts WHERE role_coverage != jsonb('[]'))",
                [], |r| r.get(0),
            ).unwrap();
            assert!(byte_identical);
            assert!(
                conn.pragma_query_value(None, "foreign_keys", |r| r.get::<_, bool>(0))
                    .unwrap()
            );
            // Reopening a migrated store must skip the historical migration.
            migrate(&mut conn).unwrap();
        }
    }

    #[test]
    fn rust_drop_inventory_receipt_migration_preserves_rows_and_checks_columns() {
        for fresh in [false, true] {
            let conn = create_current_baseline_without_migration();
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|m| fresh || m.version < 420)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            if !fresh {
                conn.execute("INSERT INTO policy_read_keys(key_digest,kind,languages,rel_path) VALUES(zeroblob(32),'path_absent','rust','missing.rs')", []).unwrap();
                conn.execute_batch(include_str!(
                    "../migrations/cache/0420-rust-drop-inventory-read-keys.sql"
                ))
                .unwrap();
                assert_eq!(
                    conn.query_row(
                        "SELECT rel_path FROM policy_read_keys WHERE kind='path_absent'",
                        [],
                        |r| r.get::<_, String>(0)
                    )
                    .unwrap(),
                    "missing.rs"
                );
            }
            // This test exercises receipt CHECKs independently of summary ownership.
            conn.pragma_update(None, "foreign_keys", false).unwrap();
            let fields = [
                "drop_owning_unit",
                "drop_module_path",
                "drop_identity_digest",
                "drop_config_digest",
                "drop_proof_version",
            ];
            for table in ["policy_read_keys", "class_set_summary_reads"] {
                let prefix = if table == "class_set_summary_reads" {
                    "summary_id,read_ordinal,"
                } else {
                    ""
                };
                let values = if table == "class_set_summary_reads" {
                    "1,1,"
                } else {
                    ""
                };
                let insert = format!(
                    "INSERT INTO {table}({prefix}key_digest,kind,family,digest,rel_path,blob_oid,start_byte,end_byte,{}) VALUES({values}randomblob(32),'lookup',?1,zeroblob(32),'src/lib.rs',hex(zeroblob(20)),0,1,?2,?3,?4,?5,?6)",
                    fields.join(",")
                );
                let valid = [
                    rusqlite::types::Value::Blob(vec![1; 32]),
                    rusqlite::types::Value::Text("crate".into()),
                    rusqlite::types::Value::Blob(vec![2; 32]),
                    rusqlite::types::Value::Blob(vec![3; 32]),
                    rusqlite::types::Value::Integer(1),
                ];
                for missing in 0..5 {
                    let mut parameters =
                        vec![rusqlite::types::Value::Text("rust_drop_inventory".into())];
                    parameters.extend(valid.iter().cloned());
                    parameters[missing + 1] = rusqlite::types::Value::Null;
                    assert!(
                        conn.execute(&insert, rusqlite::params_from_iter(&parameters))
                            .is_err(),
                        "{table}: {}",
                        fields[missing]
                    );
                    let mut foreign =
                        vec![rusqlite::types::Value::Text("rust_drop_subject".into())];
                    foreign.extend(std::iter::repeat_n(rusqlite::types::Value::Null, 5));
                    foreign[missing + 1] = valid[missing].clone();
                    assert!(
                        conn.execute(&insert, rusqlite::params_from_iter(&foreign))
                            .is_err(),
                        "{table}: foreign {}",
                        fields[missing]
                    );
                }
                let mut parameters =
                    vec![rusqlite::types::Value::Text("rust_drop_inventory".into())];
                parameters.extend(valid);
                conn.execute(&insert, rusqlite::params_from_iter(&parameters))
                    .unwrap();
            }
        }
    }

    #[test]
    fn surface_migration_cascades_sets_and_ordinals() {
        let conn = open_in_memory_cache();
        conn.execute_batch(
            "INSERT INTO blobs(id, blob_oid, lang) VALUES(1, '0000000000000000000000000000000000000001', 'go');
             INSERT INTO surface_sets VALUES(1, 1, 0, 1, 1, 'test', 1, zeroblob(32), zeroblob(32));
             INSERT INTO surface_ids VALUES(1, 0, 12, 0);",
        ).unwrap();
        assert!(
            conn.execute("INSERT INTO surface_ids VALUES(1, 0, 13, 0)", [])
                .is_err()
        );
        conn.execute_batch(
            "INSERT INTO surface_sets VALUES(2, 1, 0, 1, 1, 'test', 1, randomblob(32), zeroblob(32));
             INSERT INTO surface_ids VALUES(2, 0, 12, 0);",
        ).unwrap();
        conn.execute("DELETE FROM surface_sets WHERE set_id = 1", [])
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM surface_ids WHERE set_id=1",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        conn.execute_batch(
            "INSERT INTO surface_sets VALUES(1, 1, 0, 1, 1, 'test', 1, zeroblob(32), zeroblob(32));
             INSERT INTO surface_ids VALUES(1, 0, 12, 0);
             DELETE FROM blobs WHERE id = 1;",
        )
        .unwrap();
        for table in ["surface_sets", "surface_ids"] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
    }

    #[test]
    fn surface_summary_migration_clears_every_obsolete_child() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 334) {
            conn.execute_batch(migration.sql).unwrap();
        }
        // Disable integrity checks to seed every child independently, including
        // orphan rows. The migration must purge these explicitly with FKs off.
        conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;")
            .unwrap();
        let tables = [
            "python_unit_summary_export_names",
            "python_unit_summary_imports",
            "python_unit_summary_providers",
            "python_unit_summary_roots",
            "python_unit_summary_spellings",
            "python_unit_summary_surfaces",
            "resolution_unit_summary_containers",
            "resolution_unit_summary_dependencies",
            "resolution_unit_summary_dependency_names",
            "resolution_unit_summary_exports",
            "resolution_unit_summary_gaps",
            "resolution_unit_summary_imports",
            "resolution_unit_summary_members",
            "resolution_unit_summary_placements",
            "resolution_unit_summary_reads",
            "resolution_unit_summary_versions",
            "rust_resolution_unit_summary_binding_completeness",
            "rust_resolution_unit_summary_container_attributes",
            "rust_resolution_unit_summary_contexts",
            "rust_resolution_unit_summary_effective_bindings",
            "rust_resolution_unit_summary_exports",
            "rust_resolution_unit_summary_file_naming",
            "rust_resolution_unit_summary_gaps",
            "rust_resolution_unit_summary_generated_names",
            "rust_resolution_unit_summary_glob_imports",
            "rust_resolution_unit_summary_glob_reexport_routes",
            "rust_resolution_unit_summary_import_route_provenance",
            "rust_resolution_unit_summary_import_routes",
            "rust_resolution_unit_summary_macro_decisions",
            "rust_resolution_unit_summary_placement_attributes",
            "rust_resolution_unit_summary_reexport_routes",
            "rust_resolution_unit_summary_root_routes",
            "rust_resolution_unit_summary_trait_endpoints",
            "rust_resolution_unit_summary_versions",
            "resolution_unit_summary_input_files",
            "rust_resolution_unit_summary_binding_owners",
            "rust_resolution_unit_summary_binding_names",
            "rust_resolution_unit_summary_binding_alternatives",
            "rust_resolution_unit_summary_binding_blockers",
            "rust_resolution_unit_summary_inherent_impls",
            "rust_resolution_unit_summary_unresolved_inherent_impls",
            "rust_resolution_unit_summary_public_surface_gaps",
            "rust_resolution_unit_summary_inactive_placements",
            "resolution_unit_summaries",
        ];
        for table in tables {
            let columns: Vec<(String, String)> = conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .unwrap()
                .query_map([], |row| Ok((row.get(1)?, row.get(2)?)))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            let names = columns
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>()
                .join(",");
            let values = columns
                .iter()
                .map(|(_, kind)| match kind.as_str() {
                    "INTEGER" => "1",
                    "BLOB" => "zeroblob(32)",
                    "TEXT" => "'fixture'",
                    other => panic!("unexpected summary column type {other}"),
                })
                .collect::<Vec<_>>()
                .join(",");
            conn.execute_batch(&format!("INSERT INTO {table}({names}) VALUES({values});"))
                .unwrap();
        }
        conn.execute_batch("PRAGMA ignore_check_constraints=OFF;")
            .unwrap();
        conn.pragma_update(None, "user_version", 325).unwrap();
        migrate(&mut conn).unwrap();
        for table in tables {
            let count: i64 = conn
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0, "obsolete rows in {table}");
        }
        assert!(
            !conn
                .prepare("PRAGMA foreign_key_check")
                .unwrap()
                .exists([])
                .unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13570: point publication fences followed diagnostic overflow payload in the rebuilt set rows"
    )]
    fn current_schema_selection_fences_precede_payload() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS {
            conn.execute_batch(migration.sql).unwrap();
        }
        let position = |table: &str, column: &str| {
            conn.query_row(
                "SELECT cid FROM pragma_table_info(?1) WHERE name=?2",
                [table, column],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert!(
            position("csharp_compilation_sets", "reclaiming")
                < position("csharp_compilation_sets", "gaps")
        );
        assert!(
            position("csharp_compilation_sets", "output_digest")
                < position("csharp_compilation_sets", "gaps")
        );
        assert!(
            position("dependency_evidence_sets", "reclaiming")
                < position("dependency_evidence_sets", "input_digest")
        );
    }

    #[test]
    fn symbolic_summary_facts_migration_upgrades_old_store() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 543) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
            INSERT INTO rust_resolution_unit_summary_generated_names
            VALUES(1,'crate',0,0,0,'type','X','public',NULL,0);",
        )
        .unwrap();
        conn.execute_batch(
            POST_BASELINE_MIGRATIONS
                .iter()
                .find(|migration| migration.version == 543)
                .unwrap()
                .sql,
        )
        .unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT count(declaration_kind) FROM rust_resolution_unit_summary_exports",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        let generated: (Option<String>, i64) = conn
            .query_row(
                "SELECT exact_fqn,fqn_ambiguous FROM rust_resolution_unit_summary_generated_names",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(generated, (None, 0), "old generated FQN is unknown");
        for conflict in ["", " ON CONFLICT DO NOTHING"] {
            assert!(conn.execute_batch(&format!(
                "INSERT INTO rust_resolution_unit_summary_generated_names
                (summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,namespace,name,visibility,module_item,exact_fqn,fqn_ambiguous)
                VALUES(1,'crate',0,0,0,'type','X','public',0,'X',1){conflict}"
            )).is_err());
            assert!(conn.execute_batch(&format!(
                "INSERT INTO rust_resolution_unit_summary_exports
                (summary_id,module_path,namespace,name,identity_id,visibility,origin,declaration_kind)
                VALUES(1,'crate','type','X',1,'public','declaration','invalid'){conflict}"
            )).is_err());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "08bc3dc37b6f: deleting workspace revisions with a selected manifest binding failed its foreign key"
    )]
    fn manifest_binding_migration_preserves_selected_configuration() {
        let previous = POST_BASELINE_MIGRATIONS
            .windows(2)
            .find(|pair| {
                pair[1]
                    .sql
                    .contains("CREATE TABLE rust_unit_manifest_bindings")
            })
            .expect("registered additive manifest binding migration")[0]
            .version;
        let mut conn = test_connection_through_migration(previous);
        conn.execute_batch(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(printf('%064x', 1), 'rust', 0, 1);
             INSERT INTO workspace_heads VALUES(printf('%064x', 1), 'rust', 0, 1);
             INSERT INTO workspace_file_versions
                (file_version_id, workspace_id, lang, generation, rel_path, blob_oid,
                 input_kind, valid_from, file_present)
             VALUES(1, printf('%064x', 1), 'rust', 0, 'Cargo.toml', printf('%040x', 1),
                    'configuration', 1, 1);",
        )
        .unwrap();

        migrate(&mut conn).unwrap();
        assert!(current_schema_is_valid(&conn).unwrap());
        let manifest: String = conn.query_row(
            "SELECT rel_path FROM workspace_file_versions WHERE file_version_id=1 AND file_present=1",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(manifest, "Cargo.toml");
        let bindings: i64 = conn
            .query_row(
                "SELECT count(*) FROM rust_unit_manifest_bindings",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(bindings, 0, "discovery owns backfill");
        let receipts: i64 = conn
            .query_row(
                "SELECT count(*) FROM rust_unit_manifest_binding_receipts",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(receipts, 0, "only discovery can certify a roster");

        conn.execute_batch(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(printf('%064x', 1), 'rust', 0, 2);
             INSERT INTO rust_unit_manifest_bindings
               (workspace_id, lang, generation, unit_key, valid_from, valid_until, manifest_file_version_id)
             VALUES (printf('%064x', 1), 'rust', 0, zeroblob(32), 1, NULL, 1),
                    (printf('%064x', 1), 'rust', 0, CAST(printf('%032x', 1) AS BLOB), 2, NULL, NULL);
             INSERT INTO rust_unit_manifest_binding_receipts VALUES
                (printf('%064x', 1), 'rust', 0, 1, 'cargo', zeroblob(32)),
                (printf('%064x', 1), 'rust', 0, 2, 'detached', zeroblob(32));",
        )
        .unwrap();
        // An older writer deletes the workspace parents without first
        // removing the binding or receipt rows.
        conn.execute_batch(
            "DELETE FROM workspace_heads WHERE workspace_id = printf('%064x', 1);
             DELETE FROM workspace_revisions WHERE workspace_id = printf('%064x', 1);",
        )
        .unwrap();
        let survivors: (i64, i64, i64, i64) = conn.query_row(
            "SELECT (SELECT count(*) FROM workspace_file_versions),
                    (SELECT count(*) FROM rust_unit_manifest_binding_receipts),
                    (SELECT count(*) FROM rust_unit_manifest_bindings WHERE manifest_file_version_id IS NOT NULL),
                    (SELECT count(*) FROM rust_unit_manifest_bindings WHERE manifest_file_version_id IS NULL)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).unwrap();
        assert_eq!(survivors, (0, 0, 0, 0));
        validate_foreign_keys(&conn).unwrap();
    }

    #[test]
    #[hardwon("#11173: a store already at 0549 skipped the lower-numbered walk-state migration")]
    fn rust_summary_walk_state_upgrades_0549_store_and_invalidates_on_header_update() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.sqlite3");
        {
            let mut conn = Connection::open(&path).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version <= 549) {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.pragma_update(None, "user_version", 549).unwrap();
            conn.execute_batch("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state,output_digest)
                VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'fixture',zeroblob(32),1,'complete',zeroblob(32));").unwrap();
        }
        // Exercise the production open/upgrade path, not an unconditional DDL
        // replay: only versions above the recorded 0549 may be applied.
        let conn = open_unified_connection(&path).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summaries",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        validate_foreign_keys(&conn).unwrap();
        let known = |conn: &Connection| {
            conn.query_row("SELECT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_walk_state WHERE summary_id=1)",[],|row|row.get::<_,bool>(0)).unwrap()
        };
        let missing: (Option<bool>, Option<bool>, Option<bool>) = conn
            .query_row(
                "SELECT walk.forced,walk.walk_unbounded,walk.depth_capped
             FROM resolution_unit_summaries summary
             LEFT JOIN rust_resolution_unit_summary_walk_state walk USING(summary_id)
             WHERE summary.summary_id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            missing,
            (None, None, None),
            "an upgraded historical summary has Unknown walk state"
        );
        conn.execute_batch("INSERT INTO rust_resolution_unit_summary_walk_state VALUES(1,1,1,0);")
            .unwrap();
        assert!(known(&conn));
        // An old writer knows the header but cannot replace this new child.
        conn.execute_batch(
            "UPDATE resolution_unit_summaries SET complete=complete WHERE summary_id=1;",
        )
        .unwrap();
        assert!(
            !known(&conn),
            "a header update without a replacement recipe must become Unknown"
        );
        conn.execute_batch("INSERT INTO rust_resolution_unit_summary_walk_state VALUES(1,0,0,1); DELETE FROM resolution_unit_summaries WHERE summary_id=1;").unwrap();
        assert!(!known(&conn));
        validate_foreign_keys(&conn).unwrap();
    }

    #[test]
    fn current_schema_digest_matches_the_baseline_chain() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS {
            conn.execute_batch(migration.sql).unwrap();
        }
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
    }

    #[test]
    #[hardwon("#15545: dropping the gap endpoint index must preserve existing summary rows")]
    fn rust_gap_endpoint_index_migration_preserves_rows_and_table_pages() {
        const TABLE: &str = "rust_resolution_unit_summary_gap_references";
        const INDEX: &str = "rust_resolution_unit_summary_gap_references_endpoint";
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 564)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 564).unwrap();
        conn.execute_batch(
            "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
             VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'fixture',zeroblob(32),0,'building');
             INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path,source_role)
             VALUES(1,0,'src/lib.rs','production');
             INSERT INTO rust_resolution_unit_summary_gaps VALUES(1,'open_export_inventory','crate',jsonb('{}'));
             WITH RECURSIVE fixture(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM fixture WHERE n<3000)
             INSERT INTO rust_resolution_unit_summary_gap_references(summary_id,gap_kind,subject,evidence_ordinal,ref_role,ref_ordinal,ref_form,member_ordinal,coordinate_kind,coordinate,unit_key,module_path,kind,namespace,name,origin,macro_name,reason,replay_covered,decided,occurrences)
             SELECT 1,'open_export_inventory','crate',n,'inventory',0,'local',0,'invocation',n,zeroblob(32),'crate','macro_invocation','macro','macro_'||n,'invocation','macro_'||n,'UnsupportedMacroGeneratedModule',0,0,1
             FROM fixture;",
        )
        .unwrap();

        let index_exists = |conn: &Connection| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name=?1)",
                [INDEX],
                |row| row.get::<_, bool>(0),
            )
            .unwrap()
        };
        let pages = |conn: &Connection, name| {
            conn.query_row(
                "SELECT count(*), coalesce(sum(pgsize),0) FROM dbstat WHERE name=?1",
                [name],
                |row| Ok((row.get::<_, u64>(0)?, row.get::<_, u64>(1)?)),
            )
            .unwrap()
        };
        let rows = |conn: &Connection| {
            let mut stmt = conn
                .prepare(&format!("SELECT * FROM {TABLE} ORDER BY summary_id,gap_kind,subject,evidence_ordinal,ref_role,ref_ordinal"))
                .unwrap();
            let column_count = stmt.column_count();
            stmt.query_map([], |row| {
                (0..column_count)
                    .map(|column| row.get::<_, rusqlite::types::Value>(column))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };
        assert!(index_exists(&conn));
        let index_pages = pages(&conn, INDEX);
        assert!(index_pages.0 > 0 && index_pages.1 > 0, "{index_pages:?}");
        let table_pages = pages(&conn, TABLE);
        let before = rows(&conn);
        assert_eq!(before.len(), 3000);

        migrate(&mut conn).unwrap();
        assert!(
            !index_exists(&conn),
            "the obsolete endpoint index survived upgrade"
        );
        // SQLite drops only the index B-tree without rebuilding the WITHOUT ROWID table.
        assert_eq!(pages(&conn, INDEX), (0, 0));
        assert_eq!(pages(&conn, TABLE), table_pages);
        assert!(
            rows(&conn) == before,
            "gap reference rows changed during upgrade"
        );
        verify_upgraded_store(&conn, Path::new("gap-references-0564")).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
    }

    /// Every Rust unit summary and its children, in a store at the version before 0538.
    /// One row per child table, written with the generic fixture values, so no cascade or
    /// default can hide a table the migration forgets to clear.
    #[test]
    fn rust_summary_gap_reference_migration_withdraws_rust_summaries_and_only_those() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.sqlite3");
        let predecessor_version = POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 546)
            .map(|migration| migration.version)
            .max()
            .expect("a migration immediately before 0546");
        let shared = [
            "resolution_unit_summary_consumed_units",
            "resolution_unit_summary_containers",
            "resolution_unit_summary_dependencies",
            "resolution_unit_summary_dependency_names",
            "resolution_unit_summary_exports",
            "resolution_unit_summary_gaps",
            "resolution_unit_summary_imports",
            "resolution_unit_summary_input_files",
            "resolution_unit_summary_members",
            "resolution_unit_summary_placements",
            "resolution_unit_summary_reads",
        ];
        let rust_tables: Vec<String> = {
            let mut conn = Connection::open(&path).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version < 546)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.pragma_update(None, "user_version", predecessor_version)
                .unwrap();
            conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;")
                .unwrap();
            // A Go summary that must survive, with one child in a shared table.
            conn.execute_batch(
                "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
                 VALUES(2,'go','go_package',zeroblob(32),x'0000000000000000000000000000000000000000000000000000000000000002','kept',zeroblob(32),1,zeroblob(32),'complete');",
            )
            .unwrap();
            let insert_one_row = |table: &str| {
                let columns: Vec<(String, String)> = conn
                    .prepare(&format!("PRAGMA table_info({table})"))
                    .unwrap()
                    .query_map([], |row| Ok((row.get(1)?, row.get(2)?)))
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap();
                let names = columns
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                let values = columns
                    .iter()
                    .map(|(name, kind)| match (name.as_str(), kind.as_str()) {
                        // The recorded input value: its CHECK ties the kind to the value.
                        ("input_value_kind", _) => "'absent'",
                        ("input_value", _) => "NULL",
                        (_, "INTEGER") => "1",
                        (_, "BLOB") => "zeroblob(32)",
                        (_, "TEXT") => "'fixture'",
                        (_, other) => panic!("unexpected summary column type {other}"),
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                conn.execute_batch(&format!("INSERT INTO {table}({names}) VALUES({values});"))
                    .unwrap();
            };
            insert_one_row("resolution_unit_summary_members");
            conn.execute_batch(
                "UPDATE resolution_unit_summary_members SET summary_id = 2, blob_id = NULL;",
            )
            .unwrap();
            conn.execute_batch(
                "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
                 VALUES(1,'rust','rust_crate',zeroblob(32),x'0000000000000000000000000000000000000000000000000000000000000001','withdrawn',zeroblob(32),1,zeroblob(32),'complete');",
            )
            .unwrap();
            let rust_tables: Vec<String> = conn
                .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'rust_resolution_unit_summary_%' ORDER BY name")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            for table in shared
                .iter()
                .map(|table| table.to_string())
                .chain(rust_tables.iter().cloned())
            {
                insert_one_row(&table);
            }
            // The Rust version rows name the Rust language; the generic value does not.
            conn.execute_batch(
                "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,valid_until,summary_id)
                 VALUES('w','rust',1,zeroblob(32),zeroblob(32),1,NULL,1);
                 UPDATE rust_resolution_unit_summary_versions SET lang='rust', workspace_id='w', generation=1, unit_key=zeroblob(32), valid_from=1;",
            )
            .unwrap();
            rust_tables
        };

        let mut conn = Connection::open(&path).unwrap();
        configure_connection(&mut conn).unwrap();
        migrate(&mut conn).unwrap();

        let count = |table: &str| -> i64 {
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
        };
        for table in &rust_tables {
            assert_eq!(
                count(table),
                0,
                "{table} still holds a withdrawn Rust summary row"
            );
        }
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summaries WHERE lang = 'rust'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(count("resolution_unit_summary_versions"), 0);
        for table in shared {
            assert_eq!(
                count(&format!("{table} WHERE summary_id = 1")),
                0,
                "{table} still holds a row of the withdrawn Rust summary"
            );
        }
        // Another language's summary and its child are untouched.
        assert_eq!(count("resolution_unit_summaries"), 1);
        assert_eq!(
            count("resolution_unit_summary_members WHERE summary_id = 2"),
            1
        );
        assert_eq!(count("rust_resolution_unit_summary_gap_references"), 0);
        validate_foreign_keys(&conn).unwrap();
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(current_schema_shape_is_valid(&conn).unwrap());
    }

    #[test]
    fn rust_summary_locality_and_reference_checks_reject_mixed_forms() {
        let conn = open_in_memory_cache();
        conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
        let export = |dependency: &str, member: &str| {
            conn.execute_batch(&format!(
                "INSERT INTO rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,identity_id,visibility,origin,declaration_member_ordinal,declaration_site,alias_dependency_ordinal,target_unit_key,alias_identity_id,target_module_path,target_name)
                 VALUES(1,'crate','type','A',1,'public','reexport',{member},{member},{dependency},zeroblob(32),1,'crate','A');"
            ))
        };
        assert!(
            export("0", "NULL").is_ok(),
            "a foreign alias has no declaration coordinate"
        );
        conn.execute_batch("DELETE FROM rust_resolution_unit_summary_exports;")
            .unwrap();
        assert!(
            export("NULL", "3").is_ok(),
            "an own re-export keeps its declaration"
        );
        conn.execute_batch("DELETE FROM rust_resolution_unit_summary_exports;")
            .unwrap();
        assert!(
            export("0", "3").is_err(),
            "a foreign alias cannot also be a local declaration"
        );

        let endpoint = |dependency: &str, member: &str, key: u32| {
            conn.execute_batch(&format!(
                "INSERT INTO rust_resolution_unit_summary_trait_endpoints(summary_id,member_ordinal,owner_module_path,source_relation_key,endpoint_role,endpoint_state,impl_site,target_unit_key,target_module_path,target_identity_id,local_target_member_ordinal,dependency_ordinal)
                 VALUES(1,0,'crate',{key},'trait','resolved',0,zeroblob(32),'crate',1,{member},{dependency});"
            ))
        };
        assert!(
            endpoint("0", "NULL", 1).is_ok(),
            "a foreign endpoint names a dependency"
        );
        assert!(
            endpoint("NULL", "1", 2).is_ok(),
            "an own endpoint names a member"
        );
        assert!(
            endpoint("0", "2", 3).is_err(),
            "an endpoint cannot be foreign and local"
        );

        let reference = |form: &str, role: &str, local: &str, inventory: &str| {
            conn.execute_batch(&format!(
                "DELETE FROM rust_resolution_unit_summary_gap_references;
                 INSERT INTO rust_resolution_unit_summary_gap_references(summary_id,gap_kind,subject,evidence_ordinal,ref_role,ref_ordinal,ref_form,member_ordinal,coordinate_kind,coordinate,unit_key,module_path,kind,namespace,name,origin,macro_name,reason,replay_covered,decided,occurrences)
                 VALUES(1,'open_export_inventory','crate',0,'{role}',0,'{form}',{local}zeroblob(32),'crate','macro_invocation','macro','m','invocation',{inventory});"
            ))
        };
        // (member, kind, coordinate) are all present or all absent; the inventory fields
        // belong to the inventory role; the count belongs to the owner's local row.
        let own = "0,'invocation',5,";
        let foreign = "NULL,NULL,NULL,";
        let counted = "'m','UnsupportedMacroGeneratedModule',0,0,2";
        let uncounted = "'m','UnsupportedMacroGeneratedModule',0,0,NULL";
        for (form, role, local, inventory, accepted) in [
            ("local", "inventory", own, counted, true),
            ("foreign", "inventory", foreign, uncounted, true),
            ("foreign", "inventory", foreign, counted, false),
            ("local", "inventory", own, uncounted, false),
            ("foreign", "inventory", own, uncounted, false),
            ("local", "inventory", foreign, counted, false),
            (
                "foreign",
                "target",
                foreign,
                "NULL,NULL,NULL,NULL,NULL",
                true,
            ),
            ("foreign", "target", foreign, uncounted, false),
        ] {
            let inserted = reference(form, role, local, inventory);
            assert_eq!(
                inserted.is_ok(),
                accepted,
                "{form}/{role}/{local}/{inventory}: {inserted:?}"
            );
        }
        // An invocation written with a path has no head name: an inventory key may carry the
        // empty name, a target never does.
        let unnamed = |role: &str, inventory: &str| {
            conn.execute_batch(&format!(
                "DELETE FROM rust_resolution_unit_summary_gap_references;
                 INSERT INTO rust_resolution_unit_summary_gap_references(summary_id,gap_kind,subject,evidence_ordinal,ref_role,ref_ordinal,ref_form,unit_key,module_path,kind,namespace,name,origin,macro_name,reason,replay_covered,decided,occurrences)
                 VALUES(1,'open_export_inventory','crate',0,'{role}',0,'foreign',zeroblob(32),'crate','macro_invocation','macro','','invocation',{inventory});"
            ))
        };
        assert!(unnamed("inventory", "'','UnsupportedMacroGeneratedModule',0,0,NULL").is_ok());
        assert!(unnamed("target", "NULL,NULL,NULL,NULL,NULL").is_err());
    }

    /// 0538 rebuilds the export table that 0537 gave a `surface` column. The column, its
    /// default and CHECK, and both surface-keyed unique indexes must come out of the chain
    /// exactly as 0537 left them. The rows themselves do not survive: 0538 withdraws every
    /// Rust unit summary, so a `production` row written before it is gone afterwards.
    #[test]
    fn export_surface_column_and_indexes_survive_the_gap_reference_migration() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 546)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        let index_sql = |conn: &Connection, name: &str| -> String {
            conn.query_row(
                "SELECT sql FROM sqlite_master WHERE name = ?1",
                [name],
                |row| row.get(0),
            )
            .unwrap()
        };
        let indexes = [
            "rust_summary_decl_export_endpoint",
            "rust_summary_alias_export_endpoint",
            "rust_resolution_unit_summary_exports_module",
        ];
        let from_0484: Vec<String> = indexes.iter().map(|name| index_sql(&conn, name)).collect();
        for sql in &from_0484 {
            assert!(
                sql.contains("surface)"),
                "0545 keys the index by surface: {sql}"
            );
        }
        conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
        let export = |surface: &str| {
            format!(
                "INSERT INTO rust_resolution_unit_summary_exports(summary_id,module_path,namespace,name,identity_id,visibility,origin,declaration_member_ordinal,declaration_site,surface,declaration_kind)
                 VALUES(1,'crate','type','A',1,'public','declaration',0,3,'{surface}','struct');"
            )
        };
        conn.execute_batch(&export("production")).unwrap();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version >= 546)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        for (name, before) in indexes.iter().zip(&from_0484) {
            assert_eq!(&index_sql(&conn, name), before, "{name} differs from 0545");
        }
        let (default, not_null): (String, i64) = conn
            .query_row(
                "SELECT dflt_value, \"notnull\" FROM pragma_table_info('rust_resolution_unit_summary_exports') WHERE name = 'surface'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((default.as_str(), not_null), ("'test'", 1));
        // Withdrawn, as every Rust summary row is.
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM rust_resolution_unit_summary_exports",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        validate_foreign_keys(&conn).unwrap();
        // The key still includes the surface: one row per surface, no duplicate within one.
        conn.execute_batch(&export("production")).unwrap();
        conn.execute_batch(&export("test")).unwrap();
        assert!(
            conn.execute_batch(&export("test")).is_err(),
            "duplicate within one surface"
        );
        assert!(
            conn.execute_batch(&export("other")).is_err(),
            "surface CHECK"
        );
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
    }

    #[test]
    #[hardwon("481bc04d0739: macro lookup keys could not persist in both read-key owners")]
    fn macro_inventory_key_migration_preserves_legacy_and_admits_decided_in_both_owners() {
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&mut conn).unwrap();
        conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version <= 491) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch("INSERT INTO policy_read_keys(read_id,key_digest,kind,family,rel_path,name,subject,digest)
            VALUES(1,zeroblob(32),'lookup','rust_macro_invocations','crate','unknown',zeroblob(32),zeroblob(32)),
                  (100,x'0200000000000000000000000000000000000000000000000000000000000000','models',NULL,NULL,NULL,NULL,zeroblob(32))").unwrap();
        // Both rebuilt ledgers are populated, so the upgrade must keep every row.
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute_batch("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(71,'1111111111111111111111111111111111111111','java',0);
            INSERT INTO class_set_procedure_surfaces(
               surface_id, surface_digest, procedure_lineage, owner_rel_path,
               owner_blob_id, lang, artifact_public_identity, artifact_content_identity,
               schema_version, local_structure_digest, behavior_read_digest,
               carrier_semantics_digest, direct_calls_digest, call_count, binding_count,
               entered_count, lexical_child_count, read_count, completion, published_at,
               exact_behavior_digest, exact_provenance_digest
             ) VALUES(43, zeroblob(32), zeroblob(32), 'Owner.java', 71, 'java',
                      zeroblob(32), zeroblob(32), 1, zeroblob(32), zeroblob(32),
                      zeroblob(32), zeroblob(32), 0, 0, 0, 0, 0, 'complete', 0,
                      zeroblob(32), zeroblob(32));
            INSERT INTO class_set_summaries(
               summary_id, lookup_digest, procedure_lineage, owner_rel_path, owner_blob_id,
               lang, artifact_public_identity, artifact_content_identity, schema_version,
               semantics_digest, context_digest, behavior_read_digest, dependency_digest,
               carrier_digest, field_slots_digest, entry_fact_ordinal, fact_count,
               exit_count, reached_count, dependency_count, read_count, charge_count,
               completion, budget_mode, output_digest, content_digest, published_at,
               root_surface_digest, direct_calls_digest
             ) VALUES(1, zeroblob(32), zeroblob(32), 'Owner.java', 71, 'java',
                      zeroblob(32), zeroblob(32), 1, zeroblob(32), zeroblob(32),
                      zeroblob(32), zeroblob(32), zeroblob(32), zeroblob(32),
                      0, 1, 1, 0, 0, 2, 1, 'complete', 'exhaustive',
                      zeroblob(32), zeroblob(32), 0, zeroblob(32), zeroblob(32));
            INSERT INTO class_set_summary_reads(summary_id,read_ordinal,key_digest,kind,digest)
            VALUES(1,0,zeroblob(32),'models',zeroblob(32)),
                  (1,1,x'0200000000000000000000000000000000000000000000000000000000000000','models',zeroblob(32))").unwrap();
        // 0468 admits a name-only JVM inventory lookup. The later 0538 rebuild
        // must copy that shape unchanged and keep admitting it after upgrade.
        conn.execute_batch("INSERT INTO policy_read_keys(read_id,key_digest,kind,family,name,digest)
            VALUES(101,x'0300000000000000000000000000000000000000000000000000000000000000','lookup','derivation:jvm_external_provider_inventory:v1','provider',zeroblob(32));
            INSERT INTO class_set_summary_reads(summary_id,read_ordinal,key_digest,kind,family,name,digest)
            VALUES(1,100,x'0300000000000000000000000000000000000000000000000000000000000000','lookup','derivation:jvm_external_provider_inventory:v1','provider',zeroblob(32));
            UPDATE class_set_summaries SET read_count=3 WHERE summary_id=1;").unwrap();
        // A store through 0491 can hold all three selected-receiver questions.
        // 0538 must retain every typed field and ordinary dispatch site as it
        // widens only the macro-inventory CHECK on both ledgers.
        conn.execute_batch("WITH questions(id,question) AS (VALUES
                (201,'owner_application'),(202,'current_instance_transfer'),(203,'base_receiver_context'))
            INSERT INTO policy_read_keys(read_id,key_digest,kind,family,languages,rel_path,blob_oid,
                parse_variant_kind,digest,selected_receiver_question,selected_resolution_epoch,
                selected_application_digest,selected_receiver_digest,selected_transfer_rule_digest,selected_reference_digest)
            SELECT id,unhex(printf('%064x',id)),'lookup','selected_receiver_proof','rust','src/lib.rs',
                printf('%040d',1),'empty',zeroblob(32),question,'selected-epoch',
                CASE WHEN question<>'base_receiver_context' THEN zeroblob(32) END,
                CASE WHEN question='current_instance_transfer' THEN zeroblob(32) END,
                CASE WHEN question='current_instance_transfer' THEN zeroblob(32) END,
                CASE WHEN question='base_receiver_context' THEN zeroblob(32) END FROM questions;
            INSERT INTO policy_read_keys(read_id,key_digest,kind,family,languages,rel_path,name,subject,start_byte,end_byte,site_ordinal,digest)
            VALUES(204,unhex(printf('%064x',204)),'lookup','procedure_dispatch','rust','src/lib.rs','call',zeroblob(32),0,1,7,zeroblob(32));
            INSERT INTO class_set_summary_reads(summary_id,read_ordinal,key_digest,kind,family,languages,rel_path,name,blob_oid,subject,
                parse_variant_kind,start_byte,end_byte,digest,site_ordinal,selected_receiver_question,selected_resolution_epoch,
                selected_application_digest,selected_receiver_digest,selected_transfer_rule_digest,selected_reference_digest)
            SELECT 1,read_id,key_digest,kind,family,languages,rel_path,name,blob_oid,subject,
                parse_variant_kind,start_byte,end_byte,digest,site_ordinal,selected_receiver_question,selected_resolution_epoch,
                selected_application_digest,selected_receiver_digest,selected_transfer_rule_digest,selected_reference_digest
            FROM policy_read_keys WHERE read_id BETWEEN 201 AND 204;
            UPDATE class_set_summaries SET read_count=7 WHERE summary_id=1;").unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        let receipt_rows = |conn: &Connection| {
            [("policy_read_keys", "read_id"), ("class_set_summary_reads", "read_ordinal")]
                .map(|(table, id)| {
                    let mut statement=conn.prepare(&format!("SELECT {id},key_digest,kind,family,languages,rel_path,name,blob_oid,subject,
                        parse_variant_kind,start_byte,end_byte,digest,site_ordinal,selected_receiver_question,selected_resolution_epoch,
                        selected_application_digest,selected_receiver_digest,selected_transfer_rule_digest,selected_reference_digest
                        FROM {table} WHERE {id} BETWEEN 201 AND 204 ORDER BY {id}")).unwrap();
                    let width=statement.column_count();
                    statement.query_map([],|row| (0..width).map(|column| row.get::<_,rusqlite::types::Value>(column)).collect::<rusqlite::Result<Vec<_>>>()).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
                })
        };
        let receipts_before = receipt_rows(&conn);
        let counts = |conn: &Connection| -> (i64, i64) {
            let count = |table: &str| {
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                    .unwrap()
            };
            (count("policy_read_keys"), count("class_set_summary_reads"))
        };
        let before = counts(&conn);
        assert_eq!(before, (7, 7));
        conn.pragma_update(None, "user_version", 491).unwrap();
        migrate(&mut conn).unwrap();
        assert_eq!(
            counts(&conn),
            before,
            "the rebuild keeps every row of both ledgers"
        );
        assert_eq!(
            receipt_rows(&conn),
            receipts_before,
            "0491 selected questions, dispatch sites and ledger identities survive the full upgrade"
        );
        validate_foreign_keys(&conn).unwrap();
        verify_upgraded_store(&conn, Path::new("populated-0491-read-ledgers")).unwrap();
        conn.execute_batch("INSERT INTO class_set_summary_reads(summary_id,read_ordinal,key_digest,kind,family,name,digest)
            VALUES(1,101,x'0400000000000000000000000000000000000000000000000000000000000000','lookup','derivation:jvm_external_provider_inventory:v1','next-provider',zeroblob(32));").unwrap();
        let legacy: Option<i64> = conn
            .query_row(
                "SELECT site_ordinal FROM policy_read_keys WHERE read_id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(legacy, None);
        // These inserts isolate each owner's CHECK from unrelated product fixtures.
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        for decided in [0, 1, 2] {
            for (table, identity) in [
                ("policy_read_keys", "read_id"),
                ("class_set_summary_reads", "summary_id,read_ordinal"),
            ] {
                let ids = if table == "policy_read_keys" {
                    "?1"
                } else {
                    "1,?1"
                };
                let sql = format!("INSERT INTO {table}({identity},key_digest,kind,family,rel_path,name,subject,digest,site_ordinal)
                    VALUES({ids},?2,'lookup','rust_macro_invocations','crate','unknown',zeroblob(32),zeroblob(32),?3)");
                let result = conn.execute(
                    &sql,
                    rusqlite::params![decided + 2, vec![decided as u8 + 1; 32], decided],
                );
                assert_eq!(result.is_ok(), decided < 2, "{table}: {result:?}");
            }
        }
    }

    #[test]
    fn rust_summary_gap_reference_store_is_fenced_from_the_previous_binary() {
        let predecessor_version = POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 546)
            .map(|migration| migration.version)
            .max()
            .expect("a migration immediately before 0546");
        // A previous binary opens only its own versioned file. A store this migration
        // wrote declares a version above the previous binary's current one, and
        // `newer_migration_version_is_refused_without_mutating_cache` shows that a
        // store above a binary's current version is refused (DatabaseTooFarAhead).
        assert!(546 > predecessor_version);
        assert_ne!(
            cache_db_file_name_for_version(predecessor_version),
            cache_db_file_name_for_version(546)
        );
        assert_eq!(
            store_file_version(&cache_db_file_name_for_version(546)),
            Some(546)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10979: producer A-B-A and REPLACE returned the same epoch over different rows"
    )]
    fn selected_producer_sequences_cover_sql_write_paths() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 482) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO resolution_producer_epochs VALUES('python', 'A');
             INSERT INTO semantic_ir_producer_epochs VALUES('rust', 'A');",
        )
        .unwrap();
        conn.execute_batch(
            POST_BASELINE_MIGRATIONS
                .iter()
                .find(|m| m.version == 482)
                .unwrap()
                .sql,
        )
        .unwrap();
        for (table, kind, lang) in [
            ("resolution_producer_epochs", "resolution", "python"),
            ("semantic_ir_producer_epochs", "semantic_ir", "rust"),
        ] {
            let sequence = || {
                conn.query_row(
                    "SELECT value FROM selected_publication_sequences WHERE kind=?1 AND lang=?2",
                    [kind, lang],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
            };
            assert_eq!(sequence(), 0, "backfilled {kind}");
            let upsert = format!(
                "INSERT INTO {table} VALUES(?1, ?2)
                 ON CONFLICT(lang) DO UPDATE SET producer_epoch=excluded.producer_epoch"
            );
            conn.execute(&upsert, [lang, "A"]).unwrap();
            assert_eq!(sequence(), 0, "unchanged {kind} upsert");
            conn.execute(&upsert, [lang, "B"]).unwrap();
            conn.execute(
                &format!("UPDATE {table} SET producer_epoch='A' WHERE lang=?1"),
                [lang],
            )
            .unwrap();
            assert_eq!(sequence(), 2, "{kind} A-B-A");
            conn.execute_batch("SAVEPOINT producer_rollback").unwrap();
            conn.execute(&format!("DELETE FROM {table} WHERE lang=?1"), [lang])
                .unwrap();
            assert_eq!(sequence(), 3, "{kind} tombstone");
            conn.execute_batch("ROLLBACK TO producer_rollback; RELEASE producer_rollback")
                .unwrap();
            assert_eq!(sequence(), 2, "{kind} rollback");
            conn.execute(&format!("DELETE FROM {table} WHERE lang=?1"), [lang])
                .unwrap();
            conn.execute(&format!("INSERT INTO {table} VALUES(?1, 'A')"), [lang])
                .unwrap();
            assert_eq!(sequence(), 4, "{kind} delete/reinsert");
            for recursive in [false, true] {
                conn.pragma_update(None, "recursive_triggers", recursive)
                    .unwrap();
                let before = sequence();
                conn.execute(
                    &format!("INSERT OR REPLACE INTO {table} VALUES(?1, 'A')"),
                    [lang],
                )
                .unwrap();
                assert!(sequence() > before, "{kind} REPLACE, recursive={recursive}");
                let before = sequence();
                assert!(
                    conn.execute(
                        "INSERT OR REPLACE INTO selected_publication_sequences VALUES(?1, ?2, 0)",
                        [kind, lang],
                    )
                    .is_err()
                );
                assert_eq!(sequence(), before, "{kind} cannot reset via REPLACE");
            }
            assert!(
                conn.execute(
                    "DELETE FROM selected_publication_sequences WHERE kind=?1 AND lang=?2",
                    [kind, lang],
                )
                .is_err()
            );
            assert!(
                conn.execute(
                    "UPDATE selected_publication_sequences SET value=0 WHERE kind=?1 AND lang=?2",
                    [kind, lang],
                )
                .is_err()
            );
            let renamed = format!("{lang}-renamed");
            let before = sequence();
            conn.execute(
                &format!("UPDATE {table} SET lang=?1 WHERE lang=?2"),
                [&renamed, lang],
            )
            .unwrap();
            assert!(sequence() > before, "rename leaves {kind} tombstone");
            let renamed_sequence: i64 = conn
                .query_row(
                    "SELECT value FROM selected_publication_sequences WHERE kind=?1 AND lang=?2",
                    [kind, &renamed],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(renamed_sequence, 1, "rename publishes new {kind} owner");
        }
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM selected_publication_sequences WHERE lang='never-published'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0,
            "never-published is distinct from a retained tombstone"
        );
    }

    #[test]
    fn incremental_claim_projection_upgrades_a_0517_store() {
        let mut conn = test_connection_through_migration(517);
        assert!(!table_exists(&conn, "rust_workspace_claimed_paths").unwrap());
        migrate(&mut conn).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(current_schema_is_valid(&conn).unwrap());
        for table in [
            "rust_workspace_claimed_paths",
            "rust_package_route_active_attempts",
            "rust_package_route_input_versions",
            "rust_package_route_publications",
            "rust_package_route_unit_inputs",
            "rust_package_route_input_reads",
            "rust_package_route_source_inputs",
        ] {
            assert!(
                table_exists(&conn, table).unwrap(),
                "missing upgraded relation {table}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10979: rebuilding a deleted workspace reused revision one in the same generation"
    )]
    fn selected_revision_incarnations_survive_rebuild_and_rollback() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 482) {
            conn.execute_batch(migration.sql).unwrap();
        }
        let workspace = "a".repeat(64);
        let insert = "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1, 'python', 0, 1)";
        conn.execute(insert, [&workspace]).unwrap();
        conn.execute_batch(
            POST_BASELINE_MIGRATIONS
                .iter()
                .find(|m| m.version == 482)
                .unwrap()
                .sql,
        )
        .unwrap();
        let witness = || {
            conn.query_row(
                "SELECT incarnation FROM workspace_revision_incarnations
                 WHERE workspace_id=?1 AND lang='python' AND generation=0 AND revision=1",
                [&workspace],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        let backfilled = witness();
        assert_eq!(backfilled, 0);
        conn.execute(
            "UPDATE workspace_revisions SET revision=revision WHERE workspace_id=?1",
            [&workspace],
        )
        .unwrap();
        assert_eq!(
            witness(),
            backfilled,
            "no-op update preserves the incarnation"
        );
        conn.execute(
            "DELETE FROM workspace_revisions WHERE workspace_id=?1",
            [&workspace],
        )
        .unwrap();
        conn.execute(insert, [&workspace]).unwrap();
        let first = witness();
        assert!(first > backfilled);
        conn.execute_batch("SAVEPOINT revision_rollback").unwrap();
        conn.execute(
            "DELETE FROM workspace_revisions WHERE workspace_id=?1",
            [&workspace],
        )
        .unwrap();
        conn.execute(insert, [&workspace]).unwrap();
        assert!(witness() > first);
        conn.execute_batch("ROLLBACK TO revision_rollback; RELEASE revision_rollback")
            .unwrap();
        assert_eq!(witness(), first, "rollback restores the committed witness");
        conn.execute(
            "DELETE FROM workspace_revisions WHERE workspace_id=?1",
            [&workspace],
        )
        .unwrap();
        conn.execute(insert, [&workspace]).unwrap();
        assert!(witness() > first, "committed incarnations are never reused");
        for recursive in [false, true] {
            conn.pragma_update(None, "recursive_triggers", recursive)
                .unwrap();
            let before = witness();
            conn.execute(
                "INSERT OR REPLACE INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1, 'python', 0, 1)",
                [&workspace],
            )
            .unwrap();
            assert!(
                witness() > before,
                "revision REPLACE, recursive={recursive}"
            );
        }
        for sql in [
            "DELETE FROM workspace_revision_incarnations",
            "UPDATE workspace_revision_incarnations SET incarnation=0",
            "INSERT OR REPLACE INTO workspace_revision_incarnations SELECT workspace_id, lang, generation, revision, 0 FROM workspace_revisions",
            "UPDATE workspace_revisions SET revision=2",
        ] {
            assert!(
                conn.execute(sql, []).is_err(),
                "rejected identity mutation: {sql}"
            );
        }
        assert!(
            !conn
                .prepare("PRAGMA foreign_key_check")
                .unwrap()
                .exists([])
                .unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10979: the historical immutable-revision trigger rejected an unchanged writer UPDATE"
    )]
    fn selected_revision_noop_update_preserves_identity() {
        for recursive in [false, true] {
            let mut conn = Connection::open_in_memory().unwrap();
            configure_connection(&mut conn).unwrap();
            migrate(&mut conn).unwrap();
            conn.pragma_update(None, "recursive_triggers", recursive)
                .unwrap();
            conn.execute(
                "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1,'python',0,1)",
                ["a".repeat(64)],
            )
            .unwrap();
            let witness = || {
                conn.query_row(
                    "SELECT incarnation FROM workspace_revision_incarnations",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
            };
            let original = witness();
            conn.execute(
                "UPDATE workspace_revisions SET workspace_id=workspace_id,lang=lang,
                 generation=generation,revision=revision",
                [],
            )
            .unwrap();
            assert_eq!(witness(), original, "recursive={recursive}");
            assert!(
                conn.execute("UPDATE workspace_revisions SET revision=2", [])
                    .is_err(),
                "identity changes are refused, recursive={recursive}"
            );
            assert_eq!(witness(), original, "failed change is atomic");
        }
    }

    #[test]
    fn rust_interface_migration_preserves_populated_summaries_and_foreign_keys() {
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&mut conn).unwrap();
        conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 547) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 546).unwrap();
        for (id, lang, kind) in [(1_i64, "rust", "rust_crate"), (2, "go", "go_package")] {
            conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,lookup_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
                VALUES(?1,?2,?3,zeroblob(32),?4,?4,'old',zeroblob(32),1,?4,'complete')",
                rusqlite::params![id, lang, kind, vec![id as u8;32]]).unwrap();
        }
        conn.execute("INSERT INTO resolution_unit_summary_consumed_units VALUES(2,zeroblob(32),?1,1,1,0,0,0,0,0)", [vec![1_u8;32]]).unwrap();
        test_apply_migration(&conn, 547);
        conn.pragma_update(None, "user_version", 547).unwrap();
        validate_foreign_keys(&conn).unwrap();
        let rows: Vec<(i64, Option<Vec<u8>>)> = conn.prepare("SELECT summary_id,interface_digest FROM resolution_unit_summaries ORDER BY summary_id").unwrap()
            .query_map([], |r| Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(
            rows,
            [(1, None), (2, Some(vec![2; 32]))],
            "0539 preserves Rust NULLs and backfills unchanged non-Rust outputs"
        );
        assert_eq!(
            conn.query_row(
                "SELECT consumed_summary_id FROM resolution_unit_summary_consumed_units",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        assert!(
            conn.execute(
                "UPDATE resolution_unit_summaries SET interface_digest=x'00' WHERE summary_id=1",
                []
            )
            .is_err()
        );
        // Re-derivation after the version fence is exercised by the tools
        // previous_summary_version_rederives_summary_representations test.
    }

    #[test]
    fn consumed_unit_migration_keeps_existing_summaries_reusable() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.sqlite3");
        let predecessor_version = POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 346)
            .map(|migration| migration.version)
            .max()
            .expect("a migration immediately before 0346");
        {
            let mut conn = Connection::open(&path).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version < 346)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.pragma_update(None, "user_version", predecessor_version)
                .unwrap();
            // Two summaries written before 0346, with distinct digests. They are Go
            // summaries because migration 0538 withdraws every Rust unit summary.
            for (id, digest) in [(1_i64, [7u8; 32]), (2, [8; 32])] {
                conn.execute(
                    "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_version,complete,output_digest,publication_state)
                     VALUES(?1,'go','go_package',zeroblob(32),?2,'preserved',1,1,?2,'complete')",
                    rusqlite::params![id, digest.as_slice()],
                )
                .unwrap();
            }
        }

        let mut conn = Connection::open(&path).unwrap();
        configure_connection(&mut conn).unwrap();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|m| m.version >= 346 && m.version < 419)
        {
            conn.execute_batch(migration.sql).unwrap();
            conn.pragma_update(None, "user_version", migration.version)
                .unwrap();
        }

        // Every existing summary consumed nothing beyond its direct
        // dependencies, so its lookup digest is its summary digest and its
        // consumed set is empty. None is withdrawn.
        let rows: Vec<(i64, Vec<u8>, Vec<u8>)> = conn
            .prepare("SELECT summary_id, summary_digest, lookup_digest FROM resolution_unit_summaries ORDER BY summary_id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![(1, vec![7; 32], vec![7; 32]), (2, vec![8; 32], vec![8; 32])]
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summary_consumed_units",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        migrate(&mut conn).unwrap();
        // 0419 deliberately withdraws the derived summaries after 0346 preserved them.
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_unit_summaries",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert!(current_schema_shape_is_valid(&conn).unwrap());
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
    }

    #[test]
    fn csharp_visibility_migrations_upgrade_a_persistent_314_store() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.sqlite3");
        {
            let mut conn = Connection::open(&path).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version <= 314)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.pragma_update(None, "user_version", 314).unwrap();
        }

        let mut conn = Connection::open(&path).unwrap();
        configure_connection(&mut conn).unwrap();
        assert!(!table_exists(&conn, "resolution_csharp_friend_attributes").unwrap());
        migrate(&mut conn).unwrap();

        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(current_schema_shape_is_valid(&conn).unwrap());
        assert!(table_exists(&conn, "resolution_csharp_friend_attributes").unwrap());
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
    }

    const RUST_WALK_EVIDENCE_TABLES: &[&str] = &[
        "rust_resolution_unit_summary_dependencies",
        "rust_resolution_unit_summary_dropped_edges",
        "rust_resolution_unit_summary_path_question_results",
        "rust_resolution_unit_summary_path_questions",
        "rust_resolution_unit_summary_walk_occurrences",
        "rust_resolution_unit_summary_walk_receipts",
        "rust_resolution_unit_summary_walk_rows",
        "rust_resolution_unit_summary_walk_scopes",
    ];

    #[test]
    fn rust_walk_evidence_upgrade_preserves_summaries_and_clears_evidence_by_owner() {
        let temp = tempfile::tempdir().unwrap();
        let predecessor = last_migration_before(553);
        let source = temp
            .path()
            .join(cache_db_file_name_for_version(predecessor));
        {
            let mut conn = Connection::open(&source).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version <= predecessor)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.pragma_update(None, "user_version", predecessor)
                .unwrap();
            conn.execute_batch(
                "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
                 VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'walk-fixture',zeroblob(32),0,'building'),
                       (2,'rust','rust_crate',randomblob(32),randomblob(32),'walk-fixture',zeroblob(32),0,'building');
                 INSERT INTO rust_resolution_unit_summary_walk_state VALUES(1,0,1,0),(2,1,0,1);",
            )
            .unwrap();
        }
        let path = temp.path().join(cache_db_file_name());
        let mut upgraded = open_unified_connection(&path).unwrap();
        verify_upgraded_store(&upgraded, &source).unwrap();
        let fresh = open_in_memory_cache();
        assert_eq!(
            schema_object_definitions(&upgraded).unwrap(),
            schema_object_definitions(&fresh).unwrap(),
        );
        assert_eq!(
            upgraded
                .query_row(
                    "SELECT count(*) FROM resolution_unit_summaries WHERE producer_epoch='walk-fixture'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
            2,
            "both old summaries must survive the production upgrade",
        );
        let evidence_ids = |conn: &Connection, table: &str| {
            conn.prepare(&format!(
                "SELECT summary_id FROM {table} ORDER BY summary_id"
            ))
            .unwrap()
            .query_map([], |row| row.get::<_, i64>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };
        for table in RUST_WALK_EVIDENCE_TABLES {
            assert!(evidence_ids(&upgraded, table).is_empty(), "{table}");
        }
        const WALK_STATE: &str = "rust_resolution_unit_summary_walk_state";
        assert_eq!(evidence_ids(&upgraded, WALK_STATE), [1, 2]);

        let tx = upgraded.transaction().unwrap();
        tx.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_walk_rows(summary_id,walk_ordinal,module_path,rel_path,placement,activation,frontier,depth_capped,source_oid,attachment,multiplicity)
             SELECT summary_id,0,'crate','lib.rs','root',1,0,0,printf('%040x',1),'no_blob',1 FROM resolution_unit_summaries
             UNION ALL
             SELECT summary_id,1,'crate','included.rs','include',1,0,0,printf('%040x',2),'no_blob',1 FROM resolution_unit_summaries;
             INSERT INTO rust_resolution_unit_summary_walk_occurrences(summary_id,placement_ordinal,walk_ordinal,parent_placement_ordinal,rel_path,path_role,source_site_kind,declaring_path,declaring_role,source_site_surface_ordinal,depth,activation)
             SELECT summary_id,1,1,0,'included.rs','include','include_invocation','lib.rs','declared',0,1,1 FROM resolution_unit_summaries;
             INSERT INTO rust_resolution_unit_summary_walk_occurrences(summary_id,placement_ordinal,walk_ordinal,rel_path,path_role,source_site_kind,depth,activation)
             SELECT summary_id,0,0,'lib.rs','declared','root',0,1 FROM resolution_unit_summaries;
             INSERT INTO rust_resolution_unit_summary_dependencies
             SELECT summary_id,0,'dependency','normal',NULL,'unassigned' FROM resolution_unit_summaries;
             INSERT INTO rust_resolution_unit_summary_dropped_edges
             SELECT summary_id,0,'Cargo.toml','dep/Cargo.toml','dependency' FROM resolution_unit_summaries;
             INSERT INTO rust_resolution_unit_summary_path_questions
             SELECT summary_id,0,'walk','exact','included.rs',1,'covered' FROM resolution_unit_summaries;
             INSERT INTO rust_resolution_unit_summary_path_question_results
             SELECT summary_id,'walk','exact','included.rs','included.rs' FROM resolution_unit_summaries;
             INSERT INTO rust_resolution_unit_summary_walk_scopes(summary_id,rel_path,source_role,placement_ordinal,scope_ordinal,scope_kind,source_oid,parse_variant)
             SELECT summary_id,'lib.rs','declared',0,0,'module',printf('%040x',1),x'' FROM resolution_unit_summaries;
             INSERT INTO rust_resolution_unit_summary_walk_scopes(summary_id,rel_path,source_role,placement_ordinal,scope_ordinal,scope_kind,source_oid,parse_variant,scope_surface_ordinal,parent_rel_path,parent_source_role,parent_placement_ordinal,parent_scope_ordinal)
             SELECT summary_id,'lib.rs','declared',0,1,'enum',printf('%040x',1),x'',1,'lib.rs','declared',0,0 FROM resolution_unit_summaries;
             INSERT INTO rust_resolution_unit_summary_walk_receipts
             SELECT summary_id,1,1,'fixture','Cargo.toml','','lib.rs','target',NULL,1,1,NULL,2,2,2,1,1,1,1,
                    zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),
                    zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32)
             FROM resolution_unit_summaries;",
        )
        .unwrap();
        tx.commit().unwrap();
        for column in [
            "walk_digest",
            "occurrence_digest",
            "module_scope_digest",
            "enum_scope_digest",
            "question_digest",
            "dependency_digest",
            "dropped_edge_digest",
            "witness_seal",
        ] {
            let result = upgraded.execute(
                &format!(
                    "UPDATE rust_resolution_unit_summary_walk_receipts
                          SET {column}=zeroblob(31) WHERE summary_id=1"
                ),
                [],
            );
            assert!(
                matches!(result, Err(rusqlite::Error::SqliteFailure(error, _))
                    if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK),
                "expected a digest width CHECK for {column}",
            );
        }
        for invalid_scope in [
            "scope_kind='declaration'",
            "scope_ordinal=2,scope_kind='module'",
            "parent_rel_path=NULL,parent_source_role=NULL,parent_placement_ordinal=NULL,parent_scope_ordinal=NULL",
            "parent_placement_ordinal=1",
            "parent_scope_ordinal=1",
            "parent_rel_path='included.rs'",
            "parent_source_role='include'",
        ] {
            let result = upgraded.execute(
                &format!(
                    "UPDATE rust_resolution_unit_summary_walk_scopes
                          SET {invalid_scope} WHERE summary_id=1 AND scope_ordinal=1"
                ),
                [],
            );
            assert!(
                matches!(result, Err(rusqlite::Error::SqliteFailure(error, _))
                    if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_CHECK),
                "expected a scope CHECK for {invalid_scope}",
            );
        }
        for (path, role, placement) in [
            ("missing.rs", "declared", 2),
            ("other.rs", "declared", 0),
            ("lib.rs", "include", 0),
        ] {
            let result = upgraded.execute(
                "INSERT INTO rust_resolution_unit_summary_walk_scopes(
                    summary_id,rel_path,source_role,placement_ordinal,scope_ordinal,scope_kind,source_oid,parse_variant
                 ) VALUES(1,?1,?2,?3,0,'module',printf('%040x',3),x'')",
                rusqlite::params![path, role, placement],
            );
            assert!(
                matches!(result, Err(rusqlite::Error::SqliteFailure(error, _))
                    if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY),
                "a scope must match its placement's path and role: {path} {role} {placement}",
            );
        }

        let tx = upgraded.transaction().unwrap();
        // Placement 1 exists, but has no module scope to parent the enum.
        tx.execute(
            "UPDATE rust_resolution_unit_summary_walk_scopes
             SET rel_path='included.rs',source_role='include',placement_ordinal=1,
                 parent_rel_path='included.rs',parent_source_role='include',parent_placement_ordinal=1
             WHERE summary_id=1 AND scope_ordinal=1",
            [],
        )
        .unwrap();
        assert!(
            matches!(tx.commit(), Err(rusqlite::Error::SqliteFailure(error, _))
                if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY),
            "the deferred scope-parent FK must reject an absent module at commit",
        );

        upgraded
            .execute(
                "UPDATE resolution_unit_summaries SET producer_epoch='replacement' WHERE summary_id=1",
                [],
            )
            .unwrap();
        for table in RUST_WALK_EVIDENCE_TABLES {
            let ids = evidence_ids(&upgraded, table);
            assert!(
                !ids.is_empty() && ids.iter().all(|&id| id == 2),
                "{table}: {ids:?}"
            );
        }
        assert_eq!(evidence_ids(&upgraded, WALK_STATE), [2]);
        let tx = upgraded.transaction().unwrap();
        tx.execute(
            "DELETE FROM resolution_unit_summaries WHERE summary_id=2",
            [],
        )
        .unwrap();
        for table in RUST_WALK_EVIDENCE_TABLES {
            assert!(evidence_ids(&tx, table).is_empty(), "{table}");
        }
        assert!(evidence_ids(&tx, WALK_STATE).is_empty());
        tx.rollback().unwrap();
        validate_foreign_keys(&upgraded).unwrap();

        // Rewind the populated evidence schema and preserve the older recipe.
        // The helper drops dependent SQL objects before rebuilding any table.
        test_rewind_schema_to_migration(&mut upgraded, predecessor);
        assert_eq!(evidence_ids(&upgraded, WALK_STATE), [2]);
        let state: (bool, bool, bool) = upgraded
            .query_row(
                "SELECT forced,walk_unbounded,depth_capped FROM rust_resolution_unit_summary_walk_state WHERE summary_id=2",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(state, (true, false, true));
        validate_foreign_keys(&upgraded).unwrap();
    }

    /// The #12385 migrations that clear the JVM external projection: M1 adds the
    /// generic-surface columns, M2 re-projects with method bounds. Tests name them
    /// here so a renumber at landing moves one line.
    const JVM_GENERIC_SURFACES_VERSION: i64 = 425;
    const JVM_METHOD_BOUNDS_VERSION: i64 = super::JVM_METHOD_BOUNDS_MIGRATION_VERSION;

    fn last_migration_before(version: i64) -> i64 {
        POST_BASELINE_MIGRATIONS
            .iter()
            .map(|migration| migration.version)
            .filter(|&candidate| candidate < version)
            .max()
            .expect("a migration precedes the JVM projection clear")
    }

    #[test]
    fn jvm_projection_clears_populated_jvm_inventory() {
        for (clearing, foreign_keys) in [JVM_GENERIC_SURFACES_VERSION, JVM_METHOD_BOUNDS_VERSION]
            .into_iter()
            .flat_map(|clearing| [(clearing, false), (clearing, true)])
        {
            let mut conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version < clearing)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.pragma_update(None, "foreign_keys", foreign_keys)
                .unwrap();
            conn.execute_batch("INSERT INTO jvm_external_owners(provider_id,owner_fqn,callables_complete,values_complete,types_complete,supertypes_complete) VALUES('provider','Owner',1,1,1,1);
INSERT INTO jvm_external_owner_members(provider_id,owner_fqn,ordinal,member_name,member_kind,visibility,is_static,signature_present,callable_family_complete,parameters_jsonb) VALUES('provider','Owner',0,'method','method','public',1,1,1,jsonb('[]'));
INSERT INTO jvm_external_owner_supertypes(provider_id,owner_fqn,supertype_fqn,ordinal) VALUES('provider','Owner','Parent',0);
INSERT INTO jvm_external_provider_publications VALUES('provider','source',zeroblob(32),zeroblob(32),1,1,1);").unwrap();
            conn.pragma_update(None, "user_version", last_migration_before(clearing))
                .unwrap();
            migrate(&mut conn).unwrap();
            for table in [
                "jvm_external_provider_publications",
                "jvm_external_owners",
                "jvm_external_owner_members",
                "jvm_external_owner_supertypes",
            ] {
                let count: i64 = conn
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                assert_eq!(count, 0, "{clearing} {table}");
            }
            validate_foreign_keys(&conn).unwrap();
            assert!(current_schema_shape_is_valid(&conn).unwrap());
        }
    }

    /// A store that ran migration 0425 and then projected rows under the
    /// previous projection identity must lose them at the JVM purge (#12445):
    /// until #12245 the JVM read does not enforce identity. A store from
    /// before 0425 reaches the purge with the tables already empty. Each
    /// migration is applied alone so a foreign key violation names its step.
    #[test]
    #[hardwon(
        "#12445: JVM rows projected after migration 0425 survived the upgrade that rotates the projection identity"
    )]
    fn jvm_purge_clears_rows_projected_after_generic_surfaces_migration() {
        let purge = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| migration.version == 467)
            .expect("JVM purge migration");
        assert!(purge.sql.contains("DELETE FROM jvm_external_owners"));
        for start in [
            JVM_GENERIC_SURFACES_VERSION - 1,
            JVM_GENERIC_SURFACES_VERSION,
        ] {
            for foreign_keys in [false, true] {
                let label = format!("start={start} FK={foreign_keys}");
                let conn = Connection::open_in_memory().unwrap();
                conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
                for migration in POST_BASELINE_MIGRATIONS
                    .iter()
                    .filter(|migration| migration.version <= start)
                {
                    conn.execute_batch(migration.sql).unwrap();
                }
                conn.pragma_update(None, "foreign_keys", foreign_keys)
                    .unwrap();
                if start < JVM_GENERIC_SURFACES_VERSION {
                    conn.execute_batch("INSERT INTO jvm_external_owners VALUES('provider','Owner',1,1,1,1);
INSERT INTO jvm_external_owner_members(provider_id,owner_fqn,ordinal,member_name,member_kind,visibility,is_static,signature_present,callable_family_complete,parameters_jsonb) VALUES('provider','Owner',0,'method','method','public',1,1,1,jsonb('[]'));
INSERT INTO jvm_external_owner_supertypes VALUES('provider','Owner','Parent',0);
INSERT INTO jvm_external_provider_publications VALUES('provider','source',zeroblob(32),zeroblob(32),1,1,1);").unwrap();
                } else {
                    // As master's binary writes after 0425: generic columns set.
                    conn.execute_batch("INSERT INTO jvm_external_owners(provider_id,owner_fqn,callables_complete,values_complete,types_complete,supertypes_complete,type_parameters_jsonb) VALUES('provider','Owner',1,1,1,1,jsonb('[{\"name\":\"T\",\"bounds\":{\"state\":\"unknown\"}}]'));
INSERT INTO jvm_external_owner_members(provider_id,owner_fqn,ordinal,member_name,member_kind,visibility,is_static,signature_present,callable_family_complete,parameters_jsonb,type_parameters_jsonb) VALUES('provider','Owner',0,'method','method','public',1,1,1,jsonb('[]'),jsonb('[]'));
INSERT INTO jvm_external_owner_supertypes(provider_id,owner_fqn,supertype_fqn,ordinal,type_arguments_jsonb) VALUES('provider','Owner','Parent',0,jsonb('[]'));
INSERT INTO jvm_external_provider_publications VALUES('provider','source',zeroblob(32),zeroblob(32),1,1,1);").unwrap();
                }
                validate_foreign_keys(&conn).unwrap();
                let rows = |conn: &Connection| -> i64 {
                    [
                        "jvm_external_provider_publications",
                        "jvm_external_owners",
                        "jvm_external_owner_members",
                        "jvm_external_owner_supertypes",
                    ]
                    .iter()
                    .map(|table| {
                        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                            row.get::<_, i64>(0)
                        })
                        .unwrap()
                    })
                    .sum()
                };
                assert!(rows(&conn) > 0, "{label}");
                for migration in POST_BASELINE_MIGRATIONS
                    .iter()
                    .filter(|migration| migration.version > start)
                {
                    conn.execute_batch(migration.sql).unwrap();
                    validate_foreign_keys(&conn)
                        .unwrap_or_else(|error| panic!("{label} v{}: {error}", migration.version));
                    // 0425 and 0467 both withdraw every JVM row.
                    if migration.version == 425 || migration.version == 467 {
                        assert_eq!(rows(&conn), 0, "{label} v{}", migration.version);
                    }
                }
                // The purge precedes the generation triggers (0468), so the
                // rows it deleted did not advance the generation.
                let generation: i64 = conn
                    .query_row(
                        "SELECT generation FROM jvm_external_inventory_generation WHERE id=0",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(generation, 0, "{label}");
            }
        }
    }

    #[test]
    fn csharp_friend_migrations_preserve_a_persistent_315_jvm_row() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.sqlite3");
        {
            let mut conn = Connection::open(&path).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version <= 315)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.execute(
                "INSERT INTO jvm_external_owners(provider_id,owner_fqn,callables_complete,values_complete,types_complete,supertypes_complete) VALUES('provider', 'example.Owner', 1, 1, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO jvm_external_owner_members(provider_id,owner_fqn,ordinal,member_name,member_kind,visibility,is_static,signature_present,callable_family_complete,non_overridable,parameters_jsonb,return_type_jsonb,is_abstract) VALUES('provider','example.Owner',0,'run','method','public',0,1,1,NULL,jsonb('[]'),NULL,1)",
                [],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 315).unwrap();
        }

        let mut conn = Connection::open(&path).unwrap();
        configure_connection(&mut conn).unwrap();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|migration| {
            migration.version > 315 && migration.version < JVM_GENERIC_SURFACES_VERSION
        }) {
            conn.execute_batch(migration.sql).unwrap();
            conn.pragma_update(None, "user_version", migration.version)
                .unwrap();
        }
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            last_migration_before(JVM_GENERIC_SURFACES_VERSION)
        );
        assert_eq!(
            conn.query_row(
                "SELECT is_abstract FROM jvm_external_owner_members WHERE provider_id='provider' AND owner_fqn='example.Owner' AND member_name='run'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );

        // Earlier friend migrations preserve the row; the lookup-shape upgrade
        // intentionally withdraws all JVM inventory before first-use rebuild.
        migrate(&mut conn).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM jvm_external_owner_members",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );

        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'csharp', 0)",
            ["b".repeat(40)],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(?1,'csharp','csharp','315-upgrade',zeroblob(32),0,1,0,'building')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_csharp_friend_attributes(blob_id,site,scope,name_segments,identity_state,parse_state,has_public_key) VALUES(?1,0,0,'[]','unresolved','non_constant',0)",
            [blob_id],
        )
        .unwrap();
        drop(conn);

        let mut conn = Connection::open(&path).unwrap();
        configure_connection(&mut conn).unwrap();
        migrate(&mut conn).unwrap();
        assert!(current_schema_shape_is_valid(&conn).unwrap());
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM resolution_csharp_friend_attributes",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
    }

    #[test]
    fn actual_borrow_migration_upgrades_a_populated_comparison_cache() {
        let migration = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| migration.sql.contains("ADD COLUMN actual_borrow"))
            .unwrap();
        let predecessor = POST_BASELINE_MIGRATIONS
            .iter()
            .rfind(|candidate| candidate.version < migration.version)
            .unwrap()
            .version;
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&mut conn).unwrap();
        conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
        for earlier in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|candidate| candidate.version < migration.version)
        {
            conn.execute_batch(earlier.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", predecessor)
            .unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'rust', 0)",
            ["f".repeat(40)],
        )
        .unwrap();
        let blob = conn.last_insert_rowid();
        conn.execute("INSERT INTO semantic_ir_publications(blob_id, lang, producer_epoch, content_digest, source_bytes, outcome, procedure_count, logical_rows, payload_bytes, go_predeclared_builtins, publication_state) VALUES(?1, 'rust', 'actual-borrow-upgrade', zeroblob(32), 0, 0, 0, 2, 0, jsonb('[]'), 'complete')", [blob]).unwrap();
        let tables = ["semantic_ir_values", "candidate_macro_semantic_ir_values"];
        for table in tables {
            conn.execute(&format!("INSERT INTO {table}(blob_id, procedure, value, kind, source, evidence) VALUES(?1, 0, 0, 6, 0, 0)"), [blob]).unwrap();
            assert!(
                conn.prepare(&format!("SELECT actual_borrow FROM {table}"))
                    .is_err()
            );
        }
        migrate(&mut conn).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        for table in tables {
            let row = conn
                .query_row(
                    &format!("SELECT value, actual_borrow FROM {table} WHERE blob_id=?1"),
                    [blob],
                    |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?)),
                )
                .unwrap();
            assert_eq!(row, (0, 0), "old row keeps Unknown: {table}");
            conn.execute(
                &format!("UPDATE {table} SET actual_borrow=1 WHERE blob_id=?1"),
                [blob],
            )
            .unwrap();
            assert!(
                conn.execute(
                    &format!("UPDATE {table} SET actual_borrow=4 WHERE blob_id=?1"),
                    [blob]
                )
                .is_err()
            );
        }
        assert!(current_schema_shape_is_valid(&conn).unwrap());
        validate_foreign_keys(&conn).unwrap();
        migrate(&mut conn).unwrap();
    }

    #[test]
    fn guard_value_comparison_migration_preserves_legacy_rows() {
        let migration = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| {
                migration
                    .sql
                    .contains("CREATE TABLE semantic_ir_guard_facts_value_comparisons")
            })
            .unwrap();
        let predecessor = POST_BASELINE_MIGRATIONS
            .iter()
            .rfind(|candidate| candidate.version < migration.version)
            .unwrap()
            .version;
        for foreign_keys in [false, true] {
            let mut conn = Connection::open_in_memory().unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for earlier in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|candidate| candidate.version < migration.version)
            {
                conn.execute_batch(earlier.sql).unwrap();
            }
            conn.pragma_update(None, "user_version", predecessor)
                .unwrap();
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'rust', 0)",
                ["e".repeat(40)],
            )
            .unwrap();
            let blob = conn.last_insert_rowid();
            conn.execute("INSERT INTO semantic_ir_publications(blob_id, lang, producer_epoch, content_digest, source_bytes, outcome, procedure_count, logical_rows, payload_bytes, go_predeclared_builtins, publication_state) VALUES(?1, 'rust', 'guard-comparison-migration', zeroblob(32), 0, 0, 0, 22, 0, jsonb('[]'), 'complete')", [blob]).unwrap();
            let tables = [
                "semantic_ir_guard_facts",
                "candidate_macro_semantic_ir_guard_facts",
            ];
            let insert = |table: &str| {
                format!(
                    "INSERT INTO {table}(blob_id, procedure, guard, point, subject, predicate, flag, relation, constant, operand_a, operand_b, digest, true_target, true_kind, false_target, false_kind, source, evidence) VALUES(?1, 0, ?2, 3, NULL, ?2, 1, 2, 5, 6, 7, -1, 8, 1, 9, 2, 10, 11)"
                )
            };
            let rows = |conn: &Connection, table: &str| {
                let mut statement = conn
                    .prepare(&format!(
                        "SELECT * FROM {table} ORDER BY blob_id, procedure, guard"
                    ))
                    .unwrap();
                let columns = statement.column_count();
                statement
                    .query_map([], |row| {
                        (0..columns)
                            .map(|column| row.get::<_, rusqlite::types::Value>(column))
                            .collect::<rusqlite::Result<Vec<_>>>()
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            for table in tables {
                for tag in 0..=10 {
                    conn.execute(&insert(table), rusqlite::params![blob, tag])
                        .unwrap();
                }
                assert!(
                    conn.execute(&insert(table), rusqlite::params![blob, 11])
                        .is_err()
                );
            }
            let value_tables = ["semantic_ir_values", "candidate_macro_semantic_ir_values"];
            for table in value_tables {
                conn.execute(&format!("INSERT INTO {table}(blob_id, procedure, value, kind, source, evidence) VALUES(?1, 0, 0, 6, 0, 0)"), [blob]).unwrap();
            }
            let before = tables.map(|table| rows(&conn, table));
            conn.pragma_update(None, "foreign_keys", foreign_keys)
                .unwrap();
            migrate(&mut conn).unwrap();
            assert_eq!(
                tables.map(|table| rows(&conn, table)),
                before,
                "legacy rows changed with foreign_keys={foreign_keys}"
            );
            for table in value_tables {
                let old_borrow: u32 = conn
                    .query_row(
                        &format!("SELECT actual_borrow FROM {table} WHERE blob_id=?1"),
                        [blob],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(old_borrow, 0, "old value rows retain Unknown borrowing");
                assert!(
                    conn.execute(
                        &format!("UPDATE {table} SET actual_borrow=4 WHERE blob_id=?1"),
                        [blob]
                    )
                    .is_err()
                );
            }
            assert!(current_schema_shape_is_valid(&conn).unwrap());
            validate_foreign_keys(&conn).unwrap();
            for table in tables {
                for tag in [11, 12] {
                    conn.execute(&insert(table), rusqlite::params![blob, tag])
                        .unwrap();
                }
                assert!(
                    conn.execute(&insert(table), rusqlite::params![blob, 13])
                        .is_err()
                );
                assert!(
                    conn.execute(&insert(table), rusqlite::params![blob, 0])
                        .is_err()
                );
                assert!(
                    conn.execute(&insert(table), rusqlite::params![blob + 1, 0])
                        .is_err()
                );
            }
            assert_eq!(
                conn.execute("DELETE FROM blobs WHERE id=?1", [blob])
                    .unwrap(),
                1
            );
            for table in tables {
                assert!(rows(&conn, table).is_empty());
            }
        }
    }

    #[test]
    #[hardwon("#10879: widening implicit-drop discharge must preserve both populated gap tables")]
    fn implicit_drop_discharge_migration_preserves_populated_gap_tables() {
        let predecessor_version = POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 419)
            .map(|migration| migration.version)
            .max()
            .unwrap();
        for foreign_keys in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("cache.sqlite3");
            let mut conn = Connection::open(&path).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version < 419)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.pragma_update(None, "user_version", predecessor_version)
                .unwrap();
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'rust', 0)",
                ["d".repeat(40)],
            )
            .unwrap();
            let blob = conn.last_insert_rowid();
            conn.execute("INSERT INTO semantic_ir_publications(blob_id, lang, producer_epoch, content_digest, source_bytes, outcome, procedure_count, logical_rows, payload_bytes, go_predeclared_builtins, publication_state) VALUES(?1, 'rust', 'implicit-drop-migration', zeroblob(32), 0, 0, 0, 4, 0, jsonb('[]'), 'complete')", [blob]).unwrap();
            let tables = ["semantic_ir_gaps", "candidate_macro_semantic_ir_gaps"];
            let insert = |table: &str| {
                format!(
                    "INSERT INTO {table}(blob_id, procedure, gap, point, subject, capability, impacts, kind, discharge, detail, source, evidence) VALUES(?1, 0, ?2, 3, 1, 8, 124, 1, ?3, 7, 2, 4)"
                )
            };
            let rows = |conn: &Connection, table: &str| {
                let mut statement = conn
                    .prepare(&format!(
                        "SELECT * FROM {table} ORDER BY blob_id, procedure, gap"
                    ))
                    .unwrap();
                let columns = statement.column_count();
                statement
                    .query_map([], |row| {
                        (0..columns)
                            .map(|column| row.get::<_, rusqlite::types::Value>(column))
                            .collect::<rusqlite::Result<Vec<_>>>()
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            for table in tables {
                conn.execute(&insert(table), rusqlite::params![blob, 0, 0])
                    .unwrap();
                conn.execute(&insert(table), rusqlite::params![blob, 1, 13])
                    .unwrap();
                assert!(
                    conn.execute(&insert(table), rusqlite::params![blob, 2, 14])
                        .is_err()
                );
            }
            let before = tables.map(|table| rows(&conn, table));
            conn.pragma_update(None, "foreign_keys", foreign_keys)
                .unwrap();
            validate_foreign_keys(&conn).unwrap();
            migrate(&mut conn).unwrap();
            assert_eq!(
                cache_migration_version(&conn).unwrap(),
                CURRENT_MIGRATION_VERSION
            );
            assert!(current_schema_shape_is_valid(&conn).unwrap());
            assert_eq!(
                tables.map(|table| rows(&conn, table)),
                before,
                "initial foreign_keys={foreign_keys}"
            );
            assert!(
                conn.query_row("PRAGMA foreign_keys", [], |row| row.get::<_, bool>(0))
                    .unwrap()
            );
            validate_foreign_keys(&conn).unwrap();
            for table in tables {
                conn.execute(&insert(table), rusqlite::params![blob, 2, 14])
                    .unwrap();
                // The current schema also admits the creating-realization
                // capture obligation; the next unassigned code stays invalid.
                let maximum_discharge = 16;
                conn.execute(
                    &insert(table),
                    rusqlite::params![blob, 3, maximum_discharge],
                )
                .unwrap();
                assert!(
                    conn.execute(
                        &insert(table),
                        rusqlite::params![blob, 4, maximum_discharge + 1]
                    )
                    .is_err()
                );
                assert!(
                    conn.execute(&insert(table), rusqlite::params![blob + 1, 0, 0])
                        .is_err()
                );
                assert!(conn.execute(&format!("INSERT INTO {table}(blob_id, procedure, gap, point, subject, capability, impacts, kind, discharge, detail, source, evidence, segment_head) VALUES(?1, 0, 4, 3, 8, 8, 124, 1, 0, 7, 2, 4, 999)"), [blob]).is_err());
            }
            for enabled in [false, true] {
                conn.pragma_update(None, "foreign_keys", enabled).unwrap();
                validate_foreign_keys(&conn).unwrap();
            }
        }
    }

    #[test]
    fn csharp_friend_attributes_survive_missed_0315_in_a_legacy_325_store() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.sqlite3");
        {
            let mut conn = Connection::open(&path).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for migration in POST_BASELINE_MIGRATIONS.iter().filter(|migration| {
                migration.version <= 314 || matches!(migration.version, 324 | 325)
            }) {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'csharp', 0)",
                ["c".repeat(40)],
            )
            .unwrap();
            let blob_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(?1,'csharp','csharp','legacy-325',zeroblob(32),0,1,0,'building')",
                [blob_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_csharp_friend_attributes(blob_id,site,scope,name_segments,identity_state,parse_state,has_public_key) VALUES(?1,0,0,'[]','unresolved','non_constant',0)",
                [blob_id],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 325).unwrap();
        }

        let mut conn = Connection::open(&path).unwrap();
        configure_connection(&mut conn).unwrap();
        migrate(&mut conn).unwrap();

        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(current_schema_shape_is_valid(&conn).unwrap());
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM resolution_csharp_friend_attributes",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('jvm_external_owner_members') WHERE name='is_abstract'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
    }

    #[test]
    #[hardwon("c6495c3f86bd: legacy v325 stores skipped lower-numbered migration 0316")]
    fn surface_relations_migrate_legacy_325_store_without_dropping_friend_facts() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.sqlite3");
        {
            let mut conn = Connection::open(&path).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for migration in POST_BASELINE_MIGRATIONS.iter().filter(|migration| {
                migration.version <= 315 || matches!(migration.version, 324 | 325)
            }) {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'csharp', 0)",
                ["d".repeat(40)],
            )
            .unwrap();
            let blob_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(?1,'csharp','csharp','legacy-325',zeroblob(32),0,1,0,'building')",
                [blob_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_csharp_friend_attributes(blob_id,site,scope,name_segments,identity_state,parse_state,has_public_key) VALUES(?1,0,0,'[]','unresolved','non_constant',0)",
                [blob_id],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 325).unwrap();
        }

        let mut conn = Connection::open(&path).unwrap();
        configure_connection(&mut conn).unwrap();
        migrate(&mut conn).unwrap();

        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(current_schema_shape_is_valid(&conn).unwrap());
        assert!(table_exists(&conn, "surface_sets").unwrap());
        assert!(table_exists(&conn, "surface_ids").unwrap());
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM resolution_csharp_friend_attributes",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
    }

    #[test]
    fn csharp_visibility_migrations_accept_a_legacy_313_friend_attribute_store() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.sqlite3");
        {
            let mut conn = Connection::open(&path).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            for migration in POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version <= 311)
            {
                conn.execute_batch(migration.sql).unwrap();
            }
            // This is the same friend-attribute schema shipped in an earlier
            // M6a3 draft as migration 0313.
            conn.execute_batch(include_str!(
                "../migrations/cache/0325-csharp-friend-attributes.sql"
            ))
            .unwrap();
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'csharp', 0)",
                ["a".repeat(40)],
            )
            .unwrap();
            let blob_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(?1,'csharp','csharp','legacy',zeroblob(32),0,1,0,'building')",
                [blob_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_csharp_friend_attributes(blob_id,site,scope,name_segments,identity_state,parse_state,has_public_key) VALUES(?1,0,0,'[]','unresolved','non_constant',0)",
                [blob_id],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 313).unwrap();
        }

        let mut conn = Connection::open(&path).unwrap();
        configure_connection(&mut conn).unwrap();
        migrate(&mut conn).unwrap();

        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(current_schema_shape_is_valid(&conn).unwrap());
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM resolution_csharp_friend_attributes",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
    }

    #[test]
    fn guarded_pattern_projection_migration_upgrades_an_existing_store() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 286)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute(
            "INSERT INTO semantic_ir_producer_epochs(lang, producer_epoch) VALUES ('rust', 'existing-v285')",
            [],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 285).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM sqlite_master WHERE name = 'semantic_ir_guarded_pattern_projections'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            0
        );
        migrate(&mut conn).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT producer_epoch FROM semantic_ir_producer_epochs WHERE lang = 'rust'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
            "existing-v285"
        );
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
    }

    #[test]
    #[hardwon(
        "#11535: independent stores reused allocator authority and NULL construction could publish"
    )]
    fn publication_witness_migration_backfills_and_exhaustion_aborts() {
        use rusqlite::functions::FunctionFlags;
        use rusqlite::hooks::Action;
        type PublicationEvents = Arc<Mutex<Vec<(Action, i64)>>>;
        // blob_meta is WITHOUT ROWID, so update_hook cannot observe it.
        // Calibrate the linked SQLite's TEMP-before-main AFTER trigger order
        // on actual 0264 failures before trusting a zero-event BEFORE refusal.
        // The observer only records Rust events, which survive SQL rollback.
        fn observe_valid_publications(conn: &Connection, seed: &str) -> PublicationEvents {
            let events = Arc::new(Mutex::new(Vec::new()));
            for (name, action) in [
                ("bifrost_test_publication_insert", Action::SQLITE_INSERT),
                ("bifrost_test_publication_update", Action::SQLITE_UPDATE),
            ] {
                let captured = Arc::clone(&events);
                conn.create_scalar_function(
                    name,
                    1,
                    FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_INNOCUOUS,
                    move |context| {
                        captured.lock().unwrap().push((action, context.get(0)?));
                        Ok(0_i64)
                    },
                )
                .unwrap();
            }
            conn.execute_batch(
                "CREATE TEMP TRIGGER test_publication_insert
                 AFTER INSERT ON main.blob_meta BEGIN
                   SELECT bifrost_test_publication_insert(NEW.blob_id);
                 END;
                 CREATE TEMP TRIGGER test_publication_update
                 AFTER UPDATE OF is_complete ON main.blob_meta
                 WHEN OLD.is_complete=0 AND NEW.is_complete=1 BEGIN
                   SELECT bifrost_test_publication_update(NEW.blob_id);
                 END;",
            )
            .unwrap();
            // Fixture OIDs keep the first 20 bytes, so distinguish the action
            // before the shared seed instead of after its truncated prefix.
            let inserted = insert_visibility_blob_fixture(conn, &format!("insert-{seed}"), None, 1);
            assert!(
                events
                    .lock()
                    .unwrap()
                    .contains(&(Action::SQLITE_INSERT, inserted))
            );
            let completed =
                insert_visibility_blob_fixture(conn, &format!("complete-{seed}"), None, 0);
            events.lock().unwrap().clear();
            conn.execute(
                "UPDATE blob_meta SET is_complete=1 WHERE blob_id=?1",
                [completed],
            )
            .unwrap();
            assert!(
                events
                    .lock()
                    .unwrap()
                    .contains(&(Action::SQLITE_UPDATE, completed))
            );
            events.lock().unwrap().clear();
            events
        }
        const COMPLETE_INSERT: &str =
            "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
            stored_unit_count,range_count,signature_count,signature_metadata_count,
            supertype_count,child_count,import_statement_count,type_identifier_count,is_complete)
            VALUES(?1,'java',0,'',0,0,0,0,0,0,0,0,1)";
        const DROP_OBSERVERS: &str = "DROP TRIGGER temp.test_publication_insert;
                                    DROP TRIGGER temp.test_publication_update;";

        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 264) {
            conn.execute_batch(migration.sql).unwrap();
        }
        let a = insert_visibility_blob_fixture(&conn, "witness-a", None, 1);
        let b = insert_visibility_blob_fixture(&conn, "witness-b", None, 1);
        let incomplete = insert_visibility_blob_fixture(&conn, "witness-c", None, 0);
        conn.execute_batch(
            POST_BASELINE_MIGRATIONS
                .iter()
                .find(|migration| migration.version == 264)
                .unwrap()
                .sql,
        )
        .unwrap();
        let witnesses: (i64, i64, Option<i64>) = conn
            .query_row(
                "SELECT (SELECT publication_witness FROM blob_meta WHERE blob_id = ?1),
                        (SELECT publication_witness FROM blob_meta WHERE blob_id = ?2),
                        (SELECT publication_witness FROM blob_meta WHERE blob_id = ?3)",
                rusqlite::params![a, b, incomplete],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(witnesses, (a, b, None));
        let (nonce_size, next): (i64, i64) = conn
            .query_row(
                "SELECT length(store_nonce), next_witness FROM blob_publication_witness_sequence",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((nonce_size, next), (16, a.max(b) + 1));
        let historical_events = observe_valid_publications(&conn, "historical-hook-control");
        conn.execute(
            "UPDATE blob_publication_witness_sequence SET next_witness = 9223372036854775807",
            [],
        )
        .unwrap();
        let error = conn
            .execute(
                "UPDATE blob_meta SET is_complete = 1 WHERE blob_id = ?1",
                [incomplete],
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("publication witness exhausted"),
            "{error}"
        );
        let unchanged: (i64, Option<i64>) = conn
            .query_row(
                "SELECT is_complete, publication_witness FROM blob_meta WHERE blob_id = ?1",
                [incomplete],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(unchanged, (0, None));
        assert!(
            historical_events
                .lock()
                .unwrap()
                .contains(&(Action::SQLITE_UPDATE, incomplete)),
            "linked SQLite must expose the actual AFTER-rollback completion for calibration"
        );
        historical_events.lock().unwrap().clear();
        conn.execute(
            "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'java',0)",
            [seeded_oid("historical-exhausted-insert")],
        )
        .unwrap();
        let exhausted_insert = conn.last_insert_rowid();
        let error = conn
            .execute(COMPLETE_INSERT, [exhausted_insert])
            .unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        );
        assert!(
            historical_events
                .lock()
                .unwrap()
                .contains(&(Action::SQLITE_INSERT, exhausted_insert)),
            "linked SQLite must expose the actual AFTER-rollback insert for calibration"
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM blob_meta WHERE blob_id=?1",
                [exhausted_insert],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT next_witness FROM blob_publication_witness_sequence",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            i64::MAX
        );
        conn.execute_batch(DROP_OBSERVERS).unwrap();
        conn.execute("DELETE FROM blob_publication_witness_sequence", [])
            .unwrap();
        let error = conn
            .execute(
                "UPDATE blob_meta SET is_complete = 1 WHERE blob_id = ?1",
                [incomplete],
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("publication witness exhausted"),
            "{error}"
        );
        let unchanged: (i64, Option<i64>) = conn
            .query_row(
                "SELECT is_complete, publication_witness FROM blob_meta WHERE blob_id = ?1",
                [incomplete],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(unchanged, (0, None));
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'java', 0)",
            [seeded_oid("missing-sequence-insert")],
        )
        .unwrap();
        let new_blob = conn.last_insert_rowid();
        let error = conn.execute(
            "INSERT INTO blob_meta(blob_id, lang, contains_tests, content_package,
             stored_unit_count, range_count, signature_count, signature_metadata_count,
             supertype_count, child_count, import_statement_count, type_identifier_count, is_complete)
             VALUES(?1, 'java', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1)",
            [new_blob],
        ).unwrap_err();
        assert!(
            error.to_string().contains("publication witness exhausted"),
            "{error}"
        );
        // The new compatible migration preserves the actual installed lineage
        // and consumed history, then protects it even without recursive triggers.
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 411) {
            conn.execute_batch(migration.sql).unwrap();
        }
        let retired = insert_visibility_blob_fixture(&conn, "retired-clock-history", None, 1);
        conn.execute("DELETE FROM blobs WHERE id = ?1", [retired])
            .unwrap();
        let before: (Vec<u8>, i64) = conn
            .query_row(
                "SELECT store_nonce,next_witness FROM blob_publication_witness_sequence",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        conn.execute_batch(
            POST_BASELINE_MIGRATIONS
                .iter()
                .find(|m| m.version == 411)
                .unwrap()
                .sql,
        )
        .unwrap();
        for recursive in [false, true] {
            conn.pragma_update(None, "recursive_triggers", recursive)
                .unwrap();
            for sql in [
                "DELETE FROM blob_publication_witness_sequence",
                "UPDATE blob_publication_witness_sequence SET store_nonce = NULL",
                "UPDATE blob_publication_witness_sequence SET store_nonce = randomblob(16)",
                "UPDATE blob_publication_witness_sequence SET next_witness = next_witness - 1",
                "UPDATE OR REPLACE blob_publication_witness_sequence SET id = 2",
                "INSERT OR REPLACE INTO blob_publication_witness_sequence VALUES(1,randomblob(16),1)",
                "REPLACE INTO blob_publication_witness_sequence VALUES(1,randomblob(16),1)",
            ] {
                assert!(conn.execute(sql, []).is_err(), "accepted reset: {sql}");
            }
            let after: (Vec<u8>, i64) = conn
                .query_row(
                    "SELECT store_nonce,next_witness FROM blob_publication_witness_sequence",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(after, before);
        }
        let early_events = observe_valid_publications(&conn, "early-hook-control");
        let early_completion =
            insert_visibility_blob_fixture(&conn, "early-exhausted-completion", None, 0);
        conn.execute(
            "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'java',0)",
            [seeded_oid("early-exhausted-insert")],
        )
        .unwrap();
        let early_insert = conn.last_insert_rowid();
        early_events.lock().unwrap().clear();
        conn.execute(
            "UPDATE blob_publication_witness_sequence SET next_witness=9223372036854775807",
            [],
        )
        .unwrap();
        assert_eq!(
            publication_lineage::require_publication_nonce(&conn)
                .unwrap()
                .as_slice(),
            before.0.as_slice()
        );

        let error = conn
            .execute(
                "UPDATE blob_meta SET is_complete=1 WHERE blob_id=?1",
                [early_completion],
            )
            .unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        );
        assert_eq!(
            *early_events.lock().unwrap(),
            Vec::<(Action, i64)>::new(),
            "exhausted completion must refuse before any row notification"
        );
        assert_eq!(
            conn.query_row(
                "SELECT is_complete,publication_witness FROM blob_meta WHERE blob_id=?1",
                [early_completion],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?))
            )
            .unwrap(),
            (0, None)
        );
        early_events.lock().unwrap().clear();
        let error = conn.execute(COMPLETE_INSERT, [early_insert]).unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        );
        assert_eq!(
            *early_events.lock().unwrap(),
            Vec::<(Action, i64)>::new(),
            "exhausted insert must refuse before any row notification"
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM blob_meta WHERE blob_id=?1",
                [early_insert],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT next_witness FROM blob_publication_witness_sequence",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            i64::MAX
        );
        conn.execute_batch(DROP_OBSERVERS).unwrap();

        // A canonical NULL template is not a published store and is never
        // repaired merely by opening it. SQL and typed readers both refuse.
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        let path = root.join("unminted.db");
        std::fs::File::create(&path).unwrap();
        build_store_template(&path).unwrap();
        assert!(open_unified_connection_with_template_dir(&path, None).is_err());
        let mut conn = Connection::open(&path).unwrap();
        register_seal_validation(&conn).unwrap();
        assert!(matches!(
            publication_lineage::require_publication_nonce(&conn),
            Err(publication_lineage::PublicationLineageError::Unminted)
        ));
        assert!(
            conn.execute(
                "UPDATE blob_publication_witness_sequence SET next_witness=2",
                []
            )
            .is_err()
        );
        let incomplete = insert_visibility_blob_fixture(&conn, "unminted-completion", None, 0);
        assert!(
            conn.execute(
                "UPDATE blob_meta SET is_complete=1 WHERE blob_id=?1",
                [incomplete]
            )
            .is_err()
        );
        conn.execute(
            "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'java',0)",
            [seeded_oid("unminted-insert")],
        )
        .unwrap();
        let new_blob = conn.last_insert_rowid();
        assert!(
            conn.execute(
                "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
             stored_unit_count,range_count,signature_count,signature_metadata_count,
             supertype_count,child_count,import_statement_count,type_identifier_count,is_complete)
             VALUES(?1,'java',0,'',0,0,0,0,0,0,0,0,1)",
                [new_blob],
            )
            .is_err()
        );
        assert_eq!(
            conn.query_row(
                "SELECT is_complete FROM blob_meta WHERE blob_id=?1",
                [incomplete],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM blob_meta WHERE blob_id=?1",
                [new_blob],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT next_witness FROM blob_publication_witness_sequence",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            mint_publication_nonce(&tx).unwrap();
            assert!(mint_publication_nonce(&tx).is_err());
            tx.rollback().unwrap();
        }
        assert!(matches!(
            publication_lineage::require_publication_nonce(&conn),
            Err(publication_lineage::PublicationLineageError::Unminted)
        ));
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let nonce = mint_publication_nonce(&tx).unwrap();
        tx.commit().unwrap();
        conn.execute(
            "UPDATE blob_meta SET is_complete=1 WHERE blob_id=?1",
            [incomplete],
        )
        .unwrap();
        assert_eq!(
            publication_lineage::require_publication_nonce(&conn).unwrap(),
            nonce
        );
        assert_eq!(
            conn.query_row(
                "SELECT next_witness FROM blob_publication_witness_sequence",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            2
        );
    }

    #[test]
    fn complete_blob_fq_rows_are_sealed_and_cascade_remains_legal() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS {
            conn.execute_batch(migration.sql).unwrap();
        }
        let blob = insert_visibility_blob_fixture(&conn, "sealed-fq", None, 0);
        conn.execute(
            "INSERT INTO code_units(blob_id,lang,unit_key,kind,short_name,identifier,
             content_qualifier,synthetic,is_type_alias,in_declarations,in_definition_lookup)
             VALUES(?1,'java',0,0,'A','A','',0,0,1,1)",
            [blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO code_unit_fq_segments(blob_id,lang,unit_key,seg_ordinal,seg_kind,segment)
             VALUES(?1,'java',0,0,'type','A')",
            [blob],
        )
        .unwrap();
        conn.execute(
            "UPDATE blob_meta SET is_complete=1 WHERE blob_id=?1",
            [blob],
        )
        .unwrap();
        let first: i64 = conn
            .query_row(
                "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                [blob],
                |r| r.get(0),
            )
            .unwrap();
        for sql in [
            "INSERT INTO code_unit_fq_segments VALUES(?1,'java',0,1,'type','B')",
            "INSERT OR REPLACE INTO code_unit_fq_segments VALUES(?1,'java',0,0,'type','B')",
            "UPDATE code_unit_fq_segments SET segment='B' WHERE blob_id=?1",
            "DELETE FROM code_unit_fq_segments WHERE blob_id=?1",
        ] {
            let error = conn.execute(sql, [blob]).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("sealed FQ segments are immutable"),
                "{sql}: {error}"
            );
        }
        conn.execute(
            "UPDATE blob_meta SET is_complete=0 WHERE blob_id=?1",
            [blob],
        )
        .unwrap();
        conn.execute(
            "UPDATE code_unit_fq_segments SET segment='B' WHERE blob_id=?1",
            [blob],
        )
        .unwrap();
        conn.execute(
            "UPDATE blob_meta SET is_complete=1 WHERE blob_id=?1",
            [blob],
        )
        .unwrap();
        let second: i64 = conn
            .query_row(
                "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                [blob],
                |r| r.get(0),
            )
            .unwrap();
        assert!(second > first);
        conn.execute("DELETE FROM blobs WHERE id=?1", [blob])
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM code_unit_fq_segments WHERE blob_id=?1",
                [blob],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        let replacement = insert_visibility_blob_fixture(&conn, "sealed-fq", None, 1);
        let third: i64 = conn
            .query_row(
                "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                [replacement],
                |r| r.get(0),
            )
            .unwrap();
        assert!(third > second);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6214: existing JVM package visibility labels must migrate to the reader's canonical label"
    )]
    fn jvm_package_private_visibility_migration_rewrites_legacy_label() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version <= 196) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute(
            "INSERT INTO jvm_external_owners(provider_id,owner_fqn,callables_complete,values_complete,types_complete,supertypes_complete) VALUES('provider','example.Owner',1,1,1,1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO jvm_external_owner_members(provider_id,owner_fqn,ordinal,member_name,member_kind,visibility,is_static,signature_present,callable_family_complete,parameters_jsonb) VALUES('provider','example.Owner',0,'ordinary','method','package',0,0,0,jsonb('[]'))",
            [],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 196).unwrap();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version > 196 && migration.version <= 198)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 198).unwrap();
        let visibility: String = conn
            .query_row(
                "SELECT visibility FROM jvm_external_owner_members WHERE provider_id='provider' AND owner_fqn='example.Owner' AND ordinal=0",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(visibility, "package_private");
    }

    #[test]
    fn root_import_publication_migration_applies_to_fresh_and_188_stores() {
        let fresh = open_in_memory_cache();
        let mut upgraded = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version <= 188) {
            upgraded.execute_batch(migration.sql).unwrap();
        }
        upgraded.pragma_update(None, "user_version", 188).unwrap();
        migrate(&mut upgraded).unwrap();
        for conn in [&fresh, &upgraded] {
            for table in [
                "resolution_root_imports",
                "resolution_root_import_segments",
                "resolution_root_import_demands",
            ] {
                assert!(table_exists(conn, table).unwrap(), "missing {table}");
                let fks = conn
                    .prepare(&format!("PRAGMA foreign_key_list({table})"))
                    .unwrap()
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(2)?, row.get::<_, String>(6)?))
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(
                    fks,
                    vec![(
                        "resolution_fragment_interiors".to_owned(),
                        "CASCADE".to_owned()
                    )]
                );
            }
            assert!(current_schema_is_valid(conn).unwrap());
            conn.pragma_update(None, "foreign_keys", false).unwrap();
            let insert = "INSERT INTO resolution_root_import_demands
                (blob_id, import_site, namespace, name, target_kind, target_reference, target_name)
                VALUES(-1, 1, 1, 'bound', ?1, ?2, ?3)";
            for (kind, reference, name) in [
                (None, None, None),
                (Some("same_name_glob"), None, None),
                (Some("named_reference"), Some(2), Some("source")),
            ] {
                conn.execute(insert, rusqlite::params![kind, reference, name])
                    .unwrap();
                conn.execute(
                    "DELETE FROM resolution_root_import_demands WHERE blob_id=-1",
                    [],
                )
                .unwrap();
            }
            for name in [None, Some("")] {
                assert!(
                    conn.execute(insert, rusqlite::params!["named_reference", 2, name])
                        .is_err()
                );
            }
            conn.pragma_update(None, "foreign_keys", true).unwrap();
        }
    }

    #[test]
    fn jvm_external_owner_inventory_migration_applies_to_fresh_and_173_stores() {
        let fresh = open_in_memory_cache();
        assert_eq!(
            cache_migration_version(&fresh).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        for table in [
            "jvm_external_owners",
            "jvm_external_owner_members",
            "jvm_external_owner_supertypes",
        ] {
            assert!(table_exists(&fresh, table).unwrap(), "missing {table}");
        }

        let mut upgraded = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 173)
        {
            upgraded.execute_batch(migration.sql).unwrap();
        }
        upgraded.pragma_update(None, "user_version", 173).unwrap();
        assert!(!table_exists(&upgraded, "jvm_external_owners").unwrap());

        migrate(&mut upgraded).unwrap();

        assert_eq!(
            cache_migration_version(&upgraded).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        for table in [
            "jvm_external_owners",
            "jvm_external_owner_members",
            "jvm_external_owner_supertypes",
        ] {
            assert!(table_exists(&upgraded, table).unwrap(), "missing {table}");
        }
    }

    #[test]
    fn contextual_callable_parameter_lists_migration_applies_to_fresh_and_174_stores() {
        let fresh = open_in_memory_cache();
        assert_eq!(
            cache_migration_version(&fresh).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        let column = fresh
            .query_row(
                "SELECT \"notnull\", dflt_value FROM pragma_table_info('resolution_callable_parameter_lists') WHERE name = 'contextual'",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap();
        assert_eq!(column, (1, "0".to_owned()));

        let mut upgraded = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 174)
        {
            upgraded.execute_batch(migration.sql).unwrap();
        }
        upgraded.pragma_update(None, "user_version", 174).unwrap();
        assert_eq!(
            upgraded
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info('resolution_callable_parameter_lists') WHERE name = 'contextual'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
            0
        );

        migrate(&mut upgraded).unwrap();

        assert_eq!(
            cache_migration_version(&upgraded).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert_eq!(
            upgraded
                .query_row(
                    "SELECT \"notnull\", dflt_value FROM pragma_table_info('resolution_callable_parameter_lists') WHERE name = 'contextual'",
                    [],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
                )
                .unwrap(),
            (1, "0".to_owned())
        );
    }

    #[test]
    fn php_include_path_migration_preserves_existing_source_imports() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < CURRENT_MIGRATION_VERSION)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", CURRENT_MIGRATION_VERSION - 1)
            .unwrap();

        let blob_id = insert_visibility_blob_fixture(&conn, "php-include-path-migration", None, 1);
        conn.execute(
            "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes, occurrence_count,
               declaration_count, declaration_unit_count, node_count, role_count,
               occurrence_role_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 1, 3, 0, 0, 0, 0, 0, 0, 1, 0, 'building')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_imports(
               blob_id, import_id, statement, is_wildcard, is_global, path_kind,
               declaration_occurrence_id, declaration_start_byte, declaration_end_byte
             ) VALUES(?1, 0, 'Foo', 0, 0, 'namespace', 0, 0, 3)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_import_segments(blob_id, import_id, ordinal, segment)
             VALUES(?1, 0, 0, 'Foo')",
            [blob_id],
        )
        .unwrap();

        migrate(&mut conn).unwrap();

        let preserved: (String, String, String) = conn
            .query_row(
                "SELECT imports.statement, imports.path_kind, segments.segment
                 FROM source_imports AS imports
                 JOIN source_import_segments AS segments
                   USING(blob_id, import_id)
                 WHERE imports.blob_id = ?1 AND imports.import_id = 0",
                [blob_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(preserved, ("Foo".into(), "namespace".into(), "Foo".into()));

        for path_kind in ["file_include", "dynamic_include"] {
            assert_eq!(
                conn.execute(
                    "UPDATE source_imports SET path_kind = ?1
                     WHERE blob_id = ?2 AND import_id = 0",
                    rusqlite::params![path_kind, blob_id],
                )
                .unwrap(),
                1
            );
        }
        assert!(current_schema_is_valid(&conn).unwrap());
        validate_foreign_keys(&conn).unwrap();
    }

    #[test]
    fn migration_157_allows_shared_package_tokens_and_preserves_rows() {
        let mut conn = create_schema_through_146();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'scala', 0)",
            [seeded_oid("scala-import-migration")],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest,
               expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 'scala', 'scala', 'test', zeroblob(32), 0, 1, 0, 'building')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_semantic_catalog(
               blob_id, local_key, identity_digest,
               import_source_site, import_start_byte, import_end_byte, import_route_kind
             ) VALUES(?1, 0, zeroblob(32), 0, 0, 1, 'single_type'),
                      (?1, 1, randomblob(32), NULL, NULL, NULL, NULL)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_type_components(
               blob_id, container_slot, constructor, kind, component_slot
             ) VALUES(?1, 0, 0, 0, 1)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest)
             VALUES(?1,0,randomblob(32))",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_package_references(
               blob_id,token_key,domain_key,reference_key,source_site,
               root_scope_key,namespace,lookup_key
             ) VALUES(?1,1,1,1,0,0,'type',1)",
            [blob_id],
        )
        .unwrap();

        migrate(&mut conn).unwrap();

        let foreign_keys: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(foreign_keys, 1);
        assert_eq!(
            conn.query_row(
                "SELECT import_route_kind FROM resolution_semantic_catalog
                 WHERE blob_id=?1 AND local_key=0",
                [blob_id],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
            "single_type"
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_type_components WHERE blob_id=?1",
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1,
            "rebuilding the semantic catalog must preserve its children"
        );
        assert_eq!(
            conn.query_row(
                "SELECT choice_key FROM resolution_package_references WHERE blob_id=?1",
                [blob_id],
                |row| row.get::<_, Option<i64>>(0),
            )
            .unwrap(),
            None,
            "older package rows retain their authority without a Kotlin choice"
        );
        for index in [
            "resolution_package_references_domain",
            "resolution_package_references_lookup",
            "resolution_package_references_scope",
        ] {
            assert_eq!(
                conn.query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?1",
                    [index],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
                1,
                "migration must restore index {index}"
            );
        }
        conn.execute(
            "UPDATE resolution_package_references SET choice_key=0 WHERE blob_id=?1",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_semantic_catalog(
               blob_id, local_key, identity_digest,
               import_source_site, import_start_byte, import_end_byte, import_route_kind
             ) VALUES(?1, 2, randomblob(32), 2, 4, 9, 'named'),
                      (?1, 3, randomblob(32), 3, 10, 15, 'star')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_package_references(
               blob_id,token_key,domain_key,reference_key,choice_key,source_site,
               root_scope_key,namespace,lookup_key
             ) VALUES(?1,1,1,2,0,1,0,'type',1)",
            [blob_id],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_package_references
                 WHERE blob_id=?1 AND token_key=1",
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            2,
            "one grouped token must retain a package-reference row per site"
        );
        assert!(
            conn.execute(
                "INSERT INTO resolution_package_references(
                   blob_id,token_key,domain_key,reference_key,choice_key,source_site,
                   root_scope_key,namespace,lookup_key
                 ) VALUES(?1,0,1,2,NULL,1,0,'type',1)",
                [blob_id],
            )
            .is_err(),
            "one source reference and namespace must remain unique"
        );
        assert_eq!(
            conn.query_row(
                "SELECT choice_key FROM resolution_package_references WHERE blob_id=?1 AND reference_key=1",
                [blob_id],
                |row| row.get::<_, Option<i64>>(0),
            )
            .unwrap(),
            Some(0)
        );
        assert!(
            conn.execute(
                "UPDATE resolution_package_references SET choice_key=999 WHERE blob_id=?1",
                [blob_id],
            )
            .is_err(),
            "choice_key must reference a semantic catalog key"
        );

        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_semantic_catalog
                 WHERE blob_id=?1 AND import_route_kind IN ('named', 'star')",
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            2
        );
    }

    #[test]
    fn resolved_file_import_edge_migration_creates_indexed_relations() {
        let conn = open_in_memory_cache();

        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(current_schema_is_valid(&conn).unwrap());
        for table in [
            "workspace_import_graphs",
            "workspace_import_sources",
            "workspace_import_edges",
            "workspace_import_edge_facts",
            "workspace_import_source_modules",
            "workspace_import_source_bindings",
            "workspace_import_candidate_file_dependencies",
            "workspace_import_route_dependencies",
            "workspace_import_missing_module_dependencies",
        ] {
            assert!(table_exists(&conn, table).unwrap(), "missing {table}");
        }
        let reverse_index: bool = conn
            .query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM sqlite_master
                   WHERE type = 'index' AND name = 'workspace_import_edges_reverse_idx'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let edge_foreign_keys: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT id)
                 FROM pragma_foreign_key_list('workspace_import_edges')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let edge_fact_foreign_keys: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT id)
                 FROM pragma_foreign_key_list('workspace_import_edge_facts')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let edge_fact_target_foreign_key: i64 = conn
            .query_row(
                "SELECT COUNT(*)
                 FROM pragma_foreign_key_list('workspace_import_edge_facts')
                 WHERE \"from\" = 'target_path'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let candidate_indexes: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index' AND name IN (
                    'workspace_import_candidate_file_dependencies_consulted_idx',
                    'workspace_import_route_dependencies_name_idx',
                    'workspace_import_missing_module_dependencies_key_idx'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let import_ordinal_column: bool = conn
            .query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM pragma_table_info('workspace_import_edge_facts')
                   WHERE name = 'import_ordinal'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let fact_target_index: bool = conn
            .query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM sqlite_master
                   WHERE type = 'index' AND name = 'workspace_import_edge_facts_target_idx'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let fact_source_target_index: bool = conn
            .query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM sqlite_master
                   WHERE type = 'index'
                     AND name = 'workspace_import_edge_facts_source_target_idx'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let source_dependency_completeness: bool = conn
            .query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM pragma_table_info('workspace_import_sources')
                   WHERE name = 'complete_resolution_dependencies'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let import_input_digests: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('workspace_import_sources')
                 WHERE name IN ('binding_surface_digest', 'import_rows_digest')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(reverse_index, "missing reverse adjacency index");
        assert_eq!(
            candidate_indexes, 3,
            "missing name-granular import invalidation indexes"
        );
        assert_eq!(
            edge_foreign_keys, 2,
            "edges must reference both source files"
        );
        assert_eq!(
            edge_fact_foreign_keys, 1,
            "edge facts retain the indexed importer-source foreign key"
        );
        assert_eq!(
            edge_fact_target_foreign_key, 0,
            "edge-fact target rows are removed through the indexed target path before source deletion"
        );
        assert!(
            import_ordinal_column,
            "edge facts must preserve import ordinals"
        );
        assert!(fact_target_index, "missing target-side edge-fact index");
        assert!(
            fact_source_target_index,
            "missing source/target edge-fact reconciliation index"
        );
        assert!(
            source_dependency_completeness,
            "source rows must record whether candidate dependencies are complete"
        );
        assert_eq!(
            import_input_digests, 2,
            "source rows must retain both Rust import input digests"
        );
        validate_foreign_keys(&conn).unwrap();
    }

    #[test]
    fn migration_141_widens_import_kinds_and_preserves_catalog_children() {
        let mut conn = create_schema_through_140();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'scala', 0)",
            [seeded_oid("scala-import-migration")],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest,
               expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 'scala', 'scala', 'test', zeroblob(32), 0, 1, 0, 'building')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_semantic_catalog(
               blob_id, local_key, identity_digest,
               import_source_site, import_start_byte, import_end_byte, import_route_kind
             ) VALUES(?1, 0, zeroblob(32), 0, 0, 1, 'single_type'),
                      (?1, 1, randomblob(32), NULL, NULL, NULL, NULL)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_type_components(
               blob_id, container_slot, constructor, kind, component_slot
             ) VALUES(?1, 0, 0, 0, 1)",
            [blob_id],
        )
        .unwrap();

        migrate(&mut conn).unwrap();

        let foreign_keys: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(foreign_keys, 1);
        assert_eq!(
            conn.query_row(
                "SELECT import_route_kind FROM resolution_semantic_catalog
                 WHERE blob_id=?1 AND local_key=0",
                [blob_id],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
            "single_type"
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_type_components WHERE blob_id=?1",
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            1,
            "rebuilding the semantic catalog must preserve its children"
        );

        conn.execute(
            "INSERT INTO resolution_semantic_catalog(
               blob_id, local_key, identity_digest,
               import_source_site, import_start_byte, import_end_byte, import_route_kind
             ) VALUES(?1, 2, randomblob(32), 2, 4, 9, 'named'),
                      (?1, 3, randomblob(32), 3, 10, 15, 'star')",
            [blob_id],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_semantic_catalog
                 WHERE blob_id=?1 AND import_route_kind IN ('named', 'star')",
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
            2
        );
    }
    #[test]
    fn python_runtime_member_checks_reject_nullable_verified_mutations() {
        let (conn, acquisition_id, environment_id, artifact_id, _) =
            python_runtime_mutation_fixture();
        let digest = "a".repeat(64);
        let mismatch_digest = "b".repeat(64);

        // Nullable byte evidence remains valid for unresolved members.
        insert_python_runtime_member(
            &conn,
            (acquisition_id, environment_id, artifact_id),
            PythonRuntimeMemberInsert {
                status: "unresolved",
                installed_path: None,
                member_sha256: None,
                installed_sha256: None,
                installed_bytes_match: None,
            },
        )
        .unwrap();

        let invalid_members = [
            (
                "bytes_matched with a NULL match flag",
                "bytes_matched",
                Some("/site/module.py"),
                Some(digest.as_str()),
                Some(digest.as_str()),
                None,
            ),
            (
                "match flag 1 with a NULL installed digest",
                "unresolved",
                None,
                Some(digest.as_str()),
                None,
                Some(1),
            ),
            (
                "missing_installed with a NULL match flag",
                "missing_installed",
                None,
                Some(digest.as_str()),
                None,
                None,
            ),
            (
                "content_mismatch with a NULL match flag",
                "content_mismatch",
                Some("/site/module.py"),
                Some(digest.as_str()),
                Some(mismatch_digest.as_str()),
                None,
            ),
        ];

        for (description, status, installed_path, member_sha256, installed_sha256, matched) in
            invalid_members
        {
            let error = insert_python_runtime_member(
                &conn,
                (acquisition_id, environment_id, artifact_id),
                PythonRuntimeMemberInsert {
                    status,
                    installed_path,
                    member_sha256,
                    installed_sha256,
                    installed_bytes_match: matched,
                },
            )
            .unwrap_err();
            assert!(
                error.to_string().contains("CHECK constraint failed"),
                "{description} must be rejected by a CHECK constraint, got {error}"
            );
        }
    }

    #[test]
    fn python_runtime_provider_rejects_member_from_another_artifact() {
        let (conn, acquisition_id, environment_id, artifact_a, artifact_b) =
            python_runtime_mutation_fixture();
        let member_id = insert_python_runtime_member(
            &conn,
            (acquisition_id, environment_id, artifact_a),
            PythonRuntimeMemberInsert {
                status: "unresolved",
                installed_path: None,
                member_sha256: None,
                installed_sha256: None,
                installed_bytes_match: None,
            },
        )
        .unwrap();

        // The parent tuple for this member belongs to artifact A. A provider
        // row that combines it with artifact B violates the composite FK.
        let error = conn
            .execute(
                "INSERT INTO python_runtime_import_providers(
                   acquisition_id, environment_id, artifact_id, member_id,
                   import_name, binding_status
                 ) VALUES(?1, ?2, ?3, ?4, 'example.module', 'unresolved')",
                rusqlite::params![acquisition_id, environment_id, artifact_b, member_id],
            )
            .unwrap_err();
        assert!(
            error.to_string().contains("FOREIGN KEY constraint failed"),
            "mismatched artifact/member ownership must fail its composite FK, got {error}"
        );
    }

    #[test]
    fn python_runtime_scope_checks_reject_invalid_direct_sql_rows_and_keep_unknowns() {
        let (conn, acquisition_id, _, _, _) = python_runtime_mutation_fixture();
        let insert_scope = |source_scope: &str,
                            scope_path: Option<&str>,
                            scope_depth: Option<i64>,
                            status: &str| {
            conn.execute(
                "INSERT INTO python_runtime_environments(
                   acquisition_id, source_scope, scope_path, scope_depth, status
                 ) VALUES(?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    acquisition_id,
                    source_scope,
                    scope_path,
                    scope_depth,
                    status,
                ],
            )
        };

        // The root, normal relative components, and unresolved scopes with
        // either incomplete or unresolved status are all representable.
        insert_scope(".", Some("."), Some(0), "incomplete").unwrap();
        insert_scope("src/pkg", Some("src/pkg"), Some(2), "archive_verified").unwrap();
        insert_scope("../missing", None, None, "unresolved").unwrap();
        insert_scope("../partial", None, None, "incomplete").unwrap();

        let invalid_scopes = [
            (
                "dot component",
                "src/./pkg",
                Some("src/./pkg"),
                Some(3),
                "incomplete",
            ),
            ("parent component", "..", Some(".."), Some(1), "incomplete"),
            (
                "embedded parent component",
                "src/../pkg",
                Some("src/../pkg"),
                Some(3),
                "incomplete",
            ),
            ("absolute path", "/src", Some("/src"), Some(1), "incomplete"),
            (
                "Windows drive path",
                "C:/src",
                Some("C:/src"),
                Some(2),
                "incomplete",
            ),
            (
                "Windows separator path",
                r"C:\src",
                Some(r"C:\src"),
                Some(1),
                "incomplete",
            ),
            (
                "verified but unresolved scope",
                "../verified",
                None,
                None,
                "archive_verified",
            ),
            (
                "conflicting but unresolved scope",
                "../conflicting",
                None,
                None,
                "conflicting",
            ),
        ];

        for (description, source_scope, scope_path, scope_depth, status) in invalid_scopes {
            let error = insert_scope(source_scope, scope_path, scope_depth, status).unwrap_err();
            assert!(
                error.to_string().contains("CHECK constraint failed"),
                "{description} must be rejected by a CHECK constraint, got {error}"
            );
        }

        let retained_unknowns: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM python_runtime_environments
                 WHERE acquisition_id = ?1 AND scope_path IS NULL
                   AND status IN ('unresolved', 'incomplete')",
                [acquisition_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retained_unknowns, 2);
    }

    fn python_runtime_mutation_fixture() -> (Connection, i64, i64, i64, i64) {
        let conn = open_in_memory_cache();
        let workspace_id = "a".repeat(64);
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
             VALUES(?1, 'python', 0, 1)",
            [&workspace_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO python_runtime_acquisitions(
               workspace_id, lang, generation, revision, evidence_digest
             ) VALUES(?1, 'python', 0, 1, zeroblob(32))",
            [&workspace_id],
        )
        .unwrap();
        let acquisition_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO python_runtime_environments(
               acquisition_id, source_scope, scope_path, scope_depth, status
             ) VALUES(?1, '.', '.', 0, 'incomplete')",
            [acquisition_id],
        )
        .unwrap();
        let environment_id = conn.last_insert_rowid();
        let mut artifact_ids = Vec::new();
        for archive_path in ["/archives/a.whl", "/archives/b.whl"] {
            conn.execute(
                "INSERT INTO python_runtime_artifacts(
                   environment_id, acquisition_id, archive_path, installed_root, status
                 ) VALUES(?1, ?2, ?3, '/site-packages', 'incomplete')",
                rusqlite::params![environment_id, acquisition_id, archive_path],
            )
            .unwrap();
            artifact_ids.push(conn.last_insert_rowid());
        }
        (
            conn,
            acquisition_id,
            environment_id,
            artifact_ids[0],
            artifact_ids[1],
        )
    }

    struct PythonRuntimeMemberInsert<'a> {
        status: &'a str,
        installed_path: Option<&'a str>,
        member_sha256: Option<&'a str>,
        installed_sha256: Option<&'a str>,
        installed_bytes_match: Option<i64>,
    }

    fn insert_python_runtime_member(
        conn: &Connection,
        (acquisition_id, environment_id, artifact_id): (i64, i64, i64),
        member: PythonRuntimeMemberInsert<'_>,
    ) -> rusqlite::Result<i64> {
        conn.execute(
            "INSERT INTO python_runtime_artifact_members(
               artifact_id, environment_id, acquisition_id, archive_member_path,
               installed_path, member_sha256, installed_sha256,
               installed_bytes_match, member_role, status
             ) VALUES(?1, ?2, ?3, 'module.py', ?4, ?5, ?6, ?7, 'runtime', ?8)",
            rusqlite::params![
                artifact_id,
                environment_id,
                acquisition_id,
                member.installed_path,
                member.member_sha256,
                member.installed_sha256,
                member.installed_bytes_match,
                member.status,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    #[test]
    #[hardwon(
        "#3708+7224070fdeb7: incomplete aggregate cache evidence was promoted without per-policy completion and provenance"
    )]
    fn v125_aggregate_policy_evidence_is_not_promoted_to_v126() {
        let conn = create_current_baseline_without_migration();
        conn.execute_batch(
            "INSERT INTO policy_evaluations(
               base_tree_oid, policy_set_digest, options_digest,
               configuration_fingerprint, active_model_set_hash, engine_epoch,
               resolved_commit, published_at
             ) VALUES(
               '2222222222222222222222222222222222222222',
               'aa11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'bb11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'cc11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'dd11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'ee11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               '3333333333333333333333333333333333333333', 100
             );
             INSERT INTO policy_evaluation_identities(evaluation_id, policy_id, finding_id)
             VALUES((SELECT evaluation_id FROM policy_evaluations), 'test.policy', zeroblob(32));",
        )
        .unwrap();
        for migration in POST_BASELINE_MIGRATIONS {
            conn.execute_batch(migration.sql).unwrap();
        }
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM policy_evaluations", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0,
            "legacy aggregate evidence lacks per-policy completion and provenance"
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM policy_evaluation_identities",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
    }

    fn create_current_baseline_without_migration() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&mut conn).unwrap();
        conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
        conn
    }

    #[test]
    fn binary_operation_migration_preserves_populated_store_and_checks_operator_codes() {
        let mut conn = create_current_baseline_without_migration();
        let binary = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| migration.version == 427)
            .expect("binary migration is registered");
        assert!(
            binary
                .sql
                .contains("CREATE TABLE resolution_binary_operations")
        );
        let previous = POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 427)
            .collect::<Vec<_>>();
        for migration in &previous {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(
            None,
            "user_version",
            previous.last().expect("prior migration").version,
        )
        .unwrap();
        conn.execute("INSERT INTO blobs(blob_oid, lang, generation) VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0)", []).unwrap();
        let blob = conn.last_insert_rowid();
        conn.execute("INSERT INTO resolution_fragment_interiors(blob_id, lang, semantic_language, producer_epoch, interior_digest, expected_semantic_site_count, logical_rows, payload_bytes, publication_state) VALUES(?1, 'rust', 'rust', 'old-binary-producer', zeroblob(32), 0, 4, 0, 'building')", [blob]).unwrap();
        for key in 0..3 {
            let mut digest = [0u8; 32];
            digest[0] = key as u8;
            conn.execute("INSERT INTO resolution_semantic_catalog(blob_id,local_key,identity_digest) VALUES(?1,?2,?3)", rusqlite::params![blob,key,digest]).unwrap();
        }
        migrate(&mut conn).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT producer_epoch FROM resolution_fragment_interiors WHERE blob_id=?1",
                [blob],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "old-binary-producer"
        );
        for operator in 0..10 {
            conn.execute(
                "INSERT INTO resolution_binary_operations VALUES(?1,0,1,2,?2,0)",
                rusqlite::params![blob, operator],
            )
            .unwrap();
            assert_eq!(conn.query_row("SELECT left_slot,right_slot,operator FROM resolution_binary_operations WHERE blob_id=?1", [blob], |row| Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?,row.get::<_,i64>(2)?))).unwrap(), (1,2,operator));
            conn.execute(
                "DELETE FROM resolution_binary_operations WHERE blob_id=?1",
                [blob],
            )
            .unwrap();
        }
        assert!(
            conn.execute(
                "INSERT INTO resolution_binary_operations VALUES(?1,0,1,2,10,0)",
                [blob]
            )
            .is_err()
        );
        for reference in 0..3 {
            conn.execute(
                "INSERT INTO resolution_binary_operations VALUES(?1,0,1,2,0,?2)",
                rusqlite::params![blob, reference],
            )
            .unwrap();
            assert_eq!(
                conn.query_row(
                    "SELECT right_reference FROM resolution_binary_operations WHERE blob_id=?1",
                    [blob],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
                reference
            );
            conn.execute(
                "DELETE FROM resolution_binary_operations WHERE blob_id=?1",
                [blob],
            )
            .unwrap();
        }
        assert!(
            conn.execute(
                "INSERT INTO resolution_binary_operations VALUES(?1,0,1,2,0,3)",
                [blob]
            )
            .is_err()
        );
        conn.execute(
            "INSERT INTO resolution_binary_operations VALUES(?1,0,1,2,0,0)",
            [blob],
        )
        .unwrap();
        assert!(current_schema_is_valid(&conn).unwrap());
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
        conn.execute("DELETE FROM blobs WHERE id=?1", [blob])
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_binary_operations",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    fn create_schema_through_140() -> Connection {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 140)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 140).unwrap();
        conn
    }

    fn create_schema_through_146() -> Connection {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 146)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 146).unwrap();
        conn
    }

    fn create_legacy_cache(path: &Path) {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch("CREATE TABLE legacy_cache(value TEXT) STRICT;")
            .unwrap();
    }

    #[test]
    fn rust_feature_projection_upgrade_preserves_inputs_and_cascades() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 423)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        let workspace = "a".repeat(64);
        conn.execute(
            "INSERT INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity) VALUES(?1,1,1,zeroblob(32))",
            [&workspace],
        )
        .unwrap();
        conn.execute_batch(include_str!(
            "../migrations/cache/0423-rust-feature-projections.sql"
        ))
        .unwrap();
        validate_foreign_keys(&conn).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT revision FROM rust_crate_reconciliations WHERE workspace_id=?1",
                [&workspace],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        conn.execute(
            "INSERT INTO rust_feature_discoveries VALUES(?1,1,zeroblob(32),1)",
            [&workspace],
        )
        .unwrap();
        conn.execute("INSERT INTO rust_feature_projections VALUES(?1,1,zeroblob(32),zeroblob(32),zeroblob(32),0,'activation_not_established','Cargo.toml','')", [&workspace]).unwrap();
        conn.execute("INSERT INTO rust_feature_projection_packages VALUES(?1,1,zeroblob(32),zeroblob(32),'Cargo.toml',jsonb('[\"on\"]'),0)", [&workspace]).unwrap();
        validate_foreign_keys(&conn).unwrap();
        conn.execute(
            "DELETE FROM rust_crate_reconciliations WHERE workspace_id=?1",
            [&workspace],
        )
        .unwrap();
        for table in [
            "rust_feature_discoveries",
            "rust_feature_projections",
            "rust_feature_projection_packages",
        ] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
        validate_foreign_keys(&conn).unwrap();
    }

    /// A workspace whose `.bifrost` parent cannot be written must say how to
    /// proceed, in the order that keeps the shared cache intact (issue #1544).
    #[test]
    #[hardwon("#1544: cache setup failure must identify actionable writable-cache locations")]
    #[cfg(unix)]
    fn unwritable_workspace_root_reports_the_ways_out() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let workspace_root = temp.path().join("workspace");
        std::fs::create_dir(&workspace_root).unwrap();
        let db_path = workspace_root
            .join(crate::gitblob::PROJECT_DIR_NAME)
            .join(crate::gitblob::CACHE_SUBDIR_NAME)
            .join(cache_db_file_name());
        std::fs::set_permissions(&workspace_root, std::fs::Permissions::from_mode(0o555)).unwrap();

        if !mode_bits_deny_writes(&workspace_root) {
            std::fs::set_permissions(&workspace_root, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            eprintln!(
                "skipping cache_db::tests::unwritable_workspace_root_reports_the_ways_out: \
                 this process bypasses the injected 0o555 write denial (issue #5090)"
            );
            return;
        }

        let error = open_unified_connection(&db_path).unwrap_err();

        // Restored before any assertion can fail, so the tempdir still cleans up.
        std::fs::set_permissions(&workspace_root, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            error.contains(&db_path.display().to_string()),
            "the denied path must be named: {error}"
        );
        assert_elevated_permission_advice(&error, &workspace_root);
        let elevate = error.find("elevated filesystem permissions").unwrap();
        let durable = error
            .find("BIFROST_CACHE_ROOT=<writable local root>")
            .unwrap();
        let transient = error.find("deliberately transient").unwrap();
        let relocate = error.find("BIFROST_CACHE_DIR=<writable dir>").unwrap();
        assert!(
            elevate < durable && durable < transient && transient < relocate,
            "exits must stay ordered: {error}"
        );
        assert!(
            error.contains("neither benefits from nor contributes to the shared"),
            "relocation must carry its divergence warning: {error}"
        );
        assert!(
            !error.contains("unable to open database file"),
            "the raw SQLite error must be replaced: {error}"
        );
    }

    /// The same message when the cache directory itself exists but is
    /// read-only, which SQLite reports as a cause-free SQLITE_CANTOPEN.
    #[test]
    #[hardwon("#1544: cache setup failure in a managed directory must report recovery paths")]
    #[cfg(unix)]
    fn unwritable_cache_directory_reports_the_ways_out() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp
            .path()
            .join("workspace")
            .join(crate::gitblob::PROJECT_DIR_NAME)
            .join(crate::gitblob::CACHE_SUBDIR_NAME);
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::write(cache_dir.join(".gitignore"), GENERATED_CACHE_GITIGNORE).unwrap();
        let db_path = cache_dir.join(cache_db_file_name());
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        if !mode_bits_deny_writes(&cache_dir) {
            std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            eprintln!(
                "skipping cache_db::tests::unwritable_cache_directory_reports_the_ways_out: \
                 this process bypasses the injected 0o555 write denial (issue #5090)"
            );
            return;
        }

        let error = open_unified_connection(&db_path).unwrap_err();

        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_elevated_permission_advice(&error, &cache_dir);
    }

    fn assert_no_async_body_scratch_relations(conn: &Connection) {
        let relations = conn
            .prepare(
                "SELECT name FROM main.sqlite_schema WHERE name GLOB '_async_body_*'
                 UNION ALL
                 SELECT name FROM temp.sqlite_schema WHERE name GLOB '_async_body_*'",
            )
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            relations.is_empty(),
            "migration scratch relations remain: {relations:?}"
        );
    }

    #[test]
    #[hardwon("8133f3a74309: fresh stores and analyzer processes replayed historical migrations")]
    fn fresh_cache_matches_the_historical_migration_chain() {
        let historical = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS {
            historical.execute_batch(migration.sql).unwrap();
        }
        assert_no_async_body_scratch_relations(&historical);
        let before = now_unix_seconds();
        let conn = open_in_memory_cache();
        let after = now_unix_seconds();
        assert_no_async_body_scratch_relations(&conn);

        assert_eq!(
            schema_object_definitions(&conn).unwrap(),
            schema_object_definitions(&historical).unwrap()
        );
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(current_schema_is_valid(&conn).unwrap());
        validate_foreign_keys(&conn).unwrap();

        for sql in [
            "SELECT id, next_generation FROM analysis_generation_sequence",
            "SELECT id, schema_version, semantic_schema_version, analyzer_schema_version,
                    blobs_at_last_gc, gc_claim_until, embed_fingerprint, chunker_version
             FROM cache_state",
        ] {
            let rows = |connection: &Connection| {
                let mut statement = connection.prepare(sql).unwrap();
                let column_count = statement.column_count();
                statement
                    .query_map([], |row| {
                        (0..column_count)
                            .map(|column| row.get::<_, Value>(column))
                            .collect::<rusqlite::Result<Vec<_>>>()
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            assert_eq!(rows(&conn), rows(&historical), "{sql}");
        }
        let last_gc_at: i64 = conn
            .query_row(
                "SELECT last_gc_at FROM cache_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!((before..=after).contains(&last_gc_at));
        let type_name_index: bool = conn
            .query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM sqlite_master
                   WHERE type='index' AND name='source_rust_type_segments_name'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(type_name_index, "schema 156 installs the type-name index");
    }

    #[test]
    #[hardwon(
        "#12128: widening async execution kinds must preserve populated IR with foreign keys enabled"
    )]
    fn async_body_upgrade_preserves_populated_ir_with_foreign_keys_on_and_off() {
        for foreign_keys in [false, true] {
            let conn = create_current_baseline_without_migration();
            for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 421) {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.pragma_update(None, "foreign_keys", foreign_keys)
                .unwrap();
            conn.execute_batch("INSERT INTO blobs(id,blob_oid,lang) VALUES(1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust');
                INSERT INTO semantic_ir_publications(blob_id,lang,producer_epoch,content_digest,source_bytes,outcome,procedure_count,logical_rows,payload_bytes,go_predeclared_builtins,publication_state)
                VALUES(1,'rust','test',zeroblob(32),1,0,1,1,1,jsonb('[]'),'building');").unwrap();
            for prefix in ["semantic_ir", "candidate_macro_semantic_ir"] {
                conn.execute_batch(&format!("INSERT INTO {prefix}_procedures(blob_id,procedure,locator,kind,is_async,is_generator,is_static,is_synthetic,invocation,dispatch_extensibility,call_boundary,receiver_binding,construction_return,source,evidence)
                    VALUES(1,0,0,0,1,0,0,0,1,0,0,0,0,0,0);
                    INSERT INTO {prefix}_gaps(blob_id,procedure,gap,point,subject,capability,impacts,kind,discharge,detail,source,evidence)
                    VALUES(1,0,0,0,0,23,15,1,0,0,0,0);
                    INSERT INTO {prefix}_events(blob_id,procedure,point,ordinal,effect,source,evidence) VALUES(1,0,0,0,0,0,0);
                    INSERT INTO {prefix}_footprint_coverage VALUES(1,0,1,1,NULL);
                    INSERT INTO {prefix}_footprint_coverage_classes VALUES(1,0,1,1,NULL);" )).unwrap();
            }
            let rows = |conn: &Connection| {
                let mut result = Vec::new();
                for prefix in ["semantic_ir", "candidate_macro_semantic_ir"] {
                    for suffix in [
                        "procedures",
                        "gaps",
                        "events",
                        "footprint_coverage",
                        "footprint_coverage_classes",
                    ] {
                        let mut stmt = conn
                            .prepare(&format!("SELECT * FROM {prefix}_{suffix} ORDER BY 1,2"))
                            .unwrap();
                        let width = stmt.column_count();
                        result.push(
                            stmt.query_map([], |row| {
                                (0..width)
                                    .map(|i| row.get::<_, rusqlite::types::Value>(i))
                                    .collect::<rusqlite::Result<Vec<_>>>()
                            })
                            .unwrap()
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .unwrap(),
                        );
                    }
                }
                result
            };
            let before = rows(&conn);
            let tx = conn.unchecked_transaction().unwrap();
            tx.execute_batch(include_str!(
                "../migrations/cache/0421-rust-async-body-execution.sql"
            ))
            .unwrap();
            tx.commit().unwrap();
            assert_no_async_body_scratch_relations(&conn);
            assert_eq!(before, rows(&conn), "foreign_keys={foreign_keys}");
            validate_foreign_keys(&conn).unwrap();
            for prefix in ["semantic_ir", "candidate_macro_semantic_ir"] {
                conn.execute_batch(&format!(
                    "UPDATE {prefix}_procedures SET invocation=2;
                    UPDATE {prefix}_gaps SET subject=9,discharge=15;
                    UPDATE {prefix}_gaps SET subject=10;
                    UPDATE {prefix}_events SET effect=21;"
                ))
                .unwrap();
            }
        }
    }

    #[test]
    fn cleanup_gap_subject_upgrade_from_real_m1_schema() {
        let conn = create_current_baseline_without_migration();
        // Every migration that precedes 0409, whatever master adds below it.
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 409) {
            conn.execute_batch(migration.sql).unwrap();
        }
        assert!(
            conn.prepare("SELECT segment_head FROM semantic_ir_gaps")
                .is_err()
        );
        conn.execute_batch(include_str!(
            "../migrations/cache/0409-cleanup-owner-gap-subject.sql"
        ))
        .unwrap();
        conn.execute_batch(include_str!(
            "../migrations/cache/0410-candidate-macro-records.sql"
        ))
        .unwrap();
        // Compare against the current shape after replaying every later migration.
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version > 410) {
            conn.execute_batch(migration.sql).unwrap();
        }
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
        validate_foreign_keys(&conn).unwrap();
    }

    #[test]
    fn candidate_records_upgrade_from_real_m2_schema() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 410) {
            conn.execute_batch(migration.sql).unwrap();
        }
        assert!(
            conn.prepare("SELECT anchor_start FROM candidate_macro_semantic_ir_candidates")
                .is_err()
        );
        conn.execute_batch(include_str!(
            "../migrations/cache/0410-candidate-macro-records.sql"
        ))
        .unwrap();
        // Compare against the current shape after replaying every later migration.
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version > 410) {
            conn.execute_batch(migration.sql).unwrap();
        }
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
        validate_foreign_keys(&conn).unwrap();
        // The alternate call is present exactly for a runtime-call realization.
        for (realization, alternate, accepted) in [
            ("call", "7", true),
            ("call", "NULL", false),
            ("intrinsic", "NULL", true),
            ("intrinsic", "7", false),
            ("lexical_no_items_introduced", "NULL", true),
            ("other", "NULL", false),
        ] {
            conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
            let inserted = conn.execute(
                &format!(
                    "INSERT INTO candidate_macro_semantic_ir_candidates VALUES (1, 0, {}, 9, 2, '{realization}', {alternate})",
                    if accepted { "3" } else { "4" }
                ),
                [],
            );
            assert_eq!(inserted.is_ok(), accepted, "{realization}/{alternate}");
            if accepted {
                conn.execute_batch("DELETE FROM candidate_macro_semantic_ir_candidates")
                    .unwrap();
            }
        }
    }

    #[test]
    fn cleanup_chains_upgrade_from_real_pre_m1_schema() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 338) {
            conn.execute_batch(migration.sql).unwrap();
        }
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name LIKE '%cleanup_nodes'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version >= 338)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        assert_eq!(
            schema_object_definitions_sha256(&conn).unwrap(),
            CURRENT_SCHEMA_OBJECTS_SHA256
        );
        validate_foreign_keys(&conn).unwrap();
        for prefix in ["semantic_ir_", "candidate_macro_semantic_ir_"] {
            for relation in [
                "cleanup_nodes",
                "cleanup_actions",
                "cleanup_owners",
                "cleanup_anchors",
                "cleanup_projections",
                "cleanup_projection_members",
            ] {
                conn.prepare(&format!("SELECT * FROM {prefix}{relation}"))
                    .unwrap();
            }
        }
    }

    #[test]
    fn output_product_migration_preserves_other_units_and_links() {
        let conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 236)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO policy_read_keys(read_id,key_digest,kind,digest)
               VALUES(1,zeroblob(32),'models',zeroblob(32));
             INSERT INTO policy_evaluations(evaluation_id,base_tree_oid,options_digest,
               configuration_fingerprint,active_model_set_hash,engine_epoch,
               resolved_commit,published_at)
               VALUES(1,printf('%040x',0),printf('%064x',0),printf('%064x',0),
                 printf('%064x',0),printf('%064x',0),printf('%040x',0),1);
             INSERT INTO policy_evaluation_policies(evaluation_id,policy_id,source_hash,
               semantic_hash,completion,completion_detail,qualified,qualification_detail,diagnostics)
               VALUES(1,'test',printf('%064x',0),printf('%064x',0),'complete','{}',1,'','[]');
             INSERT INTO policy_units(unit_id,policy_semantic_hash,family,partition_kind,
               seed_rel_path,seed_blob_oid,prefix_cut_digest,prefix_input_digest,
               anchor_locator,compilation_digest,configuration_fingerprint,
               active_model_set_hash,engine_epoch,completion,budget_mode,product_kind,
               read_set_digest,published_at,product)
               VALUES
               (1,printf('%064x',0),'taint','output','sink.rs',printf('%040x',0),
                 '','',printf('%064x',0),printf('%064x',0),printf('%064x',0),
                 printf('%064x',0),printf('%064x',0),'complete','exhaustive','rows',
                 zeroblob(32),1,jsonb('{\"old\":true}')),
               (2,printf('%064x',0),'taint','prefix','source.rs',printf('%040x',0),
                 printf('%064x',0),printf('%064x',0),'','',printf('%064x',0),
                 printf('%064x',0),printf('%064x',0),'complete','exhaustive','prefix',
                 zeroblob(32),1,jsonb('{\"keep\":true}'));
             INSERT INTO policy_unit_reads VALUES(1,1),(2,1);
             INSERT INTO policy_unit_snapshots VALUES(1,zeroblob(32),1),(2,zeroblob(32),1);
             INSERT INTO policy_evaluation_units VALUES(1,'test',1),(1,'test',2);",
        )
        .unwrap();
        conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
        conn.execute_batch(include_str!(
            "../migrations/cache/0240-policy-unit-output-product.sql"
        ))
        .unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        validate_foreign_keys(&conn).unwrap();
        for (table, expected) in [
            ("policy_units", 2),
            ("policy_unit_reads", 2),
            ("policy_unit_snapshots", 2),
            ("policy_evaluation_units", 2),
        ] {
            let count: i64 = conn
                .query_row(&format!("SELECT unit_id FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, expected, "{table} retained only the prefix link");
        }
        let product: String = conn
            .query_row(
                "SELECT json(product) FROM policy_units WHERE unit_id=2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(product, "{\"keep\":true}");
        assert_eq!(
            conn.prepare("PRAGMA index_list(policy_units)")
                .unwrap()
                .query_map([], |row| row.get::<_, String>(1))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn empty_subfloor_versions_are_recreated_at_the_current_schema() {
        for version in [62, 116] {
            let mut conn = Connection::open_in_memory().unwrap();
            configure_connection(&mut conn).unwrap();
            conn.pragma_update(None, "user_version", version).unwrap();

            migrate(&mut conn).unwrap();

            assert_eq!(
                cache_migration_version(&conn).unwrap(),
                CURRENT_MIGRATION_VERSION
            );
            assert!(current_schema_is_valid(&conn).unwrap());
        }
    }

    #[test]
    #[hardwon(
        "#8837: legacy empty probes had no evidence of presence and could replay stale C# membership"
    )]
    fn configuration_presence_migration_validates_only_content_proven_rows() {
        let mut conn = create_current_baseline_without_migration();
        let before_presence = POST_BASELINE_MIGRATIONS
            .iter()
            .map(|m| m.version)
            .filter(|version| *version < 276)
            .max()
            .expect("a migration precedes configuration presence");
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 276) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", before_presence)
            .unwrap();
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES('0000000000000000000000000000000000000000000000000000000000000000','csharp',1,1)",
            [],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,valid_from)
             VALUES('0000000000000000000000000000000000000000000000000000000000000000','csharp',1,'configuration','empty.props','e69de29bb2d1d6434b8b29ae775ad8c2e48c5391',1),
                   ('0000000000000000000000000000000000000000000000000000000000000000','csharp',1,'configuration','nonempty.props','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1);",
        )
        .unwrap();
        migrate(&mut conn).unwrap();
        let rows = conn
            .prepare("SELECT rel_path,file_present FROM workspace_file_versions ORDER BY rel_path")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            [
                ("empty.props".into(), None),
                ("nonempty.props".into(), Some(1))
            ]
        );
        assert!(conn.execute(
            "INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,valid_from)
             VALUES('0000000000000000000000000000000000000000000000000000000000000000','csharp',1,'configuration','new.props','e69de29bb2d1d6434b8b29ae775ad8c2e48c5391',1)", [],
        ).is_err());
        assert!(conn.execute(
            "INSERT INTO workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path,blob_oid,valid_from,file_present)
             VALUES('0000000000000000000000000000000000000000000000000000000000000000','csharp',1,'configuration','new.props','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1,0)", [],
        ).is_err());
        assert!(conn.execute(
            "UPDATE workspace_file_versions SET file_present=NULL WHERE rel_path='nonempty.props'", [],
        ).is_err());
    }

    #[test]
    fn csharp_open_membership_migration_preserves_populated_compilations() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 227) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 226).unwrap();
        conn.execute_batch("INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_version,input_digest,output_digest,membership_complete,gaps)
         VALUES(1,'workspace','csharp',1,4,zeroblob(32),zeroblob(32),0,jsonb('[[\"old_gap\",\"App/App.csproj\",\"unknown\"]]'));
         INSERT INTO csharp_compilations(compilation_id,set_id,project_path,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to)
         VALUES(1,1,'App/App.csproj',1,1,1,1,jsonb('[]'),jsonb('[]')),(2,1,'Lib/Lib.csproj',1,1,1,1,jsonb('[]'),jsonb('[]'));
         INSERT INTO csharp_compilation_items(compilation_id,ordinal,set_id,kind,rel_path,excluded_trees) VALUES(1,0,1,'default_tree','App',jsonb('[\"App/obj\"]'));
         INSERT INTO csharp_project_references VALUES(1,2);
         INSERT INTO csharp_compilation_symbols VALUES(1,'DEBUG','sdk');").unwrap();
        apply_migrations_before_derivation_identities(&conn);
        for (table, expected) in [
            ("csharp_compilations", 2),
            ("csharp_compilation_items", 1),
            ("csharp_project_references", 1),
            ("csharp_compilation_symbols", 1),
        ] {
            assert_eq!(
                conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                expected
            );
        }
        assert_eq!(conn.query_row("SELECT COUNT(*) FROM pragma_table_info('csharp_compilation_sets') WHERE name='membership_complete'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        conn.execute_batch("INSERT INTO csharp_compilation_items(compilation_id,ordinal,set_id,kind,rel_path,excluded_trees,gap_indices)
            VALUES(1,1,1,'open_tree','App/Generated',jsonb('[]'),jsonb('[0]'));").unwrap();
        assert!(!conn.query_row("SELECT membership_complete FROM csharp_compilation_membership_coverage WHERE compilation_id=1",[],|r|r.get::<_,bool>(0)).unwrap());
        assert!(conn.execute("INSERT INTO csharp_compilation_items(compilation_id,ordinal,set_id,kind,rel_path) VALUES(1,2,1,'open','App/X.cs')",[]).is_err());
        assert!(conn.execute("UPDATE csharp_compilations SET inventory_open=0, inventory_gap_indices=jsonb('[0]') WHERE compilation_id=1", []).is_err());
        validate_foreign_keys(&conn).unwrap();
        migrate(&mut conn).unwrap();
        assert!(current_schema_is_valid(&conn).unwrap());
    }

    #[test]
    fn field_slot_source_migration_preserves_existing_atoms() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 222) {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 221).unwrap();
        conn.execute_batch("INSERT INTO class_set_field_slot_indexes VALUES(
            1,'python',zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,
            zeroblob(32),1,1,0,0,'complete',0,0,0);
            INSERT INTO class_set_field_slots VALUES(1,0,'external',NULL,'Owner',NULL,'owner','item');
            INSERT INTO class_set_field_slot_atoms VALUES(1,0,0,'unknown',NULL,NULL,NULL,NULL,
            'field_slot_incomplete','app.py',0,0,0,1,0,1,'unknown');").unwrap();
        migrate(&mut conn).unwrap();
        let row: (String, String, i64) = conn.query_row(
            "SELECT source_kind, unknown_reason, source_end_byte FROM class_set_field_slot_atoms",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).unwrap();
        assert_eq!(row, ("unknown".into(), "field_slot_incomplete".into(), 1));
        assert!(current_schema_is_valid(&conn).unwrap());
    }
    #[test]
    fn compilation_import_migration_preserves_roots_and_cascades_both_levels() {
        let mut upgraded = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 221) {
            upgraded.execute_batch(migration.sql).unwrap();
        }
        let previous = POST_BASELINE_MIGRATIONS
            .iter()
            .rfind(|m| m.version < 221)
            .unwrap()
            .version;
        upgraded
            .pragma_update(None, "user_version", previous)
            .unwrap();
        let fresh = open_in_memory_cache();
        let seed = |conn: &Connection| {
            conn.execute_batch(
                "INSERT INTO blobs(id,blob_oid,lang,generation)
                 VALUES(1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','csharp',0);
                 INSERT INTO resolution_fragment_interiors(
                   blob_id,lang,semantic_language,producer_epoch,interior_digest,
                   expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
                 VALUES(1,'csharp','csharp','test',zeroblob(32),0,3,0,'building');
                 INSERT INTO resolution_root_imports(blob_id,import_site,root_scope,anchor,kind)
                 VALUES(1,1,0,'lexical','glob'),(1,2,0,'lexical','glob');",
            )
            .unwrap();
        };
        seed(&upgraded);
        migrate(&mut upgraded).unwrap();
        seed(&fresh);
        for conn in [&fresh, &upgraded] {
            assert!(current_schema_is_valid(conn).unwrap());
            assert_eq!(
                conn.query_row("SELECT COUNT(*) FROM resolution_root_imports", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                2
            );
            assert_eq!(conn.query_row("SELECT expected_compilation_import_count FROM resolution_fragment_interiors WHERE blob_id=1", [], |r| r.get::<_,i64>(0)).unwrap(),0);
            assert_eq!(
                conn.query_row(
                    "SELECT COUNT(*) FROM resolution_compilation_imports",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                0
            );
            conn.execute(
                "INSERT INTO resolution_compilation_imports VALUES(1,1),(1,2)",
                [],
            )
            .unwrap();
            assert!(
                conn.execute("INSERT INTO resolution_compilation_imports VALUES(1,1)", [])
                    .is_err()
            );
            assert!(
                conn.execute("INSERT INTO resolution_compilation_imports VALUES(1,3)", [])
                    .is_err()
            );
            let sites = conn.prepare("SELECT import_site FROM resolution_compilation_imports WHERE blob_id=?1 ORDER BY import_site").unwrap().query_map([1], |r| r.get::<_,i64>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            assert_eq!(sites, [1, 2]);
            let plan = conn.prepare("EXPLAIN QUERY PLAN SELECT import_site FROM resolution_compilation_imports WHERE blob_id=?1 ORDER BY import_site").unwrap().query_map([1], |r| r.get::<_,String>(3)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            assert!(
                plan.iter()
                    .any(|line| line.contains("USING PRIMARY KEY (blob_id=?)")),
                "{plan:?}"
            );
            validate_foreign_keys(conn).unwrap();
            conn.execute(
                "DELETE FROM resolution_root_imports WHERE blob_id=1 AND import_site=1",
                [],
            )
            .unwrap();
            assert_eq!(
                conn.query_row(
                    "SELECT COUNT(*) FROM resolution_compilation_imports",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                1
            );
            conn.execute(
                "DELETE FROM resolution_fragment_interiors WHERE blob_id=1",
                [],
            )
            .unwrap();
            for table in ["resolution_root_imports", "resolution_compilation_imports"] {
                assert_eq!(
                    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r
                        .get::<_, i64>(0))
                        .unwrap(),
                    0,
                    "{table}"
                );
            }
            validate_foreign_keys(conn).unwrap();
        }
    }

    #[test]
    fn structural_trait_impl_migration_preserves_populated_interiors() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 460)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        let previous_version = POST_BASELINE_MIGRATIONS
            .iter()
            .rfind(|migration| migration.version < 460)
            .unwrap()
            .version;
        conn.pragma_update(None, "user_version", previous_version)
            .unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'rust', 0)",
            [seeded_oid("structural-trait-impl-upgrade")],
        )
        .unwrap();
        let blob = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest,
               expected_semantic_site_count, expected_trait_implementation_count,
               logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 'rust', 'rust', 'before-structural-trait-impls', zeroblob(32),
                      0, 2, 3, 0, 'complete')",
            [blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_trait_implementations(
               blob_id, relation_key, side, position, terminal_spelling,
               impl_site, impl_start_byte, impl_end_byte
             ) VALUES(?1, 0, 'subject', 0, 'Example', 0, 0, 32),
                     (?1, 0, 'trait', 0, 'Display', 0, 0, 32)",
            [blob],
        )
        .unwrap();

        migrate(&mut conn).unwrap();

        let manifest = conn
            .query_row(
                "SELECT producer_epoch, expected_trait_implementation_count,
                        expected_structural_trait_impl_count, publication_state
                 FROM resolution_fragment_interiors WHERE blob_id = ?1",
                [blob],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            manifest,
            (
                "before-structural-trait-impls".to_owned(),
                2,
                0,
                "complete".to_owned()
            )
        );
        let existing_rows: Vec<(String, String, i64, i64, i64)> = conn
            .prepare(
                "SELECT side, terminal_spelling, impl_site, impl_start_byte, impl_end_byte
                 FROM resolution_trait_implementations WHERE blob_id = ?1 ORDER BY side",
            )
            .unwrap()
            .query_map([blob], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            existing_rows,
            vec![
                ("subject".to_owned(), "Example".to_owned(), 0, 0, 32),
                ("trait".to_owned(), "Display".to_owned(), 0, 0, 32),
            ]
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM resolution_rust_structural_trait_impls",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        validate_foreign_keys(&conn).unwrap();
        assert!(current_schema_is_valid(&conn).unwrap());
    }

    #[test]
    fn deferred_member_selection_migration_preserves_existing_calls() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 219)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        let previous_version = POST_BASELINE_MIGRATIONS
            .iter()
            .rfind(|migration| migration.version < 219)
            .unwrap()
            .version;
        conn.pragma_update(None, "user_version", previous_version)
            .unwrap();
        conn.execute("INSERT INTO blobs(blob_oid, lang, generation) VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'go', 0)", []).unwrap();
        let blob = conn.last_insert_rowid();
        conn.execute("INSERT INTO semantic_ir_publications(blob_id, lang, producer_epoch, content_digest, source_bytes, outcome, procedure_count, logical_rows, payload_bytes, go_predeclared_builtins, publication_state) VALUES(?1, 'go', 'before-member-selection', zeroblob(32), 17, 0, 1, 2, 0, jsonb('[]'), 'complete')", [blob]).unwrap();
        conn.execute("INSERT INTO semantic_ir_call_sites(blob_id, procedure, call_site, point, invocation_mode, execution_timing, callee, receiver, result, thrown, normal_results, target_resolution, targets, target_evidence, normal_continuation, normal_target, exceptional_continuation, exceptional_target, source, evidence) VALUES(?1, 0, 0, 3, 0, 0, 1, 2, NULL, 5, jsonb('[6,7]'), 2, NULL, 0, 0, 4, 1, NULL, 0, 0)", [blob]).unwrap();
        migrate(&mut conn).unwrap();
        let actual = conn.query_row("SELECT point, receiver, thrown, json(normal_results), member, receiver_place_kind, receiver_place_locator, receiver_place_location, receiver_pointer_depth FROM semantic_ir_call_sites WHERE blob_id = ?1 AND procedure = 0 AND call_site = 0", [blob], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?, row.get::<_, String>(3)?, (4..9).map(|index| row.get::<_, Option<i64>>(index)).collect::<rusqlite::Result<Vec<_>>>()?))).unwrap();
        assert_eq!(actual, (3, 2, 5, "[6,7]".to_owned(), vec![None; 5]));
        validate_foreign_keys(&conn).unwrap();
        assert!(current_schema_is_valid(&conn).unwrap());
        conn.execute("DELETE FROM blobs WHERE id = ?1", [blob])
            .unwrap();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM semantic_ir_call_sites", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn pointer_transfer_migration_preserves_rows_indexes_and_cascade() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 129)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 128).unwrap();
        conn.execute("INSERT INTO blobs(blob_oid, lang, generation) VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'go', 0)", []).unwrap();
        let blob = conn.last_insert_rowid();
        conn.execute("INSERT INTO resolution_fragment_interiors(blob_id, lang, semantic_language, producer_epoch, interior_digest, expected_semantic_site_count, logical_rows, payload_bytes, publication_state) VALUES(?1, 'go', 'go', 'pointer-test', zeroblob(32), 0, 2, 0, 'building')", [blob]).unwrap();
        conn.execute(
            "INSERT INTO resolution_type_transfers VALUES(?1, 1, 2, 3, 0, 0, 0, 0, NULL)",
            [blob],
        )
        .unwrap();
        migrate(&mut conn).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT value_transform FROM resolution_type_transfers WHERE blob_id=?1 AND rule=2",
                [blob],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        for code in [4, 5, 6, 7, 8] {
            conn.execute(
                "INSERT INTO resolution_type_transfers VALUES(?1, 1, ?2, 3, 0, 0, 0, ?2, NULL)",
                rusqlite::params![blob, code],
            )
            .unwrap();
        }
        assert!(
            conn.execute(
                "INSERT INTO resolution_type_transfers VALUES(?1, 1, 9, 3, 0, 0, 0, 9, NULL)",
                [blob]
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO resolution_type_transfers VALUES(?1, 99, 2, 3, 0, 0, 0, 0, NULL)",
                [blob]
            )
            .is_err()
        );
        assert!(current_schema_is_valid(&conn).unwrap());
        conn.execute("DELETE FROM blobs WHERE id=?1", [blob])
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_type_transfers",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn generic_type_alias_migration_adds_validated_relational_rows() {
        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 139)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 138).unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'rust', 0)",
            ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
        )
        .unwrap();
        let blob = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(
               blob_id, lang, semantic_language, producer_epoch, interior_digest,
               expected_semantic_site_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 'rust', 'rust', 'alias-test', zeroblob(32), 0, 1, 0, 'building')",
            [blob],
        )
        .unwrap();
        for key in 1..=5 {
            conn.execute(
                "INSERT INTO resolution_semantic_catalog(blob_id, local_key, identity_digest)
                 VALUES(?1, ?2, randomblob(32))",
                rusqlite::params![blob, key],
            )
            .unwrap();
        }

        migrate(&mut conn).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        conn.execute(
            "INSERT INTO resolution_type_arguments
               (blob_id, application_slot, ordinal, argument_slot, indirection_delta,
                reference_indirection_delta)
             VALUES(?1, 1, 0, 2, 1, 1)",
            [blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_generic_type_alias_parameters
               (blob_id, alias_definition, ordinal, parameter_definition, target_slot,
                indirection_delta, reference_indirection_delta)
             VALUES(?1, 3, 0, 4, 5, 0, 0)",
            [blob],
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO resolution_type_arguments
               (blob_id, application_slot, ordinal, argument_slot, indirection_delta,
                reference_indirection_delta)
             VALUES(?1, 1, -1, 2, 0, 0)",
                [blob],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "INSERT INTO resolution_generic_type_alias_parameters
               (blob_id, alias_definition, ordinal, parameter_definition, target_slot,
                indirection_delta, reference_indirection_delta)
             VALUES(?1, 3, 1, 4, 5, 0, 0)",
                [blob],
            )
            .is_err()
        );
        assert!(current_schema_is_valid(&conn).unwrap());

        conn.execute("DELETE FROM blobs WHERE id=?1", [blob])
            .unwrap();
        for table in [
            "resolution_type_arguments",
            "resolution_generic_type_alias_parameters",
        ] {
            let count: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0, "{table} cascades with its blob");
        }
    }

    #[test]
    #[hardwon(
        "77a06ad02155: adding lexical import scopes must migrate existing cache blobs without loss"
    )]
    fn rust_import_scope_migration_preserves_baseline_blobs() {
        let mut conn = create_current_baseline_without_migration();
        conn.pragma_update(None, "user_version", BASELINE_MIGRATION_VERSION)
            .unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0)",
            [],
        ).unwrap();
        migrate(&mut conn).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert!(current_schema_is_valid(&conn).unwrap());
        conn.prepare("SELECT native_scope FROM source_rust_import_targets")
            .unwrap();
        conn.prepare("SELECT macro_use_scope, macro_use_names FROM source_rust_import_targets")
            .unwrap();
        migrate(&mut conn).unwrap();
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    fn rust_extern_macro_use_scope_migration_preserves_pre_migration_extern_crate_as_null() {
        use crate::analyzer::rust_facts::{
            RustExternMacroUseScope, decode_rust_extern_macro_use_scope,
        };

        let mut conn = create_current_baseline_without_migration();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version < 560)
        {
            conn.execute_batch(migration.sql).unwrap();
        }
        conn.pragma_update(None, "user_version", 559).unwrap();

        conn.execute(
            "INSERT INTO analysis_epochs(lang, epoch, generation) VALUES('rust', 'test', 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation)
             VALUES('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'rust', 0)",
            [],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO blob_meta(
               blob_id, lang, contains_tests, content_package,
               stored_unit_count, range_count, signature_count,
               signature_metadata_count, supertype_count, child_count,
               import_statement_count, type_identifier_count, is_complete
             ) VALUES(?1, 'rust', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests(
               blob_id, facts_version, source_bytes, occurrence_count,
               declaration_count, declaration_unit_count, node_count, role_count,
               occurrence_role_count, logical_rows, payload_bytes, publication_state
             ) VALUES(?1, 1, 24, 0, 0, 0, 0, 0, 0, 1, 0, 'building')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_imports(
               blob_id, import_id, statement, is_wildcard, is_global, is_macro_use,
               identifier, alias, path_kind, declaration_occurrence_id, target_occurrence_id,
               alias_occurrence_id, declaration_start_byte, declaration_end_byte,
               target_start_byte, target_end_byte, alias_start_byte, alias_end_byte
             ) VALUES(?1, 0, 'extern crate dep as item;', 0, 0, 0, 'dep', 'item',
                      'extern_crate', 1, 2, 3, 0, 24, 13, 16, 20, 24)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_import_segments(blob_id, import_id, ordinal, segment)
             VALUES(?1, 0, 0, 'dep')",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_rust_import_contexts(
               blob_id, declaration_occurrence_id, owner_module, visibility, cfg_condition,
               native_scope, declaration_start_byte, declaration_end_byte
             ) VALUES(?1, 1, '', 'private', 'unknown_build_flag', 0, 0, 24)",
            [blob_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_import_targets(
               blob_id, lang, ordinal, source_import_id, source_context_occurrence_id,
               module_path, bound_name, imported_name, is_glob, visibility,
               owner_module, owner_start, owner_end, cfg_condition,
               is_extern_crate, is_macro_use, leading_absolute
             ) VALUES(?1, 'rust', 0, 0, 1, '', 'item', NULL, NULL, NULL,
                      NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
            [blob_id],
        )
        .unwrap();

        migrate(&mut conn).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(current_schema_is_valid(&conn).unwrap());

        let (is_extern, is_macro_use, scope, names): (i64, i64, Option<i64>, Option<String>) = conn
            .query_row(
                "SELECT is_extern_crate, is_macro_use, macro_use_scope, json(macro_use_names)
                 FROM source_rust_import_targets
                 WHERE blob_id = ?1 AND ordinal = 0",
                [blob_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!((is_extern, is_macro_use, scope, names), (1, 0, None, None));
        assert_eq!(
            decode_rust_extern_macro_use_scope(true, false, scope, None).unwrap(),
            RustExternMacroUseScope::All,
            "legacy NULL macro_use_scope on extern crate must fail closed to All"
        );
        assert!(
            conn.execute(
                "UPDATE source_rust_import_contexts SET macro_use_scope = 3 WHERE blob_id = ?1",
                [blob_id],
            )
            .is_err(),
            "macro_use_scope CHECK must reject values outside 0..=2"
        );
        assert!(
            conn.execute(
                "UPDATE source_rust_import_contexts SET macro_use_names = jsonb('{}') WHERE blob_id = ?1",
                [blob_id],
            )
            .is_err(),
            "macro_use_names CHECK must reject non-array JSONB"
        );
    }

    #[test]
    fn policy_units_follow_their_seed_blob_and_enforce_partition_shape() {
        let conn = open_in_memory_cache();
        conn.execute_batch(
            "INSERT INTO analysis_epochs(lang, epoch, generation)
               VALUES('java', 'test', 7);
             INSERT INTO blobs(blob_oid, lang, generation)
               VALUES('1111111111111111111111111111111111111111', 'java', 7);
             INSERT INTO policy_units(
               policy_semantic_hash, family, partition_kind, seed_rel_path,
               seed_blob_oid, binding_digest, seed_blob_id, lang,
               configuration_fingerprint,
               active_model_set_hash, engine_epoch, completion, budget_mode,
               product_kind, product, read_set_digest, published_at
             ) VALUES(
               'aa11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'match', 'seed', 'src/Main.java',
               '1111111111111111111111111111111111111111', '',
               (SELECT id FROM blobs
                  WHERE blob_oid = '1111111111111111111111111111111111111111'
                    AND lang = 'java'),
               'java',
               'bb11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'cc11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'dd11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'complete', 'exhaustive', 'rows', jsonb('{\"rows\":[]}'),
               zeroblob(32), 100
             );",
        )
        .unwrap();

        // A whole-policy unit covers the workspace, so naming a seed file
        // would make its key mean two different things.
        let seeded_whole = conn
            .execute(
                "INSERT INTO policy_units(
                   policy_semantic_hash, family, partition_kind, seed_rel_path,
                   seed_blob_oid, binding_digest, configuration_fingerprint,
                   active_model_set_hash,
                   engine_epoch, completion, budget_mode, product_kind, product,
                   read_set_digest, published_at
                 ) VALUES(
                   'aa11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
                   'match', 'whole', 'src/Main.java', '', '',
                   'bb11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
                   'cc11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
                   'dd11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
                   'complete', 'exhaustive', 'rows', jsonb('{}'), zeroblob(32), 100
                 )",
                [],
            )
            .unwrap_err();
        assert!(seeded_whole.to_string().contains("CHECK constraint failed"));

        // An assert unit's question is narrower than the file it covers: it is
        // keyed by the subject rows it asserted over, and a row without that
        // digest would answer a question nobody asked. A file's findings are
        // also not a query's rows, so the two kinds must agree.
        for (partition_kind, binding_digest, product_kind) in [
            ("assert_file", "", "assert_file"),
            (
                "assert_file",
                "ee11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee",
                "rows",
            ),
            (
                "seed",
                "ee11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee",
                "rows",
            ),
            // A relational binding unit is keyed by the binding it executed,
            // because one policy runs one query per binding over the same seed
            // files; without it the second binding would read the first's rows.
            // Its product is that query's rows, not a file's findings.
            ("binding", "", "rows"),
            (
                "binding",
                "ee11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee",
                "assert_file",
            ),
        ] {
            let refused = conn
                .execute(
                    "INSERT INTO policy_units(
                       policy_semantic_hash, family, partition_kind, seed_rel_path,
                       seed_blob_oid, binding_digest, configuration_fingerprint,
                       active_model_set_hash,
                       engine_epoch, completion, budget_mode, product_kind, product,
                       read_set_digest, published_at
                     ) VALUES(
                       'aa11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
                       'assertion', ?1, 'src/Other.java',
                       '1111111111111111111111111111111111111111', ?2,
                       'bb11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
                       'cc11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
                       'dd11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
                       'complete', 'exhaustive', ?3, jsonb('{}'), zeroblob(32), 100
                     )",
                    rusqlite::params![partition_kind, binding_digest, product_kind],
                )
                .unwrap_err();
            assert!(
                refused.to_string().contains("CHECK constraint failed"),
                "{partition_kind}/{product_kind}: {refused}"
            );
        }

        // A binding unit is a seed unit narrowed by the binding it ran, so the
        // partition the schema admits carries a file, a blob and that name's
        // digest, and publishes rendered rows.
        conn.execute(
            "INSERT INTO policy_units(
               policy_semantic_hash, family, partition_kind, seed_rel_path,
               seed_blob_oid, binding_digest, seed_blob_id, lang,
               configuration_fingerprint, active_model_set_hash, engine_epoch,
               completion, budget_mode, product_kind, product, read_set_digest,
               published_at
             ) VALUES(
               'aa11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'assertion', 'binding', 'src/Main.java',
               '1111111111111111111111111111111111111111',
               'ff11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               (SELECT id FROM blobs
                  WHERE blob_oid = '1111111111111111111111111111111111111111'
                    AND lang = 'java'),
               'java',
               'bb11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'cc11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'dd11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'complete', 'exhaustive', 'rows', jsonb('{\"rows\":[]}'), zeroblob(32), 100
             )",
            [],
        )
        .unwrap();

        // Only exhaustive, complete units are publishable at all.
        let bounded = conn
            .execute("UPDATE policy_units SET budget_mode = 'bounded'", [])
            .unwrap_err();
        assert!(bounded.to_string().contains("CHECK constraint failed"));

        // A product must be strict JSONB so replay accounting stays readable
        // through SQL's JSON functions.
        let opaque_product = conn
            .execute(
                "UPDATE policy_units SET product = CAST('not json' AS BLOB)",
                [],
            )
            .unwrap_err();
        assert!(
            opaque_product
                .to_string()
                .contains("CHECK constraint failed")
        );

        conn.execute_batch(
            "INSERT INTO policy_read_keys(key_digest, kind, languages, rel_path, blob_oid)
               VALUES(zeroblob(32), 'file', 'java', 'src/Main.java',
                      '1111111111111111111111111111111111111111');
             INSERT INTO policy_unit_reads(unit_id, read_id)
               VALUES((SELECT unit_id FROM policy_units),
                      (SELECT read_id FROM policy_read_keys));
             INSERT INTO policy_evaluations(
               base_tree_oid, policy_set_digest, options_digest,
               configuration_fingerprint, active_model_set_hash, engine_epoch,
               resolved_commit, published_at
             ) VALUES(
               '2222222222222222222222222222222222222222',
               'aa11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'bb11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'cc11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'dd11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'ee11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               '3333333333333333333333333333333333333333', 100
             );
             INSERT INTO policy_evaluation_policies(
               evaluation_id, policy_id, source_hash, semantic_hash,
               completion, completion_detail, qualified, qualification_detail,
               diagnostics
             ) VALUES(
               (SELECT evaluation_id FROM policy_evaluations), 'test.policy',
               'aa11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'aa11bb22cc33dd44ee55ff66007788990011223344556677889900aabbccddee',
               'complete', '\"complete\"', 1, '', '[]'
             );
             INSERT INTO policy_evaluation_units(evaluation_id, policy_id, unit_id)
               VALUES((SELECT evaluation_id FROM policy_evaluations), 'test.policy',
                      (SELECT unit_id FROM policy_units));
             INSERT INTO policy_evaluation_identities(evaluation_id, policy_id, finding_id)
               VALUES((SELECT evaluation_id FROM policy_evaluations), 'test.policy',
                      zeroblob(32));",
        )
        .unwrap();

        // A finding identity is a fixed-width digest. A truncated one would
        // silently match nothing, which is a base finding reported as fixed
        // and a head finding reported as new.
        let short_identity = conn
            .execute(
                "INSERT INTO policy_evaluation_identities(evaluation_id, policy_id, finding_id)
                 VALUES((SELECT evaluation_id FROM policy_evaluations), 'test.policy',
                        zeroblob(16))",
                [],
            )
            .unwrap_err();
        assert!(
            short_identity
                .to_string()
                .contains("CHECK constraint failed")
        );

        conn.execute(
            "DELETE FROM blobs
             WHERE blob_oid = '1111111111111111111111111111111111111111'
               AND lang = 'java'",
            [],
        )
        .unwrap();
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM policy_units", [], |row| row
                .get::<_, usize>(0))
                .unwrap(),
            0,
            "a unit must follow the seed blob whose content it answered about"
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM policy_unit_reads", [], |row| row
                .get::<_, usize>(0))
                .unwrap(),
            0,
            "a unit's read membership must go with the unit"
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM policy_evaluation_units", [], |row| {
                row.get::<_, usize>(0)
            })
            .unwrap(),
            0,
            "an evaluation's membership must go with the unit it named"
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM policy_evaluations", [], |row| row
                .get::<_, usize>(
                0
            ))
            .unwrap(),
            1,
            "the evaluation row survives its units: what it concluded does not depend on \
             the per-file work that produced it"
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM policy_evaluation_identities",
                [],
                |row| row.get::<_, usize>(0)
            )
            .unwrap(),
            1,
            "and neither do the identities a later run joins against"
        );

        conn.execute("DELETE FROM policy_evaluations", []).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM policy_evaluation_identities",
                [],
                |row| row.get::<_, usize>(0)
            )
            .unwrap(),
            0,
            "an identity belongs to its evaluation and goes with it"
        );
    }

    #[test]
    fn live_definition_views_enforce_publication_and_keep_indexed_lookups() {
        for state in PlannerStatisticsState::BOTH {
            live_definition_views_enforce_publication_and_keep_indexed_lookups_in(state);
        }
    }

    fn live_definition_views_enforce_publication_and_keep_indexed_lookups_in(
        state: PlannerStatisticsState,
    ) {
        let conn = open_in_memory_cache();
        let live_oid = "1111111111111111111111111111111111111111";
        conn.execute_batch(
            "INSERT INTO analysis_epochs(lang, epoch, generation)
               VALUES('java', 'test', 7);
             INSERT INTO blobs(blob_oid, lang, generation) VALUES
               ('1111111111111111111111111111111111111111', 'java', 7),
               ('2222222222222222222222222222222222222222', 'java', 6),
               ('3333333333333333333333333333333333333333', 'java', 7);
             INSERT INTO blob_meta(
               blob_id, lang, contains_tests, content_package,
               stored_unit_count, range_count, signature_count,
               signature_metadata_count, supertype_count, child_count,
               import_statement_count, type_identifier_count, is_complete
             )
             SELECT id, lang, 0, 'pkg', 1, 0, 0, 0, 0, 0, 0, 0,
                    CASE WHEN blob_oid LIKE '3%' THEN 0 ELSE 1 END
             FROM blobs;
             INSERT INTO code_units(
               blob_id, lang, unit_key, kind, short_name, identifier,
               content_qualifier, exact_fqn, normalized_fqn,
               simple_type_name, synthetic, is_type_alias,
               in_declarations, in_definition_lookup
             )
             SELECT id, lang, 1, 0, name, name, 'pkg', 'pkg.' || name,
                    'pkg.' || name, name, 0, 0, 1, 1
             FROM (
               SELECT id, lang, blob_oid,
                      CASE substr(blob_oid, 1, 1)
                        WHEN '1' THEN 'Live'
                        WHEN '2' THEN 'Stale'
                        ELSE 'Incomplete'
                      END AS name
               FROM blobs
             );",
        )
        .unwrap();

        for view in [
            "live_parsed_blobs",
            "live_code_units",
            "live_declarations",
            "live_definition_units",
        ] {
            let rows: Vec<String> = conn
                .prepare(&format!("SELECT blob_oid FROM {view}"))
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<std::result::Result<_, _>>()
                .unwrap();
            assert_eq!(
                rows,
                [live_oid],
                "{view} must expose only published live rows"
            );
        }

        state.install(&conn);
        let plan = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT blob_oid, unit_key
                 FROM live_declarations
                 WHERE lang = 'java' AND exact_fqn = 'pkg.Live'",
            )
            .unwrap()
            .query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            plan.iter()
                .any(|step| step.contains("idx_code_units_lang_exact_fqn")),
            "exact live declaration lookup must use its partial index {state}: {plan:?}"
        );
        assert!(
            plan.iter().all(|step| !step.contains("SCAN units")),
            "exact live declaration lookup must not scan code_units {state}: {plan:?}"
        );
    }

    #[test]
    fn revisioned_workspace_projection_enforces_temporal_identity_and_indexed_membership() {
        for state in PlannerStatisticsState::BOTH {
            revisioned_workspace_projection_enforces_temporal_identity_and_indexed_membership_in(
                state,
            );
        }
    }

    fn revisioned_workspace_projection_enforces_temporal_identity_and_indexed_membership_in(
        state: PlannerStatisticsState,
    ) {
        let conn = open_in_memory_cache();
        conn.execute_batch(
            "INSERT INTO analysis_epochs(lang, epoch, generation)
               VALUES('java', 'test', 7);
             INSERT INTO blobs(blob_oid, lang, generation)
               VALUES('1111111111111111111111111111111111111111', 'java', 7);
             INSERT INTO blob_meta(
               blob_id, lang, contains_tests, content_package,
               stored_unit_count, range_count, signature_count,
               signature_metadata_count, supertype_count, child_count,
               import_statement_count, type_identifier_count, is_complete
             )
             SELECT id, lang, 0, 'pkg', 1, 0, 0, 0, 0, 0, 0, 0, 1 FROM blobs;
             INSERT INTO code_units(
               blob_id, lang, unit_key, kind, short_name, identifier,
               content_qualifier, simple_type_name, synthetic, is_type_alias,
               in_declarations, in_definition_lookup, fq_anchor_kind, fq_anchor_pop,
               fq_package_tail_segments, exact_fqn_tail, normalized_fqn_tail,
               exact_parent_fqn_tail, package_fqn_tail
             )
             SELECT id, lang, 1, 0, 'Live$1', 'Live$1', 'pkg', 'Live', 0, 0, 1, 1,
                    NULL, NULL, 1, 'pkg.Live$1', 'pkg.Live', 'pkg', 'pkg'
             FROM blobs;
             INSERT INTO unit_signatures(blob_id, lang, unit_key, ordinal, text)
               SELECT id, lang, 1, 0, 'class Live$1' FROM blobs;
             INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
               VALUES(
                 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                 'java', 7, 1
               ), (
                 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                 'java', 7, 2
               );
             INSERT INTO workspace_heads(workspace_id, lang, generation, revision)
               VALUES(
                 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                 'java', 7, 2
               );
             INSERT INTO workspace_file_versions(
               workspace_id, lang, generation, rel_path, blob_oid,
               projection_digest, valid_from, valid_until
             ) VALUES(
               'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
               'java', 7, 'src/Live.java',
               '1111111111111111111111111111111111111111',
               'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
               1, 2
             );",
        )
        .unwrap();

        state.install(&conn);
        for (sql, expected_index) in [
            (
                "SELECT file_version_id FROM workspace_file_versions
                 WHERE workspace_id =
                     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                   AND lang = 'java' AND generation = 7
                   AND rel_path = 'src/Live.java'
                   AND valid_from <= 1
                   AND (valid_until IS NULL OR 1 < valid_until)",
                "idx_workspace_file_versions_snapshot_path",
            ),
            (
                "SELECT file_version_id FROM workspace_file_versions
                 WHERE workspace_id =
                     'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                   AND lang = 'java' AND generation = 7
                   AND blob_oid = '1111111111111111111111111111111111111111'
                   AND valid_from <= 1
                 AND (valid_until IS NULL OR 1 < valid_until)",
                "idx_workspace_file_versions_snapshot_blob",
            ),
        ] {
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([], |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap();
            assert!(
                plan.iter().any(|step| step.contains(expected_index)),
                "relational lookup must use {expected_index} {state}: {plan:?}"
            );
            assert!(
                plan.iter()
                    .all(|step| !step.contains("SCAN workspace_file_versions")),
                "snapshot lookup must not scan workspace_file_versions {state}: {plan:?}"
            );
        }

        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM workspace_file_versions
                 WHERE valid_from <= 1 AND (valid_until IS NULL OR 1 < valid_until)",
                [],
                |row| row.get::<_, usize>(0),
            )
            .unwrap(),
            1
        );
        assert_eq!(
            conn.query_row(
                "SELECT COUNT(*) FROM workspace_file_versions
                 WHERE valid_from <= 2 AND (valid_until IS NULL OR 2 < valid_until)",
                [],
                |row| row.get::<_, usize>(0),
            )
            .unwrap(),
            0
        );

        let invalid_interval = conn.execute(
            "INSERT INTO workspace_file_versions(
               workspace_id, lang, generation, rel_path, blob_oid,
               projection_digest, valid_from, valid_until
             ) VALUES(?1, 'java', 7, 'src/Bad.java', ?2, ?3, 2, 2)",
            rusqlite::params![
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "1111111111111111111111111111111111111111",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ],
        );
        assert!(
            invalid_interval.is_err(),
            "empty validity intervals are invalid"
        );

        let invalid_anchor = conn.execute(
            "INSERT INTO code_units(
               blob_oid, lang, unit_key, kind, short_name, identifier,
               content_qualifier, synthetic, is_type_alias,
               in_declarations, in_definition_lookup, fq_anchor_kind, fq_anchor_pop
             ) VALUES(?1, 'java', 2, 0, 'Bad', 'Bad', 'pkg', 0, 0, 1, 1,
                      'own_module', NULL)",
            ["1111111111111111111111111111111111111111"],
        );
        assert!(
            invalid_anchor.is_err(),
            "anchor kind requires its paired pop"
        );
        let duplicate_normalized = conn.execute(
            "INSERT INTO code_units(
               blob_oid, lang, unit_key, kind, short_name, identifier,
               content_qualifier, synthetic, is_type_alias,
               in_declarations, in_definition_lookup,
               exact_fqn_tail, normalized_fqn_tail
             ) VALUES(?1, 'java', 3, 0, 'Bad', 'Bad', 'pkg', 0, 0, 1, 1,
                      'pkg.Bad', 'pkg.Bad')",
            ["1111111111111111111111111111111111111111"],
        );
        assert!(
            duplicate_normalized.is_err(),
            "identity normalization is represented by NULL, not a duplicate string"
        );
    }

    #[test]
    fn writer_page_cache_environment_is_process_local() {
        const EXPECTED_ENV: &str = "BIFROST_TEST_WRITER_CACHE_EXPECTED";
        if let Ok(expected) = std::env::var(EXPECTED_ENV) {
            let temp = tempfile::tempdir().unwrap();
            let result = open_unified_connection(&temp.path().join(cache_db_file_name()));
            if expected == "invalid" {
                let error = result.unwrap_err();
                assert!(error.contains(WRITER_PAGE_CACHE_ENV), "{error}");
                assert!(error.contains("positive integer"), "{error}");
            } else {
                let conn = result.unwrap();
                let actual: i64 = conn
                    .query_row("PRAGMA cache_size", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(actual, expected.parse::<i64>().unwrap());
                let mut memory = Connection::open_in_memory().unwrap();
                configure_connection(&mut memory).unwrap();
                let actual: i64 = memory
                    .query_row("PRAGMA cache_size", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(actual, expected.parse::<i64>().unwrap());
            }
            return;
        }

        for (value, expected) in [
            (None, "-524288"),
            (Some("8192"), "-8192"),
            (Some("16384"), "-16384"),
            (Some(""), "invalid"),
            (Some("0"), "invalid"),
            (Some("-1"), "invalid"),
            (Some("eight"), "invalid"),
            (Some("2147483648"), "invalid"),
        ] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "cache_db::tests::writer_page_cache_environment_is_process_local",
                    "--nocapture",
                ])
                .env(EXPECTED_ENV, expected);
            match value {
                Some(value) => {
                    child.env(WRITER_PAGE_CACHE_ENV, value);
                }
                None => {
                    child.env_remove(WRITER_PAGE_CACHE_ENV);
                }
            }
            let output = child.output().unwrap();
            assert!(
                output.status.success(),
                "writer cache {value:?}: {output:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "de6802c91638: workspace streaming readers could retain an unbounded mmap-backed cache"
    )]
    fn streaming_reader_has_a_small_non_mmap_page_cache() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join(cache_db_file_name());
        let _writer = open_unified_connection(&db_path).unwrap();
        let conn = open_streaming_readonly_connection(&db_path).unwrap();

        assert_eq!(
            conn.query_row("PRAGMA cache_size", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            -2048
        );
        assert_eq!(
            conn.query_row("PRAGMA mmap_size", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row("PRAGMA query_only", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    fn active_session_can_write_temp_but_not_main() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join(cache_db_file_name());
        let _writer = open_unified_connection(&db_path).unwrap();
        let conn = open_readonly_temp_connection(&db_path).unwrap();

        conn.execute_batch(
            "CREATE TEMP TABLE active_test(value TEXT PRIMARY KEY) WITHOUT ROWID, STRICT;
             INSERT INTO active_test VALUES('ok');",
        )
        .unwrap();
        assert_eq!(
            conn.query_row("SELECT value FROM active_test", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
            "ok"
        );
        assert!(
            conn.execute("UPDATE cache_state SET last_gc_at = 1 WHERE id = 1", [])
                .is_err()
        );
    }

    #[test]
    #[hardwon(
        "#4456: a deferred read-then-write transaction got SQLITE_BUSY without waiting while another connection held the write lock"
    )]
    fn writable_connection_transaction_waits_for_an_existing_writer() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join(cache_db_file_name());
        let mut connection_a = open_unified_connection(&db_path).unwrap();
        let writer_holds_lock = Arc::new(Barrier::new(2));
        let writer_barrier = Arc::clone(&writer_holds_lock);
        let writer_path = db_path.clone();
        let writer = thread::spawn(move || {
            let mut connection_b = open_unified_connection(&writer_path).unwrap();
            let transaction = connection_b.transaction().unwrap();
            transaction
                .execute(
                    "UPDATE cache_state SET last_gc_at = last_gc_at + 1 WHERE id = 1",
                    [],
                )
                .unwrap();
            writer_barrier.wait();
            thread::sleep(Duration::from_millis(300));
            transaction.commit().unwrap();
        });

        // A deferred transaction would read here, then fail the write upgrade
        // with SQLITE_BUSY at once; SQLite skips the busy handler for upgrades.
        writer_holds_lock.wait();
        let transaction = connection_a.transaction().unwrap();
        let last_gc_at: i64 = transaction
            .query_row(
                "SELECT last_gc_at FROM cache_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        transaction
            .execute(
                "UPDATE cache_state SET last_gc_at = ?1 WHERE id = 1",
                [last_gc_at + 1],
            )
            .unwrap();
        transaction.commit().unwrap();
        writer.join().unwrap();
    }

    #[test]
    #[hardwon("#885: simultaneous first opens raced SQLite bootstrap and schema migration")]
    fn concurrent_fresh_cache_openers_serialize_schema_migration() {
        const OPENERS: usize = 16;

        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join(cache_db_file_name());
        // An empty template directory, so one of the openers builds the store
        // rather than every opener copying a template another run published.
        let template_dir = temp.path().join("templates");
        let barrier = Arc::new(Barrier::new(OPENERS));
        let results = thread::scope(|scope| {
            let handles = (0..OPENERS)
                .map(|_| {
                    let barrier = Arc::clone(&barrier);
                    let db_path = db_path.clone();
                    let template_dir = template_dir.as_path();
                    scope.spawn(move || {
                        barrier.wait();
                        let conn = open_unified_connection_with_template_dir(
                            &db_path,
                            Some(template_dir),
                        )?;
                        if cache_migration_version(&conn)? != CURRENT_MIGRATION_VERSION {
                            return Err("concurrent opener observed an old schema version".into());
                        }
                        if !current_schema_is_valid(&conn)? {
                            return Err("concurrent opener observed an invalid schema".into());
                        }
                        let foreign_keys: i64 = conn
                            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
                            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
                        if foreign_keys != 1 {
                            return Err("concurrent opener left foreign keys disabled".into());
                        }
                        let journal_mode: String = conn
                            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
                        if !journal_mode.eq_ignore_ascii_case("wal") {
                            return Err(format!(
                                "concurrent opener observed journal_mode={journal_mode}"
                            ));
                        }
                        let auto_vacuum: i64 = conn
                            .query_row("PRAGMA auto_vacuum", [], |row| row.get(0))
                            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
                        if auto_vacuum != 2 {
                            return Err(format!(
                                "concurrent opener observed auto_vacuum={auto_vacuum}"
                            ));
                        }
                        Ok(())
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("cache opener thread panicked"))
                .collect::<Vec<_>>()
        });

        assert!(
            results.iter().all(Result::is_ok),
            "concurrent cache openers failed: {results:#?}"
        );
        let conn = open_unified_connection(&db_path).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(current_schema_is_valid(&conn).unwrap());
        assert!(quick_check_is_ok(&conn).unwrap());
        assert_eq!(
            conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap()
                .to_ascii_lowercase(),
            "wal"
        );
        assert_eq!(
            conn.query_row("PRAGMA auto_vacuum", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(connection_page_size(&conn), CACHE_PAGE_SIZE_BYTES);
    }

    #[test]
    #[hardwon("#1173: one canonical cache path must reuse a lock cell across concurrent openers")]
    fn process_local_open_lock_reuses_same_canonical_path_cell() {
        let temp = tempfile::tempdir().unwrap();
        let canonical = prepare_cache_db_path(&temp.path().join(cache_db_file_name())).unwrap();
        let alternate = prepare_cache_db_path(
            &temp
                .path()
                .join(".")
                .join("nested")
                .join("..")
                .join(cache_db_file_name()),
        )
        .unwrap();

        let first = process_local_open_lock_cell(&canonical).unwrap();
        let second = process_local_open_lock_cell(&alternate).unwrap();

        assert!(
            Arc::ptr_eq(&first, &second),
            "same canonical cache path must reuse one in-process lock cell"
        );
    }

    #[test]
    #[hardwon("#1173: independent cache paths must not serialize behind one lock cell")]
    fn process_local_open_lock_distinguishes_independent_paths() {
        let temp = tempfile::tempdir().unwrap();
        let left = prepare_cache_db_path(&temp.path().join("left.db")).unwrap();
        let right = prepare_cache_db_path(&temp.path().join("right.db")).unwrap();

        let left_lock = process_local_open_lock_cell(&left).unwrap();
        let right_lock = process_local_open_lock_cell(&right).unwrap();

        assert!(
            !Arc::ptr_eq(&left_lock, &right_lock),
            "independent cache paths must not share one global lock cell"
        );
    }

    #[test]
    #[hardwon(
        "#885: bootstrap must not claim populated mode-zero stores were converted without VACUUM"
    )]
    fn populated_mode_zero_cache_keeps_compatible_auto_vacuum_policy() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join(cache_db_file_name());
        let mut conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("CREATE TABLE existing(value TEXT) STRICT;")
            .unwrap();
        assert_eq!(
            conn.query_row("PRAGMA auto_vacuum", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            0
        );

        configure_connection(&mut conn).unwrap();

        assert_eq!(
            conn.query_row("PRAGMA auto_vacuum", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            0,
            "populated mode-0 databases require an explicit VACUUM and must not be reported as converted"
        );
        assert_eq!(
            conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap()
                .to_ascii_lowercase(),
            "wal"
        );
    }

    fn connection_page_size(conn: &Connection) -> i64 {
        conn.query_row("PRAGMA page_size", [], |row| row.get::<_, i64>(0))
            .unwrap()
    }

    fn assert_populated_legacy_store(
        conn: &Connection,
        expected_rows: i64,
        expected_application_id: i64,
        expected_user_version: i64,
    ) {
        assert_eq!(connection_page_size(conn), 4096);
        assert_eq!(
            conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap()
                .to_ascii_lowercase(),
            "wal"
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM existing", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            expected_rows
        );
        assert_eq!(
            conn.query_row("PRAGMA application_id", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            expected_application_id
        );
        assert_eq!(
            conn.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            expected_user_version
        );
        assert!(quick_check_is_ok(conn).unwrap());
    }

    #[test]
    #[hardwon(
        "#2326: fresh cache stores used small pages and spent excessive time in reconciliation"
    )]
    fn fresh_cache_store_uses_cache_page_size() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join(cache_db_file_name());
        // An empty template directory, so this open builds the store and
        // publishes the template instead of copying one another run published.
        let template_dir = temp.path().join("templates");

        let conn =
            open_unified_connection_with_template_dir(&db_path, Some(&template_dir)).unwrap();
        assert!(template_dir.join(STORE_TEMPLATE.file_name()).is_file());

        assert_eq!(connection_page_size(&conn), CACHE_PAGE_SIZE_BYTES);
        assert_eq!(
            conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap()
                .to_ascii_lowercase(),
            "wal"
        );
        assert!(quick_check_is_ok(&conn).unwrap());
    }

    #[test]
    #[hardwon("#2326: page-size tuning stalled WAL readers and risked rebuilding populated stores")]
    fn populated_wal_store_keeps_legacy_page_size_without_losing_rows_or_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join(cache_db_file_name());
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE existing(value TEXT PRIMARY KEY) WITHOUT ROWID, STRICT;
             INSERT INTO existing VALUES('alpha'), ('beta'), ('gamma');
             PRAGMA application_id=2462;
             PRAGMA user_version=1234;",
        )
        .unwrap();
        assert_eq!(connection_page_size(&conn), 4096);
        assert_eq!(
            conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap()
                .to_ascii_lowercase(),
            "wal"
        );

        // Keep a separate reader transaction open while the writer is
        // configured. The legacy page-size path tried to switch this WAL
        // store to rollback mode before VACUUM, which waited on this reader.
        let reader = Connection::open(&db_path).unwrap();
        reader
            .execute_batch("PRAGMA journal_mode=WAL; BEGIN;")
            .unwrap();
        assert_eq!(
            reader
                .query_row("SELECT COUNT(*) FROM existing", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            3
        );

        // The limit is deliberately generous for a non-benchmark regression,
        // while still rejecting the old multi-second reader/VACUUM wait. If a
        // pre-fix implementation is ever tested, release the reader before
        // joining the worker so the failure remains bounded.
        let (configured_tx, configured_rx) = std::sync::mpsc::channel();
        let configure_started = Instant::now();
        let configure_thread = thread::spawn(move || {
            let mut conn = conn;
            let result = configure_connection(&mut conn);
            configured_tx
                .send((conn, result, configure_started.elapsed()))
                .unwrap();
        });
        let configure_limit = Duration::from_secs(10);
        let (mut conn, configure_result, configure_elapsed) = match configured_rx
            .recv_timeout(configure_limit)
        {
            Ok(completion) => {
                configure_thread.join().unwrap();
                completion
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                reader.execute_batch("ROLLBACK").unwrap();
                let _ = configure_thread.join();
                panic!(
                    "configure_connection exceeded {configure_limit:?} while a reader transaction was open"
                );
            }
            Err(error) => {
                reader.execute_batch("ROLLBACK").unwrap();
                let _ = configure_thread.join();
                panic!("configure_connection worker disconnected: {error}");
            }
        };
        reader.execute_batch("ROLLBACK").unwrap();
        configure_result.unwrap();
        assert!(
            configure_elapsed < configure_limit,
            "configure_connection took {configure_elapsed:?} with an active reader"
        );

        assert_populated_legacy_store(&conn, 3, 2462, 1234);

        // Reconfiguring the same legacy store is safe and remains rewrite-free.
        configure_connection(&mut conn).unwrap();
        assert_eq!(connection_page_size(&conn), 4096);
        assert!(quick_check_is_ok(&conn).unwrap());
    }

    #[test]
    #[hardwon(
        "#2326: opening a populated rollback store must not rebuild it just to tune page size"
    )]
    fn populated_rollback_store_keeps_legacy_page_size() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join(cache_db_file_name());
        let mut conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE existing(value TEXT PRIMARY KEY) WITHOUT ROWID, STRICT;
             INSERT INTO existing VALUES('alpha');
             PRAGMA application_id=2462;
             PRAGMA user_version=5678;",
        )
        .unwrap();
        assert_eq!(connection_page_size(&conn), 4096);
        assert_eq!(
            conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap()
                .to_ascii_lowercase(),
            "delete"
        );

        configure_connection(&mut conn).unwrap();

        assert_populated_legacy_store(&conn, 1, 2462, 5678);

        configure_connection(&mut conn).unwrap();
        assert_eq!(connection_page_size(&conn), 4096);
        assert!(quick_check_is_ok(&conn).unwrap());
    }

    #[test]
    #[hardwon("#885: retry SQLite BUSY but surface SQLITE_LOCKED without retrying")]
    fn initialization_retry_retries_busy_but_not_locked() {
        let mut busy_attempts = 0;
        let value = retry_initialization_phase_with(
            "test busy phase",
            Duration::from_secs(1),
            |_| {},
            || {
                busy_attempts += 1;
                if busy_attempts < 3 {
                    Err(InitializationPhaseError::Sqlite(
                        crate::test_support::sqlite_error(rusqlite::ffi::SQLITE_BUSY),
                    ))
                } else {
                    Ok(42)
                }
            },
        )
        .unwrap();
        assert_eq!(value, 42);
        assert_eq!(busy_attempts, 3);

        let mut locked_attempts = 0;
        let error = retry_initialization_phase_with(
            "test locked phase",
            Duration::from_secs(1),
            |_| {},
            || {
                locked_attempts += 1;
                Err::<(), _>(InitializationPhaseError::Sqlite(
                    crate::test_support::sqlite_error(rusqlite::ffi::SQLITE_LOCKED),
                ))
            },
        )
        .unwrap_err();
        assert_eq!(locked_attempts, 1);
        assert!(error.contains("test locked phase SQLite error"), "{error}");
        assert!(!error.contains("timed out"), "{error}");
    }

    #[test]
    #[hardwon("#885: an expired initialization deadline must not sleep before returning")]
    fn initialization_retry_reports_busy_deadline_without_sleeping() {
        let mut attempts = 0;
        let error = retry_initialization_phase_with(
            "test timeout phase",
            Duration::ZERO,
            |_| panic!("zero-deadline retry must not sleep"),
            || {
                attempts += 1;
                Err::<(), _>(InitializationPhaseError::Sqlite(
                    crate::test_support::sqlite_error(rusqlite::ffi::SQLITE_BUSY),
                ))
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert!(error.contains("test timeout phase timed out"), "{error}");
    }

    fn assert_pre_migration_schema_object_is_removed(
        conn: &mut Connection,
        object_type: &str,
        object_name: &str,
    ) {
        migrate(conn).unwrap();

        assert_eq!(
            cache_migration_version(conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        let object_exists: bool = conn
            .query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM sqlite_schema WHERE type = ?1 AND name = ?2
                 )",
                rusqlite::params![object_type, object_name],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            !object_exists,
            "{object_type} {object_name} survived rebuild"
        );
        assert!(current_schema_is_valid(conn).unwrap());
    }

    #[test]
    fn incomplete_pre_migration_cache_is_rebuilt() {
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&mut conn).unwrap();
        conn.execute_batch("CREATE TABLE legacy_cache(value TEXT) STRICT;")
            .unwrap();

        assert_pre_migration_schema_object_is_removed(&mut conn, "table", "legacy_cache");
    }

    #[test]
    fn pre_migration_cache_with_unrecognized_table_is_rebuilt() {
        let mut conn = create_current_baseline_without_migration();
        conn.execute_batch("CREATE TABLE legacy_cache(value TEXT) STRICT;")
            .unwrap();

        assert_pre_migration_schema_object_is_removed(&mut conn, "table", "legacy_cache");
    }

    #[test]
    #[hardwon("#14925: schema rebuilding skipped user tables resembling SQLite internal names")]
    fn current_cache_owner_rebuild_removes_a_nonreserved_sqlite_prefix_table() {
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&mut conn).unwrap();
        migrate(&mut conn).unwrap();
        conn.execute_batch("CREATE TABLE sqliteCacheAudit(value INTEGER);")
            .unwrap();

        assert_pre_migration_schema_object_is_removed(&mut conn, "table", "sqliteCacheAudit");
    }

    #[test]
    fn pre_migration_cache_with_incomplete_table_shape_is_rebuilt() {
        let mut conn = create_current_baseline_without_migration();
        conn.execute_batch(
            "DROP TABLE blob_meta;
             CREATE TABLE blob_meta(
               blob_oid TEXT NOT NULL,
               lang TEXT NOT NULL,
               PRIMARY KEY(blob_oid, lang)
             ) WITHOUT ROWID, STRICT;",
        )
        .unwrap();

        migrate(&mut conn).unwrap();

        let has_content_package: bool = conn
            .query_row(
                "SELECT EXISTS(
                   SELECT 1 FROM pragma_table_info('blob_meta')
                   WHERE name = 'content_package'
                 )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(has_content_package);
        assert!(current_schema_is_valid(&conn).unwrap());
    }

    #[test]
    fn pre_migration_cache_with_unrecognized_view_is_rebuilt() {
        let mut conn = create_current_baseline_without_migration();
        conn.execute_batch("CREATE VIEW legacy_view AS SELECT 1 AS value;")
            .unwrap();

        assert_pre_migration_schema_object_is_removed(&mut conn, "view", "legacy_view");
    }

    #[test]
    fn incomplete_current_cache_is_rebuilt() {
        let mut conn = open_in_memory_cache();
        conn.execute_batch("DROP TABLE semantic_pack_active_state;")
            .unwrap();
        conn.pragma_update(None, "user_version", CURRENT_MIGRATION_VERSION)
            .unwrap();

        migrate(&mut conn).unwrap();

        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(current_schema_is_valid(&conn).unwrap());
    }

    #[test]
    fn symbolic_topology_migration_refuses_pre_0510_binary_without_mutating_store() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("mj-data").join("cache.sqlite3");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut conn = Connection::open(&path).unwrap();
        configure_connection(&mut conn).unwrap();
        conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
        conn.pragma_update(None, "user_version", BASELINE_MIGRATION_VERSION)
            .unwrap();
        for migration in POST_BASELINE_MIGRATIONS
            .iter()
            .filter(|migration| migration.version <= 548)
        {
            test_apply_migration(&conn, migration.version);
        }
        conn.pragma_update(None, "user_version", 548).unwrap();
        assert_eq!(cache_migration_version(&conn).unwrap(), 548);
        conn.execute(
            "INSERT INTO blobs(blob_oid,lang) VALUES(?1,'rust')",
            ["f".repeat(40)],
        )
        .unwrap();
        drop(conn);
        let before = std::fs::read(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        // The production guard, with the last migration known by the preceding binary.
        let error = check_supported_migration_version(&conn, 547).unwrap_err();
        assert!(error.contains("DatabaseTooFarAhead"), "{error}");
        assert!(error.contains("user_version 548 exceeds 547"), "{error}");
        drop(conn);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn newer_migration_version_is_refused_without_mutating_cache() {
        let mut conn = open_in_memory_cache();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang) VALUES(?1, 'rust')",
            ["2222222222222222222222222222222222222222"],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", CURRENT_MIGRATION_VERSION + 1)
            .unwrap();

        let err = migrate(&mut conn).unwrap_err();

        let analyzer_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get(0))
            .unwrap();
        assert!(
            err.contains("DatabaseTooFarAhead"),
            "unexpected error: {err}"
        );
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION + 1
        );
        assert_eq!(analyzer_count, 1);
    }

    #[test]
    fn first_unified_open_removes_only_idle_legacy_analyzer_cache_after_migration() {
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path().join(".bifrost");
        std::fs::create_dir(&cache_dir).unwrap();
        create_legacy_cache(&cache_dir.join(LEGACY_SEMANTIC_DB_FILE_NAME));
        create_legacy_cache(&cache_dir.join(LEGACY_ANALYZER_DB_FILE_NAME));

        let unified = cache_dir.join(cache_db_file_name());
        let connection = open_unified_connection(&unified).unwrap();

        assert!(unified_cache_initialized(&connection).unwrap());
        assert!(cache_dir.join(LEGACY_SEMANTIC_DB_FILE_NAME).exists());
        assert!(!cache_dir.join(LEGACY_ANALYZER_DB_FILE_NAME).exists());
    }

    #[test]
    fn custom_database_open_does_not_remove_legacy_caches() {
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path().join(".bifrost");
        std::fs::create_dir(&cache_dir).unwrap();
        let legacy = cache_dir.join(LEGACY_SEMANTIC_DB_FILE_NAME);
        create_legacy_cache(&legacy);

        let _custom = open_unified_connection(&cache_dir.join("custom.db")).unwrap();

        assert!(legacy.exists());
    }

    #[test]
    fn active_legacy_writer_survives_first_unified_open() {
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path().join(".bifrost");
        std::fs::create_dir(&cache_dir).unwrap();
        let legacy_path = cache_dir.join(LEGACY_ANALYZER_DB_FILE_NAME);
        let mut legacy = Connection::open(&legacy_path).unwrap();
        legacy.pragma_update(None, "journal_mode", "WAL").unwrap();
        legacy
            .execute_batch("CREATE TABLE legacy_cache(value TEXT) STRICT;")
            .unwrap();
        let writer = legacy
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        writer
            .execute("INSERT INTO legacy_cache(value) VALUES('active')", [])
            .unwrap();

        let _unified = open_unified_connection(&cache_dir.join(cache_db_file_name())).unwrap();

        assert!(legacy_path.exists());
        writer.rollback().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_cache_directory() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let cache_dir = temp.path().join(".bifrost");
        symlink(&outside, &cache_dir).unwrap();

        let err = open_unified_connection(&cache_dir.join(cache_db_file_name())).unwrap_err();
        assert!(
            err.contains("cache directory symlink"),
            "unexpected error: {err}"
        );
        assert!(!outside.join(cache_db_file_name()).exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_cache_database() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path().join(".bifrost");
        std::fs::create_dir(&cache_dir).unwrap();
        let outside = temp.path().join("outside.db");
        symlink(&outside, cache_dir.join(cache_db_file_name())).unwrap();

        let err = open_unified_connection(&cache_dir.join(cache_db_file_name())).unwrap_err();
        assert!(
            err.contains("cache database symlink"),
            "unexpected error: {err}"
        );
        assert!(!outside.exists());
    }

    /// Opening the cache inside a git working tree must leave the cache
    /// directory *ignored* while project-owned `.bifrost` configuration remains
    /// visible to Git. This is the property that keeps `analyze_diff` from
    /// trying to read `bifrost_cache.db-wal` as untracked content while SQLite
    /// is writing it (`file changed before we could read it; class=Filesystem
    /// (30)`) without hiding policies or reviewed suppressions from version
    /// control.
    #[test]
    fn cache_is_ignored_while_project_configuration_remains_trackable() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = git2::Repository::init(root).unwrap();
        std::fs::write(root.join("lib.go"), "package sample\n").unwrap();

        let project_dir = root.join(crate::gitblob::PROJECT_DIR_NAME);
        std::fs::create_dir_all(project_dir.join("policies")).unwrap();
        std::fs::write(
            project_dir.join("policies/example.rqlp"),
            "(policy :schema-version 1)\n",
        )
        .unwrap();
        std::fs::write(
            project_dir.join("suppressions.json"),
            "{\"schema_version\":1}\n",
        )
        .unwrap();

        let cache_dir = project_dir.join(crate::gitblob::CACHE_SUBDIR_NAME);
        let _conn = open_unified_connection(&cache_dir.join(cache_db_file_name())).unwrap();

        // Workdir-relative: on macOS the temp root is a `/var` symlink to
        // `/private/var`, so an absolute path would not be recognized as living
        // inside the repository.
        let relative_cache_dir =
            Path::new(crate::gitblob::PROJECT_DIR_NAME).join(crate::gitblob::CACHE_SUBDIR_NAME);
        let relative_db = relative_cache_dir.join(cache_db_file_name());
        assert!(
            repo.is_path_ignored(&relative_db).unwrap(),
            "the cache database must be ignored by git"
        );
        assert!(
            repo.is_path_ignored(
                Path::new(crate::gitblob::PROJECT_DIR_NAME)
                    .join(crate::gitblob::CACHE_SUBDIR_NAME)
                    .join(format!("{}-wal", cache_db_file_name()))
            )
            .unwrap(),
            "the write-ahead log -- the file `analyze_diff` raced with -- must be ignored"
        );
        // The untracked walk `analyze_diff` performs must surface real sources
        // and nothing from the cache directory.
        let mut options = git2::StatusOptions::new();
        options.include_untracked(true).recurse_untracked_dirs(true);
        let untracked: Vec<String> = crate::gitblob::worktree_statuses(&repo, Some(&mut options))
            .unwrap()
            .iter()
            .filter_map(|entry| entry.path().map(str::to_string))
            .collect();
        assert!(
            untracked.iter().any(|path| path == "lib.go"),
            "real sources must still be visible: {untracked:?}"
        );
        for tracked_input in [
            ".bifrost/policies/example.rqlp",
            ".bifrost/suppressions.json",
        ] {
            assert!(
                untracked.iter().any(|path| path == tracked_input),
                "project-owned Bifrost input must remain visible to Git: {untracked:?}"
            );
        }
        assert!(
            !untracked
                .iter()
                .any(|path| path.starts_with(relative_cache_dir.to_string_lossy().as_ref())),
            "cache directory leaked into the untracked walk: {untracked:?}"
        );
    }

    #[test]
    fn default_cache_open_narrows_exact_generated_legacy_layout_without_deleting_it() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = git2::Repository::init(root).unwrap();
        let project_dir = root.join(crate::gitblob::PROJECT_DIR_NAME);
        std::fs::create_dir_all(project_dir.join("policies")).unwrap();
        std::fs::write(project_dir.join(".gitignore"), GENERATED_CACHE_GITIGNORE).unwrap();
        std::fs::write(
            project_dir.join("policies/example.rqlp"),
            "(policy :schema-version 1)\n",
        )
        .unwrap();
        let legacy_db = project_dir.join(LEGACY_CACHE_DB_FILE_NAME);
        let legacy = Connection::open(&legacy_db).unwrap();
        legacy
            .execute_batch("CREATE TABLE legacy(value TEXT) STRICT;")
            .unwrap();
        drop(legacy);

        let cache_dir = project_dir.join(crate::gitblob::CACHE_SUBDIR_NAME);
        let db_path = cache_dir.join(cache_db_file_name());
        let _connection = open_unified_connection(&db_path).unwrap();

        assert_eq!(
            std::fs::read(project_dir.join(".gitignore")).unwrap(),
            GENERATED_LEGACY_PROJECT_GITIGNORE
        );
        assert!(legacy_db.exists());
        assert_eq!(
            std::fs::read(cache_dir.join(".gitignore")).unwrap(),
            GENERATED_CACHE_GITIGNORE
        );
        assert!(
            !repo
                .is_path_ignored(Path::new(".bifrost/policies/example.rqlp"))
                .unwrap()
        );
        assert!(
            repo.is_path_ignored(Path::new(".bifrost/bifrost_cache.db"))
                .unwrap()
        );
        assert!(
            repo.is_path_ignored(
                Path::new(crate::gitblob::PROJECT_DIR_NAME)
                    .join(crate::gitblob::CACHE_SUBDIR_NAME)
                    .join(cache_db_file_name())
            )
            .unwrap()
        );
    }

    #[test]
    fn default_cache_open_protects_legacy_state_when_project_ignore_is_missing() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = git2::Repository::init(root).unwrap();
        let project_dir = root.join(crate::gitblob::PROJECT_DIR_NAME);
        std::fs::create_dir(&project_dir).unwrap();
        let legacy_db = project_dir.join(LEGACY_CACHE_DB_FILE_NAME);
        create_legacy_cache(&legacy_db);
        let db_path = project_dir
            .join(crate::gitblob::CACHE_SUBDIR_NAME)
            .join(cache_db_file_name());

        let _connection = open_unified_connection(&db_path).unwrap();

        assert!(legacy_db.exists());
        assert_eq!(
            std::fs::read(project_dir.join(".gitignore")).unwrap(),
            GENERATED_LEGACY_PROJECT_GITIGNORE
        );
        assert!(
            repo.is_path_ignored(Path::new(".bifrost/.gitignore"))
                .unwrap()
        );
        assert!(
            repo.is_path_ignored(Path::new(".bifrost/bifrost_cache.db"))
                .unwrap()
        );
    }

    #[test]
    fn active_legacy_writer_survives_default_layout_migration() {
        let temp = tempfile::tempdir().unwrap();
        let project_dir = temp.path().join(crate::gitblob::PROJECT_DIR_NAME);
        std::fs::create_dir(&project_dir).unwrap();
        std::fs::write(project_dir.join(".gitignore"), GENERATED_CACHE_GITIGNORE).unwrap();
        let legacy_db = project_dir.join(LEGACY_CACHE_DB_FILE_NAME);
        let mut legacy = Connection::open(&legacy_db).unwrap();
        legacy.pragma_update(None, "journal_mode", "WAL").unwrap();
        legacy
            .execute_batch("CREATE TABLE legacy(value TEXT) STRICT;")
            .unwrap();
        let writer = legacy
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        writer
            .execute("INSERT INTO legacy(value) VALUES('active')", [])
            .unwrap();
        let db_path = project_dir
            .join(crate::gitblob::CACHE_SUBDIR_NAME)
            .join(cache_db_file_name());

        let _connection = open_unified_connection(&db_path).unwrap();
        writer.commit().unwrap();

        assert!(legacy_db.exists());
        assert_eq!(
            std::fs::read(project_dir.join(".gitignore")).unwrap(),
            GENERATED_LEGACY_PROJECT_GITIGNORE
        );
        assert_eq!(
            legacy
                .query_row("SELECT value FROM legacy", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "active"
        );
    }

    fn assert_concurrent_upgrade_publishes_complete_legacy_ignore(
        initial_gitignore: Option<&[u8]>,
        failure_context: &'static str,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let project_dir = temp.path().join(crate::gitblob::PROJECT_DIR_NAME);
        std::fs::create_dir(&project_dir).unwrap();
        if let Some(content) = initial_gitignore {
            std::fs::write(project_dir.join(".gitignore"), content).unwrap();
        }
        create_legacy_cache(&project_dir.join(LEGACY_CACHE_DB_FILE_NAME));
        let db_path = Arc::new(
            project_dir
                .join(crate::gitblob::CACHE_SUBDIR_NAME)
                .join(cache_db_file_name()),
        );
        let barrier = Arc::new(std::sync::Barrier::new(5));

        let handles = (0..4)
            .map(|_| {
                let db_path = Arc::clone(&db_path);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    open_unified_connection(db_path.as_ref())
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();
        for handle in handles {
            handle
                .join()
                .expect("upgrade thread")
                .expect(failure_context);
        }

        assert_eq!(
            std::fs::read(project_dir.join(".gitignore")).unwrap(),
            GENERATED_LEGACY_PROJECT_GITIGNORE
        );
        assert!(project_dir.join(LEGACY_CACHE_DB_FILE_NAME).exists());
    }

    #[test]
    fn concurrent_default_layout_upgrades_publish_one_complete_narrow_ignore() {
        assert_concurrent_upgrade_publishes_complete_legacy_ignore(
            Some(GENERATED_CACHE_GITIGNORE),
            "concurrent upgrade",
        );
    }

    #[test]
    fn concurrent_upgrades_publish_a_complete_ignore_when_it_was_missing() {
        assert_concurrent_upgrade_publishes_complete_legacy_ignore(
            None,
            "concurrent missing-ignore upgrade",
        );
    }

    #[test]
    fn default_cache_open_keeps_orphaned_legacy_sidecars_ignored() {
        let temp = tempfile::tempdir().unwrap();
        let project_dir = temp.path().join(crate::gitblob::PROJECT_DIR_NAME);
        std::fs::create_dir(&project_dir).unwrap();
        std::fs::write(project_dir.join(".gitignore"), GENERATED_CACHE_GITIGNORE).unwrap();
        let orphaned_journal = project_dir.join("bifrost_cache.db-journal");
        std::fs::write(&orphaned_journal, "legacy").unwrap();
        let db_path = project_dir
            .join(crate::gitblob::CACHE_SUBDIR_NAME)
            .join(cache_db_file_name());

        let _connection = open_unified_connection(&db_path).unwrap();

        assert!(orphaned_journal.exists());
        assert_eq!(
            std::fs::read(project_dir.join(".gitignore")).unwrap(),
            GENERATED_LEGACY_PROJECT_GITIGNORE
        );
    }

    #[test]
    fn user_modified_legacy_whole_directory_ignore_is_preserved_and_reported() {
        let temp = tempfile::tempdir().unwrap();
        let project_dir = temp.path().join(crate::gitblob::PROJECT_DIR_NAME);
        std::fs::create_dir(&project_dir).unwrap();
        let ignore_path = project_dir.join(".gitignore");
        let custom_ignore = b"*\n# retained by the user\n";
        std::fs::write(&ignore_path, custom_ignore).unwrap();
        let legacy_db = project_dir.join(LEGACY_CACHE_DB_FILE_NAME);
        std::fs::write(&legacy_db, "legacy cache bytes").unwrap();
        let db_path = project_dir
            .join(crate::gitblob::CACHE_SUBDIR_NAME)
            .join(cache_db_file_name());

        let error = open_unified_connection(&db_path).unwrap_err();

        assert!(error.contains("still ignores all tracked .bifrost configuration"));
        assert_eq!(std::fs::read(&ignore_path).unwrap(), custom_ignore);
        assert_eq!(std::fs::read(&legacy_db).unwrap(), b"legacy cache bytes");
        assert!(!project_dir.join(crate::gitblob::CACHE_SUBDIR_NAME).exists());
    }

    #[test]
    fn user_authored_narrow_project_ignore_is_preserved() {
        let temp = tempfile::tempdir().unwrap();
        let project_dir = temp.path().join(crate::gitblob::PROJECT_DIR_NAME);
        std::fs::create_dir(&project_dir).unwrap();
        let ignore_path = project_dir.join(".gitignore");
        let custom_ignore = b"local-notes.txt\n";
        std::fs::write(&ignore_path, custom_ignore).unwrap();
        let db_path = project_dir
            .join(crate::gitblob::CACHE_SUBDIR_NAME)
            .join(cache_db_file_name());

        let _connection = open_unified_connection(&db_path).unwrap();

        assert_eq!(std::fs::read(&ignore_path).unwrap(), custom_ignore);
    }

    /// The self-ignore is written once and then left alone: reopening must not
    /// rewrite it (which would churn its mtime inside a watched tree), and a
    /// user's own edit to it must survive.
    #[test]
    #[hardwon(
        "#1197: generated cache files were not self-ignored and reopening could overwrite user edits"
    )]
    fn cache_directory_self_ignore_is_written_once_and_preserved() {
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp
            .path()
            .join(crate::gitblob::PROJECT_DIR_NAME)
            .join(crate::gitblob::CACHE_SUBDIR_NAME);
        let db_path = cache_dir.join(cache_db_file_name());

        let _conn = open_unified_connection(&db_path).unwrap();
        let ignore_path = cache_dir.join(".gitignore");
        assert_eq!(std::fs::read_to_string(&ignore_path).unwrap(), "*\n");

        std::fs::write(&ignore_path, "*\n# edited by the user\n").unwrap();
        drop(_conn);
        let _reopened = open_unified_connection(&db_path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&ignore_path).unwrap(),
            "*\n# edited by the user\n",
            "reopening must not rewrite an existing self-ignore"
        );
    }

    #[test]
    fn cache_directory_ignore_cannot_expose_generated_database_files() {
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp
            .path()
            .join(crate::gitblob::PROJECT_DIR_NAME)
            .join(crate::gitblob::CACHE_SUBDIR_NAME);
        std::fs::create_dir_all(&cache_dir).unwrap();
        let ignore_path = cache_dir.join(".gitignore");
        let unsafe_ignore = format!("*\n!{}\n", cache_db_file_name());
        std::fs::write(&ignore_path, &unsafe_ignore).unwrap();
        let db_path = cache_dir.join(cache_db_file_name());

        let error = open_unified_connection(&db_path).unwrap_err();

        assert!(error.contains("does not ignore generated state"));
        assert_eq!(
            std::fs::read(ignore_path).unwrap(),
            unsafe_ignore.as_bytes()
        );
        assert!(!db_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn cache_directory_ignore_symlink_is_rejected_without_touching_target() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp
            .path()
            .join(crate::gitblob::PROJECT_DIR_NAME)
            .join(crate::gitblob::CACHE_SUBDIR_NAME);
        std::fs::create_dir_all(&cache_dir).unwrap();
        let outside = temp.path().join("outside-ignore");
        std::fs::write(&outside, "outside\n").unwrap();
        symlink(&outside, cache_dir.join(".gitignore")).unwrap();
        let db_path = cache_dir.join(cache_db_file_name());

        let error = open_unified_connection(&db_path).unwrap_err();

        assert!(error.contains("cache directory ignore is not a regular file"));
        assert_eq!(std::fs::read_to_string(outside).unwrap(), "outside\n");
        assert!(!db_path.exists());
    }

    /// A cache database deliberately placed outside `.bifrost/cache` (the
    /// `BIFROST_CACHE_DIR` escape hatch, and every temp-dir test above) must not
    /// get a `.gitignore` dropped into it.
    #[test]
    #[hardwon("#1197: cache ignore setup must not hide unrelated workspace directories")]
    fn non_cache_directories_do_not_get_a_self_ignore() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join(cache_db_file_name());

        let _conn = open_unified_connection(&db_path).unwrap();
        assert!(!temp.path().join(".gitignore").exists());
    }

    // -----------------------------------------------------------------------
    // Carrying an older store forward (issue #1589's upgrade path).
    //
    // The expensive thing in a warm cache is the semantic index: a large
    // corpus is hours of GPU embedding. These tests use semantic rows as the
    // payload because they are the rows whose loss actually costs something.
    // -----------------------------------------------------------------------

    /// A 40-character lowercase-hex OID and a 32-byte vector key, derived from
    /// `name` so the fixtures stay readable and the CHECK constraints hold.
    fn seeded_oid(name: &str) -> String {
        let mut oid: String = name.bytes().map(|byte| format!("{byte:02x}")).collect();
        oid.truncate(40);
        while oid.len() < 40 {
            oid.push('0');
        }
        oid
    }

    #[test]
    fn reopening_current_schema_preserves_existing_rows() {
        let mut conn = open_in_memory_cache();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation)
             VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0)",
            [],
        )
        .unwrap();

        migrate(&mut conn).unwrap();

        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM blobs", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    fn shared_cache_writer_wait_budget_covers_large_repo_reconcile() {
        let temp = tempfile::tempdir().unwrap();
        let conn = open_unified_connection(&temp.path().join(cache_db_file_name())).unwrap();
        let busy_timeout_ms: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();

        assert!(
            busy_timeout_ms >= 60_000,
            "shared-cache writers need a substantial serialization budget, got {busy_timeout_ms}ms"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12358: legal dev-dependency cycles forced library crates incomplete and made every Rust route partial"
    )]
    fn dev_cycle_gap_upgrade_preserves_populated_rows_and_foreign_keys() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;
            CREATE TABLE rust_crate_topologies(topology_id INTEGER PRIMARY KEY);
            INSERT INTO rust_crate_topologies VALUES(7);
            CREATE TABLE rust_crate_gaps(
                topology_id INTEGER NOT NULL,
                gap_kind TEXT NOT NULL CHECK(gap_kind IN ('external_dependency','unsupported_manifest','inactive_placement','unknown_activation','unplaced_module','duplicate_placement','unresolved_import','unresolved_reexport','open_export_inventory','unresolved_visibility','unresolved_trait_impl')),
                subject TEXT NOT NULL,
                detail BLOB NOT NULL CHECK(json_valid(detail,8) AND json_type(detail)='object'),
                PRIMARY KEY(topology_id,gap_kind,subject),
                FOREIGN KEY(topology_id) REFERENCES rust_crate_topologies(topology_id) ON DELETE CASCADE
            ) WITHOUT ROWID, STRICT;
            INSERT INTO rust_crate_gaps VALUES(7,'external_dependency','old',jsonb('{\"preserved\":true}'));
            PRAGMA user_version=419;").unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch(include_str!(
            "../migrations/cache/0422-rust-dev-cycle-gap.sql"
        ))
        .unwrap();
        tx.pragma_update(None, "user_version", 422).unwrap();
        validate_foreign_keys(&tx).unwrap();
        tx.commit().unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT json(detail) FROM rust_crate_gaps WHERE subject='old'",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "{\"preserved\":true}"
        );
        conn.execute("INSERT INTO rust_crate_gaps VALUES(7,'dev_dependency_cycle_edge_dropped','b',jsonb('{}'))",[]).unwrap();
        assert!(conn.execute("INSERT INTO rust_crate_gaps VALUES(99,'dev_dependency_cycle_edge_dropped','bad',jsonb('{}'))",[]).is_err());
        validate_foreign_keys(&conn).unwrap();
        conn.execute("DELETE FROM rust_crate_topologies WHERE topology_id=7", [])
            .unwrap();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM rust_crate_gaps", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn rewind_schema_preserves_sequence_rowids_and_generated_columns() {
        let target_conn = Connection::open_in_memory().unwrap();
        target_conn
            .execute_batch(
                "CREATE TABLE seq_t (id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL);
                 CREATE TABLE non_auto_t (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
                 CREATE TABLE gap_t (label TEXT NOT NULL);
                 CREATE TABLE oid_t (oid TEXT NOT NULL);
                 CREATE TABLE gen_t (base TEXT NOT NULL, derived TEXT NOT NULL);
                 PRAGMA user_version = 1;",
            )
            .unwrap();

        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE seq_t (id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL, extra INTEGER);
             CREATE TABLE non_auto_t (id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL, extra INTEGER);
             CREATE TABLE gap_t (label TEXT NOT NULL, extra INTEGER);
             CREATE TABLE oid_t (oid TEXT NOT NULL, extra INTEGER);
             CREATE TABLE gen_t (base TEXT NOT NULL, derived TEXT GENERATED ALWAYS AS (base || '_v2') VIRTUAL, extra INTEGER);
             INSERT INTO seq_t (label, extra) VALUES ('a', 1), ('b', 2), ('c', 3);
             DELETE FROM seq_t WHERE id = 3;
             INSERT INTO non_auto_t (label, extra) VALUES ('x', 1), ('y', 2);
             DELETE FROM non_auto_t WHERE id = 2;
             INSERT INTO gap_t (_rowid_, label, extra) VALUES (10, 'first', 1), (42, 'second', 2);
             INSERT INTO oid_t (_rowid_, oid, extra) VALUES (7, 'o1', 1), (19, 'o2', 2);
             INSERT INTO gen_t (base, extra) VALUES ('alpha', 99);
             PRAGMA user_version = 2;",
        )
        .unwrap();

        rewind_schema_to_reference(&mut conn, &target_conn, 1);

        let seq_rows: Vec<(i64, String)> = conn
            .prepare("SELECT id, label FROM seq_t ORDER BY id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(seq_rows, vec![(1, "a".to_string()), (2, "b".to_string())]);
        let seq_val: i64 = conn
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'seq_t'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(seq_val, 3);
        conn.execute("INSERT INTO seq_t (label) VALUES ('d')", [])
            .unwrap();
        assert_eq!(conn.last_insert_rowid(), 4);

        let non_auto_rows: Vec<(i64, String)> = conn
            .prepare("SELECT id, label FROM non_auto_t ORDER BY id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(non_auto_rows, vec![(1, "x".to_string())]);
        let non_auto_seq_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_sequence WHERE name = 'non_auto_t'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(non_auto_seq_count, 0);

        let gap_rows: Vec<(i64, String)> = conn
            .prepare("SELECT _rowid_, label FROM gap_t ORDER BY _rowid_")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            gap_rows,
            vec![(10, "first".to_string()), (42, "second".to_string())]
        );

        let oid_rows: Vec<(i64, String)> = conn
            .prepare("SELECT _rowid_, oid FROM oid_t ORDER BY _rowid_")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            oid_rows,
            vec![(7, "o1".to_string()), (19, "o2".to_string())]
        );

        let gen_rows: Vec<(String, String)> = conn
            .prepare("SELECT base, derived FROM gen_t")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            gen_rows,
            vec![("alpha".to_string(), "alpha_v2".to_string())]
        );

        assert!(
            conn.pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0))
                .unwrap()
        );
        assert!(
            !conn
                .pragma_query_value(None, "legacy_alter_table", |row| row.get::<_, bool>(0))
                .unwrap()
        );
    }

    #[test]
    fn migration_0551_backfills_broad_partial_scope_for_existing_rows() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE rust_crate_topologies(
                topology_id INTEGER PRIMARY KEY,
                broad_complete INTEGER NOT NULL DEFAULT 0 CHECK(broad_complete IN (0, 1))
            ) STRICT;
            INSERT INTO rust_crate_topologies(topology_id, broad_complete) VALUES (1, 0), (2, 1);
            PRAGMA user_version = 550;",
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute_batch(include_str!(
            "../migrations/cache/0551-rust-broad-partial-scope.sql"
        ))
        .unwrap();
        tx.pragma_update(None, "user_version", 551).unwrap();
        tx.commit().unwrap();
        let rows: Vec<(i64, String, String)> = conn
            .prepare("SELECT topology_id, broad_partial_scope, workspace_root_dir FROM rust_crate_topologies ORDER BY topology_id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                (1, "global".to_string(), String::new()),
                (2, "none".to_string(), String::new()),
            ]
        );
    }

    const LEGACY_RUST_FRONTIER_FIXTURE_SQL: &str = "INSERT INTO rust_crate_topologies(
                    topology_id,topology_digest,crate_key,producer_epoch,target_kind,crate_name,
                    edition,prelude,cfg_atoms,inventory_complete,export_surface_digest,publication_state
                 ) VALUES(1,zeroblob(32),zeroblob(32),'fixture','lib','consumer',
                    '2021','std',jsonb('[]'),1,zeroblob(32),'complete');
                 INSERT INTO rust_content_frontiers(
                    frontier_id,workspace_id,generation,consumer_unit,topology_id,
                    raw_input,content_key,derivation_identity,captured_identities_digest,
                    provider_count,reader_count,key_count,footprint_count
                 ) VALUES(1,'0000000000000000000000000000000000000000000000000000000000000000',0,
                    zeroblob(32),1,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,1,1,1);
                 INSERT INTO rust_frontier_providers(
                    provider_id,frontier_id,provider_unit,captured_publication_digest,availability,read_kind
                 ) VALUES(1,1,zeroblob(32),zeroblob(32),'present','closure_bindings');
                 INSERT INTO rust_frontier_readers(
                    reader_id,provider_id,reader,expected_digest,key_count,footprint_complete,keys
                 ) VALUES(1,1,'rust_crate_containers_all',zeroblob(32),1,1,jsonb('[]'));
                 INSERT INTO rust_frontier_footprints(
                    reader_id,ordinal,family,module_any,module_path,name_any,name
                 ) VALUES(1,0,'containers',1,'',1,'');";

    #[test]
    fn rust_frontier_footprint_digest_upgrades_populated_pre_0562_store_with_null_sentinel() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.sqlite3");
        {
            let mut conn = Connection::open(&path).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            let pre_0562_version = POST_BASELINE_MIGRATIONS
                .iter()
                .filter(|migration| migration.version < 562)
                .map(|migration| migration.version)
                .max()
                .expect("a migration before 0562");
            for migration in POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 562) {
                conn.execute_batch(migration.sql).unwrap();
            }
            conn.pragma_update(None, "user_version", pre_0562_version)
                .unwrap();
            conn.execute_batch(LEGACY_RUST_FRONTIER_FIXTURE_SQL)
                .unwrap();
        }

        let conn = open_unified_connection(&path).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        verify_upgraded_store(&conn, &path).unwrap();
        validate_foreign_keys(&conn).unwrap();

        let legacy_digest: Option<Vec<u8>> = conn
            .query_row(
                "SELECT footprint_digest FROM rust_frontier_readers WHERE reader_id=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            legacy_digest.is_none(),
            "legacy upgraded rows must retain NULL footprint_digest (never backfilled)"
        );
        assert!(
            conn.execute(
                "UPDATE rust_frontier_readers SET footprint_digest=zeroblob(31) WHERE reader_id=1",
                [],
            )
            .is_err(),
            "CHECK constraint must reject non-32-byte footprint_digest"
        );
        assert_eq!(
            conn.execute(
                "UPDATE rust_frontier_readers SET footprint_digest=zeroblob(32) WHERE reader_id=1",
                [],
            )
            .unwrap(),
            1
        );
    }

    #[test]
    #[hardwon("#15546: upgrading a populated store must leave legacy footprint leaves untouched")]
    fn rust_frontier_footprints_pk_order_0569_upgrades_populated_store() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.sqlite3");
        {
            let mut conn = Connection::open(&path).unwrap();
            configure_connection(&mut conn).unwrap();
            conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
            let pre_0569_migrations = POST_BASELINE_MIGRATIONS.iter().filter(|m| m.version < 569);
            for migration in pre_0569_migrations.clone() {
                conn.execute_batch(migration.sql).unwrap();
            }
            let pre_0569_version = pre_0569_migrations.map(|m| m.version).max().unwrap();
            conn.pragma_update(None, "user_version", pre_0569_version)
                .unwrap();
            conn.execute_batch(LEGACY_RUST_FRONTIER_FIXTURE_SQL)
                .unwrap();
        }

        let conn = open_unified_connection(&path).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        verify_upgraded_store(&conn, &path).unwrap();
        validate_foreign_keys(&conn).unwrap();
        let count = |sql| conn.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
        assert_eq!(count("SELECT count(*) FROM rust_frontier_footprints"), 1);
        assert_eq!(
            count(
                "SELECT count(*) FROM rust_frontier_footprints
            WHERE (reader_id,ordinal,family,module_any,module_path,name_any,name) =
                  (1,0,'containers',1,'',1,'')"
            ),
            1
        );
        assert_eq!(count("SELECT count(*) FROM rust_frontier_footprints_v2"), 0);

        let insert = "INSERT INTO rust_frontier_footprints_v2 VALUES(1,?1,?2,?3,?4,?5)";
        assert_eq!(
            conn.execute(insert, rusqlite::params!["containers", 1, "", 1, ""])
                .unwrap(),
            1
        );
        for (family, module_any, module, name_any, name) in [
            ("unknown", 0, "crate", 0, "Thing"),
            ("containers", 2, "", 0, "Thing"),
            ("containers", 1, "crate", 0, "Thing"),
            ("containers", 0, "crate", 2, ""),
            ("containers", 0, "crate", 1, "Thing"),
        ] {
            let error = conn
                .execute(
                    insert,
                    rusqlite::params![family, module_any, module, name_any, name],
                )
                .unwrap_err();
            assert_eq!(
                error.sqlite_error().unwrap().extended_code,
                rusqlite::ffi::SQLITE_CONSTRAINT_CHECK
            );
        }
    }
}
