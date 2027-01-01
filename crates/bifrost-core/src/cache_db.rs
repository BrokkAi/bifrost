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
pub mod seal_validation;
pub mod sql_profile;
mod staged_import;

use publication_lineage::mint_publication_nonce;
use staged_import::import_newest_older_store;

use crate::path_normalization::NormalizePath;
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
/// The environment override is read once per process.
pub fn seal_validates(blob_id: i64) -> bool {
    static ALL: OnceLock<bool> = OnceLock::new();
    cfg!(any(test, feature = "test-support"))
        || *ALL.get_or_init(|| {
            std::env::var_os("BIFROST_SEAL_VALIDATION").as_deref()
                == Some(std::ffi::OsStr::new("all"))
        })
        || blob_id % 64 == 0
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
/// Legacy stores removed during unified-store initialization.
pub(crate) const LEGACY_CLEANUP_DB_FILE_NAMES: &[&str] = &[LEGACY_ANALYZER_DB_FILE_NAME];
/// The store file and the SQLite sidecars that belong to it.
pub const STORE_FILE_SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];
pub(crate) const INITIAL_BUILD_LOCK_SUFFIX: &str = ".initial-build.lock";
/// Sidecar whose inode serializes summary passes across processes.
pub const SUMMARY_PASS_LOCK_SUFFIX: &str = ".summary-pass.lock";

/// The holder record and its mark that `AnalyzerCacheBuildLock` keeps beside
/// its lock. They are not lock authority, so retirement may remove them first.
const BUILD_LOCK_HOLDER_SUFFIXES: [&str; 2] = [
    crate::cache_gc::BUILD_LOCK_HOLDER_SUFFIX,
    crate::cache_gc::BUILD_LOCK_HOLDER_MARK_SUFFIX,
];
/// Every file `AnalyzerCacheBuildLock` keeps beside its anchor, in removal
/// order: the holder files before the lock that guards them.
const BUILD_LOCK_SIDECAR_SUFFIXES: [&str; 3] = {
    let [holder, holder_mark] = BUILD_LOCK_HOLDER_SUFFIXES;
    [holder, holder_mark, INITIAL_BUILD_LOCK_SUFFIX]
};
/// Every lock sidecar a store owns beside its SQLite files. The summary-pass
/// and analyzer-build locks are the store's cross-process authority: only
/// retirement of the whole store unlinks them, after the database itself.
const STORE_LOCK_SIDECAR_SUFFIXES: [&str; 4] = {
    let [holder, holder_mark] = BUILD_LOCK_HOLDER_SUFFIXES;
    [
        holder,
        holder_mark,
        SUMMARY_PASS_LOCK_SUFFIX,
        INITIAL_BUILD_LOCK_SUFFIX,
    ]
};

// Ownership includes lock files, but SQLite copy/removal operations must keep
// using STORE_FILE_SUFFIXES: unlinking a live lock would split its authority.
fn open_store_file_suffixes() -> impl Iterator<Item = &'static str> {
    STORE_FILE_SUFFIXES
        .into_iter()
        .chain(STORE_LOCK_SIDECAR_SUFFIXES)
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
const BASELINE_MIGRATION_VERSION: i64 = 589;
/// #15587 M2b squashed the migration chain and audited codec-only enum CHECKs.
/// M2c folds satellite tables at the pre-release cache floor; no rows are backfilled.
/// Stores below this floor are rebuildable derived state and are discarded.
const FIRST_NATIVE_CACHE_VERSION: i64 = 589;
const CURRENT_MIGRATION_VERSION: i64 = match POST_BASELINE_MIGRATIONS.last() {
    Some(migration) => migration.version,
    None => BASELINE_MIGRATION_VERSION,
};
const _: () = assert!(CURRENT_MIGRATION_VERSION >= FIRST_NATIVE_CACHE_VERSION);
pub const OPTIONAL_FACT_KIND_CPP_CLASS_TEMPLATE: i64 = 1;
pub const OPTIONAL_FACT_KIND_RUBY_METHOD_DISPATCH_MODE: i64 = 2;
pub const OPTIONAL_FACT_KIND_SCALA_TRAIT: i64 = 3;
pub const OPTIONAL_FACT_KIND_SCALA_EXPORT: i64 = 4;
pub const OPTIONAL_FACT_KIND_MATERIALIZATION_RECORD: i64 = 5;
pub const OPTIONAL_FACT_KIND_SIGNATURE_METADATA_SIGNATURE: i64 = 6;
const BASELINE_CACHE_STATE_VERSIONS: (i64, i64, i64) = (1, 1, 10);
const BASELINE_SCHEMA_SQL: &str = include_str!("../migrations/cache/0589-baseline.sql");

#[derive(Clone, Copy, PartialEq, Eq)]
struct CacheMigration {
    version: i64,
    sql: &'static str,
    foreign_key_precheck: Option<&'static [&'static str]>,
}

#[cfg(any(test, feature = "test-support"))]
pub fn test_connection_through_migration(version: i64) -> Connection {
    assert!(
        version >= BASELINE_MIGRATION_VERSION,
        "schema {version} is below the squashed baseline"
    );
    disable_sqlite_memory_statistics();
    let mut conn = Connection::open_in_memory().expect("open test cache");
    configure_connection(&mut conn).expect("configure test cache");
    conn.execute_batch(BASELINE_SCHEMA_SQL)
        .expect("create baseline schema");
    let tx = conn
        .transaction()
        .expect("begin fixture publication lineage");
    mint_publication_nonce(&tx).expect("mint fixture publication lineage");
    tx.commit().expect("commit fixture publication lineage");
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

/// Install current production tables (including their explicit indexes) or named
/// schema objects into a reduced fixture whose parent tables are already present.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_install_schema_objects(conn: &Connection, names: &[&str]) {
    let current = Connection::open_in_memory().unwrap();
    current.execute_batch(CURRENT_FRESH_SCHEMA_SQL).unwrap();
    for name in names {
        let mut statement = current.prepare(
            "SELECT sql FROM sqlite_schema WHERE (name=?1 OR (tbl_name=?1 AND type='index')) AND sql IS NOT NULL ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 ELSE 2 END, name"
        ).unwrap();
        let definitions = statement
            .query_map([name], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(!definitions.is_empty(), "unknown schema object {name}");
        for sql in definitions {
            conn.execute_batch(&sql).unwrap();
        }
    }
}

// Rows must satisfy their old references before this migration removes them.
const RESOLUTION_FK_PRECHECK_TABLES: &[&str] = &[
    "python_binding_guards",
    "python_binding_imports",
    "python_binding_predicates",
    "python_member_operations",
    "python_member_sites",
    "python_module_registry_writes",
    "resolution_binary_operations",
    "resolution_binding_directives",
    "resolution_binding_events",
    "resolution_binding_observations",
    "resolution_binding_scopes",
    "resolution_binding_slots",
    "resolution_call_arguments",
    "resolution_callable_parameter_semantics",
    "resolution_closure_literals",
    "resolution_closure_members",
    "resolution_compilation_imports",
    "resolution_declared_type_arguments",
    "resolution_extension_receivers",
    "resolution_function_shape_parameters",
    "resolution_function_shapes",
    "resolution_generic_formal_defaults",
    "resolution_generic_formals",
    "resolution_generic_type_alias_parameters",
    "resolution_go_package_imports",
    "resolution_invocation_roles",
    "resolution_jvm_alias_owner_segments",
    "resolution_jvm_aliases",
    "resolution_macro_type_candidates",
    "resolution_macro_type_elements",
    "resolution_member_owner_properties",
    "resolution_named_argument_labels",
    "resolution_package_members",
    "resolution_package_object_exports",
    "resolution_package_references",
    "resolution_package_route_segments",
    "resolution_package_routes",
    "resolution_reference_execution_contexts",
    "resolution_reference_package_contexts",
    "resolution_singleton_relations",
    "resolution_type_arguments",
    "resolution_type_components",
    "resolution_type_productions",
    "resolution_underlying_types",
];

/// Forward migrations after the squashed cache import floor. Reader-breaking
/// additions are fenced by versioned store files and the user_version check.
#[rustfmt::skip]
const POST_BASELINE_MIGRATIONS: &[CacheMigration] = &[
    CacheMigration {
        version: 592,
        sql: include_str!("../migrations/cache/0592-drop-last-grandfathered-triggers.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 593,
        sql: include_str!("../migrations/cache/0593-drop-resolution-intra-blob-fks.sql"),
        foreign_key_precheck: Some(RESOLUTION_FK_PRECHECK_TABLES),
    },
    CacheMigration {
        version: 594,
        sql: include_str!("../migrations/cache/0594-java-sealed-class.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 595,
        sql: include_str!("../migrations/cache/0595-semantic-pack-active-generation.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 596,
        sql: include_str!("../migrations/cache/0596-rust-roster-epochs-and-summary-attempts.sql"),
        foreign_key_precheck: None,
    },
    // COMPATIBLE (#17487): NULL means the module state was not recorded.
    CacheMigration {
        version: 597,
        sql: include_str!("../migrations/cache/0597-rust-module-implicit-prelude.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 598,
        sql: include_str!("../migrations/cache/0598-module-member-mutation-facts.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 599,
        sql: include_str!("../migrations/cache/0599-rust-legacy-topology-retirement.sql"),
        foreign_key_precheck: Some(&["rust_resolution_unit_summary_versions"]),
    },
    CacheMigration {
        version: 600,
        sql: include_str!("../migrations/cache/0600-convention-reference-range-index.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 601,
        sql: include_str!("../migrations/cache/0601-rust-selection-epoch-triggers.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 602,
        sql: include_str!("../migrations/cache/0602-21453-exceeded-partial-flow-procedures.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 603,
        sql: include_str!("../migrations/cache/0603-unit-range-body-normalized-token-count.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 604,
        sql: include_str!("../migrations/cache/0604-blob-leading-rust-gap-candidate-name-index.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 605,
        sql: include_str!("../migrations/cache/0605-workspace-import-graph-gaps.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 607,
        sql: include_str!("../migrations/cache/0607-22039-per-procedure-go-predeclared-builtins.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 608,
        sql: include_str!("../migrations/cache/0608-policy-unit-product-read-bytes.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 609,
        sql: include_str!("../migrations/cache/0609-21856-recovered-words.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 611,
        sql: include_str!(
            "../migrations/cache/0611-21881-workspace-unavailable-configuration-inputs.sql"
        ),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 612,
        sql: include_str!("../migrations/cache/0612-16378-reference-mutability.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 617,
        sql: include_str!("../migrations/cache/0617-22728-go-linknames.sql"),
        foreign_key_precheck: None,
    },
    CacheMigration {
        version: 623,
        sql: include_str!("../migrations/cache/0623-23185-workspace-configuration-listing-omissions.sql"),
        foreign_key_precheck: None,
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
    11, 134, 214, 193, 195, 13, 131, 134, 244, 15, 11, 172, 202, 98, 88, 105, 26, 118, 10, 35, 50,
    164, 251, 19, 69, 107, 196, 181, 215, 134, 190, 20,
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

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_cache_schema_floor() -> i64 {
    BASELINE_MIGRATION_VERSION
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
/// file under a different name is not recognized here, because this runs for
/// every walk entry. The contained read ([`OpenStoreReadGuard::is_open_store_identity`])
/// compares inode identity with no name test, and refuses such a link.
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
                                    // The registry stores the canonicalized
                                    // spelling, while a classified path arrives
                                    // normalized: on Windows, canonicalize
                                    // yields `\\?\C:\...` and normalize collapses
                                    // it to `C:\...`. Compare one spelling so a
                                    // lease path whose directory does not exist
                                    // yet is still owned.
                                    || ancestor.to_path_buf().normalize()
                                        == dir.to_path_buf().normalize()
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

    /// Whether the contained file `rel_path` is a registered store's lease
    /// directory content or one of its database or sidecar files, by `(dev,
    /// ino)`. No name is compared first: a hard link or symlink under another
    /// name is the same inode, and a read through it releases the store's
    /// POSIX locks all the same (#13703, #15494).
    #[cfg(unix)]
    pub(crate) fn is_open_store_identity(
        &self,
        checkout: &crate::contained_read::ContainedRoot,
        rel_path: &Path,
        dev: u64,
        ino: u64,
    ) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let live: Vec<&OpenStore> = self.0.iter().filter(|store| store.db.exists()).collect();
        if live.is_empty() {
            return false;
        }
        let joined = checkout.root().join(rel_path);
        if live.iter().any(|store| {
            std::iter::once(&store.lease_dir)
                .chain(store.staging_dirs.iter().map(|entry| &entry.dir))
                .any(|dir| joined.starts_with(dir))
        }) {
            return true;
        }
        // A lease or staging directory reached through a renamed, linked or
        // relative spelling is recognized by the identity of each ancestor.
        let directory_identities: Vec<FileIdentity> = live
            .iter()
            .flat_map(|store| {
                std::iter::once(&store.lease_dir)
                    .chain(store.staging_dirs.iter().map(|entry| &entry.dir))
                    .filter_map(|dir| file_identity(dir))
            })
            .collect();
        if !directory_identities.is_empty()
            && rel_path.ancestors().any(|ancestor| {
                contained_path_identity(checkout, ancestor)
                    .is_some_and(|identity| directory_identities.contains(&identity))
            })
        {
            return true;
        }
        let candidate = (dev, ino);
        if live.iter().any(|store| {
            store
                .files
                .iter()
                .chain(
                    store
                        .staging_dirs
                        .iter()
                        .flat_map(|entry| entry.sidecars.iter()),
                )
                .any(|file| file_identity(file) == Some(candidate))
        }) {
            return true;
        }
        // Cross-process discovery: another process may create a marked primary
        // or numbered fallback staging directory after this process opened the
        // store. Keep ordinary workspace paths syscall-free by checking the
        // `<db_name>.rust-summary-staging` prefix in memory first.
        let Some(name) = rel_path.file_name() else {
            return false;
        };
        live.iter().any(|store| {
            let prefix = store.staging_prefix.as_encoded_bytes();
            let prefix_matches = rel_path.ancestors().any(|ancestor| {
                ancestor
                    .file_name()
                    .is_some_and(|component| component.as_encoded_bytes().starts_with(prefix))
            });
            if !prefix_matches {
                return false;
            }
            (0..=RUST_SUMMARY_STAGING_FALLBACK_LIMIT).any(|attempt| {
                let staged = rust_summary_staging_directory_candidate(&store.db, attempt);
                let ancestor_match = joined.starts_with(&staged)
                    || rel_path
                        .ancestors()
                        .filter(|ancestor| ancestor.file_name() == staged.file_name())
                        .any(|ancestor| {
                            contained_path_identity(checkout, ancestor).is_some_and(|identity| {
                                file_identity(&staged).as_ref() == Some(&identity)
                            })
                        });
                if ancestor_match {
                    return std::fs::symlink_metadata(&staged).is_ok()
                        && has_rust_summary_staging_marker(&staged).unwrap_or(false);
                }
                let sidecars = rust_summary_staging_ownership_sidecar_paths(&staged);
                let sidecar_name_match = sidecars
                    .iter()
                    .any(|sidecar| sidecar.file_name() == Some(name));
                if !sidecar_name_match {
                    return false;
                }
                sidecars
                    .iter()
                    .any(|sidecar| file_identity(sidecar).as_ref() == Some(&candidate))
                    && std::fs::symlink_metadata(&staged).is_ok()
                    && has_rust_summary_staging_marker(&staged).unwrap_or(false)
            })
        })
    }

    /// The check Linux replaces with pinning the inode first
    /// ([`crate::contained_read::ContainedRoot::open_regular_file_if_allowed`]).
    #[cfg(all(unix, not(target_os = "linux")))]
    pub(crate) fn is_open_store_contained(
        &self,
        checkout: &crate::contained_read::ContainedRoot,
        rel_path: &Path,
        metadata: &cap_std::fs::Metadata,
    ) -> bool {
        use cap_std::fs::MetadataExt;
        self.is_open_store_identity(checkout, rel_path, metadata.dev(), metadata.ino())
    }

    /// Whether the contained file described by an already-taken `metadata`
    /// stamp is a registered store's content. On unix the stamp's identity is
    /// authoritative; elsewhere the path-aware check is. This check never
    /// precedes an open on Linux: a caller that is about to open the file must
    /// pin the inode first with
    /// [`crate::contained_read::ContainedRoot::open_regular_file_if_allowed`].
    pub(crate) fn is_open_store_metadata(
        &self,
        checkout: &crate::contained_read::ContainedRoot,
        rel_path: &Path,
        metadata: &cap_std::fs::Metadata,
    ) -> bool {
        #[cfg(unix)]
        {
            use cap_std::fs::MetadataExt;
            self.is_open_store_identity(checkout, rel_path, metadata.dev(), metadata.ino())
        }
        #[cfg(not(unix))]
        {
            self.is_open_store_contained(checkout, rel_path, metadata)
        }
    }

    #[cfg(not(unix))]
    pub(crate) fn is_open_store_contained(
        &self,
        checkout: &crate::contained_read::ContainedRoot,
        rel_path: &Path,
        _metadata: &cap_std::fs::Metadata,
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
    // The write-denial probe creates a temporary file beside the database, which
    // must never happen inside a forbidden root.
    if check_cache_db_allowed(db_path).is_err() {
        return error;
    }
    match cache_write_denial(db_path) {
        Some(denied) => cache_permission_denied_message(db_path, &denied),
        None => error,
    }
}

/// Prepare the same physical path and diagnostics for cold opens and writer reuse.
#[doc(hidden)]
pub fn prepare_unified_cache_path(db_path: &Path) -> Result<PathBuf> {
    check_cache_db_allowed(db_path)?;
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
    check_cache_db_allowed(db_path)?;
    ensure_safe_cache_path(db_path)?;
    validate_writable_cache_filesystem(db_path)?;
    let path = canonicalize_cache_db_parent(db_path)?;
    check_cache_db_allowed(&path)?;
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

/// The project directory whose legacy cache state belongs to `db_path`.
fn legacy_project_dir(db_path: &Path) -> Option<PathBuf> {
    project_dir_for_cache(db_path)
        .map(Path::to_path_buf)
        .or_else(|| {
            db_path
                .parent()
                .and_then(crate::gitblob::fallback_project_dir)
        })
}

/// Refuse a database whose directory or project directory lies under
/// `BIFROST_FORBID_CACHE_UNDER`, before anything is probed, migrated or created.
fn check_cache_db_allowed(db_path: &Path) -> Result<()> {
    let forbidden = |err: std::io::Error| format!("cache DB I/O error: {err}");
    if let Some(parent) = db_path.parent() {
        crate::gitblob::check_cache_dir_allowed(parent).map_err(forbidden)?;
    }
    if let Some(project_dir) = legacy_project_dir(db_path) {
        crate::gitblob::check_cache_dir_allowed(&project_dir).map_err(forbidden)?;
    }
    Ok(())
}

fn prepare_cache_db_path(db_path: &Path) -> Result<PathBuf> {
    warn_about_abandoned_cache_dir_stores(db_path);
    // Refuse a forbidden location before any legacy migration touches it.
    check_cache_db_allowed(db_path)?;
    if let Some(project_dir) = legacy_project_dir(db_path) {
        migrate_legacy_project_cache(&project_dir)?;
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
///
/// Refuses a directory under `BIFROST_FORBID_CACHE_UNDER` before creating
/// anything, and checks the canonical spelling again.
pub fn prepare_cache_dir(cache_dir: &Path) -> Result<PathBuf> {
    let forbidden = |err: std::io::Error| format!("cache DB I/O error: {err}");
    crate::gitblob::check_cache_dir_allowed(cache_dir).map_err(forbidden)?;
    std::fs::create_dir_all(cache_dir).map_err(|err| format!("cache DB I/O error: {err}"))?;
    let canonical = cache_dir
        .canonicalize()
        .map_err(|err| format!("cache DB I/O error: {err}"))?;
    crate::gitblob::check_cache_dir_allowed(&canonical).map_err(forbidden)?;
    ensure_cache_dir_self_ignored(cache_dir)?;
    Ok(canonical)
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
        Ok(()) => {
            let _guard = HeldFileLock::new(upgrade_lock, cache_dir.join(UPGRADE_LOCK_FILE_NAME));
            remove_abandoned_staged_copies(cache_dir)
        }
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
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn test_verify_upgraded_store(conn: &Connection, source: &Path) -> Result<()> {
    verify_upgraded_store(conn, source)
}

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

/// An already acquired file lock, explicitly unlocked before its handle closes.
#[doc(hidden)]
pub struct HeldFileLock {
    file: Option<File>,
    path: PathBuf,
}

impl HeldFileLock {
    pub fn new(file: File, path: PathBuf) -> Self {
        Self {
            file: Some(file),
            path,
        }
    }

    pub fn file(&self) -> &File {
        self.file.as_ref().expect("held lock has a file")
    }

    pub fn set_path(&mut self, path: PathBuf) {
        self.path = path;
    }

    pub fn release(mut self) -> std::io::Result<()> {
        let file = self.file.take().expect("held lock has a file");
        let result = file.unlock();
        drop(file);
        result
    }
}

impl Drop for HeldFileLock {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            if let Err(error) = file.unlock() {
                crate::profiling::note_with(|| {
                    format!("failed to unlock {}: {error}", self.path.display())
                });
            }
            drop(file);
        }
    }
}

/// Whether the held lock no longer identifies the named sidecar. Store retirement
/// can unlink it or NFS can rename it while open, so callers must reopen it.
#[doc(hidden)]
pub fn held_lock_file_was_unlinked(
    file: &File,
    #[cfg_attr(not(unix), allow(unused_variables))] path: &Path,
) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file
            .metadata()
            .map_err(|error| format!("cache lock I/O error: {error}"))?;
        if metadata.nlink() == 0 {
            return Ok(true);
        }
        match std::fs::symlink_metadata(path) {
            Ok(path_metadata) if path_metadata.file_type().is_symlink() => Err(format!(
                "refusing to follow symlinked cache lock {}",
                path.display()
            )),
            Ok(path_metadata) => {
                Ok(path_metadata.dev() != metadata.dev() || path_metadata.ino() != metadata.ino())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(format!(
                "cache lock I/O error inspecting {}: {error}",
                path.display()
            )),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        // SAFETY: this structure consists of integer fields, so zero is valid.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: file keeps the handle alive, and info is writable output.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(format!(
                "cache lock I/O error: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(info.nNumberOfLinks == 0)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Ok(false)
    }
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
        mint_publication_nonce(&tx)?;
        tx.pragma_update(None, "user_version", BASELINE_MIGRATION_VERSION)
            .map_err(|err| format!("cache DB baseline version error: {err}"))?;
        start_collection_cadence(&tx)?;
        user_version = BASELINE_MIGRATION_VERSION;
    }

    if POST_BASELINE_MIGRATIONS
        .iter()
        .any(|migration| migration.version > user_version)
    {
        preserve_migration_planner_statistics(&tx, || {
            apply_pending_migrations(
                &tx,
                POST_BASELINE_MIGRATIONS
                    .iter()
                    .filter(|migration| migration.version > user_version),
            )
        })?;
    }

    validate_foreign_keys(&tx)?;
    if !current_schema_shape_is_valid(&tx)? {
        return Err("cache DB migration produced an unexpected schema".to_string());
    }
    tx.commit()
        .map_err(|err| format!("cache DB migration commit error: {err}"))?;
    Ok(LockedMigrationOutcome::Complete)
}

fn apply_pending_migrations<'a>(
    tx: &Transaction<'_>,
    migrations: impl IntoIterator<Item = &'a CacheMigration>,
) -> Result<()> {
    for migration in migrations {
        if let Some(tables) = migration.foreign_key_precheck {
            validate_foreign_keys_for_tables(tx, tables)?;
        }
        let version = migration.version;
        let _scope = crate::profiling::scope_with(|| format!("cache_db.migration.{version}"));
        tx.execute_batch(migration.sql)
            .map_err(|err| format!("cache DB migration error applying version {version}: {err}"))?;
        tx.pragma_update(None, "user_version", version)
            .map_err(|err| format!("cache DB migration error setting version {version}: {err}"))?;
    }
    Ok(())
}

/// Preserve planner statistics lost by table rebuilds: open-time repair skips
/// stores that still have other statistics. Restore only absent (table, index)
/// keys; retain batch-written rows, and restore index samples only when its
/// schema SQL is unchanged. Table-level rows survive while the table exists.
fn preserve_migration_planner_statistics(
    tx: &Transaction<'_>,
    apply: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut snapshots = Vec::new();
    for stat in ["sqlite_stat1", "sqlite_stat4"] {
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name=?1)",
                [stat],
                |row| row.get(0),
            )
            .map_err(|err| format!("cache DB planner statistics inspection error: {err}"))?;
        if exists {
            tx.execute_batch(&format!(
                "CREATE TEMP TABLE __bifrost_backup_{stat} AS SELECT * FROM main.{stat};"
            ))
            .map_err(|err| format!("cache DB planner statistics snapshot error: {err}"))?;
            snapshots.push(stat);
        }
    }
    if !snapshots.is_empty() {
        tx.execute_batch("CREATE TEMP TABLE __bifrost_backup_indexes AS SELECT name,tbl_name,sql FROM main.sqlite_schema WHERE type='index';")
            .map_err(|err| format!("cache DB planner index snapshot error: {err}"))?;
    }
    apply()?;
    let mut restored = false;
    for stat in &snapshots {
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name=?1)",
                [stat],
                |row| row.get(0),
            )
            .map_err(|err| format!("cache DB planner statistics inspection error: {err}"))?;
        if !exists {
            continue;
        }
        // Materialize the candidates before inserting, so every STAT4 sample
        // for an absent key is restored rather than only the first sample.
        tx.execute_batch(&format!("CREATE TEMP TABLE __bifrost_restore_{stat} AS
            SELECT old.* FROM temp.__bifrost_backup_{stat} old
            WHERE EXISTS(SELECT 1 FROM main.sqlite_schema t WHERE t.type='table' AND t.name=old.tbl)
              AND (old.idx IS NULL OR old.idx=old.tbl OR EXISTS(
                  SELECT 1 FROM temp.__bifrost_backup_indexes before
                  JOIN main.sqlite_schema after ON after.type='index' AND after.name=before.name
                    AND after.tbl_name=before.tbl_name AND after.sql IS before.sql
                  WHERE before.name=old.idx AND before.tbl_name=old.tbl))
              AND NOT EXISTS(SELECT 1 FROM main.{stat} now WHERE now.tbl=old.tbl AND now.idx IS old.idx);"))
            .map_err(|err| format!("cache DB planner statistics restore error: {err}"))?;
        let inserted = tx
            .execute(
                &format!("INSERT INTO main.{stat} SELECT * FROM temp.__bifrost_restore_{stat}"),
                [],
            )
            .map_err(|err| format!("cache DB planner statistics restore error: {err}"))?;
        restored |= inserted > 0;
        tx.execute_batch(&format!("DROP TABLE temp.__bifrost_restore_{stat};"))
            .map_err(|err| format!("cache DB planner statistics cleanup error: {err}"))?;
    }
    for stat in snapshots {
        tx.execute_batch(&format!("DROP TABLE temp.__bifrost_backup_{stat};"))
            .map_err(|err| format!("cache DB planner statistics cleanup error: {err}"))?;
    }
    tx.execute_batch("DROP TABLE IF EXISTS temp.__bifrost_backup_indexes;")
        .map_err(|err| format!("cache DB planner index cleanup error: {err}"))?;
    if restored {
        // Reload the connection's planner state without recomputing statistics.
        tx.execute_batch("ANALYZE sqlite_schema;")
            .map_err(|err| format!("cache DB planner statistics reload error: {err}"))?;
    }
    Ok(())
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
    for name in LEGACY_CLEANUP_DB_FILE_NAMES {
        delete_legacy_cache_if_idle(&parent.join(name));
    }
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
/// `directory`: holder record, holder mark lock, and lock.
pub fn rust_summary_staging_ownership_sidecar_paths(directory: &Path) -> [PathBuf; 3] {
    let anchor = rust_summary_staging_ownership_anchor(directory);
    BUILD_LOCK_SIDECAR_SUFFIXES.map(|suffix| store_file_with_suffix(&anchor, suffix))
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
    let _ownership = match ownership.try_lock() {
        Ok(()) => HeldFileLock::new(ownership, lock_path.clone()),
        Err(std::fs::TryLockError::WouldBlock) => {
            eprintln!("Bifrost cache retirement deferred for {store:?}: busy {lock_path:?}");
            return Ok(false);
        }
        Err(std::fs::TryLockError::Error(error)) => {
            return Err(format!("cache DB I/O error locking {lock_path:?}: {error}"));
        }
    };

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
    for suffix in BUILD_LOCK_SIDECAR_SUFFIXES {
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

#[cfg(test)]
type BeforeRetirementLockHook = Box<dyn FnMut(&Path)>;

#[cfg(test)]
thread_local! {
    static BEFORE_RETIREMENT_LOCK: std::cell::RefCell<Option<BeforeRetirementLockHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_before_retirement_lock(path: &Path) {
    BEFORE_RETIREMENT_LOCK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(path);
        }
    });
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
    #[cfg(test)]
    run_before_retirement_lock(&lock_path);
    let build_lock = match build_lock.try_lock() {
        Ok(()) => HeldFileLock::new(build_lock, lock_path.clone()),
        Err(std::fs::TryLockError::WouldBlock) => return Ok(false),
        Err(std::fs::TryLockError::Error(error)) => {
            return Err(format!(
                "cache DB I/O error locking {}: {error}",
                lock_path.display()
            ));
        }
    };

    if held_lock_file_was_unlinked(build_lock.file(), &lock_path)? {
        return Ok(false);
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
    // and while waiting for staging ownership. Hold the claim through database
    // unlink so no pass can overlap staging removal.
    let summary_lock_path = store_file_with_suffix(store, SUMMARY_PASS_LOCK_SUFFIX);
    reject_lock_file_aliases(&summary_lock_path, "summary pass lock")?;
    let summary_claim = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&summary_lock_path)
    {
        Ok(file) => {
            #[cfg(test)]
            run_before_retirement_lock(&summary_lock_path);
            match file.try_lock() {
                Ok(()) => {
                    let guard = HeldFileLock::new(file, summary_lock_path.clone());
                    if held_lock_file_was_unlinked(guard.file(), &summary_lock_path)? {
                        return Ok(false);
                    }
                    Some(guard)
                }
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
            }
        }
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
    // Delete the database after its SQLite sidecars so an error there leaves
    // authoritative data.
    crate::cache_gc::remove_gc_claim_release_markers(store).map_err(|error| {
        format!(
            "cache DB I/O error removing GC markers for {}: {error}",
            store.display()
        )
    })?;
    for suffix in BUILD_LOCK_HOLDER_SUFFIXES
        .into_iter()
        .chain(["-wal", "-shm", "-journal", ""])
    {
        remove_retired_cache_file(&store_file_with_suffix(store, suffix))?;
    }
    // The store is now proven retired: the database is gone, and every live
    // opener would have held a claim this function holds. Unlink the lease
    // locks while still holding them, the analyzer-build lock, the outermost
    // claim, last. A summary lease absent at claim time is left alone: one
    // there now belongs to a store recreated since the database unlink. A
    // pass that waited on the retired inode sees it unlinked and relocks the
    // path's current file.
    if summary_claim.is_some() {
        remove_retired_cache_file(&summary_lock_path)?;
    }
    remove_retired_cache_file(&lock_path)?;
    #[cfg(windows)]
    drop(delete_claim);
    #[cfg(not(windows))]
    drop(exclusive);
    #[cfg(not(windows))]
    drop(connection);
    drop(summary_claim);
    build_lock.release().map_err(|error| {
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
    foreign_key_validation_result(violations)
}

fn validate_foreign_keys_for_tables(conn: &Connection, tables: &[&str]) -> Result<()> {
    let mut statement = conn
        .prepare_cached("SELECT COUNT(*) FROM pragma_foreign_key_check(?1)")
        .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    let mut violations = 0_i64;
    for table in tables {
        violations += statement
            .query_row([table], |row| row.get::<_, i64>(0))
            .map_err(|err| format!("cache DB SQLite error: {err}"))?;
    }
    foreign_key_validation_result(violations)
}

fn foreign_key_validation_result(violations: i64) -> Result<()> {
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
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19654: inherited descriptors kept released file locks alive"
    )]
    fn held_file_lock_releases_with_inherited_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        for release in [false, true] {
            let path = dir.path().join(format!("{release}.lock"));
            let file = std::fs::File::create(&path).unwrap();
            file.try_lock().unwrap();
            let inherited = file.try_clone().unwrap();
            let guard = super::HeldFileLock::new(file, path.clone());
            if release {
                guard.release().unwrap();
            } else {
                drop(guard);
            }
            let probe = std::fs::File::open(path).unwrap();
            probe.try_lock().unwrap();
            drop(inherited);
        }
    }
    use std::collections::HashSet;
    use std::fs;
    use std::path::Path;
    use std::sync::{Arc, Barrier};
    use std::thread;

    use super::*;
    use crate::path_normalization::NormalizePath;

    #[test]
    fn migration_precheck_observes_earlier_pending_migrations() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF; PRAGMA user_version=586;
            CREATE TABLE parent(id INTEGER PRIMARY KEY);
            CREATE TABLE child(id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id));",
        )
        .unwrap();
        let migrations = [
            CacheMigration {
                version: 587,
                sql: "INSERT INTO child VALUES(1,99);",
                foreign_key_precheck: None,
            },
            CacheMigration {
                version: 588,
                sql: "CREATE TABLE unexpected_marker(id INTEGER);",
                foreign_key_precheck: Some(&["child"]),
            },
        ];
        let tx = conn.transaction().unwrap();
        let error = apply_pending_migrations(&tx, &migrations).unwrap_err();
        assert_eq!(
            error,
            "cache DB migration foreign key validation failed with 1 violation(s)"
        );
        assert_eq!(cache_migration_version(&tx).unwrap(), 587);
        let marker_count: i64 = tx
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name='unexpected_marker'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(marker_count, 0, "second migration must not execute");
        tx.rollback().unwrap();
        assert_eq!(cache_migration_version(&conn).unwrap(), 586);
        assert_eq!(
            conn.query_row("SELECT count(*) FROM child", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn migration_statistics_restore_only_missing_unchanged_indexes() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE kept(x); CREATE INDEX kept_index ON kept(x); INSERT INTO kept VALUES(1),(2);
            CREATE TABLE changed(x,y); CREATE INDEX changed_index ON changed(x); INSERT INTO changed VALUES(1,2);
            CREATE TABLE removed(x); CREATE INDEX removed_index ON removed(x); INSERT INTO removed VALUES(1);
            CREATE TABLE rewritten(x); CREATE INDEX rewritten_index ON rewritten(x); INSERT INTO rewritten VALUES(1);
            ANALYZE;").unwrap();
        let kept: String = conn
            .query_row(
                "SELECT stat FROM sqlite_stat1 WHERE idx='kept_index'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute_batch(
            "INSERT INTO sqlite_stat1 VALUES('kept', NULL, CAST(x'ff' AS TEXT));
            INSERT INTO sqlite_stat4 SELECT tbl, idx, CAST(x'ff' AS TEXT), nlt, ndlt, sample
                FROM sqlite_stat4 WHERE idx='kept_index' LIMIT 1;",
        )
        .unwrap();
        let stat4: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_stat4 WHERE idx='kept_index'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(stat4 > 0, "STAT4 coverage");
        conn.execute_batch("INSERT INTO sqlite_stat1 VALUES(123, NULL, '1'); INSERT INTO sqlite_stat1 VALUES('kept', 456, '1');
            INSERT INTO sqlite_stat1 VALUES(CAST(x'ff' AS TEXT), NULL, '1');
            INSERT INTO sqlite_stat1 VALUES('kept', CAST(x'ff' AS TEXT), '1');")
            .unwrap();
        let reloads = Arc::new(AtomicUsize::new(0));
        let observed_reloads = Arc::clone(&reloads);
        let _listener = sql_profile::attach_statement_listener(
            &conn,
            Arc::new(move |event| {
                if let sql_profile::ListenerEvent::Statement { sql: Some(sql), .. } = event
                    && sql
                        .trim()
                        .trim_end_matches(';')
                        .eq_ignore_ascii_case("ANALYZE sqlite_schema")
                {
                    observed_reloads.fetch_add(1, Ordering::Relaxed);
                }
            }),
        );
        let tx = conn.transaction().unwrap();
        preserve_migration_planner_statistics(&tx, || {
            tx.execute_batch("DROP TABLE kept; CREATE TABLE kept(x); CREATE INDEX kept_index ON kept(x);
                DROP INDEX changed_index; CREATE INDEX changed_index ON changed(y);
                DROP TABLE removed;
                DELETE FROM sqlite_stat1 WHERE idx='rewritten_index';
                INSERT INTO sqlite_stat1(tbl,idx,stat) VALUES('rewritten','rewritten_index','7 3');")
                .map_err(|err| err.to_string())?;
            Ok(())
        }).unwrap();
        assert_eq!(
            tx.query_row(
                "SELECT stat FROM sqlite_stat1 WHERE idx='kept_index'",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            kept
        );
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM sqlite_stat4 WHERE idx='kept_index'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            stat4
        );
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM sqlite_stat1 WHERE tbl='kept' AND idx IS NULL AND hex(stat)='FF'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1,
            "invalid UTF-8 STAT1 payload must survive byte-for-byte"
        );
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM sqlite_stat4 WHERE idx='kept_index' AND hex(neq)='FF'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1,
            "invalid UTF-8 STAT4 payload must survive byte-for-byte"
        );
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM sqlite_stat1 WHERE idx IN ('changed_index','removed_index')",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            tx.query_row(
                "SELECT stat FROM sqlite_stat1 WHERE idx='rewritten_index'",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "7 3"
        );
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM sqlite_stat1 WHERE typeof(tbl)='integer' AND tbl=123",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1,
            "unrelated numeric-key statistics must not block migration"
        );
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM sqlite_stat1 WHERE typeof(idx)='integer' AND idx=456",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0,
            "numeric-index statistics removed by the rebuild must not be restored"
        );
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM sqlite_stat1 WHERE hex(tbl)='FF' AND idx IS NULL",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1,
            "unrelated invalid UTF-8 keys must not block migration"
        );
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM sqlite_stat1 WHERE hex(idx)='FF'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0,
            "invalid index keys removed by the rebuild must not be restored"
        );
        assert_eq!(
            reloads.load(Ordering::Relaxed),
            1,
            "restored stats must reload on this connection"
        );
        tx.commit().unwrap();
    }

    #[test]
    fn migration_does_not_create_missing_statistics() {
        let mut conn = Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        preserve_migration_planner_statistics(&tx, || {
            tx.execute_batch("CREATE TABLE no_stats(x)")
                .map_err(|err| err.to_string())?;
            Ok(())
        })
        .unwrap();
        let count: i64 = tx
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name IN ('sqlite_stat1','sqlite_stat4')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        tx.commit().unwrap();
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

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15494: store files and the lease directory under another name passed the name test"
    )]
    fn contained_identity_recognizes_store_aliases_without_comparing_names() {
        use cap_std::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let db = root.join("local.db");
        let _conn = open_unified_connection(&db).unwrap();
        let lease_dir = crate::cache_leases::lease_dir(&db);
        std::fs::create_dir_all(&lease_dir).unwrap();
        std::fs::write(lease_dir.join("record.json"), "{}").unwrap();
        let unrelated = root.join("source.rs");
        std::fs::write(&unrelated, "fn source() {}\n").unwrap();
        // A hard link to each store file and links to the lease directory,
        // none sharing a basename with what they name.
        let mut aliases = Vec::new();
        for (index, suffix) in STORE_FILE_SUFFIXES.iter().enumerate() {
            let target = store_file_with_suffix(&db, suffix);
            if target.exists() {
                let alias = format!("hard-link-{index}.rs");
                std::fs::hard_link(&target, root.join(&alias)).unwrap();
                aliases.push(alias);
            }
        }
        std::os::unix::fs::symlink(&lease_dir, root.join("renamed")).unwrap();
        std::fs::hard_link(lease_dir.join("record.json"), root.join("record-link.rs")).unwrap();
        let checkout = crate::contained_read::ContainedRoot::open(&root).unwrap();
        let guard = open_store_read_guard();
        let judged = |rel: &str| {
            let metadata = checkout.metadata(Path::new(rel)).unwrap();
            guard.is_open_store_identity(&checkout, Path::new(rel), metadata.dev(), metadata.ino())
        };
        assert!(aliases.len() >= 2, "{aliases:?}");
        for alias in &aliases {
            assert!(judged(alias), "{alias}");
        }
        assert!(judged("renamed/record.json"), "a renamed lease directory");
        assert!(!judged("source.rs"));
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

    fn current_rust_connection() -> Connection {
        let mut connection = Connection::open_in_memory().expect("open in-memory cache DB");
        configure_connection(&mut connection).expect("configure cache DB");
        migrate(&mut connection).expect("migrate cache DB");
        connection
    }

    fn seal_rust_source_manifest(
        conn: &Connection,
        blob_id: i64,
    ) -> std::result::Result<usize, crate::analyzer::store_error::StoreError> {
        seal_validation::validate_source_fact_seal(conn, blob_id)?;
        Ok(conn.execute(
            "UPDATE source_fact_manifests
                SET publication_state = 'complete'
              WHERE blob_id = ?1",
            [blob_id],
        )?)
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

    #[path = "child_seal_triggers.rs"]
    mod child_seal_triggers;
    #[path = "cpp_class_templates.rs"]
    mod cpp_class_templates;
    #[path = "foreign_key_lookup_plans.rs"]
    mod foreign_key_lookup_plans;
    #[path = "resolution_schema.rs"]
    mod resolution_schema;
    #[path = "rust_item_macros.rs"]
    mod rust_item_macros;
    #[path = "rust_topology_retirement.rs"]
    mod rust_topology_retirement;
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

    #[cfg(unix)]
    #[test]
    #[hardwon("#14407: symlink swaps must not cause stale lock retries to spin")]
    fn symlinked_lock_path_is_rejected_after_open() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("original.lock");
        let path = temp.path().join("cache.lock");
        let file = File::create(&original).unwrap();
        file.try_lock().unwrap();
        symlink(&original, &path).unwrap();
        let error = held_lock_file_was_unlinked(&file, &path).unwrap_err();
        assert!(
            error.contains("refusing to follow symlinked cache lock"),
            "{error}"
        );
        assert!(error.contains(path.to_str().unwrap()), "{error}");
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14407: NFS silly-renamed lock inodes retain a link after retirement")]
    fn renamed_lock_no_longer_matches_sidecar() {
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lease.lock");
        let file = File::create(&path).unwrap();
        file.try_lock().unwrap();
        assert!(!held_lock_file_was_unlinked(&file, &path).unwrap());
        std::fs::rename(&path, temp.path().join(".nfs-retired")).unwrap();
        assert_eq!(file.metadata().unwrap().nlink(), 1);
        assert!(held_lock_file_was_unlinked(&file, &path).unwrap());
        File::create(&path).unwrap();
        assert!(held_lock_file_was_unlinked(&file, &path).unwrap());
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#14407: PR #17637 retirement must not claim an unlinked lock inode")]
    fn retirement_rejects_unlinked_claims() {
        for (suffix, renamed) in [INITIAL_BUILD_LOCK_SUFFIX, SUMMARY_PASS_LOCK_SUFFIX]
            .into_iter()
            .flat_map(|suffix| [(suffix, false), (suffix, true)])
        {
            let temp = tempfile::tempdir().unwrap();
            // Retirement canonicalizes the store's directory before naming
            // its locks, and macOS temp directories sit behind the
            // /var -> /private/var link. Name the store canonically, or the
            // hook never matches and nothing replaces the lock.
            let store = temp.path().canonicalize().unwrap().join("cache.db");
            Connection::open(&store)
                .unwrap()
                .execute_batch("CREATE TABLE t(x);")
                .unwrap();
            let path = store_file_with_suffix(&store, suffix);
            std::fs::write(&path, b"").unwrap();
            let target = path.clone();
            let replaced = std::rc::Rc::new(std::cell::Cell::new(false));
            let hook_replaced = std::rc::Rc::clone(&replaced);
            BEFORE_RETIREMENT_LOCK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |path| {
                    if path == target {
                        hook_replaced.set(true);
                        if renamed {
                            std::fs::rename(path, path.with_extension("nfs-retired")).unwrap();
                        } else {
                            std::fs::remove_file(path).unwrap();
                        }
                        std::fs::write(path, b"").unwrap();
                    }
                }));
            });
            let result = delete_store_if_idle(&store);
            BEFORE_RETIREMENT_LOCK.with(|hook| *hook.borrow_mut() = None);
            assert!(
                replaced.get(),
                "hook never replaced {path:?} (renamed: {renamed})"
            );
            assert!(!result.unwrap());
            assert!(store.exists());
            assert!(path.exists());
        }
    }

    #[test]
    #[hardwon(
        "#14407: the version-store sweeper retired a database but orphaned its summary-pass lock"
    )]
    fn version_sweep_unlinks_lock_sidecars_only_with_their_retired_store() {
        let temp = tempfile::tempdir().unwrap();
        let cache_dir = temp.path().canonicalize().unwrap();
        // Sub-floor versions are sweep candidates whatever their age.
        let create_store = |version: i64, sidecars: &[&str]| {
            let store = cache_dir.join(cache_db_file_name_for_version(version));
            Connection::open(&store)
                .unwrap()
                .execute_batch("CREATE TABLE obsolete(value TEXT) STRICT;")
                .unwrap();
            for suffix in sidecars {
                std::fs::write(store_file_with_suffix(&store, suffix), b"").unwrap();
            }
            store
        };
        let idle = create_store(100, &STORE_LOCK_SIDECAR_SUFFIXES);
        // A pass that opened the lease before retirement and waits on it. Unix
        // only: Windows keeps an open file's name until its last handle closes.
        #[cfg(unix)]
        let waiter = File::open(store_file_with_suffix(&idle, SUMMARY_PASS_LOCK_SUFFIX)).unwrap();
        // Every lock sidecar is missing; retirement must not trip on NotFound.
        let bare = create_store(101, &[]);
        let opened = create_store(102, &STORE_LOCK_SIDECAR_SUFFIXES);
        let reader = Connection::open(&opened).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        reader
            .query_row("SELECT count(*) FROM obsolete", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap();
        let leased = create_store(103, &STORE_LOCK_SIDECAR_SUFFIXES);
        let lease = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(store_file_with_suffix(&leased, SUMMARY_PASS_LOCK_SUFFIX))
            .unwrap();
        lease.try_lock().unwrap();

        let assert_retired = |store: &Path| {
            for suffix in STORE_FILE_SUFFIXES
                .into_iter()
                .chain(STORE_LOCK_SIDECAR_SUFFIXES)
            {
                let path = store_file_with_suffix(store, suffix);
                assert!(!path.try_exists().unwrap(), "retirement left {path:?}");
            }
        };
        let mut removed = sweep_disused_version_stores(&cache_dir).unwrap();
        removed.sort();
        assert_eq!(removed, [idle.clone(), bare.clone()]);
        #[cfg(unix)]
        assert!(
            held_lock_file_was_unlinked(
                &waiter,
                &store_file_with_suffix(&idle, SUMMARY_PASS_LOCK_SUFFIX)
            )
            .unwrap()
        );
        assert_retired(&idle);
        assert_retired(&bare);
        for store in [&opened, &leased] {
            assert!(store.try_exists().unwrap(), "sweep removed live {store:?}");
            for suffix in STORE_LOCK_SIDECAR_SUFFIXES {
                let path = store_file_with_suffix(store, suffix);
                assert!(path.try_exists().unwrap(), "sweep unlinked live {path:?}");
            }
        }

        drop(reader);
        drop(lease);
        let mut removed = sweep_disused_version_stores(&cache_dir).unwrap();
        removed.sort();
        assert_eq!(removed, [opened.clone(), leased.clone()]);
        assert_retired(&opened);
        assert_retired(&leased);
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
        assert!(!summary_path.try_exists().unwrap());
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
        let future = cache_db_file_name_for_version(CURRENT_MIGRATION_VERSION + 1);
        let bystanders: Vec<(PathBuf, String)> = [
            ".gitignore",
            &future,
            &format!("{future}-wal"),
            "bifrost_cache.db.schema14.bak",
            "catalog.db",
            "catalog.db-wal",
            "semantic-packs/catalog.db",
            &format!("{future}{INITIAL_BUILD_LOCK_SUFFIX}"),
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
            "source_declarations",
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
            "UPDATE source_declarations SET visibility = 'public' WHERE blob_id = ?1 AND declaration_id = 0",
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
            "UPDATE source_declarations SET visibility = 'public' WHERE blob_id = ?1 AND declaration_id = 0",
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
            "UPDATE source_declarations SET visibility = 'public' WHERE blob_id = ?1 AND declaration_id = 0",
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
        let error = seal_validation::validate_resolution_fragment_seal(&conn, blob_id).unwrap_err();
        assert_eq!(
            error.kind(),
            crate::analyzer::store_error::StoreErrorKind::Corrupt
        );
        assert!(
            error
                .to_string()
                .contains("source native declaration bridge does not name a definition site")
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
    fn surface_migration_cascades_sets_and_ordinals() {
        let conn = open_in_memory_cache();
        conn.execute_batch(
            "INSERT INTO blobs(id, blob_oid, lang) VALUES(1, '0000000000000000000000000000000000000001', 'go');
             INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(1, 1, 0, 1, 1, 'test', 1, zeroblob(32), zeroblob(32));
             INSERT INTO surface_ids VALUES(1, 0, 12, 0);",
        ).unwrap();
        assert!(
            conn.execute("INSERT INTO surface_ids VALUES(1, 0, 13, 0)", [])
                .is_err()
        );
        conn.execute_batch(
            "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(2, 1, 0, 1, 1, 'test', 1, randomblob(32), zeroblob(32));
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
            "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(1, 1, 0, 1, 1, 'test', 1, zeroblob(32), zeroblob(32));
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
    fn semantic_construction_sizes_upgrade_and_fresh_schema() {
        for upgraded in [false, true] {
            let mut conn = if upgraded {
                create_current_baseline_without_migration()
            } else {
                open_in_memory_cache()
            };
            conn.execute_batch("PRAGMA foreign_keys=OFF;
                INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,'1111111111111111111111111111111111111111','rust',0);
                INSERT INTO semantic_ir_publications(blob_id,lang,producer_epoch,content_digest,source_bytes,outcome,procedure_count,logical_rows,payload_bytes,publication_state,go_predeclared_builtins,texts,declaration_segments,locators)
                VALUES(1,'rust','test',zeroblob(32),0,0,0,0,0,'building',jsonb('[]'),jsonb('[]'),jsonb('[]'),jsonb('[]'));").unwrap();
            if upgraded {
                conn.pragma_update(None, "user_version", BASELINE_MIGRATION_VERSION)
                    .unwrap();
                migrate(&mut conn).unwrap();
                verify_upgraded_store(&conn, Path::new("semantic-upgrade")).unwrap();
            }
            let summary: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT exceeded_partial_flow_procedures FROM semantic_ir_publications WHERE blob_id=1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(summary, None);
            for column in ["construction_peak", "decoded_reservation_bytes"] {
                let value: Option<i64> = conn
                    .query_row(
                        &format!("SELECT {column} FROM semantic_ir_publications WHERE blob_id=1"),
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(value, None);
                assert!(
                    conn.execute(
                        &format!("UPDATE semantic_ir_publications SET {column}=-1 WHERE blob_id=1"),
                        []
                    )
                    .is_err()
                );
                conn.execute(
                    &format!("UPDATE semantic_ir_publications SET {column}=1 WHERE blob_id=1"),
                    [],
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn module_member_mutation_facts_upgrade_and_fresh_schema() {
        for upgraded in [false, true] {
            let conn = if upgraded {
                let conn = create_current_baseline_without_migration();
                for migration in POST_BASELINE_MIGRATIONS {
                    conn.execute_batch(migration.sql).unwrap();
                }
                conn.pragma_update(None, "user_version", CURRENT_MIGRATION_VERSION)
                    .unwrap();
                verify_upgraded_store(&conn, Path::new("mutation-facts-upgrade")).unwrap();
                conn
            } else {
                open_in_memory_cache()
            };
            conn.execute_batch(
                r#"INSERT INTO blobs(id,blob_oid,lang) VALUES(1,'1111111111111111111111111111111111111111','javascript');
                 INSERT INTO module_member_mutation_facts(blob_id,dialect,producer_epoch,facts,payload_bytes)
                 VALUES(1,'javascript','epoch',jsonb('{"events":[]}'),0);"#,
            ).unwrap();
            let value: String = conn
                .query_row(
                    "SELECT json(facts) FROM module_member_mutation_facts WHERE blob_id=1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(value, "{\"events\":[]}");
            assert!(
                conn.execute(
                    "UPDATE module_member_mutation_facts SET facts=jsonb('[]') WHERE blob_id=1",
                    [],
                )
                .is_err()
            );
            assert!(
                conn.execute(
                    "UPDATE module_member_mutation_facts SET payload_bytes=-1 WHERE blob_id=1",
                    [],
                )
                .is_err()
            );
            conn.execute("DELETE FROM blobs WHERE id=1", []).unwrap();
            let remaining: i64 = conn
                .query_row(
                    "SELECT count(*) FROM module_member_mutation_facts",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(remaining, 0);
        }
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

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10979: producer A-B-A and REPLACE returned the same epoch over different rows"
    )]
    fn selected_producer_sequences_cover_sql_write_paths() {
        let conn = create_current_baseline_without_migration();
        conn.execute_batch(
            "INSERT INTO resolution_producer_epochs VALUES('python', 'A');
             INSERT INTO semantic_ir_producer_epochs VALUES('rust', 'A');",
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
            assert_eq!(sequence(), 1, "initial publication {kind}");
            let upsert = format!(
                "INSERT INTO {table} VALUES(?1, ?2)
                 ON CONFLICT(lang) DO UPDATE SET producer_epoch=excluded.producer_epoch"
            );
            conn.execute(&upsert, [lang, "A"]).unwrap();
            assert_eq!(sequence(), 1, "unchanged {kind} upsert");
            conn.execute(&upsert, [lang, "B"]).unwrap();
            conn.execute(
                &format!("UPDATE {table} SET producer_epoch='A' WHERE lang=?1"),
                [lang],
            )
            .unwrap();
            assert_eq!(sequence(), 3, "{kind} A-B-A");
            conn.execute_batch("SAVEPOINT producer_rollback").unwrap();
            conn.execute(&format!("DELETE FROM {table} WHERE lang=?1"), [lang])
                .unwrap();
            assert_eq!(sequence(), 4, "{kind} tombstone");
            conn.execute_batch("ROLLBACK TO producer_rollback; RELEASE producer_rollback")
                .unwrap();
            assert_eq!(sequence(), 3, "{kind} rollback");
            conn.execute(&format!("DELETE FROM {table} WHERE lang=?1"), [lang])
                .unwrap();
            conn.execute(&format!("INSERT INTO {table} VALUES(?1, 'A')"), [lang])
                .unwrap();
            assert_eq!(sequence(), 5, "{kind} delete/reinsert");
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
    #[brokk_bifrost_test_macros::hardwon(
        "#10979: rebuilding a deleted workspace reused revision one in the same generation"
    )]
    fn selected_revision_incarnations_survive_rebuild_and_rollback() {
        let conn = create_current_baseline_without_migration();
        let workspace = "a".repeat(64);
        let insert = "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1, 'python', 0, 1)";
        conn.execute(insert, [&workspace]).unwrap();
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
        assert!(backfilled > 0);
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
    fn import_source_gaps_upgrade_preserves_populated_graph() {
        let mut conn = test_connection_through_migration(602);
        conn.execute_batch(
            "PRAGMA foreign_keys=ON;
             INSERT INTO workspace_import_graphs VALUES('workspace',zeroblob(32),zeroblob(32),2,1);
             INSERT INTO workspace_import_sources(workspace_id,source_path,source_identity)
               VALUES('workspace','a.ts',zeroblob(32)),('workspace','b.ts',zeroblob(32));
             INSERT INTO workspace_import_edges(workspace_id,importer_path,target_path)
               VALUES('workspace','a.ts','b.ts');",
        )
        .unwrap();
        migrate(&mut conn).unwrap();
        verify_upgraded_store(&conn, Path::new("import-source-gaps-0605")).unwrap();
        let rows: (i64, i64, i64) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM workspace_import_sources),
                        (SELECT count(*) FROM workspace_import_edges),
                        (SELECT count(*) FROM workspace_import_sources WHERE incompleteness_jsonb IS NULL)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(rows, (2, 1, 2));
        let index: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_workspace_import_sources_incomplete')",
            [], |row| row.get(0),
        ).unwrap();
        assert!(index);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21231: upgrades must invalidate retained Rust selections after seal removal"
    )]
    fn rust_selection_epoch_triggers_upgrade_populated_store() {
        let mut conn = test_connection_through_migration(600);
        conn.execute_batch(
            "PRAGMA foreign_keys=ON;
             INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
               VALUES(printf('%064x',1),'rust',0,1);
             INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
               VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),0,'building');
             INSERT INTO rust_summary_coordinate_families VALUES(1,'placement_impl',zeroblob(32));
             INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
               VALUES(printf('%064x',1),'rust',0,zeroblob(32),1,1);
             DELETE FROM workspace_selection_epochs;",
        ).unwrap();
        migrate(&mut conn).unwrap();
        verify_upgraded_store(&conn, Path::new("rust-selection-epoch-0601")).unwrap();
        let sql = POST_BASELINE_MIGRATIONS
            .iter()
            .find(|migration| migration.version == 601)
            .unwrap()
            .sql;
        let names: Vec<_> = sql
            .lines()
            .filter_map(|line| line.strip_prefix("CREATE TRIGGER "))
            .map(|line| line.split_whitespace().next().unwrap())
            .collect();
        assert_eq!(names.len(), 19); // Eighteen new triggers and one replacement.
        for name in names {
            assert_eq!(
                conn.query_row(
                    "SELECT count(*) FROM main.sqlite_schema WHERE type='trigger' AND name=?1",
                    [name],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
                1,
                "{name}"
            );
        }
        conn.execute("DELETE FROM rust_summary_coordinate_families WHERE summary_id=1 AND family='placement_impl'", []).unwrap();
        assert_eq!(conn.query_row("SELECT epoch FROM workspace_selection_epochs WHERE workspace_id=printf('%064x',1) AND lang='rust' AND generation=0 AND revision=1", [], |row| row.get::<_, i64>(0)).unwrap(), 1);
    }

    #[test]
    fn rust_implicit_prelude_upgrade_preserves_unrecorded_module() {
        let mut conn = test_connection_through_migration(596);
        conn.execute_batch(
            "INSERT INTO blobs(id, blob_oid, lang, generation) VALUES(1, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0);
             INSERT INTO blob_meta(blob_id, lang, contains_tests, content_package, stored_unit_count, range_count, signature_count, signature_metadata_count, supertype_count, child_count, import_statement_count, type_identifier_count, source_facts_version, is_complete) VALUES(1, 'rust', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1, 0);
             INSERT INTO source_fact_manifests(blob_id, facts_version, source_bytes, occurrence_count, declaration_count, declaration_unit_count, node_count, role_count, occurrence_role_count, logical_rows, payload_bytes, publication_state)
               VALUES(1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 'building');
             INSERT INTO source_declarations(blob_id, declaration_id, occurrence_id, start_byte, end_byte, start_line, end_line, provenance)
               VALUES(1, 1, 0, 0, 1, 1, 1, 0);
             INSERT INTO source_rust_declaration_properties(blob_id, declaration_id, visibility, cfg_condition) VALUES(1, 1, 'private', 'true');
             INSERT INTO source_rust_manifests(blob_id, module_facts_version, root_occurrence_id, root_start_byte, root_end_byte, root_provenance, item_facts_version, logical_rows, payload_bytes, macro_facts_version, type_forms_version, macro_contexts_version, census_version, impl_count, boundary_count, arguments_version) VALUES(1, 1, 0, 0, 1, 0, 2, 1, 0, 1, 1, 1, 1, 0, 0, 1);
             INSERT INTO source_rust_module_declarations(blob_id, declaration_id, module_name, macro_use, test_gated) VALUES(1, 1, 'm', 0, 0);"
        ).unwrap();
        migrate(&mut conn).unwrap();
        verify_upgraded_store(&conn, Path::new("rust-module-implicit-prelude")).unwrap();
        let state: Option<i64> = conn.query_row(
            "SELECT implicit_prelude FROM source_rust_module_declarations WHERE blob_id=1 AND declaration_id=1",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(state, None);
    }

    #[test]
    fn structural_format_pairs_preserve_untagged_rows_and_fence_incompatible_readers() {
        use rusqlite::types::Value;

        const TAG: i64 = 1_i64 << 62;
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&mut conn).unwrap();
        migrate(&mut conn).unwrap();
        conn.execute(
            "INSERT INTO analysis_epochs(lang, epoch, generation) VALUES('java', 'same', 0)",
            [],
        )
        .unwrap();
        let add_blob = |conn: &Connection, oid: &str, version: i64| {
            conn.execute(
                "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, 'java', 0)",
                [oid],
            )
            .unwrap();
            let id = conn.last_insert_rowid();
            conn.execute("INSERT INTO blob_meta(blob_id, lang, contains_tests, content_package, stored_unit_count, range_count, signature_count, signature_metadata_count, supertype_count, child_count, import_statement_count, type_identifier_count, source_facts_version, is_complete) VALUES(?1, 'java', 0, '', 0, 0, 0, 0, 0, 0, 0, 0, ?2, 1)", rusqlite::params![id, version]).unwrap();
            id
        };
        let old = add_blob(&conn, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 61);
        conn.execute("INSERT INTO source_fact_manifests(blob_id, facts_version, source_bytes, occurrence_count, declaration_count, declaration_unit_count, node_count, role_count, occurrence_role_count, logical_rows, payload_bytes, publication_state) VALUES(?1, 61, 12, 0, 0, 0, 0, 0, 0, 1, 0, 'building')", [old]).unwrap();
        conn.execute("INSERT INTO source_structural_facts(blob_id, nodes, roles, occurrence_roles) VALUES(?1, jsonb('[123]'), jsonb('[]'), jsonb('[]'))", [old]).unwrap();
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1",
            [old],
        )
        .unwrap();

        verify_upgraded_store(&conn, Path::new("structural-format-current")).unwrap();
        let preserved: (i64, Option<Vec<u8>>, String) = conn.query_row(
            "SELECT m.facts_version, m.structural_format_identity, json(s.nodes) FROM source_fact_manifests m JOIN source_structural_facts s USING(blob_id) WHERE m.blob_id=?1",
            [old], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).unwrap();
        assert_eq!(preserved, (61, None, "[123]".to_owned()));
        assert!(
            check_supported_migration_version(&conn, CURRENT_MIGRATION_VERSION - 1)
                .unwrap_err()
                .contains("DatabaseTooFarAhead")
        );

        let tagged = add_blob(&conn, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", TAG + 61);
        let insert = "INSERT INTO source_fact_manifests(blob_id, facts_version, structural_format_identity, source_bytes, occurrence_count, declaration_count, declaration_unit_count, node_count, role_count, occurrence_role_count, logical_rows, payload_bytes, publication_state) VALUES(?1, ?2, ?3, 12, 0, 0, 0, 0, 0, 0, 1, 0, 'building')";
        for (version, identity) in [
            (61, Value::Blob(vec![1; 32])),
            (TAG, Value::Blob(vec![1; 32])),
            (TAG + 61, Value::Null),
            (TAG + 61, Value::Blob(vec![1; 31])),
            (TAG + 61, Value::Blob(vec![1; 33])),
            (TAG + 61, Value::Text("x".repeat(32))),
        ] {
            assert!(
                conn.execute(insert, rusqlite::params![tagged, version, identity])
                    .is_err(),
                "accepted bad version {version}"
            );
        }
        conn.execute(insert, rusqlite::params![tagged, TAG + 61, vec![1_u8; 32]])
            .unwrap();
        // Deliberately valid JSONB with an incompatible positional layout. The
        // old predicate must refuse it before a structural decoder sees it.
        conn.execute("INSERT INTO source_structural_facts(blob_id, nodes, roles, occurrence_roles) VALUES(?1, jsonb('[999]'), jsonb('[]'), jsonb('[]'))", [tagged]).unwrap();
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1",
            [tagged],
        )
        .unwrap();
        let old_sql = "SELECT count(*) FROM structural_source_manifests facts JOIN blob_meta meta ON meta.blob_id=facts.blob_id WHERE facts.blob_id=(SELECT id FROM blobs WHERE blob_oid=?1 AND lang='java' AND parse_variant=x'') AND facts.facts_version=?2 AND meta.is_complete=1 AND EXISTS (SELECT 1 FROM blobs active_blob LEFT JOIN analysis_epochs active_epoch ON active_epoch.lang=active_blob.lang WHERE active_blob.id=meta.blob_id AND active_blob.generation=COALESCE(active_epoch.generation, 0)) AND EXISTS (SELECT 1 FROM source_fact_readiness visibility WHERE visibility.blob_id=meta.blob_id AND visibility.available=1)";
        let count = |version| -> i64 {
            conn.query_row(
                old_sql,
                rusqlite::params!["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", version],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert_eq!(
            count(TAG + 61),
            1,
            "same-generation tagged row is otherwise readable"
        );
        assert_eq!(count(61), 0, "old reader refuses before decoding");
        assert!(conn.execute("UPDATE source_fact_manifests SET structural_format_identity=zeroblob(32) WHERE blob_id=?1", [tagged]).is_err());
        assert!(
            conn.execute(
                "UPDATE source_fact_manifests SET facts_version=61 WHERE blob_id=?1",
                [tagged]
            )
            .is_err()
        );
    }

    fn create_current_baseline_without_migration() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&mut conn).unwrap();
        conn.execute_batch(BASELINE_SCHEMA_SQL).unwrap();
        let tx = conn.transaction().unwrap();
        mint_publication_nonce(&tx).unwrap();
        tx.commit().unwrap();
        conn
    }

    fn create_legacy_cache(path: &Path) {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch("CREATE TABLE legacy_cache(value TEXT) STRICT;")
            .unwrap();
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
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: a squashed baseline rebuild skipped the publication nonce"
    )]
    fn baseline_rebuild_mints_a_durable_publication_nonce() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rebuild.sqlite");
        let mut conn = Connection::open(&path).unwrap();
        configure_connection(&mut conn).unwrap();
        conn.execute_batch("CREATE TABLE obsolete(value INTEGER);")
            .unwrap();
        assert_eq!(cache_migration_version(&conn).unwrap(), 0);
        migrate(&mut conn).unwrap();
        let nonce = publication_lineage::require_publication_nonce(&conn).unwrap();
        assert_eq!(
            cache_migration_version(&conn).unwrap(),
            CURRENT_MIGRATION_VERSION
        );
        assert!(
            !user_schema_objects(&conn)
                .unwrap()
                .iter()
                .any(|(_, name)| name == "obsolete")
        );
        let blob = insert_visibility_blob_fixture(&conn, "baseline-nonce", None, 1);
        let witness: i64 = conn
            .query_row(
                "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                [blob],
                |row| row.get(0),
            )
            .unwrap();
        assert!(witness > 0);
        drop(conn);
        let reopened = open_unified_connection(&path).unwrap();
        assert_eq!(
            publication_lineage::require_publication_nonce(&reopened).unwrap(),
            nonce
        );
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
    #[hardwon("#15021: existing active membership needs a generation during cache upgrade")]
    fn active_generation_migration_backfills_existing_publication() {
        let conn = create_current_baseline_without_migration();
        conn.execute("INSERT INTO semantic_pack_active_state(singleton, active_set_digest, updated_at) VALUES(1, ?1, 17)", ["a".repeat(64)]).unwrap();
        for migration in POST_BASELINE_MIGRATIONS {
            conn.execute_batch(migration.sql).unwrap();
        }
        let row: (String, i64, i64, i64) = conn.query_row("SELECT active_set_digest, updated_at, length(lineage), generation FROM semantic_pack_active_state", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))).unwrap();
        assert_eq!(row, ("a".repeat(64), 17, 16, 1));
        assert_eq!(
            schema_object_definitions(&conn).unwrap(),
            *CURRENT_SCHEMA_OBJECTS
        );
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
    #[brokk_bifrost_test_macros::hardwon(
        "#21670: legacy policy products lack a trustworthy read-byte bound"
    )]
    fn policy_unit_product_read_bytes_0608_preserves_legacy_rows() {
        let mut conn = test_connection_through_migration(607);
        conn.execute_batch("INSERT INTO policy_units(policy_semantic_hash,family,partition_kind,seed_rel_path,seed_blob_oid,configuration_fingerprint,active_model_set_hash,engine_epoch,completion,budget_mode,product_kind,read_set_digest,published_at,product) VALUES(printf('%064x',1),'test','whole','','',printf('%064x',2),printf('%064x',3),printf('%064x',4),'complete','exhaustive','rows',zeroblob(32),0,jsonb('{}'));").unwrap();
        migrate(&mut conn).unwrap();
        verify_upgraded_store(&conn, Path::new("policy-unit-product-read-bytes-0608")).unwrap();
        let bound: Option<i64> = conn
            .query_row("SELECT product_read_bytes FROM policy_units", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(bound, None);
        for invalid in [0, -1] {
            assert!(
                conn.execute("UPDATE policy_units SET product_read_bytes=?1", [invalid])
                    .is_err()
            );
        }
        conn.execute(
            "UPDATE policy_units SET product=jsonb('{\"ok\":true}'), product_read_bytes=128",
            [],
        )
        .unwrap();
        let (product, bound): (String, i64) = conn
            .query_row(
                "SELECT json(product), product_read_bytes FROM policy_units",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(product, "{\"ok\":true}");
        assert_eq!(bound, 128);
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
        "#22039: legacy semantic procedure rows upgrade with unknown ownership"
    )]
    fn go_procedure_builtins_migration_preserves_legacy_null() {
        let mut conn = test_connection_through_migration(605);
        conn.execute_batch("INSERT INTO blobs(id, blob_oid, lang, generation) VALUES (1, printf('%040x', 1), 'go', 1);
            INSERT INTO semantic_ir_publications(blob_id,lang,producer_epoch,content_digest,source_bytes,outcome,procedure_count,logical_rows,payload_bytes,publication_state,go_predeclared_builtins,texts,declaration_segments,locators)
            VALUES(1,'go','legacy',zeroblob(32),0,0,1,0,0,'complete',jsonb('[\"len\"]'),jsonb('[]'),jsonb('[]'),jsonb('[]'));
            INSERT INTO semantic_ir_procedures(blob_id,procedure,locator,lexical_parent,kind,is_async,is_generator,is_static,is_synthetic,invocation,dispatch_extensibility,call_boundary,receiver_binding,construction_return,source,evidence,has_declared_results,body)
            VALUES(1,0,0,NULL,0,0,0,0,0,0,0,0,0,0,0,0,0,jsonb('[]'));").unwrap();
        migrate(&mut conn).unwrap();
        verify_upgraded_store(&conn, Path::new("go-procedure-builtins-0607")).unwrap();
        let unknown: bool = conn.query_row("SELECT go_predeclared_builtins IS NULL FROM semantic_ir_procedures WHERE blob_id=1 AND procedure=0", [], |row| row.get(0)).unwrap();
        assert!(unknown);
        let epoch: String = conn
            .query_row(
                "SELECT producer_epoch FROM semantic_ir_publications WHERE blob_id=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(epoch, "legacy");
    }
}
