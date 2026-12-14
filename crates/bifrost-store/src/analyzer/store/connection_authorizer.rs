//! Connection authorizer composition/restoration, lazy per-connection inventory
//! trigger/DDL observation, and test read recording.
use brokk_bifrost_core::attribution::ConnectionTag;
use brokk_bifrost_core::cache_db::sql_profile::{connection_tag, on_connection_close};
use rusqlite::Connection;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};
#[cfg(test)]
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, Once, OnceLock};

type Guard = Arc<dyn for<'a> Fn(AuthContext<'a>) -> Authorization + Send + Sync>;

#[derive(Clone)]
struct GuardEntry {
    guard: Guard,
    inventory_observer: Option<Arc<InventoryAuthorizerObserver>>,
}

#[derive(Default)]
struct State {
    guards: HashMap<ConnectionTag, GuardEntry>,
    permanent_guards: HashMap<ConnectionTag, GuardEntry>,
}

const MODE_IDLE: u8 = 0;
const MODE_CONTEXT_PUBLICATION: u8 = 1;
const MODE_CONTEXT_REAUDIT: u8 = 2;
const MODE_CAPABILITY_SAVEPOINT: u8 = 3;
const MODE_CAPABILITY_REAUDIT: u8 = 4;

/// Lazily attached per-connection SQLite authorizer observer (#15495).
///
/// Installed on a physical connection ONLY the first time it enters
/// `with_context_publication_transaction`, `with_macro_frontier_temp_transaction`,
/// or `with_derive_helper_temp_transaction`, then kept attached for the
/// connection's lifetime so subsequent guarded operations never repeat
/// `sqlite3_set_authorizer` (which would expire every cached prepared statement
/// on the connection). Connections that never publish or stage guarded
/// capability savepoints install no authorizer at all.
///
/// While in `MODE_IDLE`, `observe` returns `Authorization::Allow` on its very
/// first instruction (one relaxed atomic load and branch, with zero hashing,
/// allocation, string handling, or locking).
pub(super) struct InventoryAuthorizerObserver {
    mode: AtomicU8,
    accounted_ddl_depth: AtomicUsize,
    context_authorizer_calls: AtomicU64,
    capability_authorizer_calls: AtomicU64,
    saw_untrusted_context_action: AtomicBool,
    saw_unaccounted_capability_ddl: AtomicBool,
}

pub(super) struct ObserverModeGuard<'a> {
    observer: &'a InventoryAuthorizerObserver,
    previous_mode: u8,
}

impl Drop for ObserverModeGuard<'_> {
    fn drop(&mut self) {
        self.observer
            .mode
            .store(self.previous_mode, Ordering::Relaxed);
    }
}

impl InventoryAuthorizerObserver {
    fn new() -> Self {
        Self {
            mode: AtomicU8::new(MODE_IDLE),
            accounted_ddl_depth: AtomicUsize::new(0),
            context_authorizer_calls: AtomicU64::new(0),
            capability_authorizer_calls: AtomicU64::new(0),
            saw_untrusted_context_action: AtomicBool::new(false),
            saw_unaccounted_capability_ddl: AtomicBool::new(false),
        }
    }

    pub(super) fn enter_accounted_ddl(&self) {
        self.accounted_ddl_depth.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn exit_accounted_ddl(&self) {
        self.accounted_ddl_depth.fetch_sub(1, Ordering::Relaxed);
    }

    pub(super) fn in_accounted_ddl(&self) -> bool {
        self.accounted_ddl_depth.load(Ordering::Relaxed) > 0
    }

    pub(super) fn sync_accounted_ddl_depth(&self, depth: usize) {
        self.accounted_ddl_depth.store(depth, Ordering::Relaxed);
    }

    pub(super) fn context_authorizer_calls(&self) -> u64 {
        self.context_authorizer_calls.load(Ordering::Relaxed)
    }

    pub(super) fn capability_authorizer_calls(&self) -> u64 {
        self.capability_authorizer_calls.load(Ordering::Relaxed)
    }

    pub(super) fn saw_untrusted_context_action(&self) -> bool {
        self.saw_untrusted_context_action.load(Ordering::Relaxed)
    }

    pub(super) fn saw_unaccounted_capability_ddl(&self) -> bool {
        self.saw_unaccounted_capability_ddl.load(Ordering::Relaxed)
    }

    /// Clears per-inventory verdict flags before returning a pooled connection
    /// to the reader pool. `ObserverModeGuard` already restores `MODE_IDLE` on
    /// every normal return, error, or panic; resetting here guarantees no
    /// leftover verdict or mode state can leak to a subsequent reader (#15495).
    pub(super) fn reset_for_pool_return(&self) {
        debug_assert_eq!(
            self.mode.load(Ordering::Relaxed),
            MODE_IDLE,
            "inventory authorizer observer must return to MODE_IDLE before pool checkin"
        );
        debug_assert_eq!(
            self.accounted_ddl_depth.load(Ordering::Relaxed),
            0,
            "accounted DDL depth must unwind to zero before pool checkin"
        );
        self.mode.store(MODE_IDLE, Ordering::Relaxed);
        self.accounted_ddl_depth.store(0, Ordering::Relaxed);
        self.saw_untrusted_context_action
            .store(false, Ordering::Relaxed);
        self.saw_unaccounted_capability_ddl
            .store(false, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn is_observe_only(&self) -> bool {
        self.mode.load(Ordering::Relaxed) == MODE_IDLE
    }

    pub(super) fn enter_context_publication(&self) -> ObserverModeGuard<'_> {
        let previous_mode = self.mode.swap(MODE_CONTEXT_PUBLICATION, Ordering::Relaxed);
        if previous_mode != MODE_CONTEXT_PUBLICATION {
            self.saw_untrusted_context_action
                .store(false, Ordering::Relaxed);
        }
        ObserverModeGuard {
            observer: self,
            previous_mode,
        }
    }

    pub(super) fn enter_context_reaudit(&self) -> ObserverModeGuard<'_> {
        let previous_mode = self.mode.swap(MODE_CONTEXT_REAUDIT, Ordering::Relaxed);
        ObserverModeGuard {
            observer: self,
            previous_mode,
        }
    }

    pub(super) fn enter_capability_savepoint(&self) -> ObserverModeGuard<'_> {
        let previous_mode = self.mode.swap(MODE_CAPABILITY_SAVEPOINT, Ordering::Relaxed);
        if previous_mode != MODE_CAPABILITY_SAVEPOINT {
            self.saw_unaccounted_capability_ddl
                .store(false, Ordering::Relaxed);
        }
        ObserverModeGuard {
            observer: self,
            previous_mode,
        }
    }

    pub(super) fn enter_capability_reaudit(&self) -> ObserverModeGuard<'_> {
        let previous_mode = self.mode.swap(MODE_CAPABILITY_REAUDIT, Ordering::Relaxed);
        ObserverModeGuard {
            observer: self,
            previous_mode,
        }
    }

    #[inline]
    fn observe(&self, ctx: &AuthContext<'_>) -> Authorization {
        let mode = self.mode.load(Ordering::Relaxed);
        if mode == MODE_IDLE {
            return Authorization::Allow;
        }
        self.observe_active(mode, ctx)
    }

    #[cold]
    fn observe_active(&self, mode: u8, ctx: &AuthContext<'_>) -> Authorization {
        match mode {
            MODE_CONTEXT_PUBLICATION => {
                self.context_authorizer_calls
                    .fetch_add(1, Ordering::Relaxed);
                if !context_publication_action_allowed(ctx) {
                    self.saw_untrusted_context_action
                        .store(true, Ordering::Relaxed);
                }
                Authorization::Allow
            }
            MODE_CONTEXT_REAUDIT => {
                self.context_authorizer_calls
                    .fetch_add(1, Ordering::Relaxed);
                if !context_publication_action_allowed(ctx) {
                    self.saw_untrusted_context_action
                        .store(true, Ordering::Relaxed);
                    // Deny during dry-run re-audit so prepare-time PRAGMAs such as
                    // `busy_timeout` cannot be reapplied to the connection.
                    return Authorization::Deny;
                }
                Authorization::Allow
            }
            MODE_CAPABILITY_SAVEPOINT
                if !self.in_accounted_ddl()
                    && is_capability_savepoint_ddl_or_boundary_action(ctx) =>
            {
                self.capability_authorizer_calls
                    .fetch_add(1, Ordering::Relaxed);
                self.saw_unaccounted_capability_ddl
                    .store(true, Ordering::Relaxed);
                Authorization::Allow
            }
            MODE_CAPABILITY_SAVEPOINT => {
                self.capability_authorizer_calls
                    .fetch_add(1, Ordering::Relaxed);
                Authorization::Allow
            }
            MODE_CAPABILITY_REAUDIT => {
                self.capability_authorizer_calls
                    .fetch_add(1, Ordering::Relaxed);
                if is_capability_savepoint_ddl_or_boundary_action(ctx) {
                    self.saw_unaccounted_capability_ddl
                        .store(true, Ordering::Relaxed);
                    return Authorization::Deny;
                }
                Authorization::Allow
            }
            _ => Authorization::Allow,
        }
    }
}

fn is_read_only_schema_or_data_version_pragma(
    pragma_name: &str,
    pragma_value: Option<&str>,
) -> bool {
    pragma_value.is_none()
        && (pragma_name.eq_ignore_ascii_case("data_version")
            || pragma_name.eq_ignore_ascii_case("schema_version"))
}

fn is_capability_savepoint_ddl_or_boundary_action(ctx: &AuthContext<'_>) -> bool {
    match ctx.action {
        AuthAction::Insert { .. }
        | AuthAction::Update { .. }
        | AuthAction::Delete { .. }
        | AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive
        | AuthAction::Savepoint { .. } => false,
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } => !is_read_only_schema_or_data_version_pragma(pragma_name, pragma_value),
        _ => true,
    }
}

fn context_publication_action_allowed(ctx: &AuthContext<'_>) -> bool {
    if ctx.accessor.is_some() {
        return false;
    }
    match ctx.action {
        // An insert into a context table is accepted as a private append.
        // That holds only because every context writer is a plain INSERT
        // under the publication's freshly minted token: SQLite reports no
        // authorizer action for the row an `OR REPLACE` or `ON CONFLICT`
        // clause deletes, so such a writer could replace an earlier, immutable
        // publication unseen. Writers must not add a conflict clause; see
        // `resolution_stage/context.rs` and its
        // `context_writers_have_no_conflict_clause` test.
        AuthAction::Insert { table_name } => {
            ctx.database_name == Some("temp")
                && (table_name.eq_ignore_ascii_case("selected_resolution_contexts")
                    || table_name.eq_ignore_ascii_case("selected_resolution_context_paths"))
        }
        // A rollback to a savepoint discards rows the publication already
        // wrote while SQLite's change count keeps them, so a publication that
        // rolls back inside its callback and then commits is not clean.
        AuthAction::Savepoint { operation, .. } => operation != TransactionOperation::Rollback,
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => true,
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } => is_read_only_schema_or_data_version_pragma(pragma_name, pragma_value),
        _ => false,
    }
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();
fn state() -> &'static Mutex<State> {
    STATE.get_or_init(|| Mutex::new(State::default()))
}

fn with_state<T>(f: impl FnOnce(&mut State) -> T) -> T {
    static REGISTER: Once = Once::new();
    REGISTER.call_once(|| on_connection_close(clear_connection));
    f(&mut state().lock().expect("authorizer state poisoned"))
}

fn clear_connection(tag: ConnectionTag) {
    let mut state = state().lock().expect("authorizer state poisoned");
    state.guards.remove(&tag);
    state.permanent_guards.remove(&tag);
}

#[cfg(any(debug_assertions, test, feature = "test-support"))]
pub(super) fn install_writer_guard(
    conn: &Connection,
    guard: for<'a> fn(ConnectionTag, AuthContext<'a>) -> Authorization,
) {
    // In-memory fixture connections also need a lifetime-safe registry key.
    if connection_tag(conn).is_none() {
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_durable(conn);
    }
    let tag = connection_tag(conn).expect("writer connections have a catalog tag");
    install_guard(
        conn,
        GuardEntry {
            guard: Arc::new(move |ctx| guard(tag, ctx)),
            inventory_observer: None,
        },
    )
    .expect("install sealed-family authorizer");
}

fn install_guard(conn: &Connection, entry: GuardEntry) -> rusqlite::Result<()> {
    // In-memory fixture connections also need a lifetime-safe registry key.
    if connection_tag(conn).is_none() {
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_durable(conn);
    }
    let callback = Arc::clone(&entry.guard);
    conn.authorizer(Some(move |ctx: AuthContext<'_>| callback(ctx)))?;
    if let Some(tag) = connection_tag(conn) {
        with_state(|state| {
            state.guards.insert(tag, entry);
        });
    }
    Ok(())
}

/// Returns the already-installed [`InventoryAuthorizerObserver`] on `conn`
/// without installing a SQLite authorizer if none is present.
pub(super) fn existing_inventory_observer(
    conn: &Connection,
) -> Option<Arc<InventoryAuthorizerObserver>> {
    connection_tag(conn).and_then(|tag| {
        with_state(|state| {
            state
                .guards
                .get(&tag)
                .and_then(|entry| entry.inventory_observer.clone())
        })
    })
}

/// Ensure the permanent [`InventoryAuthorizerObserver`] is installed once on
/// `conn`, returning the existing observer without calling
/// `sqlite3_set_authorizer` again on subsequent checkouts or guarded
/// transactions.
pub(super) fn ensure_inventory_observer(
    conn: &Connection,
) -> rusqlite::Result<Arc<InventoryAuthorizerObserver>> {
    if let Some(existing) = existing_inventory_observer(conn) {
        return Ok(existing);
    }
    let previous =
        connection_tag(conn).and_then(|tag| with_state(|state| state.guards.get(&tag).cloned()));
    let observer = Arc::new(InventoryAuthorizerObserver::new());
    let observer_cb = Arc::clone(&observer);
    let previous_guard = previous.map(|entry| entry.guard);
    install_guard(
        conn,
        GuardEntry {
            guard: Arc::new(move |ctx| {
                let auth = observer_cb.observe(&ctx);
                if auth != Authorization::Allow {
                    return auth;
                }
                previous_guard
                    .as_ref()
                    .map_or(Authorization::Allow, |guard| guard(ctx))
            }),
            inventory_observer: Some(Arc::clone(&observer)),
        },
    )?;
    Ok(observer)
}

#[cfg(test)]
pub(super) fn has_inventory_observer(conn: &Connection) -> bool {
    existing_inventory_observer(conn).is_some()
}

pub(super) fn compose_guard(
    conn: &Connection,
    guard: impl for<'a> Fn(AuthContext<'a>) -> Authorization + Send + Sync + 'static,
) -> rusqlite::Result<()> {
    let previous =
        connection_tag(conn).and_then(|tag| with_state(|state| state.guards.get(&tag).cloned()));
    let inventory_observer = previous
        .as_ref()
        .and_then(|entry| entry.inventory_observer.clone());
    let previous_guard = previous.map(|entry| entry.guard);
    install_guard(
        conn,
        GuardEntry {
            guard: Arc::new(move |ctx| {
                let result = guard(ctx);
                if result == Authorization::Allow {
                    previous_guard
                        .as_ref()
                        .map_or(Authorization::Allow, |guard| guard(ctx))
                } else {
                    result
                }
            }),
            inventory_observer,
        },
    )
}

/// Install a connection-lifetime guard that test cleanup must preserve.
pub(super) fn install_permanent_guard(
    conn: &Connection,
    guard: impl for<'a> Fn(AuthContext<'a>) -> Authorization + Send + Sync + 'static,
) -> rusqlite::Result<()> {
    compose_guard(conn, guard)?;
    let tag = connection_tag(conn).expect("a guarded connection has a catalog tag");
    with_state(|state| {
        let entry = state.guards.get(&tag).expect("installed guard").clone();
        assert!(state.permanent_guards.insert(tag, entry).is_none());
    });
    Ok(())
}

/// Restore the composed authorizer even on an early return or unwind.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn without_member_blob_reads<T>(conn: &Connection, derive: impl FnOnce() -> T) -> T {
    let _restore = restore_guard_on_drop(conn);
    compose_guard(conn, |ctx| match ctx.action {
        AuthAction::Read {
            table_name: "resolution_unit_summary_members",
            column_name: "blob_id",
        } => Authorization::Deny,
        _ => Authorization::Allow,
    })
    .expect("install member blob read guard");
    derive()
}

/// Add a test assertion without replacing the sealed-family owner's guard.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn with_test_authorizer<T>(
    conn: &mut Connection,
    authorize: impl for<'a> FnMut(AuthContext<'a>) -> Authorization + Send + 'static,
    action: impl FnOnce(&mut Connection) -> T,
) -> T {
    let previous =
        connection_tag(conn).and_then(|tag| with_state(|state| state.guards.get(&tag).cloned()));
    let inherited = previous.as_ref().map(|entry| Arc::clone(&entry.guard));
    let mut authorize = authorize;
    conn.authorizer(Some(move |context: AuthContext<'_>| {
        if let Some(guard) = &inherited
            && guard(context) == Authorization::Deny
        {
            return Authorization::Deny;
        }
        authorize(context)
    }))
    .expect("install test write authorizer");
    struct Restore<'a> {
        conn: &'a mut Connection,
        previous: Option<GuardEntry>,
    }
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            if let Some(entry) = self.previous.take() {
                install_guard(self.conn, entry).expect("restore writer authorizer");
            } else {
                self.conn
                    .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
                    .expect("remove test writer authorizer");
            }
        }
    }
    let restore = Restore { conn, previous };
    let value = action(restore.conn);
    drop(restore);
    value
}

/// Functions whose value is a function of their SQL arguments alone, so a
/// statement that calls them reads nothing beyond its recorded tables. Any
/// other function (`random()`, `changes()`, the date and time functions, which
/// accept `'now'`, a side-effecting or environment-reading function a
/// connection registers) makes the statement's read set invalid. The Bifrost
/// entries are the scalar functions the store registers as
/// `SQLITE_DETERMINISTIC` whose bodies read only their arguments; a function
/// registered later is refused until it is checked and listed here.
#[cfg(test)]
const DETERMINISTIC_FUNCTIONS: &[&str] = &[
    // SQLite core scalar functions.
    "abs",
    "char",
    "coalesce",
    "concat",
    "concat_ws",
    "format",
    "glob",
    "hex",
    "ifnull",
    "iif",
    "instr",
    "length",
    "like",
    "likelihood",
    "likely",
    "lower",
    "ltrim",
    "max",
    "min",
    "nullif",
    "octet_length",
    "printf",
    "quote",
    "replace",
    "round",
    "rtrim",
    "sign",
    "soundex",
    "substr",
    "substring",
    "trim",
    "typeof",
    "unhex",
    "unicode",
    "unlikely",
    "upper",
    "zeroblob",
    // SQLite aggregate and window functions.
    "avg",
    "count",
    "group_concat",
    "string_agg",
    "sum",
    "total",
    "row_number",
    "rank",
    "dense_rank",
    "percent_rank",
    "cume_dist",
    "ntile",
    "lag",
    "lead",
    "first_value",
    "last_value",
    "nth_value",
    // SQLite JSON functions and operators.
    "json",
    "jsonb",
    "json_array",
    "jsonb_array",
    "json_array_length",
    "json_error_position",
    "json_extract",
    "jsonb_extract",
    "json_insert",
    "jsonb_insert",
    "json_object",
    "jsonb_object",
    "json_patch",
    "jsonb_patch",
    "json_pretty",
    "json_quote",
    "json_remove",
    "jsonb_remove",
    "json_replace",
    "jsonb_replace",
    "json_set",
    "jsonb_set",
    "json_type",
    "json_valid",
    "json_group_array",
    "jsonb_group_array",
    "json_group_object",
    "jsonb_group_object",
    "json_each",
    "jsonb_each",
    "json_tree",
    "jsonb_tree",
    "->",
    "->>",
    // Bifrost scalar functions (rust_crates.rs, rust_crate_derivation.rs,
    // resolution_lexical.rs, go_unit_summaries.rs).
    "cr_parent",
    "cr_join",
    "cr_module_candidate",
    "cr_module_candidates",
    "cr_module_file_dir",
    "cr_authority_namespace",
    "cr_authority_cfg",
    "cr_cfg",
    "cr_lookup_digest",
    "cr_visibility",
    "cr_visibility_segments",
    "cr_restriction",
    "resolution_node_identity",
    "bifrost_go_unit_key",
    "bifrost_go_profile_read_key",
];

#[cfg(test)]
fn with_read_recorder<T>(conn: &Connection, prepare: impl FnOnce(&Arc<Mutex<Reads>>) -> T) -> T {
    let tag = connection_tag(conn);
    let previous = tag.and_then(|tag| with_state(|state| state.guards.get(&tag).cloned()));
    let reads = Arc::new(Mutex::new(Reads::default()));
    let sink = Arc::clone(&reads);
    // sqlite3_set_authorizer expires the connection's prepared statements, so
    // its next use re-prepares them. The read-set cache exists to avoid
    // repeating that for a statement text already classified.
    compose_guard(conn, move |ctx: AuthContext<'_>| {
        let mut reads = sink.lock().expect("read authorizer poisoned");
        if let Some(accessor) = ctx.accessor {
            reads.accessors.insert(accessor.to_owned());
        }
        match ctx.action {
            AuthAction::Read { table_name, .. } => {
                reads.tables.insert((
                    ctx.database_name.unwrap_or("").to_owned(),
                    table_name.to_owned(),
                ));
            }
            AuthAction::Select | AuthAction::Recursive => {}
            AuthAction::Function { function_name }
                if DETERMINISTIC_FUNCTIONS
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(function_name)) => {}
            // The read-only version PRAGMAs read no table. Their values only
            // key freshness checks and memos, and that is sound only while
            // every such memo lives no longer than one operation: a rollback
            // can bring a schema version back over a different TEMP schema,
            // so no value may be compared across one. The gap-detail memo key
            // takes its stamp once per stage read (reset at every stage
            // begin, end and pause) and the memo is owned by the selected
            // inventory, so it dies with the operation; the retained
            // selection's stamp is never current after a lost stage.
            AuthAction::Pragma {
                pragma_name,
                pragma_value,
            } if pragma_value.is_none()
                && matches!(
                    (ctx.database_name, pragma_name),
                    (Some("main"), "data_version" | "schema_version")
                        | (Some("temp"), "schema_version")
                ) => {}
            AuthAction::Insert { table_name } => {
                reads.writes.insert((
                    ctx.database_name.unwrap_or("").to_owned(),
                    table_name.to_owned(),
                ));
            }
            AuthAction::Update { table_name, .. } => {
                reads.writes.insert((
                    ctx.database_name.unwrap_or("").to_owned(),
                    table_name.to_owned(),
                ));
            }
            AuthAction::Delete { table_name } => {
                reads.writes.insert((
                    ctx.database_name.unwrap_or("").to_owned(),
                    table_name.to_owned(),
                ));
            }
            AuthAction::Transaction { .. } | AuthAction::Savepoint { .. } => {}
            _ => reads.invalid = true,
        }
        Authorization::Allow
    })
    .expect("install read recorder");
    struct Restore<'a>(&'a Connection, Option<GuardEntry>);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            if let Some(entry) = self.1.take() {
                install_guard(self.0, entry).expect("restore writer guard");
            } else {
                self.0
                    .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
                    .expect("remove read recorder");
                if let Some(tag) = connection_tag(self.0) {
                    with_state(|state| {
                        state.guards.remove(&tag);
                    });
                }
            }
        }
    }
    let restore = Restore(conn, previous);
    let value = prepare(&reads);
    drop(restore);
    value
}

#[cfg(test)]
#[derive(Default)]
struct Reads {
    tables: BTreeSet<(String, String)>,
    writes: BTreeSet<(String, String)>,
    /// The inner-most trigger or view each action came from.
    accessors: BTreeSet<String>,
    invalid: bool,
}

#[cfg(test)]
pub(super) fn record_accesses(
    conn: &Connection,
    sql: &str,
) -> (BTreeSet<String>, BTreeSet<String>) {
    with_read_recorder(conn, |sink| {
        conn.prepare(sql).unwrap();
        let reads = sink.lock().unwrap();
        (
            reads
                .tables
                .iter()
                .map(|(_, table)| table.clone())
                .collect(),
            reads
                .writes
                .iter()
                .map(|(_, table)| table.clone())
                .collect(),
        )
    })
}

#[cfg(any(test, feature = "test-support"))]
pub(super) struct Restore<'a>(&'a Connection, Option<GuardEntry>);
#[cfg(any(test, feature = "test-support"))]
impl Drop for Restore<'_> {
    fn drop(&mut self) {
        if let Some(entry) = self.1.take() {
            install_guard(self.0, entry).expect("restore connection authorizer");
        } else {
            self.0
                .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
                .expect("remove connection authorizer");
            if let Some(tag) = connection_tag(self.0) {
                with_state(|state| {
                    state.guards.remove(&tag);
                });
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn restore_guard_on_drop(conn: &Connection) -> Restore<'_> {
    let previous =
        connection_tag(conn).and_then(|tag| with_state(|state| state.guards.get(&tag).cloned()));
    Restore(conn, previous)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn clear_test_authorizer(conn: &Connection) -> rusqlite::Result<()> {
    let tag = connection_tag(conn);
    let permanent =
        tag.and_then(|tag| with_state(|state| state.permanent_guards.get(&tag).cloned()));
    if let Some(entry) = permanent {
        return install_guard(conn, entry);
    }
    conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)?;
    if let Some(tag) = tag {
        with_state(|state| {
            state.guards.remove(&tag);
        });
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn clear_fixture_authorizer(conn: &Connection) {
    clear_test_authorizer(conn).expect("clear fixture authorizer");
}
