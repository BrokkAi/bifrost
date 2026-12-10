//! SQL tracing shared by engine tests and tool-surface performance regressions.

#[cfg(any(test, feature = "test-support"))]
use super::super::AnalyzerStore;

#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork;

#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

use std::cell::RefCell;

#[cfg(any(test, feature = "test-support"))]
use std::collections::BTreeMap;

use std::sync::Mutex;

use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

#[derive(Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct ProductionSelectedSqlCost {
    pub statements: Vec<String>,
    /// Rows decoded by the execution at the same index in `statements`.
    /// Each SQLite statement pointer identifies its latest traced execution,
    /// so an outer cursor retains its row ownership while nested statements
    /// execute. Reusing a statement pointer starts a new execution entry.
    #[doc(hidden)]
    pub rows_by_statement: Vec<usize>,
    /// SQLite schema parsing emits ROW for an internal statement with no SQL
    /// text and hence no STMT event. Keep these rows explicit, never assigned
    /// to the outer DDL or a recycled statement pointer.
    #[doc(hidden)]
    pub internal_schema_rows: usize,
    #[doc(hidden)]
    pub decoded_rows: usize,
}

#[cfg(any(test, feature = "test-support"))]
impl ProductionSelectedSqlCost {
    #[doc(hidden)]
    pub fn statement_count(&self) -> usize {
        self.statements.len()
    }

    /// Decoded rows and executions grouped by statement text, most rows first.
    #[doc(hidden)]
    pub fn rows_by_shape(&self) -> Vec<(usize, usize, &str)> {
        assert_eq!(self.statements.len(), self.rows_by_statement.len());
        let mut totals: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for (sql, rows) in self.statements.iter().zip(self.rows_by_statement.iter()) {
            let entry = totals.entry(sql.as_str()).or_default();
            entry.0 += rows;
            entry.1 += 1;
        }
        let mut shapes = totals
            .into_iter()
            .map(|(sql, (rows, executions))| (rows, executions, sql))
            .collect::<Vec<_>>();
        if self.internal_schema_rows != 0 {
            shapes.push((
                self.internal_schema_rows,
                0,
                "<SQLite internal schema rows: no STMT event>",
            ));
        }
        assert_eq!(
            self.decoded_rows,
            self.rows_by_statement.iter().sum::<usize>() + self.internal_schema_rows
        );
        shapes.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.2.cmp(right.2)));
        shapes
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn point_read_freshness_groups(cost: &ProductionSelectedSqlCost) -> usize {
    // Each selected read group starts with one complete freshness triple.
    // Check that structure as well as the measured number of groups, including
    // callable-result projections and one wildcard page per 120 mounts.
    let groups = cost
        .statements
        .split(|sql| sql == "PRAGMA main.data_version")
        .skip(1)
        .collect::<Vec<_>>();
    assert!(
        !groups.is_empty(),
        "selected point search must emit freshness groups"
    );
    for (index, group) in groups.iter().enumerate() {
        assert_eq!(
            group.first().map(String::as_str),
            Some("PRAGMA main.schema_version"),
            "freshness group {index} must read main schema version: {groups:?}"
        );
        assert_eq!(
            group.get(1).map(String::as_str),
            Some("PRAGMA temp.schema_version"),
            "freshness group {index} must read temp schema version: {groups:?}"
        );
    }
    let freshness_groups = groups.len();
    // #19304's retained parallel selections are revalidated by a workspace
    // selection stamp (epoch + main/temp schema), which is not a data-version
    // freshness group. Its epoch and schema reads are not grouped by a
    // main.data_version statement.
    let selection_stamps = cost
        .statements
        .iter()
        .filter(|sql| sql.contains("FROM main.workspace_selection_epochs"))
        .count();
    // A readonly connection's schema lease captures the main schema version
    // plus a temp schema scan. The version read is schema bookkeeping rather
    // than one of this group's freshness triples.
    let schema_leases = cost
        .statements
        .iter()
        .filter(|sql| {
            sql.starts_with(
                "SELECT type, name, tbl_name, sql FROM temp.sqlite_schema ORDER BY type, name",
            )
        })
        .count();
    // Only the page containing the demanded lookup issues the keyed wildcard
    // probe. Empty foreign pages still perform their freshness checks.
    for pragma in [
        "PRAGMA main.data_version",
        "PRAGMA main.schema_version",
        "PRAGMA temp.schema_version",
    ] {
        let expected = match pragma {
            "PRAGMA main.data_version" => freshness_groups,
            "PRAGMA main.schema_version" => freshness_groups + selection_stamps + schema_leases,
            _ => freshness_groups + selection_stamps,
        };
        assert_eq!(
            cost.statements.iter().filter(|sql| *sql == pragma).count(),
            expected,
            "every emitted selected read group must have one {pragma} boundary"
        );
    }
    freshness_groups
}

struct ProductionSelectedSqlTraceContext {
    cost: Mutex<ProductionSelectedSqlCost>,
    executions: Mutex<crate::hash::HashMap<usize, usize>>,
    failed: AtomicBool,
}

impl Default for ProductionSelectedSqlTraceContext {
    fn default() -> Self {
        Self {
            cost: Mutex::new(ProductionSelectedSqlCost::default()),
            executions: Mutex::new(crate::hash::HashMap::default()),
            failed: AtomicBool::new(false),
        }
    }
}

thread_local! {
    static PRODUCTION_SELECTED_SQL_GUARD: RefCell<Option<brokk_bifrost_core::cache_db::sql_profile::ListenerGuard>> = const { RefCell::new(None) };
    static PRODUCTION_SELECTED_SQL_TRACE: RefCell<Option<std::sync::Arc<ProductionSelectedSqlTraceContext>>> =
        const { RefCell::new(None) };
    #[cfg(any(test, feature = "test-support"))]
    static TRACE_CONTEXT_PUBLICATION_WORK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static TRACE_SELECTED_MOUNT_CALLERS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

// Scoped to the scaling diagnostic; unwind also restores the callback policy.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct SelectedMountCallerTrace;

#[cfg(any(test, feature = "test-support"))]
impl SelectedMountCallerTrace {
    #[doc(hidden)]
    pub fn begin() -> Self {
        TRACE_SELECTED_MOUNT_CALLERS.with(|enabled| assert!(!enabled.replace(true)));
        Self
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for SelectedMountCallerTrace {
    fn drop(&mut self) {
        TRACE_SELECTED_MOUNT_CALLERS.with(|enabled| assert!(enabled.replace(false)));
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct ContextPublicationWorkTrace;

#[cfg(any(test, feature = "test-support"))]
impl ContextPublicationWorkTrace {
    #[doc(hidden)]
    pub fn begin() -> Self {
        TRACE_CONTEXT_PUBLICATION_WORK.with(|enabled| assert!(!enabled.replace(true)));
        Self
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for ContextPublicationWorkTrace {
    fn drop(&mut self) {
        TRACE_CONTEXT_PUBLICATION_WORK.with(|enabled| assert!(enabled.replace(false)));
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn context_publication_work(session: &ResolutionSession) -> Option<ReceiverAnalysisWork> {
    TRACE_CONTEXT_PUBLICATION_WORK.with(|enabled| enabled.get().then(|| session.finish(()).work()))
}

fn record_production_selected_sql(
    trace: &ProductionSelectedSqlTraceContext,
    event: brokk_bifrost_core::cache_db::sql_profile::ListenerEvent<'_>,
) {
    use brokk_bifrost_core::cache_db::sql_profile::ListenerEvent;
    let result = std::panic::catch_unwind(|| match event {
        ListenerEvent::Statement { statement, sql } => {
            let sql = sql
                .expect("SQLite statement trace must name SQL")
                .to_owned();
            if TRACE_SELECTED_MOUNT_CALLERS.with(std::cell::Cell::get)
                && sql.starts_with("SELECT mount_ordinal,fragment_id,workspace_id")
                && sql.contains("FROM temp.selected_resolution_mounts WHERE mount_ordinal=?1")
            {
                eprintln!(
                    "selected mount-record caller: {}",
                    std::backtrace::Backtrace::force_capture()
                );
            }
            let mut cost = trace.cost.lock().expect("production SQL trace cost lock");
            let mut executions = trace
                .executions
                .lock()
                .expect("production SQL trace executions lock");
            executions.insert(statement, cost.statements.len());
            cost.statements.push(sql);
            cost.rows_by_statement.push(0);
        }
        ListenerEvent::Row { statement, sql } => {
            let mut cost = trace.cost.lock().expect("production SQL trace cost lock");
            cost.decoded_rows = cost
                .decoded_rows
                .checked_add(1)
                .expect("production selected decoded row count fits usize");
            if let Some(sql) = sql {
                let execution = trace
                    .executions
                    .lock()
                    .expect("production SQL trace executions lock")
                    .get(&statement)
                    .copied()
                    .unwrap_or_else(|| {
                        panic!("a named row requires its traced execution: {sql:?}")
                    });
                cost.rows_by_statement[execution] += 1;
            } else {
                cost.internal_schema_rows += 1;
            }
        }
        ListenerEvent::Profile { .. } => {}
    });
    if result.is_err() {
        trace.failed.store(true, Ordering::SeqCst);
    }
}

#[doc(hidden)]
pub fn begin_production_selected_sql_trace_on_connection(connection: &rusqlite::Connection) {
    let context = std::sync::Arc::new(ProductionSelectedSqlTraceContext::default());
    PRODUCTION_SELECTED_SQL_TRACE.with(|slot| {
        assert!(
            slot.borrow_mut()
                .replace(std::sync::Arc::clone(&context))
                .is_none(),
            "production selected SQL trace cannot nest"
        );
    });
    let guard = brokk_bifrost_core::cache_db::sql_profile::attach_listener(
        connection,
        std::sync::Arc::new(move |event| {
            record_production_selected_sql(&context, event);
        }),
    );
    PRODUCTION_SELECTED_SQL_GUARD.with(|slot| assert!(slot.borrow_mut().replace(guard).is_none()));
}

#[doc(hidden)]
pub fn finish_production_selected_sql_trace_on_connection(
    _connection: &rusqlite::Connection,
) -> ProductionSelectedSqlCost {
    PRODUCTION_SELECTED_SQL_GUARD.with(|slot| assert!(slot.borrow_mut().take().is_some()));
    let cost = checkpoint_production_selected_sql_trace();
    PRODUCTION_SELECTED_SQL_TRACE.with(|slot| {
        slot.borrow_mut()
            .take()
            .expect("production selected SQL trace must be active");
    });
    cost
}

#[cfg(test)]
#[test]
fn production_selected_sql_trace_attributes_nested_cursor_rows() {
    let connection = rusqlite::Connection::open_in_memory().unwrap();
    begin_production_selected_sql_trace_on_connection(&connection);
    // The table has one schema entry and no implicit index. SQLite's
    // OP_ParseSchema reads that entry through a SQL-less internal statement.
    connection
        .execute_batch("CREATE TABLE trace_schema_probe(value INTEGER)")
        .unwrap();
    let schema = checkpoint_production_selected_sql_trace();
    let mut outer = connection
        .prepare("SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3")
        .unwrap();
    let mut inner = connection.prepare("SELECT 10 UNION ALL SELECT 20").unwrap();
    {
        let mut rows = outer.query([]).unwrap();
        while rows.next().unwrap().is_some() {
            let mut nested = inner.query([]).unwrap();
            while nested.next().unwrap().is_some() {}
        }
    }
    let nested = checkpoint_production_selected_sql_trace();
    {
        let mut rows = inner.query([]).unwrap();
        while rows.next().unwrap().is_some() {}
    }
    let repeated = finish_production_selected_sql_trace_on_connection(&connection);
    assert_eq!(schema.statement_count(), 1);
    assert_eq!(schema.rows_by_statement, [0]);
    assert_eq!(schema.internal_schema_rows, 1);
    assert_eq!(schema.decoded_rows, 1);
    assert_eq!(nested.internal_schema_rows, 0);
    assert_eq!(repeated.internal_schema_rows, 0);
    assert_eq!(nested.statement_count(), 4);
    assert_eq!(nested.decoded_rows, 9);
    assert_eq!(nested.rows_by_statement, [3, 2, 2, 2]);
    assert_eq!(repeated.statement_count(), 1);
    assert_eq!(repeated.decoded_rows, 2);
    assert_eq!(repeated.rows_by_statement, [2]);
}

// A trace records each matching checkout. Its listener is owned by that
// ReaderGuard until checkin; weak references allow finish to detach listeners
// from checkouts that are still active without extending their lifetime.
#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) type CheckoutTraceListener =
    std::sync::Arc<Mutex<Option<brokk_bifrost_core::cache_db::sql_profile::ListenerGuard>>>;

#[cfg(any(test, feature = "test-support"))]
struct ArmedTrace {
    context: std::sync::Arc<ProductionSelectedSqlTraceContext>,
    listeners: Mutex<
        Vec<
            std::sync::Weak<
                Mutex<Option<brokk_bifrost_core::cache_db::sql_profile::ListenerGuard>>,
            >,
        >,
    >,
}

#[cfg(any(test, feature = "test-support"))]
impl ArmedTrace {
    fn detach(&self) -> bool {
        let mut listeners = self
            .listeners
            .lock()
            .expect("armed trace listeners poisoned");
        let attached = !listeners.is_empty();
        for listener in listeners.drain(..) {
            if let Some(listener) = listener.upgrade() {
                listener
                    .lock()
                    .expect("checkout trace listener poisoned")
                    .take();
            }
        }
        attached
    }
}

#[cfg(any(test, feature = "test-support"))]
fn armed_traces() -> &'static Mutex<crate::hash::HashMap<usize, std::sync::Arc<ArmedTrace>>> {
    static TRACES: std::sync::OnceLock<
        Mutex<crate::hash::HashMap<usize, std::sync::Arc<ArmedTrace>>>,
    > = std::sync::OnceLock::new();
    TRACES.get_or_init(Default::default)
}

#[cfg(any(test, feature = "test-support"))]
fn general_armed_traces() -> &'static Mutex<crate::hash::HashMap<usize, std::sync::Arc<ArmedTrace>>>
{
    static TRACES: std::sync::OnceLock<
        Mutex<crate::hash::HashMap<usize, std::sync::Arc<ArmedTrace>>>,
    > = std::sync::OnceLock::new();
    TRACES.get_or_init(Default::default)
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn attach_general_armed_trace(
    store: &AnalyzerStore,
    connection: &rusqlite::Connection,
) -> Option<CheckoutTraceListener> {
    attach_trace(general_armed_traces(), store, connection)
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn attach_armed_trace(
    store: &AnalyzerStore,
    connection: &rusqlite::Connection,
) -> Option<CheckoutTraceListener> {
    attach_trace(armed_traces(), store, connection)
}

#[cfg(any(test, feature = "test-support"))]
fn attach_trace(
    registry: &Mutex<crate::hash::HashMap<usize, std::sync::Arc<ArmedTrace>>>,
    store: &AnalyzerStore,
    connection: &rusqlite::Connection,
) -> Option<CheckoutTraceListener> {
    let traces = registry.lock().expect("armed trace registry poisoned");
    let trace = traces.get(&(store as *const AnalyzerStore as usize))?;
    let context = std::sync::Arc::clone(&trace.context);
    let listener = brokk_bifrost_core::cache_db::sql_profile::attach_listener(
        connection,
        std::sync::Arc::new(move |event| record_production_selected_sql(&context, event)),
    );
    let listener = std::sync::Arc::new(Mutex::new(Some(listener)));
    trace
        .listeners
        .lock()
        .expect("armed trace listeners poisoned")
        .push(std::sync::Arc::downgrade(&listener));
    Some(listener)
}

/// Unregisters and detaches even if the traced operation unwinds.
#[cfg(any(test, feature = "test-support"))]
pub struct ProductionSelectedSqlTraceScope<'a> {
    store: &'a AnalyzerStore,
    trace: std::sync::Arc<ArmedTrace>,
    registry: &'static Mutex<crate::hash::HashMap<usize, std::sync::Arc<ArmedTrace>>>,
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(any(test, feature = "test-support"))]
impl ProductionSelectedSqlTraceScope<'_> {
    /// Certify a cancelled operation never checked out a resolution connection.
    pub fn assert_no_resolution_checkout(self) {
        let no_checkout = self
            .trace
            .listeners
            .lock()
            .expect("armed trace listeners poisoned")
            .is_empty();
        assert!(
            no_checkout,
            "cancelled operation checked out a resolution connection"
        );
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for ProductionSelectedSqlTraceScope<'_> {
    fn drop(&mut self) {
        let key = self.store as *const AnalyzerStore as usize;
        let mut traces = self.registry.lock().expect("armed trace registry poisoned");
        if traces
            .get(&key)
            .is_some_and(|trace| std::sync::Arc::ptr_eq(trace, &self.trace))
        {
            traces.remove(&key);
            self.trace.detach();
            PRODUCTION_SELECTED_SQL_TRACE.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn begin_production_selected_sql_trace(
    store: &AnalyzerStore,
) -> ProductionSelectedSqlTraceScope<'_> {
    begin_armed_trace(store, armed_traces())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn begin_production_general_sql_trace(
    store: &AnalyzerStore,
) -> ProductionSelectedSqlTraceScope<'_> {
    begin_armed_trace(store, general_armed_traces())
}

#[cfg(any(test, feature = "test-support"))]
fn begin_armed_trace<'a>(
    store: &'a AnalyzerStore,
    registry: &'static Mutex<crate::hash::HashMap<usize, std::sync::Arc<ArmedTrace>>>,
) -> ProductionSelectedSqlTraceScope<'a> {
    PRODUCTION_SELECTED_SQL_TRACE.with(|slot| {
        assert!(
            slot.borrow().is_none(),
            "production selected SQL trace cannot nest"
        );
    });
    let context = std::sync::Arc::new(ProductionSelectedSqlTraceContext::default());
    let trace = std::sync::Arc::new(ArmedTrace {
        context: std::sync::Arc::clone(&context),
        listeners: Mutex::new(Vec::new()),
    });
    let inserted = {
        let mut traces = registry.lock().expect("armed trace registry poisoned");
        match traces.entry(store as *const AnalyzerStore as usize) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(std::sync::Arc::clone(&trace));
                true
            }
            std::collections::hash_map::Entry::Occupied(_) => false,
        }
    };
    assert!(inserted, "store already has an armed SQL trace");
    PRODUCTION_SELECTED_SQL_TRACE.with(|slot| {
        *slot.borrow_mut() = Some(context);
    });
    ProductionSelectedSqlTraceScope {
        store,
        trace,
        registry,
        _thread: std::marker::PhantomData,
    }
}

#[doc(hidden)]
pub fn checkpoint_production_selected_sql_trace() -> ProductionSelectedSqlCost {
    // Callers checkpoint after closing cursors. No execution crosses a checkpoint.
    PRODUCTION_SELECTED_SQL_TRACE.with(|slot| {
        let slot = slot.borrow();
        let trace = slot
            .as_deref()
            .expect("production selected SQL trace must be active");
        let failed = trace.failed.swap(false, Ordering::SeqCst);
        let mut cost = trace.cost.lock().expect("production SQL trace cost lock");
        let mut executions = trace
            .executions
            .lock()
            .expect("production SQL trace executions lock");
        *executions = crate::hash::HashMap::default();
        let result = std::mem::take(&mut *cost);
        assert!(!failed, "production selected SQL trace callback panicked");
        result
    })
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn finish_production_selected_sql_trace(store: &AnalyzerStore) -> ProductionSelectedSqlCost {
    finish_armed_trace(
        store,
        armed_traces(),
        "armed SQL trace did not attach to a resolution connection",
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn finish_production_general_sql_trace(store: &AnalyzerStore) -> ProductionSelectedSqlCost {
    finish_armed_trace(
        store,
        general_armed_traces(),
        "armed SQL trace did not attach to a general reader",
    )
}

#[cfg(any(test, feature = "test-support"))]
fn finish_armed_trace(
    store: &AnalyzerStore,
    registry: &Mutex<crate::hash::HashMap<usize, std::sync::Arc<ArmedTrace>>>,
    missing: &str,
) -> ProductionSelectedSqlCost {
    let trace = registry
        .lock()
        .expect("armed trace registry poisoned")
        .remove(&(store as *const AnalyzerStore as usize))
        .expect("store has no armed SQL trace");
    let attached = trace.detach();
    // The registry entry is already gone. Clear the thread-local trace even
    // when checkpoint reports a callback failure and unwinds.
    struct ClearThreadTrace;
    impl Drop for ClearThreadTrace {
        fn drop(&mut self) {
            PRODUCTION_SELECTED_SQL_TRACE.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }
    let _clear = ClearThreadTrace;
    let cost = checkpoint_production_selected_sql_trace();
    assert!(attached, "{missing}");
    cost
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "fb100cc837e6: a callback failure left the trace slot armed after finish"
)]
fn failed_trace_finish_allows_another_trace() {
    use brokk_bifrost_core::cache_db::sql_profile::ListenerEvent;
    let store = AnalyzerStore::open_ephemeral().unwrap();
    for general in [false, true] {
        let scope = if general {
            begin_production_general_sql_trace(&store)
        } else {
            begin_production_selected_sql_trace(&store)
        };
        // The listener rejects a named statement event without SQL and records
        // the callback failure rather than allowing the panic across SQLite.
        record_production_selected_sql(
            &scope.trace.context,
            ListenerEvent::Statement {
                statement: 1,
                sql: None,
            },
        );
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if general {
                finish_production_general_sql_trace(&store);
            } else {
                finish_production_selected_sql_trace(&store);
            }
        }));
        assert!(failed.is_err());
        let next = begin_production_general_sql_trace(&store);
        let reader = store.active_read_conn().unwrap();
        reader
            .execute_batch("SELECT 1 AS trace_after_failed_finish")
            .unwrap();
        drop(reader);
        let cost = finish_production_general_sql_trace(&store);
        assert!(
            cost.statements
                .iter()
                .any(|sql| sql.contains("trace_after_failed_finish"))
        );
        drop(next);
        drop(scope);
    }
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "fb100cc837e6: a concurrent trace finish kept a listener after reader checkin"
)]
fn checkout_detaches_listener_even_if_slot_is_shared() {
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let _scope = begin_production_general_sql_trace(&store);
    let reader = store.active_read_conn().unwrap();
    reader
        .execute_batch("SELECT 1 AS checkout_listener_probe")
        .unwrap();
    // Model a concurrent finish that upgraded the trace's weak reference.
    let shared = std::sync::Arc::clone(reader.trace_listener.as_ref().unwrap());
    drop(reader);
    assert!(
        shared.lock().unwrap().is_none(),
        "checkin must detach the listener even while its slot is shared"
    );
    let cost = finish_production_general_sql_trace(&store);
    assert!(
        cost.statements
            .iter()
            .any(|sql| sql.contains("checkout_listener_probe"))
    );
}
