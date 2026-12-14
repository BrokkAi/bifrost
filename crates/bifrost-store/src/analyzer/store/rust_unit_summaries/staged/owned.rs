//! Per-unit worker product spools (#11173 M6c-1).
//!
//! A worker that actually produces summary products streams each family out of
//! its private TEMP schema into one disposable MAIN-database file owned by
//! that worker. No product family is ever a whole-unit `Vec`: rows pass through
//! chunks of at most `ROW_LIMIT` rows or about `BYTE_LIMIT` payload bytes, each
//! charged to the owner budget at allocator size before it is bound or visited.
//! One oversized scalar stays lossless; it is charged and counted, never cut.
//!
//! The file holds named scalar columns (`ANY` in a `STRICT` table keeps each
//! storage class) and an explicit row ordinal, never an encoded row blob. The
//! ordinal keeps duplicates and the capture order. The connection runs with
//! `synchronous=OFF` and `journal_mode=OFF` because a crash discards the whole
//! file. It never touches the writer pass file's synchronization policy or the
//! process-wide `temp_store`.
//!
//! Lifecycle: a permit (bounded by the real worker count) precedes every file.
//! The worker synchronously awaits selection publication, so one connection
//! stays open through that handoff. Drop closes SQLite, removes the files and
//! only then releases the permit, on success, error, cancellation and unwind.
//! A live owner holds an EXCLUSIVE SQLite lock; `reclaim_abandoned` removes
//! the files of killed owners, including unreadable ones.
use super::{RELATIONS, Result, SPOOL_ONLY, StagedMemory, StoreError, storage};
use crate::CancellationToken;
use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::attribution::classifier_statements;
use brokk_bifrost_core::cache_db::{self, sql_profile};
use brokk_bifrost_core::retention_budget::AllocationCharge;
use rusqlite::{Connection, ToSql, types::Value};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Condvar, Mutex};

use super::super::super::cache_budget::StoreCacheBudget;

/// Rows held at once by one capture or visit chunk.
pub(in crate::analyzer::store) const ROW_LIMIT: usize = 64;
/// Variable payload (text and blob bytes) at which a chunk closes early.
pub(in crate::analyzer::store) const BYTE_LIMIT: usize = 64 * 1024;
/// SQLite page cache plus its sorter/temp allowance, charged once per spool.
pub(super) const PAGER_BYTES: usize = 2 * 1024 * 1024;
const PREFIX: &str = "rust_owned_";
/// Every statement on a spool connection carries this marker. The SQL profile
/// and listeners still observe it; the test statement pins count it apart
/// from the writer's work (see `StatementTrace`).
pub(in crate::analyzer::store) const SQL_MARK: &str = "/* spool */";

/// Request-owned permits: one per concurrent worker of the actual pool.
pub(in crate::analyzer::store) struct Slots {
    live: Mutex<usize>,
    changed: Condvar,
    limit: usize,
    reclaimed: std::sync::atomic::AtomicBool,
}
impl Slots {
    pub(in crate::analyzer::store) fn new(limit: usize) -> Self {
        Self {
            live: Mutex::new(0),
            changed: Condvar::new(),
            limit: limit.max(1),
            reclaimed: std::sync::atomic::AtomicBool::new(false),
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(in crate::analyzer::store) fn limit(&self) -> usize {
        self.limit
    }
    fn acquire(self: &Arc<Self>, cancellation: &CancellationToken) -> Result<Permit> {
        let mut live = self.live.lock().unwrap();
        while *live >= self.limit {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "Rust product spool ownership cancelled",
                ));
            }
            live = self
                .changed
                .wait_timeout(live, std::time::Duration::from_millis(25))
                .unwrap()
                .0;
        }
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "Rust product spool ownership cancelled",
            ));
        }
        *live += 1;
        Ok(Permit(self.clone()))
    }
    #[cfg(test)]
    pub(in crate::analyzer::store) fn live(&self) -> usize {
        *self.live.lock().unwrap()
    }
}
struct Permit(Arc<Slots>);
impl Drop for Permit {
    fn drop(&mut self) {
        let mut live = self.0.live.lock().unwrap();
        *live = live.checked_sub(1).expect("a spool owns its permit");
        self.0.changed.notify_one();
    }
}

/// Resident bytes charged to the owner, mirrored in the request's counters so
/// the staged peak covers chunk buffers and pager quotas, not only products.
pub(in crate::analyzer::store) struct ResidentCharge {
    memory: Arc<StagedMemory>,
    bytes: usize,
    _charge: AllocationCharge,
}
impl ResidentCharge {
    pub(in crate::analyzer::store) fn acquire(budget: &StoreCacheBudget, bytes: usize) -> Self {
        let charge = AllocationCharge::acquire_required(&budget.owner, bytes);
        let memory = budget.rust_staged_memory.clone();
        memory.grow(&budget.owner, bytes);
        Self {
            memory,
            bytes,
            _charge: charge,
        }
    }
}
impl Drop for ResidentCharge {
    fn drop(&mut self) {
        self.memory.live_bytes.fetch_sub(self.bytes, Relaxed);
    }
}

struct Family {
    columns: Arc<[String]>,
    created: bool,
    rows: i64,
    // Variable payload bytes captured; a family under BYTE_LIMIT is never cut
    // by the byte rule, which makes its chunk count a function of its rows.
    payload: u64,
}

fn address(family: &str) -> String {
    // Callers supply engine relation names only, never source identifiers.
    assert!(
        family
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit()),
        "invalid spool family {family}"
    );
    format!("main.{PREFIX}{family}")
}
fn declared_columns(declaration: &str) -> Vec<String> {
    // Only trusted engine schema declarations are split, never source text.
    declaration
        .split(',')
        .map(|column| {
            column
                .split_whitespace()
                .next()
                .expect("scalar column")
                .to_owned()
        })
        .collect()
}
pub(super) fn payload(row: &[Value]) -> usize {
    row.iter()
        .map(|cell| match cell {
            Value::Text(text) => text.len(),
            Value::Blob(blob) => blob.len(),
            _ => 0,
        })
        .sum()
}
/// Allocator bytes of one row's own allocations.
fn row_bytes(row: &[Value], capacity: usize) -> usize {
    allocation_size(capacity * std::mem::size_of::<Value>())
        + row
            .iter()
            .map(|cell| match cell {
                Value::Text(text) => allocation_size(text.capacity()),
                Value::Blob(blob) => allocation_size(blob.capacity()),
                _ => 0,
            })
            .sum::<usize>()
}

/// Charges for one chunk while it fills: the chunk vector at allocation, then
/// row bytes as soon as they exist, so a partly filled chunk is never resident
/// uncharged (a slow source or an error before the flush would otherwise hide
/// it from admission and the accounted peak). Row bytes are reserved in
/// BYTE_LIMIT grants rather than per row: each grant takes the owner-wide
/// admission lock and runs cache maintenance, which per row would serialize
/// parallel producers. A filling chunk is therefore over-charged by less than
/// one grant, never under-charged.
pub(super) struct FillCharges<'a> {
    budget: &'a StoreCacheBudget,
    charges: Vec<ResidentCharge>,
    reserved: usize,
    used: usize,
}
impl<'a> FillCharges<'a> {
    pub(super) fn new(budget: &'a StoreCacheBudget) -> Self {
        let charges = vec![ResidentCharge::acquire(
            budget,
            allocation_size(ROW_LIMIT * std::mem::size_of::<Vec<Value>>()),
        )];
        Self {
            budget,
            charges,
            reserved: 0,
            used: 0,
        }
    }
    pub(super) fn row(&mut self, row: &Vec<Value>) {
        self.used += row_bytes(row, row.capacity());
        if self.used > self.reserved {
            let grant = (self.used - self.reserved).max(BYTE_LIMIT);
            self.charges
                .push(ResidentCharge::acquire(self.budget, grant));
            self.reserved += grant;
        }
    }
    /// Release the row charges after the chunk's rows were dropped.
    pub(super) fn rows_released(&mut self) {
        self.charges.truncate(1);
        self.reserved = 0;
        self.used = 0;
    }
}
fn exec(conn: &Connection, statement: &str) -> Result<()> {
    conn.execute_batch(&format!("{SQL_MARK} {statement}"))?;
    Ok(())
}

/// Name a spool statement by what it is and which relation it touches, so
/// counts per shape are comparable across units. Row-count dependent text is
/// reduced to the number of rows an INSERT binds. Unknown text stays visible.
#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn statement_shape(sql: &str) -> String {
    fn name_after(sql: &str, marker: &str) -> String {
        sql.find(marker)
            .map(|at| {
                sql[at + marker.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect()
            })
            .unwrap_or_default()
    }
    let sql = sql.trim_start_matches(SQL_MARK).trim();
    let table = "main.rust_owned_";
    if sql.starts_with("PRAGMA") {
        "pragma".to_owned()
    } else if sql.starts_with("BEGIN EXCLUSIVE") {
        "BEGIN EXCLUSIVE".to_owned()
    } else if sql == "BEGIN" || sql == "COMMIT" {
        sql.to_owned()
    } else if sql.starts_with("CREATE TABLE") {
        format!("create {}", name_after(sql, table))
    } else if sql.starts_with("CREATE INDEX") {
        format!("create-index {}", name_after(sql, " ON rust_owned_"))
    } else if sql.starts_with("DROP TABLE") {
        format!("drop {}", name_after(sql, table))
    } else if sql.starts_with("INSERT INTO") {
        format!(
            "insert {} rows={}",
            name_after(sql, table),
            sql.matches("(?").count()
        )
    } else if sql.starts_with("SELECT EXISTS") {
        format!("has_text {}", name_after(sql, table))
    } else if sql.starts_with("SELECT count(*)") {
        format!("hash-count {}", name_after(sql, table))
    } else if sql.starts_with("SELECT n.") {
        format!("hash-rows {}", name_after(sql, table))
    } else if sql.starts_with("/* binding name coverage */") {
        "binding name coverage".to_owned()
    } else if sql.contains("ORDER BY row_ordinal") {
        format!("visit {}", name_after(sql, table))
    } else {
        format!("other: {}", sql.chars().take(80).collect::<String>())
    }
}

pub(in crate::analyzer::store) struct OwnedRows {
    // `Drop` closes this connection, removes the files, then releases `permit`.
    conn: Option<Connection>,
    path: PathBuf,
    families: RefCell<BTreeMap<&'static str, Family>>,
    sealed: Cell<bool>,
    rows: Cell<u64>,
    logical_bytes: Cell<u64>,
    file_bytes: Cell<u64>,
    memory: Arc<StagedMemory>,
    budget: StoreCacheBudget,
    cancellation: CancellationToken,
    permit: Option<Permit>,
    _listener: sql_profile::ListenerGuard,
    _pager: ResidentCharge,
    // Test-support unit report: this spool's own statements by shape, the rows
    // and payload of every family including dropped projections, and the label.
    #[cfg(any(test, feature = "test-support"))]
    shapes: Arc<Mutex<BTreeMap<String, u64>>>,
    #[cfg(any(test, feature = "test-support"))]
    spent: RefCell<BTreeMap<&'static str, (i64, u64)>>,
    #[cfg(any(test, feature = "test-support"))]
    label: RefCell<String>,
    #[cfg(any(test, feature = "test-support"))]
    published: Cell<bool>,
    #[cfg(any(test, feature = "test-support"))]
    pending_identity_visits: Cell<u64>,
    #[cfg(any(test, feature = "test-support"))]
    summary_writer_visits: RefCell<BTreeMap<String, u64>>,
}

impl OwnedRows {
    /// Create the spool of one PRODUCING worker. Nothing else may call this:
    /// carried, reused and warm requests own no spool.
    pub(in crate::analyzer::store) fn create(
        source: &Connection,
        budget: &StoreCacheBudget,
        cancellation: &CancellationToken,
    ) -> Result<Self> {
        let directory = Self::directory(source, budget, cancellation)?;
        Self::create_in(&directory, budget, cancellation)
    }

    /// Summary derivation is bounded by its scheduler and does not own a
    /// topology-worker permit. Keeping a topology permit until the summary
    /// barrier could deadlock a wave with more units than permits.
    pub(in crate::analyzer::store) fn create_for_summary(
        source: &Connection,
        budget: &StoreCacheBudget,
        cancellation: &CancellationToken,
    ) -> Result<Self> {
        let directory = Self::directory(source, budget, cancellation)?;
        Self::create_in_with_permit(&directory, budget, cancellation, None)
    }

    fn directory(
        source: &Connection,
        budget: &StoreCacheBudget,
        cancellation: &CancellationToken,
    ) -> Result<PathBuf> {
        let directory = {
            let _cancellation = storage::CancellationScope::enter(cancellation);
            let directory = storage::directory(source)?;
            if !budget
                .rust_staged_memory
                .spool_slots()
                .reclaimed
                .load(Relaxed)
            {
                storage::reclaim_other_marked_siblings(source, &directory)?;
            }
            directory
        };
        Ok(directory)
    }

    pub(in crate::analyzer::store) fn create_in(
        directory: &Path,
        budget: &StoreCacheBudget,
        cancellation: &CancellationToken,
    ) -> Result<Self> {
        let memory = budget.rust_staged_memory.clone();
        let slots = memory.spool_slots();
        // The topology permit precedes its file, charge and connection.
        let permit = slots.acquire(cancellation)?;
        Self::create_in_with_permit(directory, budget, cancellation, Some(permit))
    }

    fn create_in_with_permit(
        directory: &Path,
        budget: &StoreCacheBudget,
        cancellation: &CancellationToken,
        permit: Option<Permit>,
    ) -> Result<Self> {
        let memory = budget.rust_staged_memory.clone();
        let slots = memory.spool_slots();
        let pager = ResidentCharge::acquire(budget, PAGER_BYTES);
        let _cancellation = storage::CancellationScope::enter(cancellation);
        let directory = directory.canonicalize().map_err(StoreError::from)?;
        // Creation, reclamation and probing share the pass files' short lock.
        let ownership = storage::coordinate(&directory)?;
        if !slots.reclaimed.load(Relaxed) {
            storage::reclaim_abandoned(&directory)?;
            slots.reclaimed.store(true, Relaxed);
        }
        let mut pending = tempfile::Builder::new()
            .prefix("unit-")
            .suffix(".sqlite")
            .tempfile_in(&directory)
            .map_err(StoreError::from)?
            .into_temp_path();
        // Register under OPEN_STORES synchronization BEFORE SQLite opens the
        // file, so hashing and Git never open a live spool (#13703).
        let conn = cache_db::open_owned_sqlite(
            &pending,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let path = pending.to_path_buf();
        pending.disable_cleanup(true);
        let counted = memory.clone();
        #[cfg(any(test, feature = "test-support"))]
        let unit_shapes = Arc::new(Mutex::new(BTreeMap::<String, u64>::new()));
        #[cfg(any(test, feature = "test-support"))]
        let unit_listener = unit_shapes.clone();
        // Statement-only: no ROW callback is requested for the spool's output rows.
        let listener = sql_profile::attach_statement_listener(
            &conn,
            Arc::new(move |event| {
                if !event.is_debug_only()
                    && let sql_profile::ListenerEvent::Statement { sql, .. } = event
                {
                    counted.note_spool_statement(sql);
                    #[cfg(any(test, feature = "test-support"))]
                    if let Some(sql) = sql {
                        *unit_listener
                            .lock()
                            .unwrap()
                            .entry(statement_shape(sql))
                            .or_default() += 1;
                    }
                }
            }),
        );
        // Every statement of this connection, for its whole life, stops at the
        // request's cancellation (a large sort inside one `next()` included).
        super::super::super::resolution::install_cancellation_progress_handler(
            &conn,
            cancellation,
        )?;
        memory.spool_opened(&path);
        // From here `Drop` owns cleanup, including every early error return.
        let spool = Self {
            conn: Some(conn),
            path,
            families: RefCell::new(BTreeMap::new()),
            sealed: Cell::new(false),
            rows: Cell::new(0),
            logical_bytes: Cell::new(0),
            file_bytes: Cell::new(0),
            memory: memory.clone(),
            budget: budget.clone(),
            cancellation: cancellation.clone(),
            permit,
            _listener: listener,
            _pager: pager,
            #[cfg(any(test, feature = "test-support"))]
            shapes: unit_shapes,
            #[cfg(any(test, feature = "test-support"))]
            spent: RefCell::new(BTreeMap::new()),
            #[cfg(any(test, feature = "test-support"))]
            label: RefCell::new(String::new()),
            #[cfg(any(test, feature = "test-support"))]
            published: Cell::new(false),
            #[cfg(any(test, feature = "test-support"))]
            pending_identity_visits: Cell::new(0),
            #[cfg(any(test, feature = "test-support"))]
            summary_writer_visits: RefCell::new(BTreeMap::new()),
        };
        let setup = (|| -> Result<()> {
            let _classifier = classifier_statements();
            let conn = spool.conn();
            conn.set_prepared_statement_cache_capacity(64);
            // A crash discards the file, so durability buys nothing here.
            exec(conn, "PRAGMA journal_mode=OFF")?;
            exec(conn, "PRAGMA synchronous=OFF")?;
            exec(conn, "PRAGMA cache_size=-1024")?;
            exec(conn, "PRAGMA temp_store=FILE")?;
            exec(conn, "PRAGMA locking_mode=EXCLUSIVE")?;
            // The EXCLUSIVE lock is taken while creation coordination is held
            // and kept for the spool's life: it is the live-owner lease.
            exec(conn, "BEGIN EXCLUSIVE")?;
            exec(conn, "COMMIT")?;
            // One transaction spans every capture; no per-chunk commit I/O.
            exec(conn, "BEGIN")?;
            Ok(())
        })();
        // Release creation coordination before a failed spool drops: its
        // `Drop` takes the same lock to remove the file.
        drop(ownership);
        spool.typed(setup)?;
        Ok(spool)
    }

    fn conn(&self) -> &Connection {
        self.conn.as_ref().expect("live product spool")
    }

    /// An interrupted statement under a cancelled request is that request's
    /// cancellation, typed like every other cancellation point.
    fn typed<T>(&self, result: Result<T>) -> Result<T> {
        result.map_err(|error| {
            if error.is_sqlite_interrupted() && self.cancellation.is_cancelled() {
                StoreError::cancelled("Rust product spool query cancelled")
            } else {
                error
            }
        })
    }

    #[cfg(test)]
    pub(in crate::analyzer::store) fn path(&self) -> &Path {
        &self.path
    }

    /// Run bookkeeping SQL on the spool connection. These statements read no
    /// foreign evidence, so no derivation capture attributes them.
    pub(in crate::analyzer::store) fn with_connection<R>(
        &self,
        f: impl FnOnce(&Connection) -> Result<R>,
    ) -> Result<R> {
        let _classifier = classifier_statements();
        self.typed(f(self.conn()))
    }

    pub(in crate::analyzer::store) fn sql(statement: &str) -> String {
        format!("{SQL_MARK} {statement}")
    }

    pub(in crate::analyzer::store) fn table(family: &str) -> String {
        address(family)
    }

    /// Declare a spool-only projection (a digest input) with named columns.
    pub(in crate::analyzer::store) fn declare(&self, family: &'static str, columns: &[&str]) {
        let previous = self.families.borrow_mut().insert(
            family,
            Family {
                columns: columns.iter().map(|c| (*c).to_owned()).collect(),
                created: false,
                rows: 0,
                payload: 0,
            },
        );
        assert!(previous.is_none(), "spool family {family} declared twice");
    }

    fn columns(&self, family: &'static str) -> Arc<[String]> {
        let mut families = self.families.borrow_mut();
        families
            .entry(family)
            .or_insert_with(|| {
                let declaration = RELATIONS
                    .iter()
                    .chain(SPOOL_ONLY.iter())
                    .find(|(name, _)| *name == family)
                    .unwrap_or_else(|| panic!("unregistered spool family {family}"))
                    .1;
                Family {
                    columns: declared_columns(declaration).into(),
                    created: false,
                    rows: 0,
                    payload: 0,
                }
            })
            .columns
            .clone()
    }

    pub(in crate::analyzer::store) fn column_names(&self, family: &'static str) -> Arc<[String]> {
        self.columns(family)
    }

    pub(in crate::analyzer::store) fn has_family(&self, family: &'static str) -> bool {
        self.columns(family);
        self.families.borrow()[family].created
    }

    pub(in crate::analyzer::store) fn family_rows(&self, family: &'static str) -> i64 {
        self.columns(family);
        self.families.borrow()[family].rows
    }

    fn ensure_table(&self, family: &'static str, columns: &[String]) -> Result<()> {
        if self.families.borrow()[family].created {
            return Ok(());
        }
        // ANY preserves storage classes. Affinity conversion could hide a
        // producer's Real value from a later construction rejection check.
        let definition = columns
            .iter()
            .map(|name| format!("{name} ANY"))
            .collect::<Vec<_>>()
            .join(",");
        let _classifier = classifier_statements();
        exec(
            self.conn(),
            &format!(
                "CREATE TABLE {}(row_ordinal INTEGER PRIMARY KEY,{definition}) STRICT",
                address(family)
            ),
        )?;
        self.families
            .borrow_mut()
            .get_mut(family)
            .expect("registered family")
            .created = true;
        Ok(())
    }

    /// Drop a spent projection so its pages leave the file.
    pub(in crate::analyzer::store) fn drop_family(&self, family: &'static str) -> Result<()> {
        self.typed(self.drop_family_inner(family))
    }
    fn drop_family_inner(&self, family: &'static str) -> Result<()> {
        let removed = self.families.borrow_mut().remove(family);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(removed) = &removed {
            self.spent
                .borrow_mut()
                .insert(family, (removed.rows, removed.payload));
        }
        let created = removed.is_some_and(|f| f.created);
        if created {
            let _classifier = classifier_statements();
            exec(self.conn(), &format!("DROP TABLE {}", address(family)))?;
        }
        Ok(())
    }

    /// Append a stream of rows in capture order. Memory stays within one chunk.
    pub(in crate::analyzer::store) fn append(
        &self,
        family: &'static str,
        rows: impl IntoIterator<Item = Result<Vec<Value>>>,
    ) -> Result<()> {
        self.typed(self.append_inner(family, rows))
    }
    fn append_inner(
        &self,
        family: &'static str,
        rows: impl IntoIterator<Item = Result<Vec<Value>>>,
    ) -> Result<()> {
        assert!(!self.sealed.get(), "a sealed spool takes no more rows");
        let columns = self.columns(family);
        let mut charges = FillCharges::new(&self.budget);
        let mut chunk: Vec<Vec<Value>> = Vec::with_capacity(ROW_LIMIT);
        let mut variable = 0usize;
        for row in rows {
            if self.cancellation.is_cancelled() {
                return Err(StoreError::cancelled("Rust product capture cancelled"));
            }
            let row = row?;
            charges.row(&row);
            let size = payload(&row);
            if size > BYTE_LIMIT {
                self.memory.spool_oversized_rows.fetch_add(1, Relaxed);
            }
            variable += size;
            chunk.push(row);
            if chunk.len() == ROW_LIMIT || variable >= BYTE_LIMIT {
                self.flush(family, &columns, &mut chunk)?;
                charges.rows_released();
                variable = 0;
            }
        }
        self.flush(family, &columns, &mut chunk)
    }

    fn flush(
        &self,
        family: &'static str,
        columns: &Arc<[String]>,
        chunk: &mut Vec<Vec<Value>>,
    ) -> Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        let arity = columns.len() + 1;
        let len = chunk.len();
        // The caller charged the chunk while filling it; charge the ordinal
        // list, the bound-reference list and SQLite's own copies of bound
        // text and blob values (rusqlite binds them SQLITE_TRANSIENT) before
        // binding. Those copies live while the multi-row statement executes.
        let _charge = ResidentCharge::acquire(
            &self.budget,
            allocation_size(len * arity * std::mem::size_of::<&dyn ToSql>())
                + allocation_size(len * std::mem::size_of::<i64>())
                + chunk.iter().map(|row| payload(row)).sum::<usize>(),
        );
        self.ensure_table(family, columns)?;
        let start = self.families.borrow()[family].rows;
        let ordinals: Vec<i64> = (start..start + len as i64).collect();
        let mut values: Vec<&dyn ToSql> = Vec::with_capacity(len * arity);
        for (row, ordinal) in chunk.iter().zip(&ordinals) {
            assert_eq!(row.len(), columns.len(), "spool {family} row: {row:?}");
            values.push(ordinal);
            values.extend(row.iter().map(|value| value as &dyn ToSql));
        }
        {
            let _classifier = classifier_statements();
            let prefix = format!("{SQL_MARK} INSERT INTO {} VALUES", address(family));
            let row_sql = format!("({})", vec!["?"; arity].join(","));
            if !super::super::super::row_batch::insert_rows(
                self.conn(),
                &prefix,
                &row_sql,
                arity,
                &values,
                &self.cancellation,
            )? {
                return Err(StoreError::cancelled("Rust product capture cancelled"));
            }
        }
        let logical: usize = chunk.iter().map(|row| payload(row)).sum();
        {
            let mut families = self.families.borrow_mut();
            let entry = families.get_mut(family).expect("registered family");
            entry.rows += len as i64;
            entry.payload += logical as u64;
        }
        self.rows.set(self.rows.get() + len as u64);
        self.logical_bytes
            .set(self.logical_bytes.get() + logical as u64);
        chunk.clear();
        Ok(())
    }

    /// Commit the capture transaction. Required before any `visit`.
    pub(in crate::analyzer::store) fn seal(&self) -> Result<()> {
        self.typed(self.seal_inner())
    }
    fn seal_inner(&self) -> Result<()> {
        if self.sealed.get() {
            return Ok(());
        }
        {
            let _classifier = classifier_statements();
            exec(self.conn(), "COMMIT")?;
        }
        self.sealed.set(true);
        self.record_capture();
        Ok(())
    }

    /// Add this spool's rows, payload and file size to the request totals.
    /// Runs once: at sealing, or at drop for a spool discarded before sealing
    /// (a frontier retry), whose capture work counts the same.
    fn record_capture(&self) {
        let mut bytes = 0;
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut owned = self.path.as_os_str().to_os_string();
            owned.push(suffix);
            if let Ok(metadata) = std::fs::metadata(PathBuf::from(owned)) {
                bytes += metadata.len();
            }
        }
        self.file_bytes.set(bytes);
        self.memory
            .spool_captured(self.rows.get(), self.logical_bytes.get(), bytes);
    }

    pub(in crate::analyzer::store) fn is_sealed(&self) -> bool {
        self.sealed.get()
    }
    pub(in crate::analyzer::store) fn total_rows(&self) -> u64 {
        self.rows.get()
    }
    pub(in crate::analyzer::store) fn logical_bytes(&self) -> u64 {
        self.logical_bytes.get()
    }
    pub(in crate::analyzer::store) fn file_bytes(&self) -> u64 {
        self.file_bytes.get()
    }

    /// Whether any row has `column` equal to the text `value`.
    pub(in crate::analyzer::store) fn has_text(
        &self,
        family: &'static str,
        column: &str,
        value: &str,
    ) -> Result<bool> {
        self.typed(self.has_text_inner(family, column, value))
    }
    fn has_text_inner(&self, family: &'static str, column: &str, value: &str) -> Result<bool> {
        if !self.has_family(family) {
            return Ok(false);
        }
        let _classifier = classifier_statements();
        Ok(self
            .conn()
            .prepare_cached(&Self::sql(&format!(
                "SELECT EXISTS(SELECT 1 FROM {} WHERE {column}=?1 AND typeof({column})='text')",
                address(family)
            )))?
            .query_row([value], |row| row.get(0))?)
    }

    /// Visit one family in capture order, in chunks. `refs_per_row` is the
    /// number of bound references the visitor allocates for each row; it is
    /// charged with the chunk. The visitor receives the chunk and the ordinal
    /// of its first row.
    pub(in crate::analyzer::store) fn visit(
        &self,
        family: &'static str,
        refs_per_row: usize,
        visitor: impl FnMut(&[Vec<Value>], usize) -> Result<()>,
    ) -> Result<()> {
        self.typed(self.visit_inner(family, refs_per_row, visitor))
    }
    fn visit_inner(
        &self,
        family: &'static str,
        refs_per_row: usize,
        visitor: impl FnMut(&[Vec<Value>], usize) -> Result<()>,
    ) -> Result<()> {
        assert!(self.sealed.get(), "visit a sealed spool");
        #[cfg(any(test, feature = "test-support"))]
        if family.starts_with("summary_") && self.has_family(family) {
            *self
                .summary_writer_visits
                .borrow_mut()
                .entry(family.into())
                .or_default() += 1;
        }
        self.visit_rows(family, refs_per_row, visitor)
    }

    /// Read a completed family of the summary's own spool before the other
    /// derive families are appended. The topology spool stays sealed.
    pub(in crate::analyzer::store) fn visit_pending(
        &self,
        family: &'static str,
        refs_per_row: usize,
        visitor: impl FnMut(&[Vec<Value>], usize) -> Result<()>,
    ) -> Result<()> {
        assert!(!self.sealed.get(), "pending summary spool is not sealed");
        #[cfg(any(test, feature = "test-support"))]
        if family == "summary_identities" && self.has_family(family) {
            self.pending_identity_visits
                .set(self.pending_identity_visits.get() + 1);
        }
        self.typed(self.visit_rows(family, refs_per_row, visitor))
    }

    fn visit_rows(
        &self,
        family: &'static str,
        refs_per_row: usize,
        mut visitor: impl FnMut(&[Vec<Value>], usize) -> Result<()>,
    ) -> Result<()> {
        let columns = self.columns(family);
        if !self.has_family(family) {
            return Ok(());
        }
        let sql = Self::sql(&format!(
            "SELECT {} FROM {} ORDER BY row_ordinal",
            columns.join(","),
            address(family)
        ));
        let width = columns.len();
        let mut statement = self.conn().prepare_cached(&sql)?;
        let mut source = statement.query([])?;
        let mut charges = FillCharges::new(&self.budget);
        let mut chunk: Vec<Vec<Value>> = Vec::with_capacity(ROW_LIMIT);
        let mut offset = 0usize;
        loop {
            let mut variable = 0usize;
            let mut exhausted = false;
            {
                let _classifier = classifier_statements();
                while chunk.len() < ROW_LIMIT && variable < BYTE_LIMIT {
                    match source.next()? {
                        Some(row) => {
                            let row = (0..width)
                                .map(|column| row.get::<_, Value>(column).map_err(StoreError::from))
                                .collect::<Result<Vec<Value>>>()?;
                            charges.row(&row);
                            variable += payload(&row);
                            chunk.push(row);
                        }
                        None => {
                            exhausted = true;
                            break;
                        }
                    }
                }
            }
            if !chunk.is_empty() {
                if self.cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("Rust product publication cancelled"));
                }
                // Rows were charged as they were read; charge the visitor's
                // bound references and ordinals, and SQLite's own copies of
                // bound text and blob values (writer visitors bind them
                // SQLITE_TRANSIENT, as flush does), before it runs. Some
                // writer visitors also clone a row's cells to build their
                // parameters, so the payload is charged twice. A hash-only
                // visitor copies nothing, so this is conservative.
                let _charge = ResidentCharge::acquire(
                    &self.budget,
                    allocation_size(chunk.len() * refs_per_row * std::mem::size_of::<&dyn ToSql>())
                        + allocation_size(chunk.len() * std::mem::size_of::<i64>())
                        + 2 * chunk.iter().map(|row| payload(row)).sum::<usize>(),
                );
                visitor(&chunk, offset)?;
                offset += chunk.len();
                chunk.clear();
                charges.rows_released();
            }
            if exhausted {
                break;
            }
        }
        debug_assert_eq!(offset as i64, self.family_rows(family));
        Ok(())
    }

    /// Label this unit's report with its crate.
    #[cfg(any(test, feature = "test-support"))]
    pub(in crate::analyzer::store) fn set_label(&self, label: String) {
        *self.label.borrow_mut() = label;
    }
}

impl Drop for OwnedRows {
    fn drop(&mut self) {
        if !self.sealed.get() {
            self.record_capture();
        }
        let conn = self.conn.take().expect("spool closed once");
        let directory = self.path.parent().expect("a spool lives in its directory");
        // Close first, outside the ownership lock: closing releases the
        // SQLite lease and may run connection-close hooks (the SQL profile
        // flushes there), which must not hold up other spools. A reclaimer
        // that probes the closed file meanwhile may remove it, and removal
        // tolerates that. Unlinking must still exclude a probe that has the
        // file open, so removal takes the ownership lock, waiting only as long
        // as this spool's own request: a paused holder elsewhere must not
        // block a cancelled request. Without the lock the file stays for a
        // later reclamation.
        let closed = conn.close().map_err(|(_, error)| StoreError::from(error));
        let result = closed.and_then(|()| {
            let _cancellation = storage::CancellationScope::enter(&self.cancellation);
            let _ownership = storage::coordinate(directory)?;
            storage::remove_files(&self.path)
        });
        if let Err(error) = result {
            // A later owner reclaims the unlocked file. Never mark the active
            // writer pass for retry or erase other workers' files.
            self.memory.spool_cleanup_failures.fetch_add(1, Relaxed);
            eprintln!(
                "Rust product spool cleanup failed path={:?}: {error}",
                self.path
            );
            crate::profiling::note_with(|| {
                format!(
                    "rust_summary.spool_cleanup_failure path={:?} error={error}",
                    self.path
                )
            });
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            let mut rows = BTreeMap::new();
            let mut payload = BTreeMap::new();
            for (name, family) in self.families.borrow().iter() {
                rows.insert((*name).to_owned(), family.rows);
                payload.insert((*name).to_owned(), family.payload);
            }
            for (name, (spent_rows, spent_payload)) in self.spent.borrow().iter() {
                rows.insert((*name).to_owned(), *spent_rows);
                payload.insert((*name).to_owned(), *spent_payload);
            }
            self.memory
                .spool_units
                .lock()
                .unwrap()
                .push(super::SpoolUnitReport {
                    label: self.label.borrow().clone(),
                    rows,
                    payload,
                    published: self.published.get(),
                    sealed: self.sealed.get(),
                    pending_identity_visits: self.pending_identity_visits.get(),
                    summary_writer_visits: self.summary_writer_visits.borrow().clone(),
                    shapes: self.shapes.lock().unwrap().clone(),
                });
        }
        self.memory.spool_closed();
        // A topology permit is released last, after its file is closed.
        drop(self.permit.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::process::OwnedProcess;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use brokk_bifrost_test_macros::hardwon;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const DIRECTORY: &str = "BIFROST_M6_SPOOL_TEST_DIRECTORY";
    const MODE: &str = "BIFROST_M6_SPOOL_TEST_MODE";
    const CHILD_TEST: &str =
        "analyzer::store::rust_unit_summaries::staged::owned::tests::spool_owner_child";
    const FAMILY: &str = "input_files";

    fn request(owner: &RetentionBudget) -> StoreCacheBudget {
        StoreCacheBudget::new(owner).for_rust_request(owner)
    }
    fn files(directory: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.file_name().unwrap() != cache_db::RUST_SUMMARY_STAGING_MARKER)
            .collect()
    }
    fn row(index: usize) -> Vec<Value> {
        vec![
            Value::Text("inactive_source".into()),
            Value::Text(format!("src/{index}.rs")),
            Value::Text("fingerprint".into()),
            Value::Blob(vec![index as u8; 3]),
        ]
    }
    fn rows(range: std::ops::Range<usize>) -> impl Iterator<Item = Result<Vec<Value>>> {
        range.map(|index| Ok(row(index)))
    }

    #[test]
    #[hardwon("#11173: whole-unit staged vectors exceeded the request memory budget")]
    fn m6_owned_spool_chunks_preserve_storage_classes_multiplicity_and_oversize() {
        let owner = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
        let budget = request(&owner);
        let directory = tempfile::tempdir().unwrap();
        let before = owner.accounted_bytes();
        let spool =
            OwnedRows::create_in(directory.path(), &budget, &CancellationToken::default()).unwrap();
        let path = spool.path().to_path_buf();
        assert!(path.starts_with(directory.path().canonicalize().unwrap()));
        // Every storage class, a duplicated row, more than two chunks of rows,
        // and one scalar far above the byte limit: nothing may be cut or merged.
        let mut expected = vec![
            vec![
                Value::Null,
                Value::Blob(vec![]),
                Value::Integer(i64::MIN),
                Value::Real(1.5),
            ],
            vec![
                Value::Integer(1),
                Value::Integer(-1),
                Value::Text("1".into()),
                Value::Blob(vec![0, 255]),
            ],
        ];
        expected.push(expected[1].clone());
        expected.push(vec![
            Value::Text("nul\0byte".into()),
            Value::Text(String::new()),
            Value::Integer(i64::MAX),
            Value::Blob(vec![7; 3 * BYTE_LIMIT]),
        ]);
        expected.extend((0..150).map(row));
        spool
            .append(FAMILY, expected.iter().cloned().map(Ok))
            .unwrap();
        assert_eq!(spool.family_rows(FAMILY), expected.len() as i64);
        spool.seal().unwrap();
        let mut actual = Vec::new();
        let mut widest = 0;
        spool
            .visit(FAMILY, 0, |chunk, offset| {
                assert_eq!(offset, actual.len(), "visit offsets are contiguous");
                assert!(chunk.len() <= ROW_LIMIT);
                widest = widest.max(chunk.len());
                actual.extend_from_slice(chunk);
                Ok(())
            })
            .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(widest, ROW_LIMIT, "ordinary rows fill whole chunks");
        let memory = &budget.rust_staged_memory;
        assert_eq!(memory.spool_oversized_rows.load(Ordering::Relaxed), 1);
        assert!(
            memory.peak_bytes.load(Ordering::Relaxed) < PAGER_BYTES + 1024 * 1024,
            "chunk buffers stay bounded: peak {}",
            memory.peak_bytes.load(Ordering::Relaxed)
        );
        assert!(memory.spool_statements.load(Ordering::Relaxed) > 0);
        drop(spool);
        assert!(!path.try_exists().unwrap());
        assert!(files(directory.path()).is_empty());
        assert_eq!(owner.accounted_bytes(), before);
        assert_eq!(memory.spool_slots().live(), 0);
        assert_eq!(memory.spools_live.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn m6_spool_files_and_connections_never_exceed_the_worker_permits() {
        let owner = RetentionBudget::new(64 * 1024 * 1024);
        let budget = request(&owner);
        assert!(
            budget
                .rust_staged_memory
                .spool_slots
                .set(Arc::new(Slots::new(3)))
                .is_ok()
        );
        let directory = tempfile::tempdir().unwrap();
        let stop = AtomicBool::new(false);
        // Count spool main databases (`unit-*.sqlite`), the files a permit
        // covers, and keep the complete listing seen at the maximum. One
        // read_dir pass is not a snapshot: a pass that spans one spool's
        // removal and the next one's creation can return both. Spools are
        // created and removed only under the directory's ownership lock, so
        // the observer lists under that lock too.
        let canonical = directory.path().canonicalize().unwrap();
        let observed = Mutex::new((0usize, Vec::<PathBuf>::new()));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let listing = {
                        let _ownership = storage::coordinate(&canonical).unwrap();
                        files(directory.path())
                    };
                    let spools =
                        listing
                            .iter()
                            .filter(|path| {
                                path.file_name().and_then(|name| name.to_str()).is_some_and(
                                    |name| name.starts_with("unit-") && name.ends_with(".sqlite"),
                                )
                            })
                            .count();
                    let mut max = observed.lock().unwrap();
                    if spools > max.0 || (spools == max.0 && listing.len() > max.1.len()) {
                        *max = (spools, listing);
                    }
                }
            });
            let workers: Vec<_> = (0..12)
                .map(|index| {
                    let budget = budget.clone();
                    let path = directory.path().to_path_buf();
                    scope.spawn(move || {
                        let spool =
                            OwnedRows::create_in(&path, &budget, &CancellationToken::default())
                                .unwrap();
                        spool.append(FAMILY, rows(0..100 + index)).unwrap();
                        spool.seal().unwrap();
                        // The worker waits for publication holding its permit.
                        std::thread::sleep(Duration::from_millis(15));
                    })
                })
                .collect();
            let results: Vec<_> = workers.into_iter().map(|worker| worker.join()).collect();
            // Stop the observer before surfacing a worker panic, or the scope
            // would wait for it forever.
            stop.store(true, Ordering::Relaxed);
            for result in results {
                if let Err(panic) = result {
                    std::panic::resume_unwind(panic);
                }
            }
        });
        let memory = &budget.rust_staged_memory;
        assert_eq!(memory.spools_created.load(Ordering::Relaxed), 12);
        assert!(memory.spools_peak.load(Ordering::Relaxed) <= 3);
        let (spools, listing) = observed.into_inner().unwrap();
        assert!(
            spools <= 3,
            "spool files on disk exceeded the permits: {listing:?}"
        );
        assert!(files(directory.path()).is_empty(), "residual spool files");
        assert_eq!(memory.spool_slots().live(), 0);
    }

    #[test]
    fn m6_spool_cleanup_runs_on_error_cancellation_and_unwind() {
        let owner = RetentionBudget::new(64 * 1024 * 1024);
        let budget = request(&owner);
        let before = owner.accounted_bytes();
        let directory = tempfile::tempdir().unwrap();
        let none = || CancellationToken::default();
        let spool = OwnedRows::create_in(directory.path(), &budget, &none()).unwrap();
        let error = spool
            .append(
                FAMILY,
                (0..100).map(|index| {
                    if index == 80 {
                        Err(StoreError::new("producer failed"))
                    } else {
                        Ok(row(index))
                    }
                }),
            )
            .unwrap_err();
        assert!(error.to_string().contains("producer failed"));
        drop(spool);
        assert!(files(directory.path()).is_empty());
        let token = none();
        let spool = OwnedRows::create_in(directory.path(), &budget, &token).unwrap();
        token.cancel();
        let error = spool.append(FAMILY, rows(0..10)).unwrap_err();
        assert!(error.to_string().contains("cancelled"));
        drop(spool);
        assert!(files(directory.path()).is_empty());
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let spool = OwnedRows::create_in(directory.path(), &budget, &none()).unwrap();
            spool.append(FAMILY, rows(0..10)).unwrap();
            panic!("worker unwound with a live spool");
        }));
        assert!(unwound.is_err());
        assert!(files(directory.path()).is_empty());
        // A cancelled wait for a permit creates nothing.
        assert!(
            budget
                .rust_staged_memory
                .spool_slots
                .set(Arc::new(Slots::new(1)))
                .is_err(),
            "the first producer already fixed the permit count"
        );
        let held = {
            let slots = Arc::new(Slots::new(1));
            let permit = slots.acquire(&none()).unwrap();
            let cancelled = none();
            cancelled.cancel();
            assert!(slots.acquire(&cancelled).is_err());
            drop(permit);
            slots.live()
        };
        assert_eq!(held, 0);
        assert_eq!(budget.rust_staged_memory.spool_slots().live(), 0);
        assert_eq!(owner.accounted_bytes(), before);
        assert_eq!(
            budget
                .rust_staged_memory
                .spool_cleanup_failures
                .load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    #[ignore = "subprocess helper for spool ownership tests"]
    fn spool_owner_child() {
        let directory = PathBuf::from(std::env::var_os(DIRECTORY).expect("spool directory"));
        let owner = RetentionBudget::new(64 * 1024 * 1024);
        let budget = request(&owner);
        let spool =
            OwnedRows::create_in(&directory, &budget, &CancellationToken::default()).unwrap();
        spool.append(FAMILY, rows(0..100)).unwrap();
        if std::env::var(MODE).unwrap() == "sealed" {
            spool.seal().unwrap();
        }
        let root = directory.parent().unwrap();
        std::fs::write(root.join("ready"), b"ready").unwrap();
        let started = Instant::now();
        while !root.join("finish").try_exists().unwrap() {
            assert!(started.elapsed() < Duration::from_secs(30), "parent hung");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    struct Child(OwnedProcess);
    impl Drop for Child {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                let _ = self.0.terminate_tree_and_wait();
            }
        }
    }

    #[test]
    fn next_request_reclaims_killed_and_unreadable_spools_but_not_live_ones() {
        let root = tempfile::tempdir().unwrap();
        let source = Connection::open(root.path().join("store.sqlite")).unwrap();
        let directory = storage::directory(&source).unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
            .env(DIRECTORY, &directory)
            .env(MODE, "capture");
        let mut child = Child(OwnedProcess::spawn(&mut command).unwrap());
        let started = Instant::now();
        while !root.path().join("ready").try_exists().unwrap() {
            assert!(child.0.try_wait().unwrap().is_none(), "child exited early");
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "child not ready"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let live = files(&directory);
        assert_eq!(live.len(), 1, "{live:?}");
        std::fs::write(directory.join("unit-garbage.sqlite"), vec![0xAB_u8; 8192]).unwrap();
        std::fs::write(directory.join("unit-zeroed.sqlite"), vec![0_u8; 8192]).unwrap();
        // A fresh request reclaims on its first spool. The live child's lease
        // protects its file; unreadable headers are disposable.
        let owner = RetentionBudget::new(64 * 1024 * 1024);
        let next =
            OwnedRows::create_in(&directory, &request(&owner), &CancellationToken::default())
                .unwrap();
        assert!(live[0].try_exists().unwrap(), "reclaimed a live spool");
        assert!(!directory.join("unit-garbage.sqlite").try_exists().unwrap());
        assert!(!directory.join("unit-zeroed.sqlite").try_exists().unwrap());
        drop(next);
        child.0.terminate_tree_and_wait().unwrap();
        let owner = RetentionBudget::new(64 * 1024 * 1024);
        let last =
            OwnedRows::create_in(&directory, &request(&owner), &CancellationToken::default())
                .unwrap();
        assert!(
            !live[0].try_exists().unwrap(),
            "a killed owner's spool survived"
        );
        drop(last);
        assert!(files(&directory).is_empty(), "{:?}", files(&directory));
    }
}
