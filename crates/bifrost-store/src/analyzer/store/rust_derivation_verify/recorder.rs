//! Whole-relation read recording for one `derive_exports` (test builds).
//!
//! Installs an authorizer on the attempt's connection, records every `main`
//! read as (relation, column, accessor), and checks the set against the input
//! spec when the attempt succeeds. The accessor is SQLite's innermost view or
//! trigger of the read; it names the view a base table was reached through.
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use rusqlite::Connection;
use rusqlite::hooks::{AuthAction, Authorization};

use super::input_spec::{other_input, relation};
use crate::analyzer::store::connection_authorizer::{
    Restore, compose_guard, restore_guard_on_drop,
};
use crate::analyzer::store::{Result, StoreError};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReadEvent {
    pub relation: String,
    /// Empty for a read that names no column (`count(*)`, `EXISTS`, rowid).
    pub column: String,
    /// The innermost view or trigger, empty for a direct read.
    pub accessor: String,
}

pub type ReadSet = Arc<Mutex<BTreeSet<ReadEvent>>>;

thread_local! {
    static SUSPENDED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Reads on this thread while the guard lives are not recorded. For code that
/// is not part of the attempt: test oracles that compare an attempt with the
/// published legacy rows, and the DDL that copies a published relation's shape
/// (`CREATE TEMP TABLE ... AS SELECT ... WHERE 0`), which reads no row.
pub struct Suspended(std::marker::PhantomData<std::rc::Rc<()>>);

pub fn suspended() -> Suspended {
    SUSPENDED.with(|depth| depth.set(depth.get() + 1));
    Suspended(std::marker::PhantomData)
}

impl Drop for Suspended {
    fn drop(&mut self) {
        SUSPENDED.with(|depth| depth.set(depth.get() - 1));
    }
}

pub(in crate::analyzer::store) struct AttemptRecorder<'a> {
    reads: ReadSet,
    // Dropped last: restores the connection's previous authorizer.
    _restore: Restore<'a>,
}

impl<'a> AttemptRecorder<'a> {
    pub(in crate::analyzer::store) fn install(conn: &'a Connection) -> Result<Self> {
        let restore = restore_guard_on_drop(conn);
        let reads: ReadSet = Arc::default();
        let sink = Arc::clone(&reads);
        compose_guard(conn, move |ctx| {
            if let AuthAction::Read {
                table_name,
                column_name,
            } = ctx.action
                && ctx.database_name == Some("main")
                && SUSPENDED.with(|depth| depth.get() == 0)
            {
                sink.lock()
                    .expect("read recorder poisoned")
                    .insert(ReadEvent {
                        relation: table_name.to_owned(),
                        column: column_name.to_owned(),
                        accessor: ctx.accessor.unwrap_or("").to_owned(),
                    });
            }
            Authorization::Allow
        })?;
        Ok(Self {
            reads,
            _restore: restore,
        })
    }

    /// Add the reads to `log`, then fail if the spec does not cover them.
    pub(in crate::analyzer::store) fn finish(self, log: &ReadSet) -> Result<()> {
        let reads = self.reads.lock().expect("read recorder poisoned").clone();
        drop(self);
        let unlisted = unlisted_reads(&reads);
        log.lock().expect("read log poisoned").extend(reads);
        if unlisted.is_empty() {
            Ok(())
        } else {
            Err(StoreError::corrupt(format!(
                "derive_exports read relations or columns that the input read spec \
                 (rust_derivation_verify::input_spec) does not list: {unlisted:#?}"
            )))
        }
    }
}

/// SQLite's eponymous virtual tables: they read their arguments, not a relation.
const TABLE_FUNCTIONS: &[&str] = &["json_each", "json_tree", "jsonb_each", "jsonb_tree"];

/// The reads that no spec entry covers. Whole-relation: a relation is covered
/// only if listed, and every column read of an input relation must be listed
/// with a kind.
pub fn unlisted_reads(reads: &BTreeSet<ReadEvent>) -> Vec<ReadEvent> {
    reads
        .iter()
        .filter(|read| !read.relation.starts_with("sqlite_"))
        .filter(|read| !TABLE_FUNCTIONS.contains(&read.relation.as_str()))
        .filter(|read| match relation(&read.relation) {
            Some(spec) => {
                !(read.column.is_empty()
                    || spec.column(&read.column).is_some()
                    || spec.blob_key.contains(&read.column.as_str()))
            }
            None => other_input(&read.relation).is_none(),
        })
        .cloned()
        .collect()
}
