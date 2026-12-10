//! Multi-row INSERT for the writer's per-blob row loops.
//!
//! The persistent writer is the one thread every language's parse workers
//! wait on during a cold build, and almost all of its time is single-row
//! INSERTs (#6390). Each statement execution pays its own setup, and on a
//! table with a row trigger SQLite also opens a statement journal and copies
//! every page the row touches into it before changing it. With this store's
//! 32 KiB pages that copy dominates: a single-row insert into a
//! trigger-guarded source table cost about 20 us where the same row in a
//! 100-row statement cost about 7. Batching keeps the rows, their order, and
//! the per-row trigger and constraint checks exactly as they were; only the
//! number of statements changes.

use rusqlite::{Connection, ToSql, params_from_iter};

use crate::CancellationToken;

/// Rows per statement, largest first. A blob's rows go out in as many
/// 64-row statements as fit, then 8-row ones, then single rows, so a table
/// prepares at most three statements and few rows go out alone.
pub(crate) const ROWS_PER_STATEMENT: [usize; 3] = [64, 8, 1];

/// SQLite's default ceiling on bound parameters per statement
/// (SQLITE_MAX_VARIABLE_NUMBER in the bundled build).
const MAX_BOUND_PARAMETERS: usize = 32_766;

/// Bound values of one statically sized row, in column order.
pub(crate) trait RowBindings {
    const ARITY: usize;

    fn append_values<'a>(&'a self, values: &mut Vec<&'a dyn ToSql>);
}

macro_rules! tuple_rows {
    (($($index:tt: $column:ident),*); $next:tt: $next_column:ident $(, $rest:tt: $rest_column:ident)*) => {
        impl<$($column: ToSql,)* $next_column: ToSql> RowBindings
            for ($($column,)* $next_column,)
        {
            const ARITY: usize = [$(stringify!($column),)* stringify!($next_column)].len();

            fn append_values<'a>(&'a self, values: &mut Vec<&'a dyn ToSql>) {
                values.extend([$(&self.$index as &dyn ToSql,)* &self.$next as &dyn ToSql]);
            }
        }
        tuple_rows!(($($index: $column,)* $next: $next_column); $($rest: $rest_column),*);
    };
    (($($index:tt: $column:ident),*);) => {};
}

// Signature metadata is the widest row: four keys and 40 value columns.
tuple_rows!(();
    0: C0, 1: C1, 2: C2, 3: C3, 4: C4, 5: C5, 6: C6,
    7: C7, 8: C8, 9: C9, 10: C10, 11: C11, 12: C12, 13: C13,
    14: C14, 15: C15, 16: C16, 17: C17, 18: C18, 19: C19, 20: C20,
    21: C21, 22: C22, 23: C23, 24: C24, 25: C25, 26: C26, 27: C27,
    28: C28, 29: C29, 30: C30, 31: C31, 32: C32, 33: C33, 34: C34,
    35: C35, 36: C36, 37: C37, 38: C38, 39: C39, 40: C40, 41: C41, 42: C42, 43: C43
);

/// Bind a slice of typed rows once, then use the shared statement batching.
pub(crate) fn insert_typed_rows<R: RowBindings>(
    conn: &Connection,
    insert_prefix: &str,
    row_sql: &str,
    rows: &[R],
    cancellation: &CancellationToken,
) -> rusqlite::Result<bool> {
    let mut values = Vec::with_capacity(rows.len() * R::ARITY);
    for row in rows {
        row.append_values(&mut values);
    }
    insert_rows(
        conn,
        insert_prefix,
        row_sql,
        R::ARITY,
        &values,
        cancellation,
    )
}

/// Stream owned rows with bounded temporary storage, preserving insertion order.
/// Full chunks use the cached 64-row statement; the tail shares the ordinary
/// 8/1-row batching.
pub(crate) fn insert_typed_rows_iter<R: RowBindings>(
    conn: &Connection,
    insert_prefix: &str,
    row_sql: &str,
    rows: impl IntoIterator<Item = R>,
    cancellation: &CancellationToken,
) -> rusqlite::Result<bool> {
    insert_typed_rows_iter_bounded(
        conn,
        insert_prefix,
        row_sql,
        usize::MAX,
        |_| 0,
        rows,
        cancellation,
    )
}

/// Stream fallible owned rows with bounded temporary storage, preserving
/// insertion order. Full chunks use the cached 64-row statement; the tail
/// shares the ordinary 8/1-row batching.
pub(crate) fn insert_typed_try_rows_iter<R: RowBindings, E: From<rusqlite::Error>>(
    conn: &Connection,
    insert_prefix: &str,
    row_sql: &str,
    rows: impl IntoIterator<Item = std::result::Result<R, E>>,
    cancellation: &CancellationToken,
) -> std::result::Result<bool, E> {
    insert_typed_try_rows_iter_bounded(
        conn,
        insert_prefix,
        row_sql,
        usize::MAX,
        |_| 0,
        rows,
        cancellation,
    )
}

/// Stream owned rows with both a 64-row chunk ceiling and a `max_bytes`
/// transient memory budget, preserving insertion order. Flushes before a row
/// would push buffered bytes over `max_bytes`, and sends any single row whose
/// size meets or exceeds `max_bytes` on its own. Prepared statements are kept
/// alive across flushes within the caller's owner scope so debug/test-support
/// builds do not recompile sealed INSERTs on every chunk.
pub(crate) fn insert_typed_rows_iter_bounded<R: RowBindings>(
    conn: &Connection,
    insert_prefix: &str,
    row_sql: &str,
    max_bytes: usize,
    row_bytes: impl Fn(&R) -> usize,
    rows: impl IntoIterator<Item = R>,
    cancellation: &CancellationToken,
) -> rusqlite::Result<bool> {
    insert_typed_try_rows_iter_bounded(
        conn,
        insert_prefix,
        row_sql,
        max_bytes,
        row_bytes,
        rows.into_iter().map(Ok::<R, rusqlite::Error>),
        cancellation,
    )
}

fn insert_typed_try_rows_iter_bounded<R: RowBindings, E: From<rusqlite::Error>>(
    conn: &Connection,
    insert_prefix: &str,
    row_sql: &str,
    max_bytes: usize,
    row_bytes: impl Fn(&R) -> usize,
    rows: impl IntoIterator<Item = std::result::Result<R, E>>,
    cancellation: &CancellationToken,
) -> std::result::Result<bool, E> {
    let mut buffer = Vec::with_capacity(ROWS_PER_STATEMENT[0]);
    let mut buffered_bytes = 0usize;
    let mut statements: [Option<super::sealed_families::PreparedStatement<'_>>;
        ROWS_PER_STATEMENT.len()] = Default::default();
    for row in rows {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let row = row?;
        let bytes = row_bytes(&row);
        if !buffer.is_empty() && buffered_bytes.saturating_add(bytes) > max_bytes {
            if !flush_typed_rows(
                conn,
                insert_prefix,
                row_sql,
                &buffer,
                &mut statements,
                cancellation,
            )? {
                return Ok(false);
            }
            buffer.clear();
            buffered_bytes = 0;
        }
        buffer.push(row);
        buffered_bytes = buffered_bytes.saturating_add(bytes);
        if buffer.len() == ROWS_PER_STATEMENT[0] || buffered_bytes >= max_bytes {
            if !flush_typed_rows(
                conn,
                insert_prefix,
                row_sql,
                &buffer,
                &mut statements,
                cancellation,
            )? {
                return Ok(false);
            }
            buffer.clear();
            buffered_bytes = 0;
        }
    }
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    Ok(flush_typed_rows(
        conn,
        insert_prefix,
        row_sql,
        &buffer,
        &mut statements,
        cancellation,
    )?)
}

fn flush_typed_rows<'conn, R: RowBindings>(
    conn: &'conn Connection,
    insert_prefix: &str,
    row_sql: &str,
    rows: &[R],
    statements: &mut [Option<super::sealed_families::PreparedStatement<'conn>>;
             ROWS_PER_STATEMENT.len()],
    cancellation: &CancellationToken,
) -> rusqlite::Result<bool> {
    let mut values = Vec::with_capacity(rows.len() * R::ARITY);
    for row in rows {
        row.append_values(&mut values);
    }
    insert_rows_with_statements(
        conn,
        insert_prefix,
        row_sql,
        R::ARITY,
        &values,
        statements,
        cancellation,
    )
}

/// Insert `values.len() / arity` rows into one table, in order, using the
/// statement sizes in [`ROWS_PER_STATEMENT`].
///
/// `insert_prefix` is everything before the row tuples, for example
/// `INSERT INTO t(blob_id, a, b) VALUES`, and `row_sql` is one tuple with
/// anonymous placeholders, for example `(?, ?, jsonb(?))`. `values` holds the
/// bound values of every row back to back. Returns false, having inserted a
/// prefix of the rows, when `cancellation` fires before a statement, the way
/// the per-row loops it replaces checked before each row.
pub(crate) fn insert_rows(
    conn: &Connection,
    insert_prefix: &str,
    row_sql: &str,
    arity: usize,
    values: &[&dyn ToSql],
    cancellation: &CancellationToken,
) -> rusqlite::Result<bool> {
    let mut statements = Default::default();
    insert_rows_with_statements(
        conn,
        insert_prefix,
        row_sql,
        arity,
        values,
        &mut statements,
        cancellation,
    )
}

fn insert_rows_with_statements<'conn>(
    conn: &'conn Connection,
    insert_prefix: &str,
    row_sql: &str,
    arity: usize,
    values: &[&dyn ToSql],
    statements: &mut [Option<super::sealed_families::PreparedStatement<'conn>>;
             ROWS_PER_STATEMENT.len()],
    cancellation: &CancellationToken,
) -> rusqlite::Result<bool> {
    assert!(
        arity > 0,
        "{insert_prefix} binds at least one value per row"
    );
    assert_eq!(
        values.len() % arity,
        0,
        "{insert_prefix} received a partial row"
    );
    assert!(
        arity * ROWS_PER_STATEMENT[0] <= MAX_BOUND_PARAMETERS,
        "{insert_prefix} binds {arity} values per row, too many for {}-row statements",
        ROWS_PER_STATEMENT[0]
    );
    debug_assert_eq!(
        row_sql.matches('?').count(),
        arity,
        "{row_sql} must have one placeholder per bound value"
    );
    let mut rest = values;
    for (slot, rows) in ROWS_PER_STATEMENT.into_iter().enumerate() {
        let width = arity * rows;
        if rest.len() < width {
            continue;
        }
        let statement = match statements[slot].as_mut() {
            Some(statement) => statement,
            None => {
                let sql = format!("{insert_prefix} {}", vec![row_sql; rows].join(", "));
                statements[slot].insert(super::sealed_families::prepare_cached(conn, &sql)?)
            }
        };
        let mut chunks = rest.chunks_exact(width);
        for chunk in chunks.by_ref() {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let executed = statement.execute(params_from_iter(chunk));
            statement.clear_bindings();
            executed?;
        }
        rest = chunks.remainder();
    }
    debug_assert!(
        rest.is_empty(),
        "single-row statements take every remaining row"
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_rows_preserve_order_and_chunk_boundaries() {
        for count in [0, 1, 8, 63, 64, 65, 137] {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch("CREATE TABLE rows(value INTEGER)")
                .unwrap();
            assert!(
                insert_typed_rows_iter(
                    &conn,
                    "INSERT INTO rows VALUES",
                    "(?)",
                    (0..count).map(|n| (n,)),
                    &CancellationToken::new(),
                )
                .unwrap()
            );
            let values = conn
                .prepare("SELECT value FROM rows ORDER BY rowid")
                .unwrap()
                .query_map([], |row| row.get::<_, i64>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(values, (0..count).collect::<Vec<_>>(), "{count} rows");
        }
    }

    #[test]
    fn streaming_cancellation_does_not_execute_pending_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE rows(value INTEGER)")
            .unwrap();
        let cancellation = CancellationToken::new();
        let rows = (0..137).map(|n| {
            if n == 64 {
                cancellation.cancel();
            }
            (n,)
        });
        assert!(
            !insert_typed_rows_iter(&conn, "INSERT INTO rows VALUES", "(?)", rows, &cancellation)
                .unwrap()
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM rows", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            64
        );
        assert!(
            !insert_typed_rows_iter(
                &conn,
                "INSERT INTO rows VALUES",
                "(?)",
                std::iter::empty::<(i64,)>(),
                &cancellation
            )
            .unwrap()
        );
    }

    #[test]
    fn streaming_bounded_rows_flush_at_byte_budget_and_isolate_oversized_rows() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE rows(id INTEGER, payload TEXT)")
            .unwrap();
        let inputs: Vec<(i64, String)> = [4usize, 4, 4, 12, 3, 7, 1]
            .into_iter()
            .enumerate()
            .map(|(idx, len)| (idx as i64, "x".repeat(len)))
            .collect();
        let mut inserted_before_pull = Vec::new();
        assert!(
            insert_typed_rows_iter_bounded(
                &conn,
                "INSERT INTO rows(id, payload) VALUES",
                "(?, ?)",
                10,
                |(_, payload)| payload.len(),
                inputs.iter().cloned().inspect(|_| {
                    let count: i64 = conn
                        .query_row("SELECT count(*) FROM rows", [], |r| r.get(0))
                        .unwrap();
                    inserted_before_pull.push(count);
                }),
                &CancellationToken::new(),
            )
            .unwrap()
        );
        // Pull 0 (4 B): 0 stored; Pull 1 (4 B): 0 stored (buf=8);
        // Pull 2 (4 B): 0 stored, then 8+4>10 flushes [0,1] before buffering 2;
        // Pull 3 (12 B): 2 stored, then 4+12>10 flushes [2], pushes 3, 12>=10 flushes [3] alone;
        // Pull 4 (3 B): 4 stored; Pull 5 (7 B): 4 stored, 3+7>=10 flushes [4,5];
        // Pull 6 (1 B): 6 stored, tail flushes [6].
        assert_eq!(inserted_before_pull, vec![0, 0, 0, 2, 4, 4, 6]);
        let stored = conn
            .prepare("SELECT id, payload FROM rows ORDER BY rowid")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(stored, inputs);
    }

    #[test]
    fn streaming_sealed_writes_span_chunks_and_revoke_after_scope() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE resolution_paths(id INTEGER)")
            .unwrap();
        super::super::sealed_families::install(&conn);
        {
            let _scope = super::super::sealed_families::Scope::new(
                &conn,
                super::super::sealed_families::Owner::Resolution,
            );
            assert!(
                insert_typed_rows_iter(
                    &conn,
                    "INSERT INTO resolution_paths(id) VALUES",
                    "(?)",
                    (0..137i64).map(|n| (n,)),
                    &CancellationToken::new(),
                )
                .unwrap()
            );
        }
        super::super::sealed_families::check();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM resolution_paths", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
            137
        );
        // The cached 64-row statement must not survive past the owner scope.
        let sql64 = format!(
            "INSERT INTO resolution_paths(id) VALUES {}",
            vec!["(?)"; ROWS_PER_STATEMENT[0]].join(", ")
        );
        let result = conn.prepare_cached(&sql64);
        assert!(result.is_err());
        let panic = std::panic::catch_unwind(super::super::sealed_families::check);
        assert!(panic.is_err());
    }

    #[test]
    fn streaming_try_rows_stops_on_error_before_flushing_incomplete_chunk() {
        #[derive(Debug, PartialEq, Eq)]
        enum TestError {
            Sql,
            Input(i64),
        }
        impl From<rusqlite::Error> for TestError {
            fn from(_: rusqlite::Error) -> Self {
                Self::Sql
            }
        }
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE rows(value INTEGER)")
            .unwrap();
        let err = insert_typed_try_rows_iter(
            &conn,
            "INSERT INTO rows VALUES",
            "(?)",
            (0..70i64).map(|n| {
                if n == 67 {
                    Err(TestError::Input(n))
                } else {
                    Ok((n,))
                }
            }),
            &CancellationToken::new(),
        )
        .unwrap_err();
        assert_eq!(err, TestError::Input(67));
        assert_eq!(
            conn.query_row("SELECT count(*) FROM rows", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            64
        );
    }
}
