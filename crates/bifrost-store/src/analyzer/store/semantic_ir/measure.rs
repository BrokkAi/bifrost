//! Measurement harness for the semantic IR storage layout (#15587 M3b).
//!
//! It stores one synthetic large blob and reports, as `M3B key=value` lines,
//! the three workloads the consolidation is judged on:
//!
//! 1. whole-blob write and hydrate: SQL statements, CPU, wall time, stored
//!    bytes and resident memory;
//! 2. one small procedure read from the large blob, against the whole-blob
//!    read and against the same procedure alone in a small blob;
//! 3. connection-open time, which includes parsing the schema.
//!
//! The harness uses only operations that exist before and after the
//! consolidation (`PreparedSemanticIr::prepare`, `insert_rows`,
//! `read_and_decode`, `read_one_procedure`), so the same file measures both
//! layouts. Run it with `--profile measure`, never a debug build:
//!
//! ```text
//! BIFROST_M3B_PROCEDURES=2000 BIFROST_M3B_REPEATS=9 \
//!   cargo nextest run -p brokk-bifrost-store --profile measure --features test-support \
//!   --run-ignored only -E 'test(measure_semantic_ir_storage)' --no-capture
//! ```
//!
//! The synthetic blob repeats the five hand-built fixture procedures, which
//! together exercise every table. Cross-procedure references in the copies are
//! plain integers that neither side validates.

use std::time::{Duration, Instant};

use super::tests::row_fixture::{self, LANG};
use super::{PreparedSemanticIr, SemanticIrLoweringOutcome};
use crate::analyzer::semantic::{ProcedureId, ProcedureSemanticsParts};
use crate::analyzer::store::AnalyzerStore;
use crate::analyzer::store::resolution_operation::selected_sql_trace::{
    begin_production_selected_sql_trace_on_connection,
    finish_production_selected_sql_trace_on_connection,
};

fn env_number(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .map(|value| value.parse().expect("a number"))
        .unwrap_or(default)
}

/// `VmRSS` and `VmHWM` in KiB from `/proc/self/status`, where it exists.
fn resident_kib() -> (i64, i64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|number| number.parse().ok())
            .unwrap_or(-1)
    };
    (field("VmRSS:"), field("VmHWM:"))
}

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

/// SQL statements, CPU and wall time of `run` on `conn`.
fn measured<T>(
    conn: &rusqlite::Connection,
    run: impl FnOnce() -> T,
) -> (T, usize, Duration, Duration) {
    begin_production_selected_sql_trace_on_connection(conn);
    let cpu = crate::profiling::thread_cpu_time();
    let wall = Instant::now();
    let value = run();
    let wall = wall.elapsed();
    let cpu = crate::profiling::thread_cpu_time() - cpu;
    let statements = finish_production_selected_sql_trace_on_connection(conn).statement_count();
    (value, statements, cpu, wall)
}

fn page_bytes(conn: &rusqlite::Connection) -> i64 {
    let pragma = |name: &str| -> i64 {
        conn.query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))
            .unwrap()
    };
    (pragma("page_count") - pragma("freelist_count")) * pragma("page_size")
}

/// Pages the semantic IR relations occupy, when SQLite can report them.
fn ir_bytes(conn: &rusqlite::Connection) -> Option<i64> {
    conn.query_row(
        "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat
          WHERE name LIKE 'semantic_ir_%' OR name LIKE 'candidate_macro_semantic_ir_%'",
        [],
        |row| row.get(0),
    )
    .ok()
}

fn blob_row_counts(conn: &rusqlite::Connection, blob_id: i64) -> i64 {
    let tables: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table'
               AND (name LIKE 'semantic_ir_%' OR name LIKE 'candidate_macro_semantic_ir_%')
               AND name <> 'semantic_ir_producer_epochs'",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    tables
        .iter()
        .map(|table| {
            conn.query_row(
                &format!("SELECT count(*) FROM {table} WHERE blob_id = ?1"),
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        })
        .sum()
}

#[test]
#[ignore = "measurement harness for #15587 M3b; run with --profile measure and --run-ignored only"]
fn measure_semantic_ir_storage() {
    let procedures = env_number("BIFROST_M3B_PROCEDURES", 1000);
    let repeats = env_number("BIFROST_M3B_REPEATS", 7);
    assert!(procedures >= 10 && repeats >= 1);

    let fixture = row_fixture::fixture();
    let scope = fixture.scope.clone();
    let base = fixture.parts.len();
    let large_parts = (0..procedures)
        .map(|index| {
            let mut part = fixture.parts[index % base].clone();
            part.id = ProcedureId::new(u32::try_from(index).unwrap());
            part
        })
        .collect::<Vec<_>>();
    let large_flows = (0..procedures)
        .map(|index| fixture.flows[index % base].clone())
        .collect::<Vec<_>>();
    // The procedure read in workload 2: a small one near the middle.
    let target = (0..procedures)
        .filter(|index| index % base == 1)
        .nth(procedures / (2 * base))
        .unwrap();
    let prepare = |parts: Vec<_>, flows: &[_]| {
        PreparedSemanticIr::prepare(
            SemanticIrLoweringOutcome::Complete { parts },
            Some(flows),
            row_fixture::EPOCH,
            scope.content,
            row_fixture::SOURCE_BYTES,
            Some(0),
        )
    };

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("m3b.db");
    let store = AnalyzerStore::open_persistent(&path).unwrap();
    store
        .ensure_semantic_ir_producer_epoch(LANG, row_fixture::EPOCH)
        .unwrap();

    // Prepare is the encode half of a write; its CPU is the same for every
    // storage layout apart from the grouping the consolidation adds.
    let cpu = crate::profiling::thread_cpu_time();
    let large = prepare(large_parts.clone(), &large_flows);
    let prepare_cpu = crate::profiling::thread_cpu_time() - cpu;
    println!(
        "M3B procedures={procedures} logical_rows={} payload_bytes={} prepare_cpu_ms={:.1}",
        large.logical_rows(),
        large.payload_bytes(),
        prepare_cpu.as_secs_f64() * 1e3
    );

    // Workload 1a: write. The same procedure alone in a small blob serves
    // workload 2.
    let small = prepare(
        vec![{
            let mut part = large_parts[target].clone();
            part.id = ProcedureId::new(0);
            part
        }],
        std::slice::from_ref(&large_flows[target]),
    );
    let (large_blob, small_blob) = store.conn.execute_fixture(move |conn| {
        let before = page_bytes(conn);
        begin_production_selected_sql_trace_on_connection(conn);
        let cpu = crate::profiling::thread_cpu_time();
        let wall = Instant::now();
        let (_, id) = row_fixture::insert_rows(conn, "m3b large blob", &large);
        let wall = wall.elapsed();
        let cpu = crate::profiling::thread_cpu_time() - cpu;
        let statements = finish_production_selected_sql_trace_on_connection(conn).statement_count();
        let after = page_bytes(conn);
        println!(
            "M3B write statements={statements} cpu_ms={:.1} wall_ms={:.1} file_bytes={} \
             ir_bytes={:?} stored_rows={}",
            cpu.as_secs_f64() * 1e3,
            wall.as_secs_f64() * 1e3,
            after - before,
            ir_bytes(conn),
            blob_row_counts(conn, id),
        );
        let small_id = row_fixture::insert_rows(conn, "m3b small blob", &small).1;
        (id, small_id)
    });
    drop(store);

    // Workloads 1b and 2 read on their own connection, as a reader does.
    let reader = brokk_bifrost_core::cache_db::open_unified_connection(&path).unwrap();
    let read_whole = || {
        let tx = reader.unchecked_transaction().unwrap();
        let parts = super::decode::read_and_decode(&tx, large_blob, &scope)
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        parts
    };
    let read_target = |blob: i64, procedure: u32| {
        let tx = reader.unchecked_transaction().unwrap();
        let part = super::decode::read_one_procedure(&tx, blob, &scope, procedure)
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        part
    };
    let small_scope = scope.clone();
    let read_small_blob = || {
        let tx = reader.unchecked_transaction().unwrap();
        let part = super::decode::read_one_procedure(&tx, small_blob, &small_scope, 0)
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        part
    };

    // Warm the page cache and the prepared statements once, then measure.
    drop(read_whole());
    drop(read_target(large_blob, u32::try_from(target).unwrap()));
    drop(read_small_blob());

    let mut whole = Vec::new();
    let mut whole_cpu = Vec::new();
    let mut statements = 0;
    let rss_before = resident_kib();
    let mut retained = Vec::new();
    for _ in 0..repeats {
        let (parts, count, cpu, wall) = measured(&reader, read_whole);
        statements = count;
        assert_eq!(parts.len(), procedures);
        whole.push(wall);
        whole_cpu.push(cpu);
        retained = parts;
    }
    let rss_after = resident_kib();
    println!(
        "M3B hydrate statements={statements} cpu_ms={:.1} wall_ms={:.1} rss_delta_kib={} hwm_kib={}",
        median(whole_cpu).as_secs_f64() * 1e3,
        median(whole.clone()).as_secs_f64() * 1e3,
        rss_after.0 - rss_before.0,
        rss_after.1,
    );
    drop(retained);

    let sample = |run: &dyn Fn() -> ProcedureSemanticsParts| {
        let mut walls = Vec::new();
        let mut cpus = Vec::new();
        let mut counts = 0;
        for _ in 0..repeats {
            let (part, count, cpu, wall) = measured(&reader, run);
            drop(part);
            counts = count;
            walls.push(wall);
            cpus.push(cpu);
        }
        (counts, median(cpus), median(walls))
    };
    let target_id = u32::try_from(target).unwrap();
    let (large_statements, large_cpu, large_wall) = sample(&|| read_target(large_blob, target_id));
    let (small_statements, small_cpu, small_wall) = sample(&|| read_small_blob());
    println!(
        "M3B one_procedure_in_large statements={large_statements} cpu_ms={:.2} wall_ms={:.2}",
        large_cpu.as_secs_f64() * 1e3,
        large_wall.as_secs_f64() * 1e3
    );
    println!(
        "M3B one_procedure_alone statements={small_statements} cpu_ms={:.2} wall_ms={:.2}",
        small_cpu.as_secs_f64() * 1e3,
        small_wall.as_secs_f64() * 1e3
    );
    println!(
        "M3B one_procedure_vs_whole wall_ratio={:.4}",
        large_wall.as_secs_f64() / median(whole).as_secs_f64()
    );
    drop(reader);

    // Workload 3: open a connection and parse the schema.
    let schema_objects: i64 = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
        .unwrap();
    let ddl_bytes: i64 = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT COALESCE(SUM(length(sql)), 0) FROM sqlite_master
              WHERE name LIKE 'semantic_ir_%' OR name LIKE 'candidate_macro_semantic_ir_%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let (mut parse_wall, mut parse_cpu, mut open_wall, mut open_cpu) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for _ in 0..repeats.max(15) {
        // Plain open plus the first statement, which parses the whole schema.
        let cpu = crate::profiling::thread_cpu_time();
        let wall = Instant::now();
        let conn = rusqlite::Connection::open(&path).unwrap();
        let _: i64 = conn
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
            .unwrap();
        parse_wall.push(wall.elapsed());
        parse_cpu.push(crate::profiling::thread_cpu_time() - cpu);
        drop(conn);
        // The product's connection open: pragmas, functions and checks included.
        let cpu = crate::profiling::thread_cpu_time();
        let wall = Instant::now();
        let conn = brokk_bifrost_core::cache_db::open_unified_connection(&path).unwrap();
        open_wall.push(wall.elapsed());
        open_cpu.push(crate::profiling::thread_cpu_time() - cpu);
        drop(conn);
    }
    println!(
        "M3B open schema_objects={schema_objects} ir_ddl_bytes={ddl_bytes} \
         plain_parse_cpu_us={:.0} plain_parse_wall_us={:.0} \
         unified_open_cpu_us={:.0} unified_open_wall_us={:.0}",
        median(parse_cpu).as_secs_f64() * 1e6,
        median(parse_wall).as_secs_f64() * 1e6,
        median(open_cpu).as_secs_f64() * 1e6,
        median(open_wall).as_secs_f64() * 1e6,
    );
}
