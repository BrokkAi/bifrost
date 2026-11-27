//! Reclaim of closed versions, on a real migrated store (issue #13570).
//!
//! The store holds one Rust workspace at revisions 1, 2 and 3, with head 3.
//! Summary 1 is bound only by a version closed at 2, summary 2 only by one
//! closed at 3, summary 3 by the open version, and summary 4 by nothing.
//! Topology 1 is bound by a crate version closed at 2 and topology 2 by the
//! open one. A source refusal is closed at 2 and another is open from 3.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use super::*;
use crate::cache_db;
use crate::cache_leases::{LeaseRegistry, RevisionKey};

const WS: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Fixture {
    _dir: tempfile::TempDir,
    db: PathBuf,
}

fn digest(byte: u8) -> Vec<u8> {
    vec![byte; 32]
}

fn open(db: &Path) -> Connection {
    cache_db::open_unified_connection(db).unwrap()
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("bifrost_cache.db");
    let conn = open(&db);
    let unit = digest(0x11);
    for revision in 1..=3 {
        conn.execute(
            "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
             VALUES(?1, 'rust', 0, ?2)",
            rusqlite::params![WS, revision],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO workspace_heads(workspace_id, lang, generation, revision)
         VALUES(?1, 'rust', 0, 3)",
        [WS],
    )
    .unwrap();
    for id in 1..=4u8 {
        conn.execute(
            "INSERT INTO resolution_unit_summaries(lang, unit_kind, unit_key, summary_digest,
               producer_epoch, derivation_identity, complete, output_digest, publication_state)
             VALUES('rust', 'rust_crate', ?1, ?2, 'epoch', ?3, 1, ?4, 'complete')",
            rusqlite::params![unit, digest(id), digest(0x22), digest(0x30 + id)],
        )
        .unwrap();
    }
    for (summary, from, until) in [(1, 1, Some(2)), (2, 2, Some(3)), (3, 3, None)] {
        conn.execute(
            "INSERT INTO resolution_unit_summary_versions(workspace_id, lang, generation,
               unit_key, valid_from, valid_until, summary_id)
             VALUES(?1, 'rust', 0, ?2, ?3, ?4, ?5)",
            rusqlite::params![WS, unit, from, until, summary],
        )
        .unwrap();
    }
    // Summary 3 recorded a read of summary 4's unit, by the SET NULL key.
    for (summary, consumed) in [(3, Some(4)), (4, None), (1, None), (2, None)] {
        conn.execute(
            "INSERT INTO resolution_unit_summary_consumed_units(summary_id, consumed_unit_key,
               consumed_interface_digest, consumed_summary_id, read_endpoint, read_reexport_hop,
               read_module_hop, read_absence, read_closure_bindings, read_trait_endpoint)
             VALUES(?1, ?2, ?3, ?4, 1, 0, 0, 0, 0, 0)",
            rusqlite::params![summary, digest(0x55), digest(0x56), consumed],
        )
        .unwrap();
    }
    for id in 1..=2u8 {
        conn.execute(
            "INSERT INTO rust_crate_topologies(topology_digest, crate_key, producer_epoch,
               target_kind, crate_name, edition, prelude, cfg_atoms, inventory_complete,
               export_surface_digest, publication_state, broad_complete)
             VALUES(?1, ?2, 'epoch', 'lib', 'krate', '2021', 'std', jsonb('[]'), 1, ?3,
                    'complete', 1)",
            rusqlite::params![digest(0x60 + id), digest(0x70 + id), digest(0x80 + id)],
        )
        .unwrap();
        let (from, until): (i64, Option<i64>) = if id == 1 { (1, Some(2)) } else { (3, None) };
        conn.execute(
            "INSERT INTO rust_crate_versions(workspace_id, lang, generation, crate_key,
               valid_from, valid_until, topology_id)
             VALUES(?1, 'rust', 0, ?2, ?3, ?4, ?5)",
            rusqlite::params![WS, digest(0x70 + id), from, until, id],
        )
        .unwrap();
    }
    for (from, until) in [(1, Some(2)), (3, None::<i64>)] {
        conn.execute(
            "INSERT INTO workspace_source_refusals(workspace_id, lang, generation, rel_path,
               blob_oid, reason, valid_from, valid_until)
             VALUES(?1, 'rust', 0, ?2, ?3, jsonb('{}'), ?4, ?5)",
            rusqlite::params![WS, format!("refused{from}.rs"), "a".repeat(40), from, until],
        )
        .unwrap();
    }
    drop(conn);
    Fixture { _dir: dir, db }
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |row| row.get(0)).unwrap()
}

/// Everything reclaim changes, as one comparable string.
fn state(conn: &Connection) -> String {
    let mut parts = Vec::new();
    for sql in [
        "SELECT group_concat(revision) FROM (SELECT revision FROM workspace_revisions ORDER BY 1)",
        "SELECT group_concat(summary_id || ':' || publication_state) FROM (SELECT * FROM resolution_unit_summaries ORDER BY 1)",
        "SELECT group_concat(topology_id || ':' || publication_state) FROM (SELECT * FROM rust_crate_topologies ORDER BY 1)",
        "SELECT group_concat(summary_id || '@' || valid_from) FROM (SELECT * FROM resolution_unit_summary_versions ORDER BY summary_id)",
        "SELECT group_concat(topology_id || '@' || valid_from) FROM (SELECT * FROM rust_crate_versions ORDER BY topology_id)",
        "SELECT group_concat(rel_path) FROM (SELECT * FROM workspace_source_refusals ORDER BY 1)",
        "SELECT group_concat(summary_id || '>' || ifnull(consumed_summary_id, 'null')) FROM (SELECT * FROM resolution_unit_summary_consumed_units ORDER BY summary_id)",
    ] {
        parts.push(
            conn.query_row(sql, [], |row| row.get::<_, Option<String>>(0))
                .unwrap()
                .unwrap_or_default(),
        );
    }
    parts.join(" | ")
}

fn run(db: &Path, row_budget: usize, max_batches: usize) -> usize {
    let mut conn = open(db);
    reclaim(
        &mut conn,
        db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        row_budget,
        max_batches,
    )
    .unwrap()
}

fn assert_consistent(conn: &Connection) {
    let violations: Vec<String> = conn
        .prepare("PRAGMA foreign_key_check")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(violations.is_empty(), "{violations:?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15546: legacy footprint leaves alone must trigger bounded collection"
)]
fn drains_legacy_frontier_footprints_without_closed_versions() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("cache.sqlite3");
    let mut conn = open(&db);
    conn.execute_batch(
        "INSERT INTO rust_crate_topologies(
            topology_id,topology_digest,crate_key,producer_epoch,target_kind,crate_name,
            edition,prelude,cfg_atoms,inventory_complete,export_surface_digest,publication_state
         ) VALUES(1,zeroblob(32),zeroblob(32),'fixture','lib','consumer',
            '2021','std',jsonb('[]'),1,zeroblob(32),'complete'),
                 (2,CAST(printf('%032d',1) AS BLOB),CAST(printf('%032d',1) AS BLOB),'fixture','lib','consumer','2021','std',jsonb('[]'),1,zeroblob(32),'complete');
         INSERT INTO rust_content_frontiers(
            frontier_id,workspace_id,generation,consumer_unit,topology_id,
            raw_input,content_key,derivation_identity,captured_identities_digest,
            provider_count,reader_count,key_count,footprint_count
         ) VALUES(1,lower(hex(zeroblob(32))),0,zeroblob(32),1,
            zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,1,1,7),
                 (2,lower(hex(zeroblob(32))),0,CAST(printf('%032d',1) AS BLOB),2,
            zeroblob(32),CAST(printf('%032d',1) AS BLOB),CAST(printf('%032d',1) AS BLOB),zeroblob(32),1,1,1,1);
         INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
            VALUES(lower(hex(zeroblob(32))),'rust',0,1);
         INSERT INTO workspace_heads(workspace_id,lang,generation,revision)
            VALUES(lower(hex(zeroblob(32))),'rust',0,1);
         INSERT INTO rust_crate_versions(workspace_id,lang,generation,crate_key,valid_from,topology_id)
            VALUES(lower(hex(zeroblob(32))),'rust',0,zeroblob(32),1,1),
                  (lower(hex(zeroblob(32))),'rust',0,CAST(printf('%032d',1) AS BLOB),1,2);
         INSERT INTO rust_frontier_providers(
            provider_id,frontier_id,provider_unit,captured_publication_digest,availability,read_kind
         ) VALUES(1,1,zeroblob(32),zeroblob(32),'present','closure_bindings'),
                 (2,2,zeroblob(32),zeroblob(32),'present','closure_bindings');
         INSERT INTO rust_frontier_readers(
            reader_id,provider_id,reader,expected_digest,key_count,footprint_complete,keys
         ) VALUES(1,1,'rust_crate_containers_all',zeroblob(32),1,1,jsonb('[]')),
                 (2,2,'rust_crate_containers_all',zeroblob(32),1,1,jsonb('[]'));
         WITH RECURSIVE ids(ordinal) AS (VALUES(0) UNION ALL SELECT ordinal+1 FROM ids WHERE ordinal<6)
         INSERT INTO rust_frontier_footprints
            SELECT 1,ordinal,'containers',0,'crate::m'||ordinal,1,'' FROM ids;
         INSERT INTO rust_frontier_footprints_v2 VALUES(2,'containers',1,'',1,'');",
    ).unwrap();
    let due = |conn: &mut Connection| {
        let tx = conn.transaction().unwrap();
        super::super::reclaimable_versions_tx(&tx, &db).unwrap()
    };
    let legacy = "SELECT count(*) FROM rust_frontier_footprints";
    let live = "SELECT count(*) FROM rust_frontier_footprints_v2
                WHERE (reader_id,family,module_any,module_path,name_any,name) =
                      (2,'containers',1,'',1,'')";
    assert!(due(&mut conn));
    assert_eq!(run(&db, 3, 1), 3);
    assert_eq!(count(&conn, legacy), 4);
    assert_eq!(count(&conn, live), 1);
    assert!(due(&mut conn));
    run(&db, 3, usize::MAX);
    assert_eq!(count(&conn, legacy), 0);
    assert_eq!(count(&conn, live), 1);
    assert_eq!(
        count(&conn, "SELECT count(*) FROM rust_content_frontiers"),
        2
    );
    assert_consistent(&conn);
    assert!(!due(&mut conn));
}

const AFTER_FULL_RECLAIM: &str = "3 | 3:complete | 2:complete | 3@3 | 2@3 | refused3.rs | 3>null";

fn key(revision: i64) -> RevisionKey {
    RevisionKey {
        workspace_id: WS.to_owned(),
        lang: "rust".to_owned(),
        generation: 0,
        revision,
    }
}

fn retiring(db: &Path, revision: i64) -> Option<i64> {
    // A second connection: the reader's view, never the collector's.
    let reader =
        Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    reader
        .query_row(
            "SELECT retiring FROM workspace_revisions
             WHERE workspace_id = ?1 AND lang = 'rust' AND generation = 0 AND revision = ?2",
            rusqlite::params![WS, revision],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
}

#[test]
fn closed_versions_unbound_headers_and_retired_revisions_are_reclaimed() {
    let fixture = fixture();
    assert_eq!(
        state(&open(&fixture.db)),
        "1,2,3 | 1:complete,2:complete,3:complete,4:complete | 1:complete,2:complete | \
         1@1,2@2,3@3 | 1@1,2@3 | refused1.rs,refused3.rs | 1>null,2>null,3>4,4>null"
    );
    // The reported count is every row the reclaim changed in this fixture:
    // direct deletes plus the cascade, SET NULL and trigger rows they cause.
    // This includes two pre-existing obsolete epochs reclaimed explicitly;
    // pruning no longer upserts them again after their revisions retire.
    // A schema change that adds a trigger or cascade on these tables moves it.
    assert_eq!(run(&fixture.db, ROW_BUDGET, usize::MAX), 18);
    let conn = open(&fixture.db);
    assert_eq!(state(&conn), AFTER_FULL_RECLAIM);
    assert_consistent(&conn);
    // Summary 3 keeps the unit key and output digest it recorded; only the
    // pointer at the reclaimed header is cleared.
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE summary_id = 3 AND consumed_interface_digest IS NOT NULL"
        ),
        1
    );
}

/// Whether the opportunistic trigger fires with no blob growth, so that only
/// the closed-version predicate can make it due.
fn due(db: &Path) -> bool {
    let mut conn = open(db);
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    let total = crate::cache_gc::total_blob_count_conn(&tx).unwrap();
    tx.execute("UPDATE cache_state SET blobs_at_last_gc = ?1", [total])
        .unwrap();
    crate::cache_gc::gc_due_tx(&tx, db, total, cache_db::now_unix_seconds()).unwrap()
}

#[test]
fn collection_is_due_exactly_while_a_closed_version_is_unselected() {
    let fixture = fixture();
    assert!(due(&fixture.db), "closed versions no revision selects");
    run(&fixture.db, ROW_BUDGET, usize::MAX);
    assert!(!due(&fixture.db), "nothing left to reclaim");
    let plan: Vec<String> = open(&fixture.db)
        .prepare("EXPLAIN QUERY PLAN SELECT EXISTS(SELECT 1 FROM resolution_unit_summary_versions AS v INDEXED BY resolution_unit_summary_versions_closed WHERE v.valid_until IS NOT NULL)")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|row| row.contains("resolution_unit_summary_versions_closed")),
        "{plan:?}"
    );
}

#[test]
fn collection_is_not_due_while_a_head_or_a_lease_selects_every_closed_version() {
    let fixture = fixture();
    // The head moves to revision 2 (selects summary 2), and a lease holds
    // revision 1 (selects summary 1 and crate 1): every closed row is selected.
    open(&fixture.db)
        .execute("UPDATE workspace_heads SET revision = 2", [])
        .unwrap();
    assert!(due(&fixture.db), "revision 1 is not yet leased");
    let lease = LeaseRegistry::new(&fixture.db).acquire([key(1)]).unwrap();
    assert!(!due(&fixture.db));
    drop(lease);
    assert!(due(&fixture.db));
}

#[test]
fn collection_is_not_due_while_a_pending_candidate_protects_every_closed_version() {
    let fixture = fixture();
    // Move the head to revision 2 (selects summary 2) and protect revision 1
    // through a pending candidate fence (selects summary 1 and crate 1): every
    // closed row is preserved by mark_retiring_revisions and must not fire GC.
    open(&fixture.db)
        .execute("UPDATE workspace_heads SET revision = 2", [])
        .unwrap();
    assert!(due(&fixture.db), "revision 1 is not yet protected");
    open(&fixture.db)
        .execute(
            "INSERT INTO pending_candidate_revisions(
               fence_id, workspace_id, lang, generation,
               predecessor_revision, min_candidate_revision, owner_lock_name
             ) VALUES('fence-1', ?1, 'rust', 0, 1, 2, 'owner.lock')",
            [WS],
        )
        .unwrap();
    assert!(!due(&fixture.db));
    open(&fixture.db)
        .execute("DELETE FROM pending_candidate_revisions", [])
        .unwrap();
    assert!(due(&fixture.db));
}

#[test]
fn a_deleted_header_id_is_never_reused() {
    let fixture = fixture();
    run(&fixture.db, ROW_BUDGET, usize::MAX);
    let conn = open(&fixture.db);
    conn.execute(
        "INSERT INTO resolution_unit_summaries(lang, unit_kind, unit_key, summary_digest,
           producer_epoch, derivation_identity, complete, publication_state)
         VALUES('rust', 'rust_crate', ?1, ?2, 'epoch', ?3, 0, 'building')",
        rusqlite::params![digest(0x11), digest(0x99), digest(0x22)],
    )
    .unwrap();
    // Summary 4 was the highest id and is gone; its id stays retired.
    assert_eq!(conn.last_insert_rowid(), 5);
}

#[test]
fn a_leased_revision_keeps_its_rows_until_the_lease_drops() {
    let fixture = fixture();
    let registry = LeaseRegistry::new(&fixture.db);
    let lease = registry.acquire([key(2)]).unwrap();
    // The reader's read, after its lease was written, saw the revision unmarked.
    assert_eq!(retiring(&fixture.db, 2), Some(0));
    run(&fixture.db, ROW_BUDGET, usize::MAX);
    assert_eq!(retiring(&fixture.db, 2), Some(0));
    let conn = open(&fixture.db);
    assert_eq!(
        state(&conn),
        "2,3 | 2:complete,3:complete | 2:complete | 2@2,3@3 | 2@3 | refused3.rs | 2>null,3>null"
    );
    drop(lease);
    run(&fixture.db, ROW_BUDGET, usize::MAX);
    assert_eq!(state(&open(&fixture.db)), AFTER_FULL_RECLAIM);
}

#[test]
fn a_reader_that_registers_after_the_mark_commits_sees_retiring_and_is_then_kept() {
    let fixture = fixture();
    let registry = std::rc::Rc::new(LeaseRegistry::new(&fixture.db));
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    let lease = std::rc::Rc::new(std::cell::RefCell::new(None));
    {
        let (db, registry, seen, lease) = (
            fixture.db.clone(),
            registry.clone(),
            seen.clone(),
            lease.clone(),
        );
        after_mark_commit_for_test(move || {
            // The order the protocol fixes: lease first, then read.
            *lease.borrow_mut() = Some(registry.acquire([key(1)]).unwrap());
            *seen.borrow_mut() = retiring(&db, 1);
        });
    }
    run(&fixture.db, ROW_BUDGET, usize::MAX);
    // The reader saw the commit and would refuse. Its lease is still held, as a
    // reader that had not yet released is, so the rescan lists it, clears the
    // mark and keeps the revision.
    assert_eq!(*seen.borrow(), Some(1));
    assert_eq!(retiring(&fixture.db, 1), Some(0));
    assert!(
        state(&open(&fixture.db)).starts_with("1,3 | "),
        "{}",
        state(&open(&fixture.db))
    );
    drop(lease);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: a lease seen by the mark rescan un-retired a revision an earlier collection had already pruned"
)]
fn a_retired_revision_is_never_cleared_by_a_later_lease() {
    let fixture = fixture();
    let conn = open(&fixture.db);
    // An open row that starts at revision 2 keeps that revision's header row
    // after it is retired, as an unchanged file's version does.
    conn.execute(
        "INSERT INTO workspace_source_refusals(workspace_id, lang, generation, rel_path,
           blob_oid, reason, valid_from, valid_until)
         VALUES(?1, 'rust', 0, 'open2.rs', ?2, jsonb('{}'), 2, NULL)",
        rusqlite::params![WS, "a".repeat(40)],
    )
    .unwrap();
    // A collection marked revisions 1 and 2, committed, and stopped before its
    // lease rescan. A reader that leased revision 1 before that mark committed
    // read `retiring = 0` and still holds it.
    let registry = std::rc::Rc::new(LeaseRegistry::new(&fixture.db));
    let reader = registry.acquire([key(1)]).unwrap();
    conn.execute(
        "UPDATE workspace_revisions SET retiring = 1 WHERE revision IN (1, 2)",
        [],
    )
    .unwrap();
    drop(conn);

    // The next collection rescans the stopped one's marks: the held lease
    // clears revision 1, and revision 2 is retired and its closed rows pruned.
    run(&fixture.db, ROW_BUDGET, usize::MAX);
    assert_eq!(retiring(&fixture.db, 1), Some(0));
    assert_eq!(retiring(&fixture.db, 2), Some(2));
    let pruned = state(&open(&fixture.db));
    assert!(pruned.starts_with("1,2,3 | "), "{pruned}");
    assert!(
        !pruned.contains("2@2"),
        "revision 2's closed summary version is pruned: {pruned}"
    );

    // A stale reader still holding revision 2 pins it during the next rescan:
    // it leases, reads 2 and would refuse, but its lease is listed. The pruned
    // revision must stay retired, or later pins would read the missing rows.
    let stale = std::rc::Rc::new(std::cell::RefCell::new(None));
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    {
        let (db, registry, stale, seen) = (
            fixture.db.clone(),
            registry.clone(),
            stale.clone(),
            seen.clone(),
        );
        after_mark_commit_for_test(move || {
            *stale.borrow_mut() = Some(registry.acquire([key(2)]).unwrap());
            *seen.borrow_mut() = retiring(&db, 2);
        });
    }
    run(&fixture.db, ROW_BUDGET, usize::MAX);
    assert_eq!(*seen.borrow(), Some(2));
    assert_eq!(retiring(&fixture.db, 2), Some(2));
    assert_consistent(&open(&fixture.db));
    drop(stale);
    drop(reader);
}

#[test]
fn a_reader_that_leased_before_the_mark_is_never_marked() {
    let fixture = fixture();
    let registry = LeaseRegistry::new(&fixture.db);
    let _lease = registry.acquire([key(1)]).unwrap();
    assert_eq!(retiring(&fixture.db, 1), Some(0));
    after_mark_commit_for_test({
        let db = fixture.db.clone();
        move || assert_eq!(retiring(&db, 1), Some(0), "a leased revision is not marked")
    });
    run(&fixture.db, ROW_BUDGET, usize::MAX);
    assert_eq!(retiring(&fixture.db, 1), Some(0));
    assert_eq!(retiring(&fixture.db, 2), None);
}

#[test]
fn a_run_stopped_after_any_batch_is_finished_by_the_next() {
    // A budget of 2 rows makes every stage take several batches.
    let mut stopped_with_reclaiming = 0;
    for stop_after in 1..=40 {
        let fixture = fixture();
        run(&fixture.db, 2, stop_after);
        let conn = open(&fixture.db);
        assert_consistent(&conn);
        let reclaiming: Vec<(i64, Vec<u8>)> = conn
            .prepare(
                "SELECT summary_id, summary_digest FROM resolution_unit_summaries
                 WHERE publication_state = 'reclaiming'",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for (id, tombstone) in &reclaiming {
            stopped_with_reclaiming += 1;
            assert_eq!(
                tombstone.as_slice(),
                Sha256::digest(format!("reclaiming:{id}")).as_slice()
            );
            // Dedup never finds it, and its digest can be published again.
            assert_eq!(
                count(
                    &conn,
                    &format!(
                        "SELECT count(*) FROM resolution_unit_summaries
                         WHERE publication_state = 'complete' AND summary_id = {id}"
                    )
                ),
                0
            );
            assert_eq!(
                count(
                    &conn,
                    &format!(
                        "SELECT count(*) FROM resolution_unit_summaries
                         WHERE summary_id = {id} AND output_digest IS NOT NULL"
                    )
                ),
                0
            );
        }
        drop(conn);
        run(&fixture.db, 2, usize::MAX);
        let conn = open(&fixture.db);
        assert_eq!(
            state(&conn),
            AFTER_FULL_RECLAIM,
            "stopped after {stop_after}"
        );
        assert_consistent(&conn);
    }
    assert!(
        stopped_with_reclaiming > 0,
        "some stop point must leave a header mid-reclaim"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: header-child trigger changes overshot the batch budget before releasing the lock"
)]
fn header_child_batches_check_trigger_work_before_deleting_the_whole_budget() {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    // Model a child-table trigger that changes one additional row per delete.
    // The real acceptance store exposed this with selection-epoch triggers.
    conn.execute_batch(
        "CREATE TABLE test_reclaim_children (
             id INTEGER PRIMARY KEY,
             summary_id INTEGER NOT NULL REFERENCES resolution_unit_summaries ON DELETE CASCADE
         );
         CREATE TABLE test_reclaim_trigger_work (changes INTEGER NOT NULL);
         INSERT INTO test_reclaim_trigger_work VALUES (0);
         CREATE TRIGGER test_reclaim_child_delete AFTER DELETE ON test_reclaim_children
         BEGIN
             UPDATE test_reclaim_trigger_work SET changes = changes + 1;
         END;
         WITH RECURSIVE ids(id) AS (
             VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 12000
         )
         INSERT INTO test_reclaim_children SELECT id, 1 FROM ids;",
    )
    .unwrap();
    // Keep this migrated connection: reopening through the verified store
    // opener would correctly discard the test-only schema additions as drift.
    // One interval batch, one revision batch, then one header-child batch.
    let changed = reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        ROW_BUDGET,
        4,
    )
    .unwrap();
    let remaining = count(&conn, "SELECT count(*) FROM test_reclaim_children");
    assert!(
        changed <= 12_000,
        "the collector must yield after counting trigger changes: {changed}"
    );
    assert!(remaining >= 6_000, "remaining children: {remaining}");
    assert_eq!(
        count(&conn, "SELECT changes FROM test_reclaim_trigger_work"),
        12_000 - remaining
    );
    assert_consistent(&conn);
    reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        ROW_BUDGET,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(
        count(&conn, "SELECT count(*) FROM test_reclaim_children"),
        0
    );
    assert_eq!(
        count(&conn, "SELECT changes FROM test_reclaim_trigger_work"),
        12_000
    );
    assert_eq!(state(&conn), AFTER_FULL_RECLAIM);
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: a nullable cascade path hid children from row-budgeted reclamation"
)]
fn header_child_batches_cover_nullable_and_required_cascade_paths() {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    // SQLite lists the last-declared FK first. Its nullable column does not
    // reach these children, but the required FK still makes the parent own
    // them. Following only the first path cascades all 12,000 at once.
    conn.execute_batch(
        "CREATE TABLE test_reclaim_parents (
             summary_id INTEGER NOT NULL REFERENCES resolution_unit_summaries ON DELETE CASCADE,
             ordinal INTEGER NOT NULL,
             PRIMARY KEY(summary_id, ordinal)
         );
         CREATE TABLE test_reclaim_children (
             id INTEGER PRIMARY KEY,
             summary_id INTEGER NOT NULL,
             required_ordinal INTEGER NOT NULL,
             optional_ordinal INTEGER,
             FOREIGN KEY(summary_id, required_ordinal)
                 REFERENCES test_reclaim_parents(summary_id, ordinal) ON DELETE CASCADE,
             FOREIGN KEY(summary_id, optional_ordinal)
                 REFERENCES test_reclaim_parents(summary_id, ordinal) ON DELETE CASCADE
         );
         INSERT INTO test_reclaim_parents VALUES (1, 1);
         WITH RECURSIVE ids(id) AS (
             VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 12000
         )
         INSERT INTO test_reclaim_children SELECT id, 1, 1, NULL FROM ids;",
    )
    .unwrap();
    // Keep the migrated connection across the test-only schema additions.
    // One interval batch, one revision batch, then one header-child batch.
    let changed = reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        ROW_BUDGET,
        4,
    )
    .unwrap();
    let remaining = count(&conn, "SELECT count(*) FROM test_reclaim_children");
    assert!(
        changed <= 12_000,
        "an unwalked path cascaded children: {changed}"
    );
    assert!(remaining >= 2_000, "remaining children: {remaining}");
    assert_consistent(&conn);
    reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        ROW_BUDGET,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(
        count(&conn, "SELECT count(*) FROM test_reclaim_children"),
        0
    );
    assert_eq!(count(&conn, "SELECT count(*) FROM test_reclaim_parents"), 0);
    assert_eq!(state(&conn), AFTER_FULL_RECLAIM);
    assert_consistent(&conn);
}

#[test]
fn live_references_to_a_reclaiming_header_are_nulled_in_bounded_batches() {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    // Live summary 3 names reclaiming summary 4 in 5,000 more consumed rows
    // (plus the fixture's one). They are not owned by summary 4, so only the
    // SET NULL steps can clear them; the header delete must not.
    conn.execute_batch(
        "WITH RECURSIVE ids(id) AS (
             VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 5000
         )
         INSERT INTO resolution_unit_summary_consumed_units(summary_id, consumed_unit_key,
             consumed_interface_digest, consumed_summary_id, read_endpoint, read_reexport_hop,
             read_module_hop, read_absence, read_closure_bindings, read_trait_endpoint)
         SELECT 3, randomblob(32), randomblob(32), 4, 1, 0, 0, 0, 0, 0 FROM ids;",
    )
    .unwrap();
    // One exact-payload batch, one interval batch, one parent batch,
    // one header-unbind, then a single
    // header-child batch: the first batch's statements are the SET NULL steps.
    reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        1_000,
        4,
    )
    .unwrap();
    let referencing = count(
        &conn,
        "SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE consumed_summary_id = 4",
    );
    // The one header-child batch spent its whole 1,000-row budget on the
    // first SET NULL step: exactly 1,000 of the 5,001 references are nulled.
    assert_eq!(
        referencing, 4_001,
        "the first batch must null exactly its row budget"
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM resolution_unit_summaries WHERE summary_id = 4"
        ),
        1
    );
    assert_consistent(&conn);
    // Run the remaining header-child stage without the final header delete:
    // every live reference is already nulled while the header still exists.
    let steps = header_child_steps(&conn).unwrap();
    let mut batches_left = usize::MAX;
    run_batches(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        &steps,
        ROW_BUDGET,
        &mut batches_left,
    )
    .unwrap();
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE consumed_summary_id IS NOT NULL"
        ),
        0
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM resolution_unit_summaries WHERE summary_id = 4"
        ),
        1
    );
    // The final header delete then changes exactly the header rows.
    let headers = count(
        &conn,
        "SELECT (SELECT count(*) FROM resolution_unit_summaries WHERE publication_state = 'reclaiming')
              + (SELECT count(*) FROM rust_crate_topologies WHERE publication_state = 'reclaiming')",
    ) as usize;
    let counted = conn.total_changes();
    let steps = header_delete_steps(&conn).unwrap();
    let mut remaining = usize::MAX;
    let deleted = run_batches(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        &steps,
        ROW_BUDGET,
        &mut remaining,
    )
    .unwrap();
    assert_eq!(deleted, headers);
    assert_eq!(
        (conn.total_changes() - counted) as usize,
        deleted,
        "the final header delete must do no cascade or SET NULL work"
    );
    reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        ROW_BUDGET,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE consumed_summary_id IS NOT NULL"
        ),
        0
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE summary_id = 3"
        ),
        5_001
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: GC indexes displaced populated production reader plans"
)]
fn set_null_batches_search_an_index_on_the_referencing_columns() {
    let fixture = fixture();
    let conn = open(&fixture.db);
    // GC-only keys cannot be ordinary full indexes: even an IS NOT NULL
    // partial predicate is implied by reader equalities. Check the expression
    // fence for every declared key and require new gc_* indexes to be fenced.
    for (table, column) in GC_SEEK_COLUMNS {
        let expressions: Vec<String> = conn.prepare(
            "SELECT sql FROM sqlite_schema WHERE type='index' AND tbl_name=?1 AND sql IS NOT NULL"
        ).unwrap().query_map([table], |row| row.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
        assert!(
            expressions
                .iter()
                .any(|sql| sql.contains(&format!("(+{column}"))
                    && sql.contains(&format!("+{column} IS NOT NULL"))),
            "{table}.{column}: missing expression fence: {expressions:?}"
        );
    }
    let indexes: Vec<(String, String)> = conn
        .prepare(
            "SELECT name,tbl_name FROM sqlite_schema WHERE type='index' AND name GLOB '*_gc_*'",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for (name, table) in indexes {
        let fenced: bool = conn.query_row(
            "SELECT partial OR EXISTS(SELECT 1 FROM pragma_index_xinfo(?1) WHERE key AND cid=-2) FROM pragma_index_list(?2) WHERE name=?1",
            (&name,&table), |row| row.get(0)
        ).unwrap();
        assert!(
            fenced,
            "GC index {name} must be partial on lifecycle state or expression-keyed"
        );
    }
    // Check all incoming FK probes on every explicit or cascade-owned deletion
    // target. An index may seek a prefix of a composite FK; requiring every
    // column would add redundant indexes even for unique rowid point probes.
    let keys = foreign_keys(&conn).unwrap();
    let mut deleted: BTreeSet<String> = PRUNED_INTERVAL_TABLES
        .iter()
        .copied()
        .chain(HEADERS.iter().map(|header| header.table))
        .chain(SELECTION_SETS.iter().map(|set| set.table))
        .chain([
            "workspace_revisions",
            "workspace_selection_epochs",
            "blobs",
            "ruby_signature_files",
            "csharp_compilation_sets",
            "csharp_source_condition_symbols",
            "csharp_undecided_chains",
        ])
        .map(str::to_owned)
        .collect();
    loop {
        let children: BTreeSet<String> = keys
            .iter()
            .filter(|key| key.action == "CASCADE" && deleted.contains(&key.parent))
            .map(|key| key.child.clone())
            .collect();
        let before = deleted.len();
        deleted.extend(children);
        if deleted.len() == before {
            break;
        }
    }
    // The NO ACTION manifest pointer is probed once per candidate file version.
    let file = interval_prune_steps(&conn)
        .unwrap()
        .into_iter()
        .find(|step| step.table == "workspace_file_versions")
        .unwrap();
    let revision_payload = revision_payload_steps(&conn)
        .unwrap()
        .into_iter()
        .find(|step| step.table == "jvm_source_root_files")
        .unwrap();
    for state in super::super::PlannerStatisticsState::BOTH {
        state.install(&conn);
        let root_plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {}", revision_payload.sql))
            .unwrap()
            .query_map([1000], |row| row.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            root_plan
                .iter()
                .any(|line| line.contains("workspace_revisions_retired")),
            "{state:?}: retired root selection scans live anchors: {root_plan:?}"
        );
        let mut scans = Vec::new();
        for key in keys.iter().filter(|key| deleted.contains(&key.parent)) {
            let bindings = vec![0; key.columns.len()];
            if key
                .columns
                .iter()
                .any(|(column, _)| GC_SEEK_COLUMNS.contains(&(key.child.as_str(), column.as_str())))
            {
                // Unary + removes comparison affinity without converting
                // values. These schema-owned FK columns must have matching
                // scalar types so that removing affinity preserves equality.
                for (from, to) in &key.columns {
                    if !GC_SEEK_COLUMNS.contains(&(key.child.as_str(), from.as_str())) {
                        continue;
                    }
                    let declared = |table: &str, column: &str| {
                        conn.query_row(
                            "SELECT type FROM pragma_table_info(?1) WHERE name=?2",
                            (table, column),
                            |row| row.get::<_, String>(0),
                        )
                        .unwrap()
                    };
                    assert_eq!(
                        declared(&key.child, from),
                        declared(&key.parent, to),
                        "expression FK comparison needs identical scalar types: {key:?}"
                    );
                }
                // Bind-free correlated guards catch affinity mistakes that a
                // parameter-only probe misses. Tuple membership also needs its
                // scalar expression seek under SQLite's row-value IN planner.
                let guard = gc_equalities(key, "referrer", "owner");
                let sql = format!(
                    "SELECT 1 FROM {} AS owner WHERE EXISTS(SELECT 1 FROM {} AS referrer WHERE {guard})",
                    quote(&key.parent),
                    quote(&key.child)
                );
                let plan: Vec<String> = conn
                    .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                    .unwrap()
                    .query_map([], |row| row.get(3))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                assert!(
                    plan.iter().any(|line| line.starts_with("SEARCH referrer ")
                        && line.contains("<expr>=?")
                        && line.matches("=?").count() >= key.columns.len()),
                    "{state:?}: correlated GC guard must seek its expression key {key:?}: {plan:?}"
                );
                let membership = gc_membership(key, &quote(&key.parent), "1");
                let plan: Vec<String> = conn
                    .prepare(&format!(
                        "EXPLAIN QUERY PLAN SELECT 1 FROM {} WHERE {membership}",
                        quote(&key.child)
                    ))
                    .unwrap()
                    .query_map([], |row| row.get(3))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                assert!(
                    plan.iter()
                        .any(|line| line.starts_with(&format!("SEARCH {} ", key.child))
                            && line.contains("<expr>=?")
                            && line.matches("=?").count() >= key.columns.len()),
                    "{state:?}: GC membership must seek its expression key {key:?}: {plan:?}"
                );
            }
            let native = key
                .columns
                .iter()
                .enumerate()
                .map(|(index, (column, _))| format!("{} = ?{}", quote(column), index + 1))
                .collect::<Vec<_>>()
                .join(" AND ");
            let generated = key
                .columns
                .iter()
                .enumerate()
                .map(|(index, (column, _))| {
                    format!(
                        "{} = ?{} AND {} IS NOT NULL",
                        gc_column(&key.child, "", column),
                        index + 1,
                        quote(column)
                    )
                })
                .collect::<Vec<_>>()
                .join(" AND ");
            for (label, equalities) in [("implicit FK", native), ("explicit GC", generated)] {
                let plan: Vec<String> = conn
                    .prepare(&format!(
                        "EXPLAIN QUERY PLAN SELECT 1 FROM {} WHERE {equalities}",
                        quote(&key.child)
                    ))
                    .unwrap()
                    .query_map(rusqlite::params_from_iter(&bindings), |row| row.get(3))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap();
                if label == "implicit FK" {
                    assert!(
                        plan.iter().all(|line| !line.contains("_gc_")
                            && !line.contains("rust_crate_versions_manifest_file_version")
                            && !line.contains("resolution_unit_summary_consumed_units_consumed")),
                        "{state:?}: reader/native equality must not use a GC-only index {key:?}: {plan:?}"
                    );
                }
                // These 20 newly indexed keys scanned on master9afe8f7. The
                // expression fence leaves implicit FK behavior unchanged;
                // generated GC SQL must seek them. Revision anchors retain
                // master's existing owner-prefix SEARCH for implicit probes.
                let master_scan = key.columns.iter().any(|(column, _)| {
                    GC_SEEK_COLUMNS.contains(&(key.child.as_str(), column.as_str()))
                        && column != "workspace_id"
                });
                if !plan.iter().any(|line| line.starts_with("SEARCH "))
                    && !(label == "implicit FK" && master_scan)
                {
                    scans.push(format!("{label} {key:?}: {plan:?}"));
                }
                if label == "explicit GC"
                    && key.parent == "workspace_revisions"
                    && key.columns.iter().any(|(column, _)| column == "valid_from")
                {
                    assert!(
                        plan.iter().any(|line| line.starts_with("SEARCH ")
                            && line.matches("=?").count() >= key.columns.len()),
                        "{state:?}: GC anchor must seek the complete key {key:?}: {plan:?}"
                    );
                }
            }
        }
        assert!(
            scans.is_empty(),
            "{state:?}: regressed implicit FK or explicit GC probes: {scans:?}"
        );
        let plan = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {}", file.sql))
            .unwrap()
            .query_map([256], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            plan.iter().any(|line| line
                .contains("SEARCH referrer USING INDEX rust_crate_versions_manifest_file_version")),
            "{state:?}: {plan:?}"
        );
        assert!(plan.iter().any(|line| line.contains("SEARCH referrer USING INDEX rust_resolution_unit_summary_versions_gc_manifest_file_version_id")), "{state:?}: {plan:?}");
        assert!(
            plan.iter().any(|line| line
                .contains("SEARCH origin_owner USING INDEX go_context_publications_gc_origin")),
            "{state:?}: logical origin references must seek their owner: {plan:?}"
        );
        let refusal = interval_prune_steps(&conn)
            .unwrap()
            .into_iter()
            .find(|step| step.table == "workspace_source_refusals")
            .unwrap();
        let plan = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {}", refusal.sql))
            .unwrap()
            .query_map([256], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            plan.iter().any(|line| line
                .contains("SEARCH origin_owner USING INDEX go_context_publications_gc_origin")),
            "{state:?}: refused origin references must seek their owner: {plan:?}"
        );
    }
    // The generated batch statements use those indexes.
    for step in header_child_steps(&conn).unwrap() {
        if !step.sql.starts_with("UPDATE") {
            continue;
        }
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {}", step.sql))
            .unwrap()
            .query_map([1000], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let quoted = quote(&step.table);
        assert!(
            !plan
                .iter()
                .any(|line| line == &format!("SCAN {quoted}")
                    || line == &format!("SCAN {}", step.table)),
            "{}: {plan:?}",
            step.table
        );
    }
    // The C# set eligibility probe for a newer reusable sibling seeks the
    // partial reusable index instead of scanning sets once per candidate.
    let csharp = &SELECTION_SETS[0];
    let mark = format!(
        "EXPLAIN QUERY PLAN UPDATE {table} SET reclaiming = 1 WHERE reclaiming = 0 AND {eligible}",
        table = csharp.table,
        eligible = csharp.eligible
    );
    let plan: Vec<String> = conn
        .prepare(&mark)
        .unwrap()
        .query_map([], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|line| line.starts_with("SEARCH newer USING")
                && line.contains("csharp_compilation_sets_reusable")),
        "{plan:?}"
    );
}

#[test]
fn every_versioned_table_is_classified() {
    let mut conn = Connection::open_in_memory().unwrap();
    cache_db::configure_connection(&mut conn).unwrap();
    cache_db::migrate(&mut conn).unwrap();
    let keys = foreign_keys(&conn).unwrap();
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut versioned = Vec::new();
    for table in &tables {
        let has_column = |column: &str| -> bool {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
                [table.as_str(), column],
                |row| row.get(0),
            )
            .unwrap()
        };
        let starts_at_revision = keys.iter().any(|key| {
            key.child == *table
                && key.parent == "workspace_revisions"
                && key.columns.iter().any(|(from, _)| from == "valid_from")
        });
        if has_column("valid_from") || has_column("valid_until") || starts_at_revision {
            versioned.push(table.clone());
        }
    }
    let mut classified: Vec<String> = PRUNED_INTERVAL_TABLES
        .iter()
        .chain(&PRUNED_RUST_INTERVAL_TABLES)
        .chain(&EXEMPT_INTERVAL_TABLES)
        .map(|table| (*table).to_owned())
        .collect();
    versioned.sort();
    classified.sort();
    assert_eq!(
        versioned, classified,
        "a table with valid_from or valid_until must be pruned or exempt in cache_gc_reclaim"
    );
    for table in PRUNED_INTERVAL_TABLES {
        for column in [
            "workspace_id",
            "lang",
            "generation",
            "valid_from",
            "valid_until",
        ] {
            let present: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
                    [table, column],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(present, "{table} lacks {column}, which pruning reads");
        }
    }
    // Both headers' ownership walks resolve on the real schema: every owned
    // table gets a predicate and the delete order has no cycle.
    let steps = header_child_steps(&conn).unwrap();
    assert!(steps.len() > 50, "{}", steps.len());
    // Self-referencing payload is walked leaves first, without changing CHECKed keys.
    let mut self_references = Vec::new();
    for header in HEADERS {
        let owned = owned_tables(&keys, &header.payload_owner());
        self_references.extend(
            keys.iter()
                .filter(|key| key.child == key.parent && owned.contains_key(&key.child))
                .map(|key| key.child.clone()),
        );
    }
    self_references.sort();
    assert_eq!(
        self_references,
        [
            "rust_crate_binding_owners",
            "rust_resolution_unit_summary_binding_owners",
            "rust_resolution_unit_summary_walk_occurrences",
            "rust_resolution_unit_summary_walk_scopes",
        ]
    );
}

/// Setting `retiring` (the mark) and clearing it (a lease the rescan found)
/// are updates of a revision row that a reader may hold. Neither may discard
/// the revision's completeness certificate.
#[test]
fn marking_and_clearing_retiring_leave_the_completeness_certificate() {
    let fixture = fixture();
    let certificates = |db: &Path| {
        count(
            &open(db),
            &format!(
                "SELECT count(*) FROM workspace_selected_set_completeness
                  WHERE workspace_id = '{WS}' AND revision = 1"
            ),
        )
    };
    open(&fixture.db)
        .execute(
            "INSERT INTO workspace_selected_set_completeness(workspace_id, lang, generation, revision)
             VALUES(?1, 'rust', 0, 1)",
            [WS],
        )
        .unwrap();
    let registry = std::rc::Rc::new(LeaseRegistry::new(&fixture.db));
    let lease = std::rc::Rc::new(std::cell::RefCell::new(None));
    let marked = std::rc::Rc::new(std::cell::Cell::new(None));
    {
        let (db, registry, lease, marked) = (
            fixture.db.clone(),
            registry.clone(),
            lease.clone(),
            marked.clone(),
        );
        after_mark_commit_for_test(move || {
            // Revision 1 is marked now; a reader leases it before the rescan.
            marked.set(retiring(&db, 1));
            *lease.borrow_mut() = Some(registry.acquire([key(1)]).unwrap());
        });
    }
    run(&fixture.db, ROW_BUDGET, usize::MAX);
    assert_eq!(marked.get(), Some(1), "the revision was marked and cleared");
    assert_eq!(retiring(&fixture.db, 1), Some(0));
    assert_eq!(certificates(&fixture.db), 1);
    drop(lease);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: a projection dropped between reclaim and sweep caused an unbounded header cascade"
)]
fn blob_sweep_leaves_newly_unbound_headers_for_batched_reclaim() {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        ROW_BUDGET,
        usize::MAX,
    )
    .unwrap();
    conn.execute_batch(
        "WITH RECURSIVE ids(id) AS (
             VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < 12000
         )
         INSERT INTO resolution_unit_summary_consumed_units(summary_id, consumed_unit_key,
             consumed_interface_digest, read_endpoint, read_reexport_hop,
             read_module_hop, read_absence, read_closure_bindings, read_trait_endpoint)
         SELECT 3, randomblob(32), randomblob(32), 1, 0, 0, 0, 0, 0 FROM ids;
         DELETE FROM resolution_unit_summary_versions WHERE summary_id = 3;",
    )
    .unwrap();
    let tx = conn.transaction().unwrap();
    super::super::delete_analyzer_candidates(&tx, &[]).unwrap();
    assert_eq!(
        count(
            &tx,
            "SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE summary_id = 3"
        ),
        12001
    );
    assert_eq!(
        count(
            &tx,
            "SELECT count(*) FROM resolution_unit_summaries WHERE summary_id = 3"
        ),
        1
    );
    tx.commit().unwrap();
    reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        ROW_BUDGET,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(
        count(&conn, "SELECT count(*) FROM resolution_unit_summaries"),
        0
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: summary pruning left selection epochs for retired revisions indefinitely"
)]
fn retired_revision_epochs_are_reclaimed_in_bounded_batches() {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    // Publication already produced epochs for revisions 1, 2 and 3.
    assert_eq!(
        count(&conn, "SELECT count(*) FROM workspace_selection_epochs"),
        3
    );
    conn.execute_batch(
        "WITH RECURSIVE ids(id) AS (
             VALUES(4) UNION ALL SELECT id + 1 FROM ids WHERE id < 2503
         )
         INSERT INTO workspace_selection_epochs(workspace_id, lang, generation, revision, epoch)
         SELECT 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'rust', 0, id, 1 FROM ids;",
    ).unwrap();
    let steps = retire_revision_steps(&conn).unwrap();
    let epochs = steps
        .into_iter()
        .filter(|step| step.table == "workspace_selection_epochs")
        .collect::<Vec<_>>();
    let mut batches = 1;
    assert_eq!(
        run_batches(
            &mut conn,
            &fixture.db,
            Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
            &epochs,
            1000,
            &mut batches
        )
        .unwrap(),
        1000
    );
    assert_eq!(
        count(&conn, "SELECT count(*) FROM workspace_selection_epochs"),
        1503
    );
    reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        ROW_BUDGET,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(
        count(&conn, "SELECT count(*) FROM workspace_selection_epochs"),
        1
    );
    assert_eq!(
        count(&conn, "SELECT revision FROM workspace_selection_epochs"),
        3
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: foreground epoch pruning cascaded reclaiming headers between GC batches"
)]
fn foreground_pruning_leaves_reclaiming_headers_to_gc() {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    conn.execute_batch(
        "INSERT INTO rust_crate_topologies(topology_digest, crate_key, producer_epoch,
        target_kind, crate_name, edition, prelude, cfg_atoms, inventory_complete,
        export_surface_digest, publication_state, broad_complete)
        SELECT randomblob(32), randomblob(32), producer_epoch, target_kind, crate_name,
        edition, prelude, cfg_atoms, inventory_complete, export_surface_digest, publication_state,
        broad_complete FROM rust_crate_topologies WHERE topology_id = 2;
        WITH RECURSIVE ids(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM ids WHERE id<12000)
        INSERT INTO resolution_unit_summary_consumed_units(summary_id, consumed_unit_key,
            consumed_interface_digest, read_endpoint, read_reexport_hop, read_module_hop,
            read_absence, read_closure_bindings, read_trait_endpoint)
        SELECT 4, randomblob(32), randomblob(32), 1, 0, 0, 0, 0, 0 FROM ids;",
    )
    .unwrap();
    unbind_headers(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
    )
    .unwrap();
    let counted = conn.total_changes();
    assert_eq!(conn.execute(DELETE_UNBOUND_SUMMARIES_SQL, []).unwrap(), 0);
    assert_eq!(conn.execute(DELETE_UNBOUND_TOPOLOGIES_SQL, []).unwrap(), 0);
    assert_eq!(conn.total_changes(), counted);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE summary_id=4"
        ),
        12001
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM rust_crate_topologies WHERE publication_state='reclaiming'"
        ),
        1
    );
    reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        ROW_BUDGET,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE summary_id=4"
        ),
        0
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: yielding a later build lock lost committed GC work and skipped maintenance hooks"
)]
fn yielding_after_a_committed_batch_reports_collection_and_preserves_retry() {
    use super::super::{gc_accounting_for_test, set_accounting_for_test, set_tuning_for_test};
    let _tuning = set_tuning_for_test(0, i64::MAX);
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    conn.execute("INSERT INTO workspace_selected_set_completeness(workspace_id,lang,generation,revision) VALUES(?1,'rust',0,1)", [WS]).unwrap();
    conn.execute_batch(
        "INSERT INTO blobs(blob_oid, lang, generation) VALUES
         ('3333333333333333333333333333333333333333', 'rust', 0),
         ('4444444444444444444444444444444444444444', 'rust', 0);",
    )
    .unwrap();
    let blobs_before = count(&conn, "SELECT count(*) FROM blobs");
    let (last_gc_at, blobs_at_last_gc) = (1, 1);
    set_accounting_for_test(&fixture.db, last_gc_at, blobs_at_last_gc).unwrap();
    let repo = git2::Repository::init(fixture._dir.path()).unwrap();
    let holder = std::rc::Rc::new(std::cell::RefCell::new(None));
    let retained = holder.clone();
    let db = fixture.db.clone();
    after_batch_commit_for_test(move || {
        *retained.borrow_mut() =
            Some(AnalyzerCacheBuildLock::acquire(&db, "interleaved builder").unwrap());
    });
    let outcome = super::super::maybe_gc(&fixture.db, &repo, fixture._dir.path()).unwrap();
    assert!(outcome.ran, "{outcome:?}");
    assert!(outcome.analyzer_dropped > 0, "{outcome:?}");
    assert_eq!(
        gc_accounting_for_test(&fixture.db).unwrap(),
        (last_gc_at, blobs_at_last_gc)
    );
    assert_eq!(outcome.total_blobs_after, blobs_before);
    let blobs_after = count(&conn, "SELECT count(*) FROM blobs");
    assert_eq!(blobs_after, blobs_before);
    let tx = conn.transaction().unwrap();
    assert!(
        crate::cache_gc::gc_due_tx(&tx, &fixture.db, blobs_after, cache_db::now_unix_seconds())
            .unwrap()
    );
    tx.commit().unwrap();
    assert!(
        count(&conn, "SELECT gc_claim_until FROM cache_state WHERE id=1")
            <= cache_db::now_unix_seconds()
    );
    assert!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_revisions WHERE retiring=2"
        ) > 0
    );
    drop(holder.borrow_mut().take());
    let outcome = super::super::maybe_gc(&fixture.db, &repo, fixture._dir.path()).unwrap();
    assert!(outcome.ran, "{outcome:?}");
    let (completed_at, completed_blobs) = gc_accounting_for_test(&fixture.db).unwrap();
    assert!(completed_at > last_gc_at);
    assert_eq!(completed_blobs, outcome.total_blobs_after);
    assert_eq!(completed_blobs, count(&conn, "SELECT count(*) FROM blobs"));
    assert_eq!(
        count(&conn, "SELECT gc_claim_until FROM cache_state WHERE id=1"),
        0
    );
    assert_eq!(state(&conn), AFTER_FULL_RECLAIM);
    assert_consistent(&conn);
}

/// Two retired Maven contexts and one live context share unchanged source
/// intervals. Only the retired contexts name the POM closed at revision 4.
fn retired_jvm_payload_fixture(conn: &Connection) {
    conn.execute_batch("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision,retiring)
        VALUES(printf('%064d',0),'java',0,1,2),(printf('%064d',0),'java',0,3,2),(printf('%064d',0),'java',0,4,0);
        INSERT INTO workspace_heads VALUES(printf('%064d',0),'java',0,4);
        WITH RECURSIVE ids(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM ids WHERE id<12001)
        INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,projection_digest,file_present,valid_from,valid_until)
        SELECT id,printf('%064d',0),'java',0,CASE WHEN id=1 THEN 'pom.xml' ELSE printf('src/%d.java',id) END,
               printf('%040d',0),CASE WHEN id=1 THEN 'configuration' ELSE 'source' END,
               CASE WHEN id=1 THEN NULL ELSE printf('%064d',0) END,
               CASE WHEN id=1 THEN 1 ELSE NULL END,1,CASE WHEN id=1 THEN 4 ELSE NULL END FROM ids;
        INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,file_present,valid_from)
        VALUES(12002,printf('%064d',0),'java',0,'pom.xml',printf('%040d',1),'configuration',1,4);
        INSERT INTO jvm_context_revisions(context_id,workspace_id,lang,generation,revision,derivation_identity)
        VALUES(1,printf('%064d',0),'java',0,1,zeroblob(32)),(3,printf('%064d',0),'java',0,3,zeroblob(32)),(4,printf('%064d',0),'java',0,4,zeroblob(32));
        INSERT INTO jvm_projects(project_id,context_id,pom_file_version_id,directory,group_id,artifact_id,version_state)
        VALUES(1,1,1,'','g','a','missing'),(3,3,1,'','g','a','missing'),(4,4,12002,'','g','a','missing');
        INSERT INTO jvm_source_roots(root_id,context_id,project_id,role,root_path)
        VALUES(1,1,1,'main','src'),(3,3,3,'main','src'),(4,4,4,'main','src');
        INSERT INTO jvm_source_root_files SELECT 1,1,file_version_id FROM workspace_file_versions WHERE lang='java' AND input_kind='source';
        INSERT INTO jvm_source_root_files SELECT 3,3,file_version_id FROM workspace_file_versions WHERE lang='java' AND input_kind='source';
        INSERT INTO jvm_source_root_files SELECT 4,4,file_version_id FROM workspace_file_versions WHERE lang='java' AND input_kind='source';").unwrap();
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: one retired Maven context cascaded unbounded source-root membership and anchored revisions retained exact payload"
)]
fn retired_revision_payload_batches_preserve_only_interval_anchors() {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    retired_jvm_payload_fixture(&conn);
    let steps = revision_payload_steps(&conn).unwrap();
    let mut first = 1;
    assert_eq!(
        run_batches(
            &mut conn,
            &fixture.db,
            Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
            &steps,
            1000,
            &mut first
        )
        .unwrap(),
        1000
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM jvm_source_root_files WHERE context_id<>4"
        ),
        23000
    );
    for _ in 0..30 {
        let mut one = 1;
        let changed = run_batches(
            &mut conn,
            &fixture.db,
            Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
            &steps,
            1000,
            &mut one,
        )
        .unwrap();
        assert!(
            changed <= 1000,
            "revision payload exceeded its batch: {changed}"
        );
        if changed == 0 {
            break;
        }
    }
    let parents = retire_revision_steps(&conn).unwrap();
    let mut remaining = usize::MAX;
    run_batches(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        &parents,
        ROW_BUDGET,
        &mut remaining,
    )
    .unwrap();
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM jvm_source_root_files WHERE context_id<>4"
        ),
        0
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM jvm_source_root_files WHERE context_id=4"
        ),
        12000
    );
    assert_eq!(
        count(&conn, "SELECT count(*) FROM jvm_context_revisions"),
        1
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_file_versions WHERE lang='java'"
        ),
        12002
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_revisions WHERE lang='java' AND revision=1 AND retiring=2"
        ),
        1
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_revision_incarnations WHERE lang='java' AND revision=1"
        ),
        1
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_revisions WHERE lang='java' AND revision=3"
        ),
        0
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: pruning one closed Maven POM cascaded its entire retired-context payload before revision batching"
)]
fn closed_pom_interval_waits_for_bounded_revision_payload_reclamation() {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    retired_jvm_payload_fixture(&conn);
    // The first committed batch must be payload, never a POM delete with
    // 24,000 membership cascades. All roots were already retired by the rescan.
    let changed = reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        1000,
        1,
    )
    .unwrap();
    assert_eq!(changed, 1000);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_file_versions WHERE file_version_id=1"
        ),
        1
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM jvm_source_root_files WHERE context_id<>4"
        ),
        23000
    );
    let payload = revision_payload_steps(&conn).unwrap();
    let mut remaining = usize::MAX;
    run_batches(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        &payload,
        1000,
        &mut remaining,
    )
    .unwrap();
    let file = interval_prune_steps(&conn)
        .unwrap()
        .into_iter()
        .find(|step| step.table == "workspace_file_versions")
        .unwrap();
    let before = conn.total_changes();
    assert_eq!(conn.execute(&file.sql, [1000]).unwrap(), 1);
    assert_eq!(
        conn.total_changes() - before,
        1,
        "the closed POM must have no remaining payload to cascade"
    );
    reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        ROW_BUDGET,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM jvm_source_root_files WHERE context_id=4"
        ),
        12000
    );
    assert_eq!(
        count(&conn, "SELECT count(*) FROM jvm_context_revisions"),
        1
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_file_versions WHERE lang='java'"
        ),
        12001
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: one closed Go context interval cascaded its entire package inventory under the lock"
)]
fn closed_interval_payload_is_reclaimed_before_its_publication() {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    conn.execute_batch("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision,retiring)
        SELECT workspace_id,'go',generation,revision,CASE revision WHEN 3 THEN 0 ELSE 2 END FROM workspace_revisions WHERE lang='rust';
        INSERT INTO workspace_heads SELECT workspace_id,'go',generation,revision FROM workspace_heads WHERE lang='rust';
        INSERT INTO go_context_selections(selection_id,workspace_id,lang,generation,base_profile_digest,domain_dir,gowork_path,profile_digest,derivation_identity)
        SELECT 1,workspace_id,'go',0,zeroblob(32),'','',zeroblob(32),zeroblob(32) FROM workspace_heads WHERE lang='go';
        INSERT INTO go_context_publications(context_id,selection_id,workspace_id,lang,generation,valid_from,valid_until,input_digest,publication_digest,complete,gaps)
        SELECT 1,1,workspace_id,'go',0,1,3,zeroblob(32),zeroblob(32),1,jsonb('[]') FROM workspace_heads WHERE lang='go';
        INSERT INTO go_context_publications(context_id,selection_id,workspace_id,lang,generation,valid_from,input_digest,publication_digest,complete,gaps)
        SELECT 2,1,workspace_id,'go',0,3,zeroblob(32),zeroblob(32),1,jsonb('[]') FROM workspace_heads WHERE lang='go';
        INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key)
        SELECT context_id,context_id,'example/p','p','','',zeroblob(32),1,jsonb('[]'),randomblob(32) FROM go_context_publications;
        WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000)
        INSERT INTO go_package_files SELECT package_id,'go',printf('%d.go',x) FROM go_package_instances,n;
        WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000)
        INSERT INTO go_package_imports(context_id,importer_package_id,source_spelling,import_role,complete,gaps)
        SELECT context_id,package_id,printf('example/%d',x),'go',0,jsonb('[]') FROM go_package_instances,n;").unwrap();
    let steps: Vec<_> = interval_prune_steps(&conn)
        .unwrap()
        .into_iter()
        .filter(|step| step.table.starts_with("go_"))
        .collect();
    let mut one = 1;
    assert_eq!(
        run_batches(
            &mut conn,
            &fixture.db,
            Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
            &steps,
            1000,
            &mut one
        )
        .unwrap(),
        1000
    );
    assert_eq!(
        count(&conn, "SELECT count(*) FROM go_context_publications"),
        2
    );
    assert_eq!(
        count(
            &conn,
            "SELECT (SELECT count(*) FROM go_package_files WHERE package_id=1)+(SELECT count(*) FROM go_package_imports WHERE context_id=1)"
        ),
        23000
    );
    let mut remaining = usize::MAX;
    run_batches(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        &steps,
        1000,
        &mut remaining,
    )
    .unwrap();
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM go_context_publications WHERE context_id=1"
        ),
        0
    );
    assert_eq!(
        count(
            &conn,
            "SELECT (SELECT count(*) FROM go_package_files WHERE package_id=2)+(SELECT count(*) FROM go_package_imports WHERE context_id=2)"
        ),
        24000
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: trigger-owned selection sets escaped the schema-driven payload inventory"
)]
fn selection_set_gc_triggers_are_declared() {
    let fixture = fixture();
    let conn = open(&fixture.db);
    let triggers: Vec<(String,String)> = conn.prepare("SELECT name,tbl_name FROM sqlite_schema WHERE type='trigger' AND name GLOB '*selection*gc*'").unwrap()
        .query_map([],|row| Ok((row.get(0)?,row.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
    for (name, table) in triggers {
        assert!(
            SELECTION_SETS.iter().any(|set| table == set.selection
                && [
                    format!("{}_gc", set.trigger),
                    format!("{}_replacement_gc", set.trigger)
                ]
                .contains(&name)),
            "undeclared selection-GC trigger {name} on {table}"
        );
    }
}

fn bounded_selection_set(set: SelectionSet) {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    if set.table == "csharp_compilation_sets" {
        conn.execute_batch("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
            SELECT workspace_id,'csharp',generation,revision FROM workspace_revisions WHERE lang='rust';
            INSERT INTO workspace_heads SELECT workspace_id,'csharp',generation,revision FROM workspace_heads WHERE lang='rust';
            INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps)
            SELECT 1,workspace_id,'csharp',0,zeroblob(32),zeroblob(32),zeroblob(32),jsonb('[]') FROM workspace_heads WHERE lang='csharp';
            INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps)
            SELECT 2,workspace_id,'csharp',0,zeroblob(32),randomblob(32),zeroblob(32),jsonb('[]') FROM workspace_heads WHERE lang='csharp';
            INSERT INTO csharp_compilation_selections SELECT workspace_id,'csharp',0,1,1 FROM workspace_heads WHERE lang='csharp';
            INSERT INTO csharp_compilation_selections SELECT workspace_id,'csharp',0,3,2 FROM workspace_heads WHERE lang='csharp';
            INSERT INTO csharp_compilations(compilation_id,set_id,references_complete,transitive_flow,global_usings_complete,internals_visible_to_complete,global_usings,internals_visible_to)
            VALUES(1,1,1,0,1,1,jsonb('[]'),jsonb('[]')),(2,2,1,0,1,1,jsonb('[]'),jsonb('[]'));
            WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000)
            INSERT INTO csharp_compilation_symbols SELECT 1,printf('SYM_%d',x),'sdk' FROM n;
            INSERT INTO csharp_compilation_symbols VALUES(2,'LIVE','sdk');").unwrap();
    } else {
        conn.execute("INSERT INTO dependency_evidence_sets(set_id,workspace_id,lang,generation,input_digest) VALUES(1,?1,'rust',0,'old'),(2,?1,'rust',0,'live'),(3,?1,'rust',0,'overlay:held'),(4,?1,'rust',0,'bifrost.acquired-cargo-config.v2:held'),(5,?1,'rust',0,'unknown.future.owner')",[WS]).unwrap();
        conn.execute("UPDATE dependency_evidence_sets SET ownership_kind='selection_owned' WHERE set_id IN (1,2)", []).unwrap();
        conn.execute(
            "INSERT INTO dependency_evidence_selections VALUES(?1,'rust',0,1,1),(?1,'rust',0,3,2)",
            [WS],
        )
        .unwrap();
        conn.execute_batch(
            "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000)
            INSERT INTO dependency_file_gaps SELECT 1,x,'missing','Cargo.toml',0,0,'missing' FROM n;
            INSERT INTO dependency_file_gaps VALUES(2,0,'missing','Cargo.toml',0,0,'live');",
        )
        .unwrap();
    }
    mark_retiring_revisions(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
    )
    .unwrap();
    mark_selection_sets(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
    )
    .unwrap();
    assert_eq!(
        count(
            &conn,
            &format!("SELECT reclaiming FROM {} WHERE set_id=1", set.table)
        ),
        1
    );
    assert_eq!(
        count(
            &conn,
            &format!("SELECT reclaiming FROM {} WHERE set_id=2", set.table)
        ),
        0
    );
    let steps = selection_set_steps(&conn).unwrap();
    let mut one = 1;
    assert_eq!(
        run_batches(
            &mut conn,
            &fixture.db,
            Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
            &steps,
            PAYLOAD_STEP_ROWS,
            &mut one
        )
        .unwrap(),
        PAYLOAD_STEP_ROWS
    );
    assert_eq!(
        count(
            &conn,
            &format!("SELECT count(*) FROM {} WHERE set_id=1", set.selection)
        ),
        1,
        "selection must wait for its payload"
    );
    let root = steps
        .iter()
        .position(|step| step.table == set.selection)
        .unwrap();
    let mut remaining = usize::MAX;
    run_batches(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        &steps[..root],
        PAYLOAD_STEP_ROWS,
        &mut remaining,
    )
    .unwrap();
    for step in &steps[root..] {
        let before = conn.total_changes();
        assert_eq!(
            conn.execute(&step.sql, [PAYLOAD_STEP_ROWS as i64]).unwrap(),
            1
        );
        assert_eq!(
            conn.total_changes() - before,
            1,
            "final {} delete cascaded payload",
            step.table
        );
    }
    assert_eq!(
        count(
            &conn,
            &format!("SELECT count(*) FROM {} WHERE set_id=2", set.selection)
        ),
        1
    );
    let live = if set.table == "csharp_compilation_sets" {
        "SELECT count(*) FROM csharp_compilation_symbols WHERE compilation_id=2"
    } else {
        "SELECT count(*) FROM dependency_file_gaps WHERE set_id=2"
    };
    assert_eq!(count(&conn, live), 1);
    if set.table == "dependency_evidence_sets" {
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM dependency_evidence_sets WHERE set_id IN(3,4,5) AND reclaiming=0"
            ),
            3,
            "separate ownership, including an unknown namespace, is never inferred from digest prefixes"
        );
    }
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: last C# selection cascaded 12000 symbols outside the batch budget"
)]
fn selection_set_csharp_payload_batches_are_bounded() {
    bounded_selection_set(SELECTION_SETS[0]);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: last dependency selection cascaded 12000 gaps outside the batch budget"
)]
fn selection_set_dependency_payload_batches_are_bounded() {
    bounded_selection_set(SELECTION_SETS[1]);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: replacing one stale blob must preserve live referrers and other retired payload"
)]
fn stale_blob_referrers_drain_only_matching_retired_payload() {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    conn.execute_batch(
        "DELETE FROM rust_crate_versions WHERE topology_id=1;
         UPDATE rust_crate_topologies
         SET publication_state='reclaiming', export_surface_digest=NULL WHERE topology_id=1;
         INSERT INTO blobs(id,blob_oid,lang)
         VALUES (1,printf('%040x',1),'rust'),(2,printf('%040x',2),'rust');
         INSERT INTO rust_crate_containers(topology_id,container_path,kind,placement)
         VALUES (1,'crate','module','root'),(2,'crate','module','root');
         INSERT INTO rust_crate_container_members VALUES (1,'crate',1),(1,'crate',2),(2,'crate',1);
         WITH RECURSIVE n(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM n WHERE id<1201)
         INSERT INTO rust_crate_container_sources(topology_id,container_path,blob_id,scope_ordinal,rel_path,source_kind)
         SELECT 1,'crate',1,0,printf('src/include_%d.rs',id),'include' FROM n;",
    )
    .unwrap();
    let tx = conn.transaction().unwrap();
    assert!(
        drain_retired_blob_referrers(&tx, 1, usize::MAX)
            .unwrap_err()
            .is_corrupt()
    );
    assert_eq!(
        count(&tx, "SELECT count(*) FROM rust_crate_container_sources"),
        1201
    );
    assert_eq!(
        count(&tx, "SELECT count(*) FROM rust_crate_container_members"),
        3
    );
    tx.rollback().unwrap();

    conn.execute(
        "DELETE FROM rust_crate_container_members WHERE topology_id=2",
        [],
    )
    .unwrap();
    let tx = conn.transaction().unwrap();
    assert!(
        drain_retired_blob_referrers(&tx, 1, 1_000)
            .unwrap_err()
            .is_resource_bound()
    );
    assert_eq!(
        count(&tx, "SELECT count(*) FROM rust_crate_container_sources"),
        201
    );
    tx.rollback().unwrap();

    let tx = conn.transaction().unwrap();
    drain_retired_blob_referrers(&tx, 1, usize::MAX).unwrap();
    tx.execute("DELETE FROM blobs WHERE id=1", []).unwrap();
    tx.commit().unwrap();
    assert_eq!(
        count(&conn, "SELECT count(*) FROM rust_crate_container_sources"),
        0
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM rust_crate_container_members WHERE blob_id=2"
        ),
        1
    );
    assert_eq!(
        count(&conn, "SELECT count(*) FROM rust_crate_containers"),
        2
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: acquired Cargo input sets cascaded all their payload outside the GC budget"
)]
fn cache_gc_hands_off_and_drains_acquired_cargo_input_batches() {
    const SETS: usize = 12;
    const PAYLOAD_PER_SET: usize = 1_201;
    const BUDGET: usize = 1_000;
    const REMAINING_ROWS: usize = PAYLOAD_PER_SET;
    const COUNT: &str = "SELECT count(*) FROM dependency_file_gaps";

    fn check_batches(db: PathBuf, previous: usize) {
        after_batch_commit_for_test(move || {
            let current = count(&open(&db), COUNT) as usize;
            assert!(
                previous - current <= BUDGET,
                "GC batch reduced Cargo evidence from {previous} to {current}"
            );
            if current > REMAINING_ROWS {
                check_batches(db, current);
            }
        });
    }

    let fixture = fixture();
    let mut conn = open(&fixture.db);
    conn.execute(
        "WITH RECURSIVE sets(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM sets WHERE id<?2)
         INSERT INTO dependency_evidence_sets(set_id,workspace_id,lang,generation,input_digest,ownership_kind)
         SELECT id,?1,'rust',0,printf('bifrost.acquired-cargo-config.v%d:%064x',1+id%2,id),'separately_owned'
         FROM sets",
        rusqlite::params![WS, SETS],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO dependency_evidence_sets(workspace_id,lang,generation,input_digest,ownership_kind)
         VALUES(?1,'rust',0,printf('bifrost.cargo-config-bound.v1:%064x:%064x',0,1),'separately_owned')",
        [WS],
    )
    .unwrap();
    conn.execute(
        "WITH RECURSIVE rows(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM rows WHERE n<?1)
         INSERT INTO dependency_file_gaps
         SELECT set_id,n,'missing','Cargo.toml',0,0,'fixture'
         FROM dependency_evidence_sets CROSS JOIN rows WHERE set_id<=?2",
        rusqlite::params![PAYLOAD_PER_SET, SETS],
    )
    .unwrap();

    check_batches(fixture.db.clone(), SETS * PAYLOAD_PER_SET);
    reclaim(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        BUDGET,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(count(&conn, COUNT), REMAINING_ROWS as i64);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM dependency_evidence_sets WHERE ownership_kind='separately_owned' AND reclaiming=0"
        ),
        2,
        "the scoped overlay and its acquired input keep their owner"
    );
    assert_eq!(
        count(&conn, "SELECT count(*) FROM dependency_evidence_sets"),
        2
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: same-revision Go replacement became eligible after child steps and cascaded its inventory"
)]
fn newly_closed_same_revision_owner_waits_for_next_payload_pass() {
    use std::{cell::Cell, rc::Rc};
    fn replace_after_packages(db: PathBuf, fired: Rc<Cell<bool>>) {
        after_batch_commit_for_test(move || {
            let conn = Connection::open(&db).unwrap();
            if count(
                &conn,
                "SELECT count(*) FROM go_package_instances WHERE context_id=2",
            ) > 0
            {
                replace_after_packages(db, fired);
                return;
            }
            let _lock = AnalyzerCacheBuildLock::acquire(&db, "same-revision replacement").unwrap();
            conn.execute_batch("BEGIN IMMEDIATE;
                UPDATE go_context_publications SET valid_until=3 WHERE context_id=1;
                INSERT INTO go_context_publications(context_id,selection_id,workspace_id,lang,generation,valid_from,input_digest,publication_digest,complete,gaps)
                SELECT 3,1,workspace_id,'go',0,3,zeroblob(32),zeroblob(32),1,jsonb('[]') FROM workspace_heads;
                INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key)
                VALUES(2000,3,'fresh/p','p','','',zeroblob(32),1,jsonb('[]'),randomblob(32));
                INSERT INTO go_package_files VALUES(2000,'go','fresh.go');
                COMMIT;").unwrap();
            fired.set(true);
        });
    }
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("cache.db");
    let mut conn = open(&db);
    conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'go',0,1),(?1,'go',0,3)",[WS]).unwrap();
    conn.execute("INSERT INTO workspace_heads VALUES(?1,'go',0,3)", [WS])
        .unwrap();
    conn.execute_batch("INSERT INTO go_context_selections(selection_id,workspace_id,lang,generation,base_profile_digest,domain_dir,gowork_path,profile_digest,derivation_identity)
        SELECT 1,workspace_id,'go',0,zeroblob(32),'','',zeroblob(32),zeroblob(32) FROM workspace_heads;
        INSERT INTO go_context_publications(context_id,selection_id,workspace_id,lang,generation,valid_from,valid_until,input_digest,publication_digest,complete,gaps)
        SELECT 1,1,workspace_id,'go',0,3,NULL,zeroblob(32),zeroblob(32),1,jsonb('[]') FROM workspace_heads UNION ALL
        SELECT 2,1,workspace_id,'go',0,1,3,zeroblob(32),zeroblob(32),1,jsonb('[]') FROM workspace_heads;
        INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key)
        VALUES(1,1,'old/p','p','','',zeroblob(32),1,jsonb('[]'),randomblob(32));
        WITH RECURSIVE n(x) AS(VALUES(2) UNION ALL SELECT x+1 FROM n WHERE x<1001)
        INSERT INTO go_package_instances(package_id,context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key)
        SELECT x,2,printf('garbage/%d',x),'p','','',zeroblob(32),1,jsonb('[]'),randomblob(32) FROM n;
        WITH RECURSIVE n(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000)
        INSERT INTO go_package_files SELECT 1,'go',printf('%d.go',x) FROM n;
        WITH RECURSIVE n(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000)
        INSERT INTO go_package_imports(context_id,importer_package_id,source_spelling,import_role,complete,gaps)
        SELECT 1,1,printf('import/%d',x),'go',0,jsonb('[]') FROM n;").unwrap();
    let fired = Rc::new(Cell::new(false));
    replace_after_packages(db.clone(), fired.clone());
    reclaim(
        &mut conn,
        &db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        PAYLOAD_STEP_ROWS,
        usize::MAX,
    )
    .unwrap();
    assert!(fired.get());
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM go_context_publications WHERE context_id=1"
        ),
        1,
        "newly eligible parent must wait"
    );
    assert_eq!(
        count(
            &conn,
            "SELECT (SELECT count(*) FROM go_package_files WHERE package_id=1)+(SELECT count(*) FROM go_package_imports WHERE context_id=1)"
        ),
        24000
    );
    reclaim(
        &mut conn,
        &db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        PAYLOAD_STEP_ROWS,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM go_context_publications WHERE context_id=1"
        ),
        0
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM go_package_files WHERE package_id=2000"
        ),
        1
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: one Rust summary child/version delete recreated epochs across 12000 retired revisions"
)]
fn retired_history_does_not_amplify_summary_epoch_deletes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("cache.db");
    let conn = open(&db);
    conn.execute("WITH RECURSIVE n(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12001)
        INSERT INTO workspace_revisions(workspace_id,lang,generation,revision,retiring) SELECT ?1,'rust',0,x,CASE x WHEN 12001 THEN 0 ELSE 2 END FROM n",[WS]).unwrap();
    conn.execute(
        "INSERT INTO workspace_heads VALUES(?1,'rust',0,12001)",
        [WS],
    )
    .unwrap();
    conn.execute_batch("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
        VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'epoch',zeroblob(32),0,'building');").unwrap();
    conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,valid_until,summary_id)
        VALUES(?1,'rust',0,zeroblob(32),1,12001,1)",[WS]).unwrap();
    let insert = "INSERT INTO resolution_unit_summary_dependencies(summary_id,dependency_ordinal,dependency_unit_key,consumed_interface_digest,boundary) VALUES(1,0,zeroblob(32),zeroblob(32),'workspace')";
    conn.execute(insert, []).unwrap();
    conn.execute("DELETE FROM workspace_selection_epochs", [])
        .unwrap();
    let before = conn.total_changes();
    let mut delete = conn
        .prepare("DELETE FROM resolution_unit_summary_dependencies")
        .unwrap();
    delete.execute([]).unwrap();
    assert!(
        delete.get_status(rusqlite::StatementStatus::VmStep) < 1000,
        "epoch invalidation must seek observable revisions, not walk retired history"
    );
    drop(delete);
    assert_eq!(
        conn.total_changes() - before,
        1,
        "retired history is not epoch invalidation work"
    );
    conn.execute("UPDATE workspace_revisions SET retiring=CASE revision WHEN 7 THEN 0 ELSE 1 END WHERE revision IN(7,8)",[]).unwrap();
    conn.execute(insert, []).unwrap();
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_selection_epochs WHERE revision IN(7,8)"
        ),
        2,
        "live and pending marks must still invalidate"
    );
    assert_eq!(
        count(&conn, "SELECT count(*) FROM workspace_selection_epochs"),
        2
    );
    conn.execute(
        "UPDATE workspace_revisions SET retiring=2 WHERE revision IN(7,8)",
        [],
    )
    .unwrap();
    conn.execute("DELETE FROM resolution_unit_summary_dependencies", [])
        .unwrap();
    conn.execute("DELETE FROM workspace_selection_epochs", [])
        .unwrap();
    let parent = interval_prune_steps(&conn)
        .unwrap()
        .into_iter()
        .find(|step| step.table == "resolution_unit_summary_versions")
        .unwrap();
    let before = conn.total_changes();
    assert_eq!(conn.execute(&parent.sql, [1]).unwrap(), 1);
    assert_eq!(conn.total_changes() - before, 1);
    assert_eq!(
        count(&conn, "SELECT count(*) FROM workspace_selection_epochs"),
        0
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: final summary/topology root deletion removed more than the row budget in one transaction"
)]
fn final_header_roots_use_bounded_batches() {
    use std::{cell::Cell, rc::Rc};
    fn observe(db: PathBuf, previous: Rc<Cell<i64>>) {
        after_batch_commit_for_test(move || {
            let conn = Connection::open(&db).unwrap();
            let now = count(
                &conn,
                "SELECT (SELECT count(*) FROM resolution_unit_summaries)+(SELECT count(*) FROM rust_crate_topologies)",
            );
            assert!(
                previous.replace(now) - now <= PAYLOAD_STEP_ROWS as i64,
                "header transaction exceeded payload budget"
            );
            if now > 0 {
                observe(db, previous);
            }
        });
    }
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("cache.db");
    let mut conn = open(&db);
    conn.execute_batch("WITH RECURSIVE n(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12001)
        INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,publication_state)
        SELECT x,'go','go_package',zeroblob(32),unhex(printf('%064x',x)),'epoch',zeroblob(32),0,'reclaiming' FROM n;
        WITH RECURSIVE n(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12001)
        INSERT INTO rust_crate_topologies(topology_id,topology_digest,crate_key,producer_epoch,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,publication_state)
        SELECT x,unhex(printf('%064x',x)),zeroblob(32),'epoch','lib','crate','2021','none',jsonb('[]'),0,'reclaiming' FROM n;").unwrap();
    let observed = Rc::new(Cell::new(24002));
    observe(db.clone(), observed.clone());
    reclaim(
        &mut conn,
        &db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        PAYLOAD_STEP_ROWS,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(
        observed.get(),
        0,
        "all header deletion must pass through the observed batch runner"
    );
    assert_consistent(&conn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: collected set IDs were reused for captured publications"
)]
fn selection_set_ids_never_reuse_collected_addresses() {
    let fixture = fixture();
    let conn = open(&fixture.db);
    conn.execute_batch("CREATE TEMP TABLE old_allocator(set_id INTEGER PRIMARY KEY); INSERT INTO old_allocator DEFAULT VALUES; DELETE FROM old_allocator; INSERT INTO old_allocator DEFAULT VALUES;").unwrap();
    assert_eq!(
        count(&conn, "SELECT set_id FROM old_allocator"),
        1,
        "pre-0563 allocator reuses the last freed address"
    );
    for table in ["csharp_compilation_sets", "dependency_evidence_sets"] {
        let insert = if table == "csharp_compilation_sets" {
            format!(
                "INSERT INTO {table}(workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps) VALUES(?1,'csharp',0,zeroblob(32),zeroblob(32),zeroblob(32),jsonb('[]'))"
            )
        } else {
            format!(
                "INSERT INTO {table}(workspace_id,lang,generation,input_digest) VALUES(?1,'rust',0,'captured')"
            )
        };
        conn.execute(&insert, [WS]).unwrap();
        let old = conn.last_insert_rowid();
        conn.execute(&format!("DELETE FROM {table} WHERE set_id=?1"), [old])
            .unwrap();
        conn.execute(&insert, [WS]).unwrap();
        assert!(
            conn.last_insert_rowid() > old,
            "{table} reused a captured address"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: replacing a derivation at the same revision stranded its old C# set"
)]
fn csharp_derivation_replacement_reclaims_the_old_unselected_domain() {
    let fixture = fixture();
    let mut conn = open(&fixture.db);
    conn.execute(
        "INSERT INTO workspace_revisions VALUES(?1,'csharp',0,1,0)",
        [WS],
    )
    .unwrap();
    conn.execute("INSERT INTO workspace_heads VALUES(?1,'csharp',0,1)", [WS])
        .unwrap();
    conn.execute("INSERT INTO csharp_compilation_sets(set_id,workspace_id,lang,generation,derivation_identity,input_digest,output_digest,gaps) VALUES(1,?1,'csharp',0,zeroblob(32),zeroblob(32),zeroblob(32),jsonb('[]')),(2,?1,'csharp',0,randomblob(32),zeroblob(32),zeroblob(32),jsonb('[]'))",[WS]).unwrap();
    conn.execute(
        "INSERT INTO csharp_compilation_selections VALUES(?1,'csharp',0,1,1)",
        [WS],
    )
    .unwrap();
    conn.execute(
        "UPDATE csharp_compilation_selections SET set_id=2 WHERE workspace_id=?1",
        [WS],
    )
    .unwrap();
    mark_selection_sets(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
    )
    .unwrap();
    assert_eq!(
        count(
            &conn,
            "SELECT reclaiming FROM csharp_compilation_sets WHERE set_id=1"
        ),
        1
    );
    assert_eq!(
        count(
            &conn,
            "SELECT reclaiming FROM csharp_compilation_sets WHERE set_id=2"
        ),
        0
    );
    let steps = selection_set_steps(&conn).unwrap();
    let mut batches = usize::MAX;
    run_batches(
        &mut conn,
        &fixture.db,
        Collection::Forced(crate::cache_db::BUSY_TIMEOUT).into(),
        &steps,
        10000,
        &mut batches,
    )
    .unwrap();
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM csharp_compilation_sets WHERE set_id=1"
        ),
        0
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM csharp_compilation_selections WHERE set_id=2"
        ),
        1
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: a live context lost closed file versions selected at its retired origin"
)]
fn live_origin_dependencies_survive_until_the_context_is_unselected() {
    let fixture = fixture();
    let conn = open(&fixture.db);
    conn.execute_batch("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
        SELECT workspace_id,'go',generation,revision FROM workspace_revisions WHERE lang='rust';
        INSERT INTO workspace_heads SELECT workspace_id,'go',generation,revision FROM workspace_heads WHERE lang='rust';
        INSERT INTO go_context_selections(selection_id,workspace_id,lang,generation,base_profile_digest,domain_dir,gowork_path,profile_digest,derivation_identity)
        SELECT 1,workspace_id,'go',0,zeroblob(32),'','',zeroblob(32),zeroblob(32) FROM workspace_heads WHERE lang='go';
        INSERT INTO go_context_publications(context_id,selection_id,workspace_id,lang,generation,valid_from,input_digest,publication_digest,complete,gaps)
        SELECT 1,1,workspace_id,'go',0,1,zeroblob(32),zeroblob(32),1,jsonb('[]') FROM workspace_heads WHERE lang='go';
        INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from,valid_until)
        SELECT workspace_id,'go',0,'origin.go',printf('%040x',1),printf('%064x',1),1,2 FROM workspace_heads WHERE lang='go';
        INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from,valid_until)
        SELECT workspace_id,'go',0,'origin.go',printf('%040x',2),printf('%064x',2),2,3 FROM workspace_heads WHERE lang='go';
        INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
        SELECT workspace_id,'go',0,'origin.go',printf('%040x',3),printf('%064x',3),3 FROM workspace_heads WHERE lang='go';
        INSERT INTO workspace_source_refusals(workspace_id,lang,generation,rel_path,blob_oid,reason,valid_from,valid_until)
        SELECT workspace_id,'go',0,'refused.go',printf('%040x',1),jsonb('{}'),1,2 FROM workspace_heads WHERE lang='go';
        INSERT INTO workspace_source_refusals(workspace_id,lang,generation,rel_path,blob_oid,reason,valid_from,valid_until)
        SELECT workspace_id,'go',0,'refused.go',printf('%040x',2),jsonb('{}'),2,3 FROM workspace_heads WHERE lang='go';").unwrap();
    run(&fixture.db, usize::MAX, usize::MAX);
    assert_eq!(
        count(
            &conn,
            "SELECT retiring FROM workspace_revisions WHERE lang='go' AND revision=1"
        ),
        2
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_file_versions WHERE lang='go' AND valid_from=1"
        ),
        1
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_file_versions WHERE lang='go' AND valid_from=2"
        ),
        0,
        "an intermediate version is not retained just because an older origin lives"
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_source_refusals WHERE lang='go' AND valid_from=1"
        ),
        1
    );
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_source_refusals WHERE lang='go' AND valid_from=2"
        ),
        0
    );
    conn.execute(
        "UPDATE go_context_publications SET valid_until=3 WHERE context_id=1",
        [],
    )
    .unwrap();
    run(&fixture.db, usize::MAX, usize::MAX);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_file_versions WHERE lang='go' AND valid_from=1"
        ),
        0
    );
    assert_consistent(&conn);
    assert_eq!(
        count(
            &conn,
            "SELECT count(*) FROM workspace_source_refusals WHERE lang='go'"
        ),
        0
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: Rust summary tombstones cascaded walk payload and NULL parent rewrites violated walk checks"
)]
fn rust_summary_walk_reclaims_leaves_in_bounded_batches() {
    for state in super::super::PlannerStatisticsState::BOTH {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("walk.db");
        let mut conn = open(&db);
        conn.execute_batch(
            "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
                producer_epoch,derivation_identity,complete,publication_state,output_digest)
             VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'epoch',zeroblob(32),1,'complete',zeroblob(32));
             CREATE TEMP TABLE tree AS
               WITH RECURSIVE placements(id,parent,depth) AS (
                 VALUES(0,NULL,0)
                 UNION ALL SELECT 4*p.id+n.child,p.id,p.depth+1
                 FROM placements p CROSS JOIN (SELECT 1 child UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4) n
                 WHERE 4*p.id+n.child <= 1100
               )
               SELECT * FROM placements ORDER BY id;
             INSERT INTO rust_resolution_unit_summary_walk_state VALUES(1,0,0,0);
             INSERT INTO rust_resolution_unit_summary_walk_rows
               (summary_id,walk_ordinal,module_path,rel_path,placement,activation,frontier,depth_capped,source_oid,attachment,multiplicity)
               SELECT 1,id,printf('m%d',id),'src/lib.rs',
                      CASE WHEN parent IS NULL THEN 'root' ELSE 'mod_declaration' END,
                      1,0,0,printf('%040x',1),'no_blob',1 FROM tree;
             INSERT INTO rust_resolution_unit_summary_walk_occurrences
               SELECT 1,id,id,parent,'src/lib.rs','declared',
                      CASE WHEN parent IS NULL THEN 'root' ELSE 'module_declaration' END,
                      CASE WHEN parent IS NOT NULL THEN 'src/lib.rs' END,
                      CASE WHEN parent IS NOT NULL THEN 'declared' END,
                      parent,depth,1 FROM tree;
             INSERT INTO rust_resolution_unit_summary_walk_scopes
               SELECT 1,'src/lib.rs','declared',id,0,'module',printf('%040x',1),x'',NULL,
                      CASE WHEN parent IS NOT NULL THEN 'src/lib.rs' END,
                      CASE WHEN parent IS NOT NULL THEN 'declared' END,
                      parent,CASE WHEN parent IS NOT NULL THEN 0 END FROM tree;
             INSERT INTO rust_resolution_unit_summary_walk_scopes
               SELECT 1,'src/lib.rs','declared',id,1,'enum',printf('%040x',1),x'',1,
                      'src/lib.rs','declared',id,0 FROM tree;
             INSERT INTO rust_resolution_unit_summary_dependencies
               SELECT 1,id,'external','normal',NULL,'unassigned' FROM tree;
             INSERT INTO rust_resolution_unit_summary_dropped_edges
               SELECT 1,id,'Cargo.toml','other/Cargo.toml','external' FROM tree;
             INSERT INTO rust_resolution_unit_summary_path_questions
               SELECT 1,id,'walk','exact',printf('m%d.rs',id),id,'covered' FROM tree;
             INSERT INTO rust_resolution_unit_summary_path_question_results
               SELECT 1,'walk','exact',printf('m%d.rs',id),printf('m%d.rs',id) FROM tree;
             INSERT INTO rust_resolution_unit_summary_walk_receipts VALUES
               (1,1,1,'epoch','Cargo.toml','.','src/lib.rs','production',NULL,1,1,NULL,
                1101,1101,2202,1101,1101,1101,1101,
                zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),
                zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32));",
        ).unwrap();
        state.install(&conn);
        let access = Collection::Forced(cache_db::BUSY_TIMEOUT).into();
        let before_mark = conn.total_changes();
        unbind_headers(&mut conn, &db, access).unwrap();
        assert_eq!(
            conn.total_changes() - before_mark,
            1,
            "{state:?}: tombstone changed payload"
        );
        let steps = header_child_steps(&conn).unwrap();
        for (family, index) in [
            ("occurrences", "rust_summary_walk_occurrences_by_parent"),
            ("scopes", "rust_summary_walk_scopes_by_parent"),
        ] {
            let table = format!("rust_resolution_unit_summary_walk_{family}");
            let step = steps.iter().find(|step| step.table == table).unwrap();
            let plan: Vec<String> = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {}", step.sql))
                .unwrap()
                .query_map([PAYLOAD_STEP_ROWS], |row| row.get(3))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert!(
                plan.iter()
                    .any(|line| line.starts_with("SEARCH child ") && line.contains(index)),
                "{state:?}: {plan:?}"
            );
            assert!(
                plan.iter().all(|line| !line.starts_with("SCAN child")
                    && !line.starts_with(&format!("SCAN {table}"))),
                "{state:?}: {plan:?}"
            );
        }
        let mut steps = steps;
        steps.extend(header_delete_steps(&conn).unwrap());
        // One batch per call makes total_changes observable on this connection,
        // including any trigger or implicit cascade work.
        let budget = 113;
        let expected = 8 * 1101 + 3;
        let mut total = 0;
        while total < expected {
            let before = conn.total_changes();
            let direct = run_batches(&mut conn, &db, access, &steps, budget, &mut 1).unwrap();
            assert!((1..=budget).contains(&direct), "{state:?}: {direct}");
            assert_eq!(conn.total_changes() - before, direct as u64, "{state:?}");
            total += direct;
        }
        assert_eq!(
            total, expected,
            "{state:?}: excess cascade or trigger churn"
        );
        assert_eq!(
            count(&conn, "SELECT count(*) FROM resolution_unit_summaries"),
            0
        );
        assert_consistent(&conn);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: manifest intervals anchor retired revisions and deleting their exact digest creates an epoch"
)]
fn rust_manifest_intervals_keep_live_digests_and_drain_retired_payload() {
    for state in super::super::PlannerStatisticsState::BOTH {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("manifests.db");
        let mut conn = open(&db);
        conn.execute_batch(
            "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
               VALUES(printf('%064x',1),'rust',0,1),(printf('%064x',1),'rust',0,2);
             INSERT INTO workspace_heads VALUES(printf('%064x',1),'rust',0,2);
             INSERT INTO workspace_file_versions
                 (file_version_id,workspace_id,lang,generation,input_kind,rel_path,blob_oid,valid_from,valid_until,file_present)
               VALUES(1,printf('%064x',1),'rust',0,'configuration','obsolete/Cargo.toml',printf('%040x',1),1,2,1),
                     (2,printf('%064x',1),'rust',0,'configuration','Cargo.toml',printf('%040x',2),1,NULL,1);
             INSERT INTO rust_workspace_manifest_versions
                 (file_version_id,workspace_id,lang,generation,input_kind,rel_path,blob_oid,valid_from,valid_until,file_present)
               VALUES(1,printf('%064x',1),'rust',0,'configuration','obsolete/Cargo.toml',printf('%040x',1),1,2,1),
                     (2,printf('%064x',1),'rust',0,'configuration','Cargo.toml',printf('%040x',2),1,NULL,1);
             INSERT INTO workspace_input_sources(content_oid,source_bytes) VALUES(printf('%040x',1),x'61');
             INSERT INTO workspace_input_sources(content_oid,source_bytes) VALUES(printf('%040x',2),x'62');
             INSERT INTO rust_snapshot_manifest_set_digests
               VALUES(printf('%064x',1),'rust',0,1,'computed',zeroblob(32)),
                     (printf('%064x',1),'rust',0,2,'computed',zeroblob(32));",
        ).unwrap();
        state.install(&conn);
        let access = Collection::Forced(cache_db::BUSY_TIMEOUT).into();
        mark_retiring_revisions(&mut conn, &db, access).unwrap();
        let retired = retire_revision_steps(&conn).unwrap();
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {}", retired[0].sql))
            .unwrap()
            .query_map([REVISION_STEP_ROWS], |row| row.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            plan.iter().any(|line| line.starts_with("SEARCH referrer ")
                && line.contains("idx_rust_workspace_manifest_versions_fk")),
            "{state:?}: {plan:?}"
        );

        let payload = revision_payload_steps(&conn).unwrap();
        let prune = interval_prune_steps(&conn).unwrap();
        let manifest_prune = prune
            .iter()
            .find(|step| step.table == "rust_workspace_manifest_versions")
            .unwrap();
        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {}", manifest_prune.sql))
            .unwrap()
            .query_map([INTERVAL_STEP_ROWS], |row| row.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            plan.iter().any(
                |line| line.starts_with("SEARCH rust_workspace_manifest_versions ")
                    && line.contains("rust_workspace_manifest_versions_closed")
            ),
            "{state:?}: {plan:?}"
        );
        assert!(
            plan.iter()
                .any(|line| line.starts_with("SEARCH live USING PRIMARY KEY ")
                    && line.contains("revision>? AND revision<?")),
            "{state:?}: {plan:?}"
        );

        let before = conn.total_changes();
        let changed = run_batches(&mut conn, &db, access, &payload, 2, &mut 1).unwrap();
        assert_eq!(changed, 2, "{state:?}: retired digest and its epoch write");
        assert_eq!(conn.total_changes() - before, 2, "{state:?}");
        // The obsolete OID still has a closed mirror. Its interval excludes R2.
        let before = conn.total_changes();
        assert_eq!(
            conn.execute(
                "DELETE FROM workspace_input_sources WHERE content_oid=printf('%040x',1)",
                []
            )
            .unwrap(),
            1
        );
        assert_eq!(
            conn.total_changes() - before,
            1,
            "{state:?}: unused input invalidated a digest"
        );
        assert_eq!(
            run_batches(&mut conn, &db, access, &prune, 2, &mut 1).unwrap(),
            2,
            "{state:?}"
        );
        assert_eq!(
            run_batches(&mut conn, &db, access, &retired, 2, &mut 1).unwrap(),
            1,
            "{state:?}: only the retired epoch"
        );
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM workspace_revisions WHERE revision=1 AND retiring=2"
            ),
            1,
            "{state:?}"
        );
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM rust_workspace_manifest_versions WHERE valid_from=1 AND valid_until IS NULL"
            ),
            1,
            "{state:?}"
        );
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM rust_workspace_manifest_versions WHERE valid_until IS NOT NULL"
            ),
            0,
            "{state:?}"
        );
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM rust_snapshot_manifest_set_digests WHERE revision=1"
            ),
            0,
            "{state:?}"
        );
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM rust_snapshot_manifest_set_digests WHERE revision=2 AND state='computed' AND manifest_set_digest=zeroblob(32)"
            ),
            1,
            "{state:?}"
        );
        assert_eq!(
            count(&conn, "SELECT count(*) FROM workspace_selection_epochs"),
            0,
            "{state:?}"
        );

        // A present, live mirror of the deleted OID must invalidate R2.
        let before = conn.total_changes();
        assert_eq!(
            conn.execute(
                "DELETE FROM workspace_input_sources WHERE content_oid=printf('%040x',2)",
                [],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            conn.total_changes() - before,
            3,
            "{state:?}: source, digest and epoch"
        );
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM rust_snapshot_manifest_set_digests WHERE revision=2 AND state='never_computed' AND manifest_set_digest IS NULL"
            ),
            1,
            "{state:?}"
        );
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM workspace_selection_epochs WHERE revision=2 AND epoch=1"
            ),
            1,
            "{state:?}"
        );
        assert_consistent(&conn);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: route input history added by 0558 needs bounded pruning of its entire witness tree"
)]
fn rust_route_input_intervals_drain_bounded_payload_and_keep_live_receipts() {
    use std::{cell::Cell, rc::Rc};

    const BUDGET: usize = 4;
    const ROUTE_ROWS: &str = "SELECT
        (SELECT count(*) FROM rust_package_route_input_versions) +
        (SELECT count(*) FROM rust_package_route_unit_inputs) +
        (SELECT count(*) FROM rust_package_route_input_reads) +
        (SELECT count(*) FROM rust_package_route_source_inputs) +
        (SELECT count(*) FROM rust_package_route_publications) +
        (SELECT count(*) FROM rust_package_route_active_attempts)";

    fn observe(db: PathBuf, previous: Rc<Cell<i64>>) {
        after_batch_commit_for_test(move || {
            let conn = Connection::open(&db).unwrap();
            let rows = count(&conn, ROUTE_ROWS);
            assert!(
                previous.replace(rows) - rows <= BUDGET as i64,
                "route payload deletion exceeded the batch budget"
            );
            observe(db, previous);
        });
    }

    for state in super::super::PlannerStatisticsState::BOTH {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("routes.db");
        let mut conn = open(&db);
        conn.execute_batch(
            "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
               VALUES(printf('%064x',1),'rust',0,1),(printf('%064x',1),'rust',0,2),
                     (printf('%064x',2),'rust',0,1);
             INSERT INTO workspace_heads VALUES(printf('%064x',1),'rust',0,2);
             INSERT INTO workspace_file_versions
               (file_version_id,workspace_id,lang,generation,input_kind,rel_path,blob_oid,valid_from,valid_until,file_present)
               VALUES(1,printf('%064x',1),'rust',0,'configuration','old/Cargo.toml',printf('%040x',1),1,2,1),
                     (2,printf('%064x',1),'rust',0,'configuration','Cargo.toml',printf('%040x',2),2,NULL,1);
             INSERT INTO rust_package_route_input_versions
               VALUES(1,printf('%064x',1),0,'old/Cargo.toml',1,zeroblob(32),1,2,zeroblob(32)),
                     (2,printf('%064x',1),0,'Cargo.toml',2,zeroblob(32),2,NULL,zeroblob(32)),
                     (3,printf('%064x',1),0,'closed/Cargo.toml',2,zeroblob(32),2,3,zeroblob(32));
             WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<9)
             INSERT INTO rust_package_route_unit_inputs
               SELECT x,1,printf('%064x',1),0,unhex(printf('%064x',x)),zeroblob(32),NULL,zeroblob(32),'unavailable' FROM n;
             INSERT INTO rust_package_route_unit_inputs
               VALUES(10,2,printf('%064x',1),0,zeroblob(32),zeroblob(32),NULL,zeroblob(32),'unavailable'),
                     (11,3,printf('%064x',1),0,zeroblob(32),zeroblob(32),NULL,zeroblob(32),'unavailable');
             INSERT INTO rust_package_route_input_reads
               SELECT unit_input_id,workspace_id,generation,'src/lib.rs','candidate','src/lib.rs','',NULL,0
               FROM rust_package_route_unit_inputs;
             INSERT INTO rust_package_route_source_inputs
               SELECT input_set_id,printf('src/%d.rs',unit_input_id),printf('%040x',unit_input_id),'source','Cargo.toml'
               FROM rust_package_route_unit_inputs;
             INSERT INTO rust_package_route_publications
               SELECT workspace_id,lang,generation,revision,zeroblob(32),1 FROM workspace_revisions;
             INSERT INTO rust_package_route_active_attempts
               SELECT workspace_id,lang,generation,revision,1,zeroblob(16)
               FROM workspace_revisions WHERE revision=2 OR workspace_id=printf('%064x',2);",
        ).unwrap();
        state.install(&conn);
        let observed = Rc::new(Cell::new(count(&conn, ROUTE_ROWS)));
        observe(db.clone(), observed.clone());
        let result = reclaim(
            &mut conn,
            &db,
            Collection::Forced(cache_db::BUSY_TIMEOUT).into(),
            BUDGET,
            usize::MAX,
        );
        AFTER_BATCH_COMMIT.with(|slot| drop(slot.borrow_mut().take()));
        result.unwrap();

        assert_eq!(observed.get(), 10, "{state:?}");
        for (table, live) in [
            ("rust_package_route_input_versions", "input_set_id IN (2,3)"),
            ("rust_package_route_unit_inputs", "input_set_id IN (2,3)"),
            ("rust_package_route_input_reads", "unit_input_id IN (10,11)"),
            ("rust_package_route_source_inputs", "input_set_id IN (2,3)"),
            ("rust_package_route_publications", "revision=2"),
            ("rust_package_route_active_attempts", "revision=2"),
        ] {
            let expected = if live == "revision=2" { 1 } else { 2 };
            assert_eq!(
                count(&conn, &format!("SELECT count(*) FROM {table} WHERE {live}")),
                expected,
                "{state:?}: {table}"
            );
        }
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM workspace_revisions WHERE revision=1"
            ),
            0,
            "{state:?}: retired exact revisions"
        );
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM workspace_file_versions WHERE file_version_id=1"
            ),
            0,
            "{state:?}: file version released by its input interval"
        );
        assert_consistent(&conn);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: deleting a closed Cargo.toml version walked every newer manifest digest"
)]
fn closed_manifest_file_delete_seeks_only_its_revision_interval() {
    const NEWER_DIGESTS: i64 = 1024;
    const DELETE: &str = "DELETE FROM workspace_file_versions WHERE file_version_id=1";

    for state in super::super::PlannerStatisticsState::BOTH {
        let dir = tempfile::tempdir().unwrap();
        let conn = open(&dir.path().join("manifest-delete.db"));
        conn.execute_batch(
            "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision,retiring)
               VALUES(printf('%064x',1),'rust',0,1,2);
             INSERT INTO workspace_file_versions
                 (file_version_id,workspace_id,lang,generation,input_kind,rel_path,blob_oid,valid_from,valid_until,file_present)
               VALUES(1,printf('%064x',1),'rust',0,'configuration','Cargo.toml',printf('%040x',1),1,2,1);",
        )
        .unwrap();
        conn.execute(
            "WITH RECURSIVE revisions(revision) AS (
                 SELECT 2 UNION ALL SELECT revision + 1 FROM revisions WHERE revision <= ?1
             )
             INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
             SELECT printf('%064x',1),'rust',0,revision FROM revisions",
            [NEWER_DIGESTS],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO rust_snapshot_manifest_set_digests
             SELECT workspace_id,lang,generation,revision,'computed',zeroblob(32)
             FROM workspace_revisions WHERE revision >= 2;",
        )
        .unwrap();
        state.install(&conn);
        conn.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_TRIGGER_EQP,
            true,
        )
        .unwrap();

        let plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {DELETE}"))
            .unwrap()
            .query_map([], |row| row.get::<_, Option<String>>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .into_iter()
            .flatten()
            .collect();
        assert!(
            plan.windows(2).any(|lines| {
                lines[0] == "-- TRIGGER rust_manifest_set_digests_wfv_delete_closed"
                    && lines[1]
                        .starts_with("SEARCH rust_snapshot_manifest_set_digests USING PRIMARY KEY ")
                    && lines[1].contains("revision>? AND revision<?")
            }),
            "{state:?}: {plan:?}"
        );

        let before = conn.total_changes();
        let mut delete = conn.prepare(DELETE).unwrap();
        assert_eq!(delete.execute([]).unwrap(), 1);
        let steps = delete.get_status(rusqlite::StatementStatus::VmStep);
        assert!(steps < 1000, "{state:?}: DELETE used {steps} VM steps");
        assert_eq!(conn.total_changes() - before, 1, "{state:?}");
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM rust_snapshot_manifest_set_digests WHERE state='computed' AND manifest_set_digest=zeroblob(32)"
            ),
            NEWER_DIGESTS,
            "{state:?}"
        );
        assert_eq!(
            count(&conn, "SELECT count(*) FROM workspace_selection_epochs"),
            0,
            "{state:?}"
        );
    }
}
