//! Revision pins against the real collector (issue #13570).

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use brokk_bifrost_core::cache_gc::{after_mark_commit_for_test, force_gc};
use rusqlite::Connection;

use super::*;
use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};

const WS: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn snapshots(revision: i64) -> WorkspaceSnapshots {
    WorkspaceSnapshots::from_iter([(
        "rust".to_owned(),
        WorkspaceSnapshotId {
            workspace_id: WorkspaceId(WS.to_owned()),
            lang: "rust".to_owned(),
            generation: GenerationId(0),
            revision,
        },
    )])
}

/// A persistent store with revisions 1 and 2, head 2. The revision trigger
/// allocates each revision's incarnation, so revision 1 is the headed slice's
/// projection witness.
fn store() -> (tempfile::TempDir, PathBuf, Arc<AnalyzerStore>) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("cache.db");
    let store = Arc::new(AnalyzerStore::open_persistent(&db).unwrap());
    store.register_revisions_for_test(&snapshots(1));
    store.register_revisions_for_test(&snapshots(2));
    let conn = Connection::open(&db).unwrap();
    conn.execute(
        "INSERT INTO workspace_heads(workspace_id, lang, generation, revision)
         VALUES(?1, 'rust', 0, 2)",
        [WS],
    )
    .unwrap();
    (dir, db, store)
}

fn set_retiring(db: &Path, revision: i64, retiring: i64) {
    Connection::open(db)
        .unwrap()
        .execute(
            "UPDATE workspace_revisions SET retiring = ?2
             WHERE workspace_id = ?1 AND revision = ?3",
            rusqlite::params![WS, retiring, revision],
        )
        .unwrap();
}

fn revisions(db: &Path) -> Vec<i64> {
    Connection::open(db)
        .unwrap()
        .prepare("SELECT revision FROM workspace_revisions ORDER BY revision")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<std::result::Result<_, _>>()
        .unwrap()
}

fn retiring(db: &Path, revision: i64) -> i64 {
    Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT retiring FROM workspace_revisions
             WHERE workspace_id = ?1 AND revision = ?2",
            rusqlite::params![WS, revision],
            |row| row.get(0),
        )
        .unwrap()
}

fn incarnation(db: &Path, revision: i64) -> i64 {
    Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT incarnation FROM workspace_revision_incarnations
             WHERE workspace_id = ?1 AND revision = ?2",
            rusqlite::params![WS, revision],
            |row| row.get(0),
        )
        .unwrap()
}

fn selected_set_rows(db: &Path, revision: i64) -> i64 {
    Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM workspace_selected_set_completeness
             WHERE workspace_id = ?1 AND revision = ?2",
            rusqlite::params![WS, revision],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn a_retiring_or_missing_revision_is_refused_and_pins_nothing() {
    let (_dir, db, store) = store();
    set_retiring(&db, 1, 1);
    let registry = store.lease_registry().unwrap();

    let error = store.pin_revisions(&snapshots(1)).unwrap_err();
    assert!(error.is_revision_retired(), "{error:?}");
    let missing = store.pin_revisions(&snapshots(9)).unwrap_err();
    assert!(missing.is_revision_retired(), "{missing:?}");
    assert!(registry.held().is_empty(), "a refusal leaves no lease");

    let pin = store.pin_revisions(&snapshots(2)).unwrap();
    assert_eq!(registry.held().len(), 1);
    drop(pin);
    assert!(registry.held().is_empty());
}

/// A request is checked once, when its lease is first taken. Every later
/// checkout inside it, and every other holder while the revision stays held,
/// relies on that lease: the collector lists it in its rescan, so it cannot
/// lose the rows. Refusing them would fail a request half way.
#[test]
fn a_held_revision_is_not_refused_when_it_is_marked_retiring_afterwards() {
    let (_dir, db, store) = store();
    let request = store.pin_revisions(&snapshots(1)).unwrap();
    set_retiring(&db, 1, 1);
    let checkout = store.pin_revisions(&snapshots(1)).unwrap();
    drop(request);
    drop(checkout);
    // Once nobody holds it, the mark applies to the next reader.
    assert!(
        store
            .pin_revisions(&snapshots(1))
            .unwrap_err()
            .is_revision_retired()
    );
}

#[test]
fn a_head_pin_retries_once_and_a_second_sighting_is_refused() {
    let (_dir, db, store) = store();
    set_retiring(&db, 1, 1);
    // The head moved on between the choice and the pin: choose again.
    let calls = Cell::new(0);
    let (chosen, pin) = store
        .pin_current_head(|| {
            calls.set(calls.get() + 1);
            Ok(snapshots(if calls.get() == 1 { 1 } else { 2 }))
        })
        .unwrap();
    assert_eq!(calls.get(), 2);
    assert_eq!(chosen["rust"].revision, 2);
    drop(pin);

    // Retiring again is not retried: there is no loop.
    calls.set(0);
    let error = store
        .pin_current_head(|| {
            calls.set(calls.get() + 1);
            Ok(snapshots(1))
        })
        .unwrap_err();
    assert!(error.is_revision_retired());
    assert_eq!(calls.get(), 2);

    // A pinned or historical read has no head to retry at.
    let error = store.pin_revisions(&snapshots(1)).unwrap_err();
    assert!(error.is_revision_retired());
}

fn repository() -> (tempfile::TempDir, git2::Repository) {
    let dir = tempfile::tempdir().unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    (dir, repo)
}

/// Order 1 of the protocol: the reader leased and read first, then the
/// collector marks. The rescan lists the lease, so the revision stays; it goes
/// once the lease is released. An in-flight reader holds such a lease.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn a_reader_in_flight_keeps_its_revision_until_it_is_released() {
    let (_dir, db, store) = store();
    let (root, repo) = repository();
    let witness = incarnation(&db, 1);
    Connection::open(&db)
        .unwrap()
        .execute(
            "INSERT INTO workspace_selected_set_completeness(workspace_id, lang, generation, revision)
             VALUES(?1, 'rust', 0, 1)",
            [WS],
        )
        .unwrap();
    let reader = store.read_conn_for_workspace(&snapshots(1)).unwrap();

    force_gc(&db, &repo, root.path()).unwrap();
    assert_eq!(retiring(&db, 1), 0, "the reader's lease keeps it live");
    assert_eq!(
        selected_set_rows(&db, 1),
        1,
        "the lease keeps the payload too"
    );
    drop(reader);
    let pin = store.pin_revisions(&snapshots(1)).unwrap();
    force_gc(&db, &repo, root.path()).unwrap();
    assert_eq!(retiring(&db, 1), 0, "a pin keeps the revision too");
    drop(pin);

    force_gc(&db, &repo, root.path()).unwrap();
    // A headed slice retains its earliest revision's parent row and immutable
    // incarnation as the projection witness (#19865). Reclamation still
    // retires the revision itself, so a new lease is refused.
    assert_eq!(revisions(&db), [1, 2]);
    assert_eq!(retiring(&db, 1), 2, "the released revision is retired");
    assert_eq!(incarnation(&db, 1), witness, "the witness remains");
    assert_eq!(
        selected_set_rows(&db, 1),
        0,
        "the retired revision's payload is reclaimed"
    );
    assert!(
        store
            .pin_revisions(&snapshots(1))
            .unwrap_err()
            .is_revision_retired()
    );
}

/// Order 2: the collector marked and committed, then the reader leased and
/// read. It sees `retiring = 1`, refuses, and releases, so the revision is
/// reclaimed.
#[test]
fn a_reader_that_leases_after_the_mark_commits_is_refused() {
    let (_dir, db, store) = store();
    let (root, repo) = repository();
    Connection::open(&db)
        .unwrap()
        .execute(
            "INSERT INTO workspace_selected_set_completeness(workspace_id, lang, generation, revision)
             VALUES(?1, 'rust', 0, 1)",
            [WS],
        )
        .unwrap();
    let outcome = Rc::new(RefCell::new(None));
    {
        let (store, outcome) = (Arc::clone(&store), Rc::clone(&outcome));
        after_mark_commit_for_test(move || {
            *outcome.borrow_mut() = Some(store.pin_revisions(&snapshots(1)).map(drop));
        });
    }
    force_gc(&db, &repo, root.path()).unwrap();
    let outcome = outcome.borrow_mut().take().expect("the hook ran");
    assert!(outcome.unwrap_err().is_revision_retired());
    assert_eq!(
        revisions(&db),
        [1, 2],
        "the headed slice keeps its first revision as the projection witness"
    );
    assert_eq!(retiring(&db, 1), 2, "the refused revision is retired");
    assert_eq!(
        selected_set_rows(&db, 1),
        0,
        "the refused revision's payload is reclaimed"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13570: reclaiming a retired interval anchor's exact children must preserve interval answers and refuse retired metadata reads"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: real SQLite GC and explicit reader-boundary regression"
)]
fn live_references_to_interval_anchor_survive_exact_payload_reclamation() {
    let (_dir, db, store) = store();
    let bytes = b"[package]\nname = \"anchor\"\n";
    let oid = git2::Oid::hash_object(git2::ObjectType::Blob, bytes)
        .unwrap()
        .to_string();
    let conn = Connection::open(&db).unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    conn.execute(
        "INSERT INTO workspace_input_sources(content_oid,source_bytes) VALUES(?1,?2)",
        rusqlite::params![oid, bytes.as_slice()],
    )
    .unwrap();
    conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,file_present,valid_from)
        VALUES(?1,'rust',0,'Cargo.toml',?2,'configuration',1,1)", rusqlite::params![WS,oid]).unwrap();
    conn.execute(
        "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'rust',0)",
        ["c".repeat(40)],
    )
    .unwrap();
    conn.execute("INSERT INTO workspace_resolution_content_roots(workspace_id,lang,generation,revision,blob_id)
        SELECT ?1,'rust',0,1,id FROM blobs", [WS]).unwrap();
    conn.execute(
        "INSERT INTO workspace_selected_set_completeness(workspace_id,lang,generation,revision)
        VALUES(?1,'rust',0,1)",
        [WS],
    )
    .unwrap();
    let (root, repo) = repository();
    force_gc(&db, &repo, root.path()).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT retiring FROM workspace_revisions WHERE revision=1",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM workspace_resolution_content_roots WHERE revision=1",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM workspace_selected_set_completeness WHERE revision=1",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    let live = snapshots(2);
    let reader = store.read_conn_for_workspace(&live).unwrap();
    assert_eq!(
        AnalyzerStore::selected_configuration_source_with_conn(
            &store.counted_connection(&reader),
            &live["rust"],
            "Cargo.toml"
        )
        .unwrap()
        .unwrap(),
        bytes
    );
    drop(reader);
    assert!(
        store
            .read_conn_for_workspace(&snapshots(1))
            .err()
            .unwrap()
            .is_revision_retired()
    );
    let stale = snapshots(1);
    assert!(
        store
            .selected_rust_cargo_configuration(
                &stale["rust"],
                &crate::analyzer::store::dependency_file_evidence::NonQueryEvidenceReadRecorder
            )
            .unwrap_err()
            .is_revision_retired()
    );
    let read = store.begin_update_projection_read().unwrap();
    assert!(
        read.selected_set_complete(&stale["rust"])
            .unwrap_err()
            .is_revision_retired()
    );
    drop(read);
    conn.execute("INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust','test')", []).unwrap();
    assert!(
        crate::analyzer::store::resolution_publication::validate_owner_conn(
            &conn,
            &stale["rust"],
            "test"
        )
        .unwrap_err()
        .is_revision_retired()
    );
    assert!(
        store
            .rust_source_listing_complete(&stale["rust"], [0; 32])
            .unwrap_err()
            .is_revision_retired()
    );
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
    "#13570: parent repair lost roots of pending-retirement revisions whose leases could still rescue them"
)]
fn live_references_to_pending_retirement_are_rerooted_by_repair() {
    use crate::CancellationToken;
    use crate::analyzer::store::{BlobKey, resolution_publication};
    let (_dir, db, store) = store();
    let held = store.pin_revisions(&snapshots(1)).unwrap();
    let mut conn = Connection::open(&db).unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    let key = BlobKey::unvaried(git2::Oid::from_bytes(&[0x34; 20]).unwrap(), "rust");
    conn.execute(
        "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'rust',0)",
        [key.oid.to_string()],
    )
    .unwrap();
    conn.execute("INSERT INTO workspace_resolution_content_roots(workspace_id,lang,generation,revision,blob_id) SELECT workspace_id,lang,generation,revision,(SELECT id FROM blobs) FROM workspace_revisions",[]).unwrap();
    set_retiring(&db, 1, 1);
    let tx = conn.transaction().unwrap();
    let owners = resolution_publication::repair_owners_tx(
        &tx,
        &key,
        GenerationId(0),
        &CancellationToken::new(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(owners.len(), 2, "pending mark is rescuable: {owners:?}");
    tx.execute("DELETE FROM blobs", []).unwrap();
    tx.execute(
        "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'rust',0)",
        [key.oid.to_string()],
    )
    .unwrap();
    let repaired = tx.last_insert_rowid();
    for owner in &owners {
        resolution_publication::root_content_tx(&tx, owner, repaired).unwrap();
    }
    tx.commit().unwrap();
    assert_eq!(conn.query_row("SELECT count(*) FROM workspace_resolution_content_roots WHERE revision=1 AND blob_id=?1",[repaired],|row|row.get::<_,i64>(0)).unwrap(),1);
    set_retiring(&db, 1, 2);
    let tx = conn.transaction().unwrap();
    let owners = resolution_publication::repair_owners_tx(
        &tx,
        &key,
        GenerationId(0),
        &CancellationToken::new(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        owners.len(),
        1,
        "only a completed retirement is excluded: {owners:?}"
    );
    assert_eq!(owners[0].revision, 2);
    drop(held);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21213: review: candidate visibility checkout ignored readiness cancellation"
)]
fn readiness_candidate_saturated_reader_cancels() {
    use std::time::Duration;
    let store = Arc::new(AnalyzerStore::open_ephemeral().unwrap());
    let snapshot = snapshots(1).remove("rust").unwrap();
    let _fence = store
        .begin_pending_candidate_fence(&snapshot.workspace_id, &WorkspaceSnapshots::default())
        .unwrap();
    let (release, holder) = store.saturate_readers_for_test();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let token = crate::CancellationToken::new().with_timeout(Duration::from_secs(2));
        let result = store.rust_pending_paths_readiness(&snapshot, &["src/lib.rs".into()], &token);
        tx.send((result, token.is_cancelled())).unwrap();
    });
    let result = rx.recv_timeout(Duration::from_secs(10));
    release.send(()).unwrap();
    holder.join().unwrap();
    worker.join().unwrap();
    let (result, cancelled) = result.expect("readiness blocked past cancellation deadline");
    assert!(cancelled);
    assert!(result.unwrap_err().is_cancelled());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21213: review: candidate pin must not take a second reader from a one-slot pool"
)]
fn readiness_candidate_one_reader_completes() {
    use std::time::Duration;
    let mut store = AnalyzerStore::open_ephemeral().unwrap();
    Arc::get_mut(&mut store.readers).unwrap().capacity = 1;
    let store = Arc::new(store);
    let snapshot = snapshots(1).remove("rust").unwrap();
    let _fence = store
        .begin_pending_candidate_fence(&snapshot.workspace_id, &WorkspaceSnapshots::default())
        .unwrap();
    let observed = Arc::clone(&store);
    let before = observed.readiness_connection_counts().0;
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = store.rust_pending_paths_readiness(
            &snapshot,
            &["src/lib.rs".into()],
            &crate::CancellationToken::new(),
        );
        tx.send(result).unwrap();
    });
    let result = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("one-slot reader deadlocked during candidate pin");
    worker.join().unwrap();
    assert!(!result.unwrap());
    assert_eq!(
        observed.readiness_connection_counts().0 - before,
        1,
        "candidate pin must reuse the held reader"
    );
}
