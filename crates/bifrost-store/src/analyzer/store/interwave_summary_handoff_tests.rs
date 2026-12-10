//! P1.2 inter-wave summary handoff: a scheduler-selected summary id, or an
//! explicit unavailable `NULL`, crosses the wave barrier and is validated on
//! the connection that reads it.

use super::*;
use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
use brokk_bifrost_core::retention_budget::RetentionBudget;

fn snapshot() -> WorkspaceSnapshotId {
    WorkspaceSnapshotId {
        workspace_id: WorkspaceId("a".repeat(64)),
        lang: "rust".into(),
        generation: GenerationId::from_persisted(0),
        revision: 2,
    }
}

#[allow(clippy::too_many_arguments)]
fn seed_publication(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit: CrateKey,
    summary_id: i64,
    _pass_unit_id: i64,
    seed: u8,
    valid_from: i64,
    valid_until: Option<i64>,
) {
    let identity =
        super::super::super::rust_unit_summaries::rust_unit_summary_derivation_identity();
    let name = format!("crate{seed}");
    conn.execute(
            "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
               producer_epoch,derivation_identity,complete,output_digest,publication_state,lookup_digest,
               interface_digest,consumed_count,member_count,export_count,import_count)
             VALUES(?1,'rust','rust_crate',?2,?3,'epoch',?4,1,zeroblob(32),'complete',zeroblob(32),
               zeroblob(32),0,0,0,0)",
            params![summary_id, unit, [seed.wrapping_add(64); 32], identity.as_slice()],
        )
        .unwrap();
    conn.execute(
        "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
        [summary_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,
               edition,prelude,cfg_atoms,inventory_complete,development_capable)
             VALUES(?1,'lib',?2,'2021','std',jsonb('[]'),1,0)",
        params![summary_id, name],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO resolution_unit_summary_reads(summary_id,read_ordinal,kind,key_digest,digest)
             VALUES(?1,0,'context_publication',zeroblob(32),zeroblob(32))",
        [summary_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,
               profile_digest,valid_from,valid_until,summary_id)
             VALUES(?1,'rust',0,?2,zeroblob(32),?3,?4,?5)",
        params![
            snapshot.workspace_id.as_str(),
            unit,
            valid_from,
            valid_until,
            summary_id
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,
               profile_digest,valid_from,summary_id)
             VALUES(?1,'rust',0,?2,zeroblob(32),?3,?4)",
        params![snapshot.workspace_id.as_str(), unit, valid_from, summary_id],
    )
    .unwrap();
}

/// A carried summary must belong to the requested unit; its pass handle is
/// an independent identity and does not select persisted rows.
#[test]
fn a_carried_summary_must_belong_to_the_selected_unit() {
    let store = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
    let snapshot = snapshot();
    let unit: CrateKey = [0xAB; 32];
    conn.execute(
        "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust','epoch')",
        [],
    )
    .unwrap();
    seed_publication(&conn, &snapshot, unit, 1, 7, 1, 2, None);
    let owner = RetentionBudget::retain_nothing();
    let unavailable =
        selected_summary_publications(&conn, &snapshot, [([0xAC; 32], 8, Some(1))], &owner)
            .unwrap();
    assert!(
        unavailable.is_empty(),
        "a summary belonging to another unit is not selected"
    );
    let selected =
        selected_summary_publications(&conn, &snapshot, [(unit, 7, Some(1))], &owner).unwrap();
    assert_eq!(
        selected.get(&1).map(|publication| publication.summary_id),
        Some(1)
    );
}

#[test]
fn dependency_lookup_distinguishes_absent_null_and_exact_carried_slots() {
    use crate::analyzer::store::rust_unit_summaries::{
        RustUnitSummaries, STAGE_SCHEMA_SQL, stage_exact_carried,
    };
    use crate::analyzer::store::unit_summaries::UnitSummaryLanguage;

    let store = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
    let snapshot = snapshot();
    let unit = [0xA4; 32];
    conn.execute(
        "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust','epoch')",
        [],
    )
    .unwrap();
    seed_publication(&conn, &snapshot, unit, 1, 7, 1, 2, None);
    conn.execute_batch(STAGE_SCHEMA_SQL).unwrap();
    conn.execute("INSERT INTO temp.rust_unit_summary_units(unit_id,crate_key,label,selected_unit_id,content_witness)
                  VALUES(1,?1,'unit',1,zeroblob(32))", [unit.as_slice()]).unwrap();
    let lookup = || {
        RustUnitSummaries
            .dependency_live_summary(&conn, &snapshot, "epoch", &unit)
            .unwrap()
    };
    assert_eq!(
        lookup(),
        None,
        "an absent slot must not use a prior version"
    );
    assert!(!stage_exact_carried(&conn, &snapshot, 1, None, None).unwrap());
    assert_eq!(lookup(), None, "a NULL slot is explicitly unavailable");
    conn.execute(
        "UPDATE temp.rust_unit_summary_carried SET summary_id=1 WHERE unit_id=1",
        [],
    )
    .unwrap();
    assert_eq!(
        lookup().map(|(id, _)| id),
        Some(1),
        "an exact slot uses only its id"
    );
    conn.execute(
        "UPDATE temp.rust_unit_summary_carried SET summary_id=99 WHERE unit_id=1",
        [],
    )
    .unwrap();
    assert_eq!(lookup(), None, "a different exact id cannot fall back");
}

/// #17110/P1.2: the scheduler hands an exact summary id across the wave
/// barrier. A NULL handoff is explicit unavailability and must never fall
/// back to the unit's older, superseded publication.
#[test]
fn a_null_handoff_never_reads_the_superseded_summary() {
    let store = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
    let snapshot = snapshot();
    let unit = [0xAA; 32];
    conn.execute(
        "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust','epoch')",
        [],
    )
    .unwrap();
    // Summary 1 is the current publication of topology 7; summary 2 is the
    // superseded publication the unit had before this pass.
    seed_publication(&conn, &snapshot, unit, 1, 7, 1, 2, None);
    seed_publication(&conn, &snapshot, unit, 2, 8, 2, 1, Some(2));
    let owner = RetentionBudget::retain_nothing();

    let current =
        selected_summary_publications(&conn, &snapshot, [(unit, 7, Some(1))], &owner).unwrap();
    assert_eq!(current.len(), 1, "the admitted summary resolves");
    assert_eq!(
        current.get(&1).expect("admitted publication").digest,
        SummaryDigest([65; 32])
    );

    let unavailable =
        selected_summary_publications(&conn, &snapshot, [(unit, 7, None)], &owner).unwrap();
    assert!(
        unavailable.is_empty(),
        "a NULL handoff must not resolve the older summary"
    );
    let superseded =
        selected_summary_publications(&conn, &snapshot, [(unit, 8, Some(2))], &owner).unwrap();
    assert!(
        superseded.is_empty(),
        "a closed version is not the current selected publication"
    );
    let other_handle =
        selected_summary_publications(&conn, &snapshot, [(unit, 8, Some(1))], &owner).unwrap();
    assert_eq!(
        other_handle.len(),
        1,
        "pass handles do not identify persisted summaries"
    );

    // Every carried field is validated on the reading connection. Each
    // corruption makes the carried summary unavailable; none falls back to
    // the superseded summary or to the topology.
    let assert_corrupt = |case: &str, sql: &str, restore: &str| {
        conn.execute_batch(sql).unwrap();
        let resolved =
            selected_summary_publications(&conn, &snapshot, [(unit, 7, Some(1))], &owner).unwrap();
        assert!(
            resolved.is_empty(),
            "{case} must not resolve the carried summary"
        );
        conn.execute_batch(restore).unwrap();
    };
    assert_corrupt(
        "a non-complete publication",
        "UPDATE resolution_unit_summaries SET publication_state='building',output_digest=NULL WHERE summary_id=1",
        "UPDATE resolution_unit_summaries SET publication_state='complete',output_digest=zeroblob(32) WHERE summary_id=1",
    );
    assert_corrupt(
        "a mismatched derivation identity",
        "UPDATE resolution_unit_summaries SET derivation_identity=zeroblob(32) WHERE summary_id=1",
        "UPDATE resolution_unit_summaries SET derivation_identity=(SELECT derivation_identity FROM resolution_unit_summaries WHERE summary_id=2) WHERE summary_id=1",
    );
    assert_corrupt(
        "a stale producer epoch",
        "UPDATE resolution_unit_summaries SET producer_epoch='old-epoch' WHERE summary_id=1",
        "UPDATE resolution_unit_summaries SET producer_epoch='epoch' WHERE summary_id=1",
    );
    assert_corrupt(
        "a header whose child counts disagree",
        "UPDATE resolution_unit_summaries SET member_count=1 WHERE summary_id=1",
        "UPDATE resolution_unit_summaries SET member_count=0 WHERE summary_id=1",
    );
    assert_corrupt(
        "a header that names another unit",
        "UPDATE resolution_unit_summaries SET unit_key=zeroblob(32) WHERE summary_id=1",
        "UPDATE resolution_unit_summaries SET unit_key=(SELECT unit_key FROM resolution_unit_summaries WHERE summary_id=2) WHERE summary_id=1",
    );
    let other_generation = WorkspaceSnapshotId {
        generation: GenerationId::from_persisted(1),
        ..snapshot.clone()
    };
    assert!(
        selected_summary_publications(&conn, &other_generation, [(unit, 7, Some(1))], &owner)
            .unwrap()
            .is_empty(),
        "a summary from another snapshot generation is not the carried publication"
    );

    // The read the workers carry keeps the exact handoff: present with a
    // summary when admitted, present with NULL when unavailable.
    conn.execute_batch(crate::analyzer::store::rust_crates::RUST_SCHEDULE_SCHEMA_SQL)
        .unwrap();
    conn.execute(
        "INSERT INTO temp.rust_schedule_live VALUES(?1,7,NULL)",
        [unit.as_slice()],
    )
    .unwrap();
    let admitted = admit_foreign_unit(&conn, &std::collections::HashSet::new(), unit).unwrap();
    assert_eq!(admitted.selected, None);
    assert_eq!(admitted.summary, None);
    assert_eq!(admitted.availability, TopologyAvailability::Unavailable);
    conn.execute(
        "UPDATE temp.rust_schedule_live SET summary_id=1 WHERE crate_key=?1",
        [unit.as_slice()],
    )
    .unwrap();
    let admitted = admit_foreign_unit(&conn, &std::collections::HashSet::new(), unit).unwrap();
    assert_eq!(admitted.selected, Some(7));
    assert_eq!(admitted.summary, Some(1));
    assert_eq!(admitted.availability, TopologyAvailability::Present);
}

/// #17110/P1.2: global discovery is a bounded summary-first locator. It
/// reads at most 16 newest complete intact summaries per unit and at most
/// 8 newest attested frontiers per summary, through the summary index.
#[test]
fn global_discovery_is_bounded_by_newest_summaries_and_frontiers() {
    let store = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
    let snapshot = snapshot();
    let unit: [u8; 32] = [0xAB; 32];
    let identity =
        super::super::super::rust_unit_summaries::rust_unit_summary_derivation_identity();
    conn.execute(
        "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust','epoch')",
        [],
    )
    .unwrap();
    for summary_id in 1..=20i64 {
        conn.execute(
                "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
                   producer_epoch,derivation_identity,complete,output_digest,publication_state,lookup_digest,
                   interface_digest,consumed_count,member_count,export_count,import_count)
                 VALUES(?1,'rust','rust_crate',?2,?3,'epoch',?4,1,zeroblob(32),'complete',zeroblob(32),
                   zeroblob(32),0,0,0,0)",
                params![summary_id, unit, [summary_id as u8; 32], identity.as_slice()],
            )
            .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
            [summary_id],
        )
        .unwrap();
        conn.execute(
                "INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,
                   edition,prelude,cfg_atoms,inventory_complete,development_capable,export_surface_digest)
                 VALUES(?1,'lib','discovery','2021','std',jsonb('[]'),1,0,?2)",
                params![summary_id, [summary_id as u8; 32]],
            )
            .unwrap();
        for frontier in 0..10i64 {
            conn.execute(
                    "INSERT INTO rust_content_frontiers(workspace_id,generation,consumer_unit,
                       summary_id,attested,raw_input,content_key,derivation_identity,captured_identities_digest,
                       publication_context,provider_count,reader_count,key_count,footprint_count)
                     VALUES(?1,0,?2,?3,1,?4,?5,?6,zeroblob(32),zeroblob(32),0,0,0,0)",
                    params![
                        snapshot.workspace_id.as_str(),
                        unit,
                        summary_id,
                        [0x22u8; 32],
                        [(summary_id * 10 + frontier) as u8; 32],
                        super::super::super::rust_frontier_evidence::producer_identity().as_slice(),
                    ],
                )
                .unwrap();
        }
    }
    let candidates: Vec<(i64, Vec<u8>)> = conn
        .prepare(super::super::SQL_RUST_GLOBAL_SUMMARY_CANDIDATES)
        .unwrap()
        .query_map(params![unit.as_slice(), identity.as_slice()], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        candidates.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        (5..=20i64).rev().collect::<Vec<_>>(),
        "16 newest complete summaries, newest first"
    );
    assert!(
        candidates.iter().all(|(_, surface)| surface.len() == 32),
        "a candidate carries its export surface digest"
    );
    let frontiers: Vec<i64> = conn
        .prepare(super::super::SQL_RUST_GLOBAL_SUMMARY_FRONTIERS)
        .unwrap()
        .query_map(params![20i64, unit.as_slice()], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        frontiers,
        (0..8)
            .map(|offset| ((20 - 1) * 10 + 10 - offset) as i64)
            .collect::<Vec<_>>(),
        "8 newest attested frontiers of one summary"
    );
    // A frontier of another consumer is not a candidate for this unit.
    conn.execute(
            "INSERT INTO rust_content_frontiers(workspace_id,generation,consumer_unit,
               summary_id,attested,raw_input,content_key,derivation_identity,captured_identities_digest,
               publication_context,provider_count,reader_count,key_count,footprint_count)
             VALUES(?1,0,?2,20,1,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),0,0,0,0)",
            params![snapshot.workspace_id.as_str(), [0xCDu8; 32]],
        )
        .unwrap();
    let frontiers: Vec<i64> = conn
        .prepare(super::super::SQL_RUST_GLOBAL_SUMMARY_FRONTIERS)
        .unwrap()
        .query_map(params![20i64, unit.as_slice()], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(
        frontiers.len(),
        8,
        "another consumer's frontier is excluded"
    );
    // A long run of stale or damaged newer publications must not make a miss
    // scan the unit's whole history: the indexed recency slice is bounded before
    // eligibility and intactness work.
    for summary_id in 1000..1200i64 {
        let mut stale_digest = [0xEE_u8; 32];
        stale_digest[..8].copy_from_slice(&summary_id.to_le_bytes());
        conn.execute(
            "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
               producer_epoch,derivation_identity,complete,output_digest,publication_state,lookup_digest,
               interface_digest,consumed_count,member_count,export_count,import_count)
             VALUES(?1,'rust','rust_crate',?2,?3,'epoch',zeroblob(32),1,zeroblob(32),'complete',
               zeroblob(32),zeroblob(32),0,0,0,0)",
            params![summary_id, unit, stale_digest.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
            [summary_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,
               edition,prelude,cfg_atoms,inventory_complete,development_capable,export_surface_digest)
             VALUES(?1,'lib','discovery','2021','std',jsonb('[]'),1,0,?2)",
            params![summary_id, [summary_id as u8; 32]],
        )
        .unwrap();
    }
    for frontier in 0..200i64 {
        let mut content_key = [0x5A_u8; 32];
        content_key[..8].copy_from_slice(&frontier.to_le_bytes());
        conn.execute(
            "INSERT INTO rust_content_frontiers(workspace_id,generation,consumer_unit,
               summary_id,attested,raw_input,content_key,derivation_identity,captured_identities_digest,
               publication_context,provider_count,reader_count,key_count,footprint_count)
             VALUES(?1,0,?2,20,1,?3,?4,?5,zeroblob(32),zeroblob(32),0,0,0,0)",
            params![
                snapshot.workspace_id.as_str(),
                unit,
                [0x33u8; 32],
                content_key.as_slice(),
                super::super::super::rust_frontier_evidence::producer_identity().as_slice(),
            ],
        )
        .unwrap();
    }
    use rusqlite::StatementStatus;
    let mut statement = conn
        .prepare(super::super::SQL_RUST_GLOBAL_SUMMARY_CANDIDATES)
        .unwrap();
    let stale_candidates: Vec<i64> = statement
        .query_map(params![unit.as_slice(), identity.as_slice()], |row| {
            row.get(0)
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let candidate_steps = statement.get_status(StatementStatus::VmStep);
    assert!(
        stale_candidates.is_empty(),
        "the newest 16 publications are stale, so the bounded locator finds nothing"
    );
    assert!(
        candidate_steps < 3000,
        "candidate discovery must not scan the stale history: {candidate_steps} vm steps"
    );
    let mut statement = conn
        .prepare(super::super::SQL_RUST_GLOBAL_SUMMARY_FRONTIERS)
        .unwrap();
    let newest: Vec<i64> = statement
        .query_map(params![20i64, unit.as_slice()], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let frontier_steps = statement.get_status(StatementStatus::VmStep);
    assert_eq!(
        newest.len(),
        8,
        "the bounded locator returns exactly the newest attested frontiers"
    );
    assert!(
        frontier_steps < 500,
        "frontier discovery must slice before filtering: {frontier_steps} vm steps"
    );
}

/// #11173 P1.2: a carried unit republished between waves (not a wave output)
/// must refresh the scheduler's live summary slot, so the next wave's
/// dependent reads the new publication rather than the stale one.
/// A handoff with an unselected summary is unavailable until the exact current
/// summary is installed, regardless of the pass-local handle.
#[test]
fn a_handoff_with_a_mismatched_summary_is_unavailable() {
    let store = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
    let snapshot = snapshot();
    let unit = [0xBC; 32];
    conn.execute(
        "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust','epoch')",
        [],
    )
    .unwrap();
    seed_publication(&conn, &snapshot, unit, 1, 7, 1, 1, None);
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS rust_schedule_live(
            crate_key BLOB PRIMARY KEY, unit_id INTEGER NOT NULL, summary_id INTEGER
         ) WITHOUT ROWID, STRICT;
         DELETE FROM temp.rust_schedule_live;",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO temp.rust_schedule_live VALUES(?1,8,99)",
        [unit.as_slice()],
    )
    .unwrap();
    let selected = || {
        let read =
            admit_foreign_unit(&conn, &std::collections::HashSet::from([unit]), unit).unwrap();
        let publications = selected_summary_publications(
            &conn,
            &snapshot,
            [(unit, read.selected.unwrap(), read.summary)],
            &RetentionBudget::retain_nothing(),
        )
        .unwrap();
        read.summary
            .is_some_and(|id| publications.contains_key(&id))
    };
    assert!(
        !selected(),
        "a summary absent from this unit is unavailable"
    );
    conn.execute(
        "UPDATE temp.rust_schedule_live SET summary_id=1 WHERE crate_key=?1",
        [unit.as_slice()],
    )
    .unwrap();
    assert!(selected(), "the exact current summary resolves");
}

#[test]
fn a_carried_publication_refreshes_the_scheduler_live_slot() {
    let store = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS rust_schedule_live(
            crate_key BLOB PRIMARY KEY, unit_id INTEGER NOT NULL, summary_id INTEGER
         ) WITHOUT ROWID, STRICT;
         DELETE FROM temp.rust_schedule_live;",
    )
    .unwrap();
    let key: CrateKey = [0xAB; 32];
    conn.execute(
        "INSERT INTO temp.rust_schedule_live VALUES(?1,1,NULL)",
        [key.as_slice()],
    )
    .unwrap();
    let summary = |conn: &Connection| -> i64 {
        conn.query_row(
            "SELECT summary_id FROM temp.rust_schedule_live WHERE crate_key=?1",
            [key.as_slice()],
            |row| row.get(0),
        )
        .unwrap()
    };
    super::super::apply_barrier_live_summary_ids(
        &conn,
        &std::collections::BTreeMap::from([(
            key,
            Some(
                super::super::super::rust_unit_summaries::AdmittedSummarySlot {
                    pass_unit_id: crate::analyzer::store::rust_crates::PassUnitId(1),
                    summary_id: 7,
                    content_witness: [0; 32],
                    frontier_id: None,
                },
            ),
        )]),
    )
    .unwrap();
    assert_eq!(
        summary(&conn),
        7,
        "an unavailable slot becomes the publication"
    );
    super::super::apply_barrier_live_summary_ids(
        &conn,
        &std::collections::BTreeMap::from([(
            key,
            Some(
                super::super::super::rust_unit_summaries::AdmittedSummarySlot {
                    pass_unit_id: crate::analyzer::store::rust_crates::PassUnitId(1),
                    summary_id: 7,
                    content_witness: [0; 32],
                    frontier_id: None,
                },
            ),
        )]),
    )
    .unwrap();
    assert_eq!(summary(&conn), 7, "an unchanged publication keeps the slot");
    conn.execute(
        "UPDATE temp.rust_schedule_live SET summary_id=NULL WHERE crate_key=?1",
        [key.as_slice()],
    )
    .unwrap();
    super::super::apply_barrier_live_summary_ids(
        &conn,
        &std::collections::BTreeMap::from([(
            key,
            Some(
                super::super::super::rust_unit_summaries::AdmittedSummarySlot {
                    pass_unit_id: crate::analyzer::store::rust_crates::PassUnitId(1),
                    summary_id: 9,
                    content_witness: [0; 32],
                    frontier_id: None,
                },
            ),
        )]),
    )
    .unwrap();
    assert_eq!(summary(&conn), 9, "a republication replaces the stale slot");
}

#[test]
#[should_panic(expected = "invalid live summary slots")]
fn scheduler_assertion_rejects_a_slot_without_an_admission_proof() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TEMP TABLE rust_schedule_live(crate_key BLOB PRIMARY KEY, unit_id INTEGER NOT NULL, summary_id INTEGER) WITHOUT ROWID, STRICT;
         INSERT INTO rust_schedule_live VALUES(zeroblob(32), 1, 7);",
    )
    .unwrap();
    super::super::debug_assert_live_summary_invariant(&conn);
}

#[test]
fn carried_identity_query_matches_original_with_unrelated_publications() {
    let store = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
    let snapshot = snapshot();
    conn.execute(
        "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust','epoch')",
        [],
    )
    .unwrap();
    for i in 1..=128_u8 {
        seed_publication(
            &conn,
            &snapshot,
            [i; 32],
            i as i64,
            1000 + i as i64,
            i,
            2,
            None,
        );
    }
    let encoded = serde_json::to_string(&vec![
        ("03".repeat(32), 1003, Some(3)),
        ("01".repeat(32), 1001, Some(1)),
        ("04".repeat(32), 9999, Some(4)),
        ("05".repeat(32), 1005, None::<i64>),
    ])
    .unwrap();
    let current = SELECTED_SUMMARY_IDENTITIES_SQL;
    let original = current
        .replace(" ORDER BY selected.crate_key", "")
        .replace(
            "CROSS JOIN main.rust_resolution_unit_summary_versions AS rust_versions",
            "JOIN main.rust_resolution_unit_summary_versions AS rust_versions",
        )
        .replace(
            "CROSS JOIN main.resolution_unit_summary_versions AS versions",
            "JOIN main.resolution_unit_summary_versions AS versions",
        )
        .replace(
            "CROSS JOIN main.resolution_unit_summaries AS summaries",
            "JOIN main.resolution_unit_summaries AS summaries",
        );
    let identity =
        super::super::super::rust_unit_summaries::rust_unit_summary_derivation_identity();
    let read = |sql: &str| -> Vec<Vec<rusqlite::types::Value>> {
        conn.prepare(sql)
            .unwrap()
            .query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    snapshot.revision,
                    identity.as_slice(),
                    encoded
                ],
                |row| (0..4).map(|i| row.get(i)).collect(),
            )
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    let expected = read(&original);
    // Pass handles do not participate in persisted summary selection.
    assert_eq!(expected.len(), 3);
    assert_eq!(read(current), expected);
}

#[test]
fn native_crosswalk_matches_original_with_unrelated_publications() {
    let store = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
    let snapshot = snapshot();
    for i in 1..=128_u8 {
        seed_publication(
            &conn,
            &snapshot,
            [i; 32],
            i as i64,
            1000 + i as i64,
            i,
            2,
            None,
        );
    }
    let current = NATIVE_CROSSWALK_SQL;
    let original = current
        .replace(
            "CROSS JOIN main.resolution_unit_summary_versions version",
            "JOIN main.resolution_unit_summary_versions version",
        )
        .replace(
            "CROSS JOIN main.rust_resolution_unit_summary_versions crosswalk",
            "JOIN main.rust_resolution_unit_summary_versions crosswalk",
        );
    let read = |sql: &str, encoded: &str| -> bool {
        conn.query_row(
            sql,
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
                encoded
            ],
            |row| row.get(0),
        )
        .unwrap()
    };
    let selected =
        serde_json::to_string(&vec!["01".repeat(32), "03".repeat(32), "ff".repeat(32)]).unwrap();
    assert!(!read(&original, &selected));
    assert_eq!(read(current, &selected), read(&original, &selected));
    // An unrelated mismatch is excluded; a selected mismatch must be seen.
    conn.execute(
        "UPDATE rust_resolution_unit_summary_versions SET summary_id=2 WHERE unit_key=?1",
        [[100_u8; 32].as_slice()],
    )
    .unwrap();
    assert!(!read(current, &selected));
    assert_eq!(read(current, &selected), read(&original, &selected));
    conn.execute(
        "UPDATE rust_resolution_unit_summary_versions SET summary_id=2 WHERE unit_key=?1",
        [[3_u8; 32].as_slice()],
    )
    .unwrap();
    assert!(read(&original, &selected));
    assert_eq!(read(current, &selected), read(&original, &selected));
}
