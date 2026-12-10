//! Indexed ownership questions. Phase 2 stages only dirty-unit differences.
use super::*;

// The dirty-unit staging tables are used by phase 2b; until then only the
// SQL pin context creates them.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const STAGE_SQL: &str = "
CREATE TEMP TABLE IF NOT EXISTS rust_claim_dirty_units(unit_key BLOB PRIMARY KEY) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_claim_new(unit_key BLOB NOT NULL,rel_path TEXT NOT NULL,PRIMARY KEY(unit_key,rel_path)) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_claim_removed(unit_key BLOB NOT NULL,rel_path TEXT NOT NULL,PRIMARY KEY(unit_key,rel_path)) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_claim_added(unit_key BLOB NOT NULL,rel_path TEXT NOT NULL,PRIMARY KEY(unit_key,rel_path)) WITHOUT ROWID, STRICT;
CREATE INDEX IF NOT EXISTS temp.rust_claim_added_path ON rust_claim_added(rel_path,unit_key);
CREATE TEMP TABLE IF NOT EXISTS rust_claim_candidates(rel_path TEXT PRIMARY KEY) WITHOUT ROWID, STRICT;
";

pub(super) const MEMBERSHIP_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM rust_claim_added WHERE rel_path=?3
 UNION ALL
 SELECT 1 FROM rust_workspace_claimed_paths p
 WHERE p.workspace_id=?1 AND p.generation=?2 AND p.rel_path=?3
 AND p.derivation_identity=?5 AND p.valid_from<=?4 AND (p.valid_until IS NULL OR ?4<p.valid_until)
 AND NOT EXISTS(SELECT 1 FROM rust_claim_removed r WHERE r.unit_key=p.unit_key AND r.rel_path=p.rel_path))";

#[cfg(any(test, feature = "test-support"))]
pub(super) const UNIT_CLAIMS_SQL: &str = "SELECT rel_path FROM rust_workspace_claimed_paths
 WHERE workspace_id=?1 AND generation=?2 AND unit_key=?3 AND derivation_identity=?5
 AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until)";

#[cfg(any(test, feature = "test-support"))]
pub(super) const INVALIDATED_READS_SQL: &str =
    "SELECT i.unit_key FROM rust_package_route_input_reads r
 CROSS JOIN rust_package_route_unit_inputs i USING(unit_input_id)
 CROSS JOIN rust_package_route_input_versions p USING(input_set_id)
 WHERE r.workspace_id=?1 AND r.generation=?2 AND r.rel_path=?3
 AND p.derivation_identity=?5 AND p.valid_from<=?4 AND (p.valid_until IS NULL OR ?4<p.valid_until)
 UNION
 SELECT i.unit_key FROM rust_package_route_input_reads r
 CROSS JOIN rust_package_route_unit_inputs i USING(unit_input_id)
 CROSS JOIN rust_package_route_input_versions p USING(input_set_id)
 WHERE r.workspace_id=?1 AND r.generation=?2 AND r.selected_path=?3 AND r.present=1
 AND p.derivation_identity=?5 AND p.valid_from<=?4 AND (p.valid_until IS NULL OR ?4<p.valid_until)";

#[cfg(any(test, feature = "test-support"))]
pub(super) const INVALIDATED_PROBES_SQL: &str =
    "SELECT DISTINCT i.unit_key FROM rust_package_route_input_reads r
 CROSS JOIN rust_package_route_unit_inputs i USING(unit_input_id)
 CROSS JOIN rust_package_route_input_versions p USING(input_set_id)
 WHERE r.workspace_id=?1 AND r.generation=?2 AND r.probe_key=?3
 AND p.derivation_identity=?5 AND p.valid_from<=?4 AND (p.valid_until IS NULL OR ?4<p.valid_until)";

#[cfg(any(test, feature = "test-support"))]
pub(super) const REMOVE_SQL: &str = "INSERT INTO rust_claim_removed(unit_key,rel_path)
 SELECT p.unit_key,p.rel_path FROM rust_claim_dirty_units d
 CROSS JOIN rust_workspace_claimed_paths p
 WHERE p.workspace_id=?1 AND p.generation=?2 AND p.unit_key=d.unit_key AND p.derivation_identity=?4
 AND p.valid_from<=?3 AND (p.valid_until IS NULL OR ?3<p.valid_until)
 AND NOT EXISTS(SELECT 1 FROM rust_claim_new n WHERE n.unit_key=p.unit_key AND n.rel_path=p.rel_path)";

#[cfg(any(test, feature = "test-support"))]
pub(super) const ADD_SQL: &str = "INSERT INTO rust_claim_added(unit_key,rel_path)
 SELECT n.unit_key,n.rel_path FROM rust_claim_new n
 WHERE NOT EXISTS(SELECT 1 FROM rust_workspace_claimed_paths p
 WHERE p.workspace_id=?1 AND p.generation=?2 AND p.unit_key=n.unit_key AND p.rel_path=n.rel_path
 AND p.derivation_identity=?4 AND p.valid_from<=?3 AND (p.valid_until IS NULL OR ?3<p.valid_until))";

/// A claim MISS reads as "no unit claims this path" only under a complete route
/// receipt, so the reader takes one (#15954). The invalidation readers
/// `INVALIDATED_READS_SQL` and `INVALIDATED_PROBES_SQL` are the same kind: a
/// reader built on them must also take a `CompleteRouteReceipt`.
#[expect(
    dead_code,
    reason = "#13926 phase 2 replaces the legacy flattened membership lookup"
)]
pub(super) fn effective_claim_exists(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    receipt: &super::CompleteRouteReceipt,
    path: &str,
) -> Result<bool> {
    let producer = derivation_identity();
    receipt.assert_covers(snapshot, &producer);
    #[cfg(any(test, feature = "test-support"))]
    super::super::super::rust_claim_work::observe("membership", |work| work.membership_probes += 1);
    Ok(conn.prepare_cached(MEMBERSHIP_SQL)?.query_row(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            path,
            snapshot.revision,
            producer
        ],
        |row| row.get(0),
    )?)
}

/// Rebuild the workspace-wide projection from the authoritative selected
/// package outputs. Retire changed pairs without rewriting retained intervals.
macro_rules! retire_route_claims {
    ($statement:literal) => {
        concat!(
            $statement,
            " AND claim.valid_until IS NULL AND (claim.derivation_identity<>?4 OR NOT EXISTS (
                SELECT 1 FROM rust_package_target_claims AS retained INDEXED BY rust_package_claims_path
                CROSS JOIN rust_package_route_versions AS package USING(route_set_id)
                WHERE retained.rel_path=claim.rel_path AND retained.unit_key=claim.unit_key
                  AND package.workspace_id=?1 AND package.generation=?2 AND package.derivation_identity=?4
                  AND package.valid_from<=?3 AND (package.valid_until IS NULL OR ?3<package.valid_until)
            ))",
        )
    };
}

const DELETE_CLAIM_ATTEMPT_SQL: &str = retire_route_claims!(
    "DELETE FROM rust_workspace_claimed_paths AS claim
     WHERE claim.workspace_id=?1 AND claim.generation=?2 AND claim.valid_from=?3"
);
const CLOSE_CLAIM_HISTORY_SQL: &str = retire_route_claims!(
    "UPDATE rust_workspace_claimed_paths AS claim SET valid_until=?3
     WHERE claim.workspace_id=?1 AND claim.generation=?2 AND claim.valid_from<?3"
);
const INSERT_CLAIM_SQL: &str =
    "INSERT INTO rust_workspace_claimed_paths(workspace_id,generation,unit_key,rel_path,derivation_identity,valid_from)
     SELECT ?1,?2,selected.unit_key,selected.rel_path,?4,?3
     FROM rust_package_route_versions AS package
     JOIN rust_package_target_claims AS selected USING(route_set_id)
     WHERE package.workspace_id=?1 AND package.generation=?2 AND package.derivation_identity=?4
       AND package.valid_from<=?3 AND (package.valid_until IS NULL OR ?3<package.valid_until)
       AND NOT EXISTS(
        SELECT 1 FROM rust_workspace_claimed_paths AS claim WHERE claim.workspace_id=?1
         AND claim.generation=?2 AND claim.unit_key=selected.unit_key AND claim.rel_path=selected.rel_path
         AND claim.valid_until IS NULL)";

pub(super) fn publish_projection(conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
    let scope = params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision,
        derivation_identity(),
    ];
    for sql in [
        DELETE_CLAIM_ATTEMPT_SQL,
        CLOSE_CLAIM_HISTORY_SQL,
        INSERT_CLAIM_SQL,
    ] {
        conn.prepare_cached(sql)?.execute(scope)?;
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn sql_pins() -> Vec<(&'static str, &'static str, usize)> {
    vec![
        ("rust_claim_membership", MEMBERSHIP_SQL, 5),
        ("rust_claim_unit_delta", UNIT_CLAIMS_SQL, 5),
        ("rust_claim_input_reads", INVALIDATED_READS_SQL, 5),
        ("rust_claim_input_probes", INVALIDATED_PROBES_SQL, 5),
        ("rust_claim_remove", REMOVE_SQL, 4),
        ("rust_claim_add", ADD_SQL, 4),
        ("rust_claim_input_carry", route_inputs::INPUT_CARRY_SQL, 7),
        (
            "rust_claim_projection_delete_attempt",
            DELETE_CLAIM_ATTEMPT_SQL,
            4,
        ),
        (
            "rust_claim_projection_close_history",
            CLOSE_CLAIM_HISTORY_SQL,
            4,
        ),
        ("rust_claim_projection_insert", INSERT_CLAIM_SQL, 4),
    ]
}
