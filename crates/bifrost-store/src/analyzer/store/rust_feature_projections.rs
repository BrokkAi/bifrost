//! Independent discovery outputs. No feature graph or config parser is retained here.
use std::path::Path;

use brokk_bifrost_core::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};
use brokk_bifrost_rust::cargo_config::is_cargo_configuration_path;
use brokk_bifrost_rust::selected_context::RustFeatureActivation;
use rusqlite::{Connection, params};

use super::{Result, WorkspaceSnapshotId};

pub(super) fn input_digest(conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<[u8; 32]> {
    let mut hash = CanonicalHasher::new(b"rust-feature-discovery-inputs:v1");
    hash.field(
        "derivation",
        &super::rust_unit_summaries::rust_unit_summary_derivation_identity(),
    );
    // External config edits can change these inputs at the same source revision.
    // Publication withdraws the reconciliation certificate before refreshing it;
    // warm reuse reads only the recorded identity, never the external files.
    if let Some(digest) = super::rust_acquired_cargo_config::selected_digest(
        conn,
        snapshot,
        &super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
    )? {
        hash.field("acquired-cargo-config", &digest);
    } else {
        hash.field("acquired-cargo-config-missing", b"");
    }
    let mut statement = conn.prepare_cached(
        "SELECT rel_path, blob_oid, file_present FROM workspace_file_versions
         WHERE workspace_id=?1 AND lang='rust' AND generation=?2
           AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until)
         ORDER BY rel_path",
    )?;
    let mut rows = statement.query(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        snapshot.revision
    ])?;
    while let Some(row) = rows.next()? {
        let path: String = row.get(0)?;
        let file = Path::new(&path);
        // Source membership affects automatic targets and glob admission, not source bytes.
        hash.field("path", path.as_bytes());
        hash.field(
            "present",
            &[u8::from(row.get::<_, Option<bool>>(2)?.unwrap_or(true))],
        );
        if file.file_name().is_some_and(|name| name == "Cargo.toml")
            || is_cargo_configuration_path(file)
        {
            hash.field("configuration", row.get::<_, String>(1)?.as_bytes());
        }
    }
    if super::workspace_inputs::tracks_unavailable_configuration(&snapshot.lang) {
        super::workspace_inputs::visit_selected_unavailable_configuration(
            conn,
            snapshot,
            |path, cause| {
                hash.field("unavailable_path", path.as_bytes());
                hash.field("unavailable_cause", cause.as_str().as_bytes());
            },
        )?;
    }
    Ok(hash.finish())
}

pub(super) const CURRENT_INPUT_DIGEST_SQL: &str = "WITH certificate AS MATERIALIZED (
 SELECT discovery.input_digest FROM rust_feature_discoveries AS discovery
 JOIN rust_crate_reconciliations AS publication USING(workspace_id,generation)
 WHERE discovery.workspace_id=?1 AND discovery.generation=?2
   AND discovery.publication_revision=?3 AND publication.revision=?3
   AND publication.derivation_identity=?4)
 SELECT EXISTS(SELECT 1 FROM certificate
   JOIN rust_feature_projections AS projection
     ON projection.workspace_id=?1 AND projection.generation=?2
    AND projection.input_digest=certificate.input_digest),
   (SELECT input_digest FROM certificate),
 NOT EXISTS(SELECT 1 FROM resolution_unit_summary_versions version
   JOIN resolution_unit_summaries summary ON summary.summary_id=version.summary_id
   WHERE version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
     AND version.profile_digest=zeroblob(32)
     AND version.valid_from<=?3 AND (version.valid_until IS NULL OR ?3<version.valid_until)
     AND summary.lang='rust' AND summary.unit_kind='rust_crate'
     AND summary.publication_state='complete' AND summary.derivation_identity=?4
     AND NOT EXISTS(SELECT 1 FROM rust_feature_projections projection
       JOIN resolution_unit_summary_reads recorded ON recorded.summary_id=summary.summary_id
         AND recorded.kind='configuration'
         AND recorded.key_digest=rust_feature_projection_read_key(version.unit_key)
         AND recorded.digest=projection.projection_digest
       WHERE projection.workspace_id=?1 AND projection.generation=?2
         AND projection.input_digest=(SELECT input_digest FROM certificate)
         AND projection.unit_key=version.unit_key))";

// Discovery is the inventory authority even when a unit has never published a
// summary. The correlated selection preserves that key as an unpublished row.
pub(super) const SELECTED_ROSTER_SQL: &str = "SELECT projection.unit_key,
 (SELECT summary.summary_id FROM resolution_unit_summary_versions version
  JOIN resolution_unit_summaries summary ON summary.summary_id=version.summary_id
  JOIN rust_resolution_unit_summary_contexts context ON context.summary_id=summary.summary_id
  JOIN rust_resolution_unit_summary_versions rust_version
    ON rust_version.workspace_id=version.workspace_id AND rust_version.lang=version.lang
   AND rust_version.generation=version.generation AND rust_version.unit_key=version.unit_key
   AND rust_version.profile_digest=version.profile_digest AND rust_version.valid_from=version.valid_from
   AND rust_version.summary_id=summary.summary_id
  WHERE version.workspace_id=projection.workspace_id AND version.lang='rust'
    AND version.generation=projection.generation AND version.unit_key=projection.unit_key
    AND version.profile_digest=zeroblob(32)
    AND version.valid_from<=?4 AND (version.valid_until IS NULL OR ?4<version.valid_until)
    AND summary.unit_key=version.unit_key
    AND summary.lang='rust' AND summary.unit_kind='rust_crate'
    AND summary.publication_state='complete' AND summary.derivation_identity=?5
    AND summary.producer_epoch=(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust'))
 FROM rust_feature_projections projection
 WHERE projection.workspace_id=?1 AND projection.generation=?2 AND projection.input_digest=?3
 ORDER BY projection.unit_key";

// Exact selected publication authority shared by the reconcile readers.
// Bindings: ?1 workspace, ?2 generation, ?4 unified producer; ?3 is caller-owned.
macro_rules! selected_summary_rows_sql {
    () => {
        "SELECT version.unit_key, summary.summary_id,
         summary.summary_digest, summary.output_digest, context.target_kind, context.crate_name, summary.complete
         FROM main.resolution_unit_summary_versions version
         JOIN temp.selected_workspace_revisions selection
           ON selection.workspace_id=version.workspace_id AND selection.lang=version.lang
          AND selection.generation=version.generation
         JOIN main.resolution_unit_summaries summary ON summary.summary_id=version.summary_id
         JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=summary.summary_id
         JOIN main.rust_resolution_unit_summary_versions rust_version
           ON rust_version.workspace_id=version.workspace_id AND rust_version.lang=version.lang
          AND rust_version.generation=version.generation AND rust_version.unit_key=version.unit_key
          AND rust_version.profile_digest=version.profile_digest AND rust_version.valid_from=version.valid_from
          AND rust_version.summary_id=summary.summary_id
         WHERE version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
           AND version.profile_digest=zeroblob(32)
           AND version.valid_from<=selection.revision
           AND (version.valid_until IS NULL OR selection.revision<version.valid_until)
           AND summary.unit_key=version.unit_key
           AND summary.lang='rust' AND summary.unit_kind='rust_crate'
           AND summary.publication_state='complete' AND summary.derivation_identity=?4
           AND summary.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')"
    };
}
pub(super) use selected_summary_rows_sql;

pub(super) struct DiscoveredRustUnit {
    pub(super) unit_key: [u8; 32],
    pub(super) summary_id: Option<i64>,
}

/// Returns units in key order. None means discovery is unavailable, rather than an empty known-unit set.
/// Publication is an independent property of each discovery-owned unit key.
pub(super) fn selected_roster(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Option<Vec<DiscoveredRustUnit>>> {
    let digest = match certificate(conn, snapshot)? {
        RustFeatureCertificate::Current(digest) => digest,
        RustFeatureCertificate::NoSelectedUnits => return Ok(Some(Vec::new())),
        RustFeatureCertificate::NotCurrent | RustFeatureCertificate::Invalid => return Ok(None),
    };
    let rows = conn
        .prepare_cached(SELECTED_ROSTER_SQL)?
        .query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                digest.as_slice(),
                snapshot.revision,
                super::rust_unit_summaries::rust_unit_summary_derivation_identity().as_slice()
            ],
            |row| {
                Ok(DiscoveredRustUnit {
                    unit_key: row.get(0)?,
                    summary_id: row.get(1)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    debug_assert!(
        rows.windows(2)
            .all(|pair| pair[0].unit_key < pair[1].unit_key)
    );
    Ok(Some(rows))
}

pub(super) enum RustFeatureCertificate {
    Current([u8; 32]),
    NotCurrent,
    /// A matching input certificate whose published projection coverage is damaged.
    Invalid,
    /// Completed discovery published a certificate for an empty selection.
    NoSelectedUnits,
}

/// Discovery publishes this certificate with its reconciliation marker in one transaction.
/// Matching the immutable selected revision certifies the input identity without
/// rehashing the workspace on a warm summary retry.
pub(super) fn certificate(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<RustFeatureCertificate> {
    let (selected, digest, intact): (bool, Option<Vec<u8>>, bool) =
        conn.prepare_cached(CURRENT_INPUT_DIGEST_SQL)?.query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
                super::rust_unit_summaries::rust_unit_summary_derivation_identity().as_slice()
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
    Ok(match (selected, digest, intact) {
        (_, None, _) => RustFeatureCertificate::NotCurrent,
        (_, Some(_), false) => RustFeatureCertificate::Invalid,
        (false, Some(_), true) => RustFeatureCertificate::NoSelectedUnits,
        (true, Some(digest), true) => RustFeatureCertificate::Current(
            digest
                .try_into()
                .expect("discovery input digests have 32 bytes"),
        ),
    })
}

pub(super) fn prepare(conn: &Connection) -> Result<()> {
    conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS rust_discovery_features(
        unit_key BLOB PRIMARY KEY, projection_digest BLOB NOT NULL, complete INTEGER NOT NULL,
        reason TEXT, manifest_path TEXT NOT NULL, configuration_directory TEXT NOT NULL) WITHOUT ROWID;
        CREATE TEMP TABLE IF NOT EXISTS rust_discovery_feature_packages(
        unit_key BLOB NOT NULL, manifest_path TEXT NOT NULL, features TEXT NOT NULL, complete INTEGER NOT NULL,
        PRIMARY KEY(unit_key,manifest_path)) WITHOUT ROWID;")?;
    Ok(())
}

/// One unit's feature projection, as the reconcile pass computed it.
pub(super) struct StagedFeatureRow<'a> {
    pub key: &'a [u8; 32],
    pub manifest_path: &'a Path,
    pub configuration_directory: &'a Path,
    pub features_complete: bool,
    pub packages: &'a [RustFeatureActivation],
}

/// Stage any number of units with two statements, whatever their count. Every
/// projection is still computed here; only the statement shape is set-based.
pub(super) fn stage(conn: &Connection, rows: &[StagedFeatureRow<'_>]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut units = Vec::with_capacity(rows.len());
    let mut packages = Vec::new();
    for row in rows {
        let mut hash = CanonicalHasher::new(b"rust-feature-projection:v1");
        let complete = row.features_complete && row.packages.iter().all(|package| package.complete);
        hash.field("complete", &[u8::from(complete)]);
        let key = lower_hex_string(row.key);
        for package in row.packages {
            let manifest = super::rust_crates::stable_path(&package.manifest_path);
            hash.field("manifest", manifest.as_bytes());
            hash.field("complete", &[u8::from(package.complete)]);
            for feature in &package.features {
                hash.field("feature", feature.as_bytes());
            }
            packages.push(serde_json::json!([
                key,
                manifest,
                serde_json::to_string(&package.features).expect("feature strings serialize"),
                u8::from(package.complete)
            ]));
        }
        let reason = (!complete).then_some("activation_not_established");
        if let Some(reason) = reason {
            hash.field("reason", reason.as_bytes());
        }
        units.push(serde_json::json!([
            key,
            lower_hex_string(&hash.finish()),
            u8::from(complete),
            reason,
            super::rust_crates::stable_path(row.manifest_path),
            super::rust_crates::stable_path(row.configuration_directory)
        ]));
    }
    conn.prepare_cached(
        "INSERT INTO temp.rust_discovery_features
         SELECT unhex(value->>0), unhex(value->>1), value->>2, value->>3, value->>4, value->>5
         FROM json_each(?1)",
    )?
    .execute([serde_json::to_string(&units).expect("feature rows serialize")])?;
    if !packages.is_empty() {
        conn.prepare_cached(
            "INSERT INTO temp.rust_discovery_feature_packages
             SELECT unhex(value->>0), value->>1, value->>2, value->>3 FROM json_each(?1)",
        )?
        .execute([serde_json::to_string(&packages).expect("feature package rows serialize")])?;
    }
    Ok(())
}

/// Withdraw discovery staging before a detached owner leaves the carried set.
pub(super) fn retire_staged_units(conn: &Connection, keys: &str) -> Result<()> {
    for table in ["rust_discovery_feature_packages", "rust_discovery_features"] {
        conn.prepare_cached(&format!(
            "DELETE FROM temp.{table} WHERE unit_key IN (SELECT unhex(value) FROM json_each(?1))"
        ))?
        .execute([keys])?;
    }
    Ok(())
}

// M5 stages rows on the publication connection so derivation reads can declare
// them. Publication reads two JSON arrays and uses them as parameters for the
// exact compare and set-based rewrite. `staged_units` and `staged_packages` below turn those arrays back
// into rows, identically in the compare and in the rewrite; the plan registry
// reads these statements as literals, so the text is repeated instead of composed.
const STAGED_UNITS_JSON_SQL: &str = "SELECT json_group_array(json_array(hex(unit_key),hex(projection_digest),complete,reason,manifest_path,configuration_directory)) FROM temp.rust_discovery_features";
const STAGED_PACKAGES_JSON_SQL: &str = "SELECT json_group_array(json_array(hex(unit_key),manifest_path,features,complete)) FROM temp.rust_discovery_feature_packages";

/// The persisted rows under `digest` equal the staged rows. Run inside the publication
/// transaction, so no other writer can change the persisted rows between this compare
/// and the write that follows it.
///
/// The compared columns are the FULL row of each table, not a digest and not a subset:
/// every column of `rust_feature_projections` other than the three that the WHERE
/// clause fixes (workspace_id, generation, input_digest), and likewise every column of
/// `rust_feature_projection_packages` (`features` through `json()` on both sides, so
/// SQLite's own writer renders both). Both directions are compared, so a row present
/// on one side only is a difference. EXCEPT has set semantics, which is exact here
/// because neither side can hold a duplicate row: the staged TEMP tables have
/// PRIMARY KEY(unit_key) and PRIMARY KEY(unit_key,manifest_path), and the persisted
/// tables have the same keys extended by the three fixed columns. Under fixed
/// (workspace, generation, input_digest) a row is therefore identified by its key, and
/// set equality is multiset equality. A false mismatch only costs a rewrite; a missed
/// difference would certify a wrong projection, so nothing is left out.
pub(super) const UNCHANGED_SQL: &str = "WITH staged_units AS (
  SELECT unhex(value->>0) AS unit_key, unhex(value->>1) AS projection_digest, value->>2 AS complete,
         value->>3 AS reason, value->>4 AS manifest_path, value->>5 AS configuration_directory
  FROM json_each(?4)),
 staged_packages AS (
  SELECT unhex(value->>0) AS unit_key, value->>1 AS manifest_path, json(jsonb(value->>2)) AS features,
         value->>3 AS complete
  FROM json_each(?5))
SELECT EXISTS(SELECT 1 FROM rust_feature_discoveries WHERE workspace_id=?1 AND generation=?2 AND input_digest=?3)
  AND NOT EXISTS(SELECT unit_key,projection_digest,complete,reason,manifest_path,configuration_directory FROM staged_units
    EXCEPT SELECT unit_key,projection_digest,complete,reason,manifest_path,configuration_directory FROM rust_feature_projections WHERE workspace_id=?1 AND generation=?2 AND input_digest=?3)
  AND NOT EXISTS(SELECT unit_key,projection_digest,complete,reason,manifest_path,configuration_directory FROM rust_feature_projections WHERE workspace_id=?1 AND generation=?2 AND input_digest=?3
    EXCEPT SELECT unit_key,projection_digest,complete,reason,manifest_path,configuration_directory FROM staged_units)
  AND NOT EXISTS(SELECT unit_key,manifest_path,features,complete FROM staged_packages
    EXCEPT SELECT unit_key,manifest_path,json(features),complete FROM rust_feature_projection_packages WHERE workspace_id=?1 AND generation=?2 AND input_digest=?3)
  AND NOT EXISTS(SELECT unit_key,manifest_path,json(features),complete FROM rust_feature_projection_packages WHERE workspace_id=?1 AND generation=?2 AND input_digest=?3
    EXCEPT SELECT unit_key,manifest_path,features,complete FROM staged_packages)";

const REWRITE_PROJECTIONS_SQL: &str = "INSERT INTO rust_feature_projections
 SELECT ?1,?2,?3,unhex(value->>0),unhex(value->>1),value->>2,value->>3,value->>4,value->>5
 FROM json_each(?4)";
const REWRITE_PACKAGES_SQL: &str = "INSERT INTO rust_feature_projection_packages
 SELECT ?1,?2,?3,unhex(value->>0),value->>1,jsonb(value->>2),value->>3
 FROM json_each(?4)";

/// Attempt-local parameters for the exact comparison and rewrite. Preparing
/// these is staging work, before the publication-statement counter starts.
pub(super) struct StagedFeatureRows {
    units: String,
    packages: String,
}

pub(super) fn staged_rows(conn: &Connection) -> Result<StagedFeatureRows> {
    Ok(StagedFeatureRows {
        units: conn
            .prepare_cached(STAGED_UNITS_JSON_SQL)?
            .query_row([], |row| row.get(0))?,
        packages: conn
            .prepare_cached(STAGED_PACKAGES_JSON_SQL)?
            .query_row([], |row| row.get(0))?,
    })
}

/// Publish the staged projections. `conn` must be inside the publication transaction
/// (`rust_crates.rs`, the `execute_selection_publication` closure of
/// `reconcile_rust_crates`): the compare and the write below are in that one
/// transaction, and it is the only decision point. M5's staged TEMP rows have the
/// same publication connection owner as the derivations that read them.
pub(super) fn publish(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    digest: &[u8; 32],
    staged: &StagedFeatureRows,
) -> Result<()> {
    let StagedFeatureRows { units, packages } = staged;
    let workspace = snapshot.workspace_id.as_str();
    let generation = snapshot.generation.get();
    let unchanged: bool = conn.prepare_cached(UNCHANGED_SQL)?.query_row(
        params![workspace, generation, digest.as_slice(), units, packages],
        |row| row.get(0),
    )?;
    if unchanged {
        // Every unit was recomputed this pass and equals its persisted row, so the
        // certificate stays exact; only the revision it certifies moves.
        let moved = conn
            .prepare_cached(
                "UPDATE rust_feature_discoveries SET publication_revision=?4
                 WHERE workspace_id=?1 AND generation=?2 AND input_digest=?3",
            )?
            .execute(params![
                workspace,
                generation,
                digest.as_slice(),
                snapshot.revision
            ])?;
        assert_eq!(moved, 1, "an unchanged certificate has exactly one row");
        return Ok(());
    }
    // Children first, so the foreign-key cascade has nothing left to visit.
    for table in [
        "rust_feature_projection_packages",
        "rust_feature_projections",
        "rust_feature_discoveries",
    ] {
        conn.prepare_cached(&format!(
            "DELETE FROM {table} WHERE workspace_id=?1 AND generation=?2"
        ))?
        .execute(params![workspace, generation])?;
    }
    conn.prepare_cached("INSERT INTO rust_feature_discoveries VALUES(?1,?2,?3,?4)")?
        .execute(params![
            workspace,
            generation,
            digest.as_slice(),
            snapshot.revision
        ])?;
    conn.prepare_cached(REWRITE_PROJECTIONS_SQL)?
        .execute(params![workspace, generation, digest.as_slice(), units])?;
    conn.prepare_cached(REWRITE_PACKAGES_SQL)?.execute(params![
        workspace,
        generation,
        digest.as_slice(),
        packages
    ])?;
    Ok(())
}

#[cfg(test)]
pub(in crate::analyzer::store) mod tests {
    use super::super::planner_statistics::pinned_plans::pinned_queries;
    use super::super::{
        AnalyzerStore, RustListingInput, WorkspaceId, planner_statistics::pinned_plans,
        rust_source_listing_derivation_identity,
    };
    use super::{RustFeatureCertificate, certificate};
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22308: unavailable Rust configuration changes discovery identity"
    )]
    fn unavailable_configuration_changes_feature_input_digest() {
        use crate::analyzer::Language;
        use crate::analyzer::store::language_support::{StoreLanguageSupport, neutral_fixture};
        use brokk_bifrost_core::attribution::{StatementObserver, observe_statements};
        use std::sync::{Arc, Mutex};
        struct Seen(Mutex<Vec<String>>);
        impl StatementObserver for Seen {
            fn statement(&self, sql: &str) {
                self.0.lock().unwrap().push(sql.to_owned());
            }
        }
        struct OptIn;
        impl StoreLanguageSupport for OptIn {
            fn captures_unavailable_configuration_inputs(&self) -> bool {
                true
            }
        }
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
        let snapshot = super::WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId(0),
            revision: 1,
        };
        let baseline = super::input_digest(&conn, &snapshot).unwrap();
        conn.execute(
            "INSERT INTO workspace_unavailable_configuration_inputs \
             (workspace_id,lang,generation,rel_path,cause,valid_from) \
             VALUES(?1,'rust',0,'Cargo.toml','oversized',1)",
            [snapshot.workspace_id.as_str()],
        )
        .unwrap();
        let seen = Arc::new(Seen(Mutex::new(Vec::new())));
        let guard = observe_statements(seen.clone());
        assert_eq!(super::input_digest(&conn, &snapshot).unwrap(), baseline);
        drop(guard);
        assert!(
            seen.0
                .lock()
                .unwrap()
                .iter()
                .all(|sql| !sql.contains("workspace_unavailable_configuration_inputs"))
        );
        let _rules = neutral_fixture::demand_installer_fixture(Language::Rust, &OptIn);
        let oversized = super::input_digest(&conn, &snapshot).unwrap();
        assert_ne!(oversized, baseline);
        conn.execute(
            "UPDATE workspace_unavailable_configuration_inputs SET cause='read_unavailable'",
            [],
        )
        .unwrap();
        assert_ne!(super::input_digest(&conn, &snapshot).unwrap(), oversized);
        conn.execute("DELETE FROM workspace_unavailable_configuration_inputs", [])
            .unwrap();
        assert_eq!(super::input_digest(&conn, &snapshot).unwrap(), baseline);
    }

    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    pub(in crate::analyzer::store) fn seed_summary(
        conn: &rusqlite::Connection,
        snapshot: &super::WorkspaceSnapshotId,
        id: u8,
        key: [u8; 32],
        kind: &str,
    ) {
        let identity = super::super::rust_unit_summaries::rust_unit_summary_derivation_identity();
        conn.execute(
            "INSERT OR IGNORE INTO workspace_revisions(workspace_id,lang,generation,revision)
             VALUES(?1,'rust',?2,?3)",
            rusqlite::params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO resolution_producer_epochs VALUES('rust','roster-fixture')",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,interface_digest,publication_state)
            VALUES(?1,'rust','rust_crate',?2,?3,'roster-fixture',?4,1,?5,?6,'complete')",rusqlite::params![id,key.as_slice(),[id+32;32].as_slice(),identity.as_slice(),[id+100;32].as_slice(),[id+128;32].as_slice()]).unwrap();
        conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
            VALUES(?1,'rust',?2,?3,?4,?5)",rusqlite::params![snapshot.workspace_id.as_str(),snapshot.generation.get(),key.as_slice(),snapshot.revision,id]).unwrap();
        conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
            VALUES(?1,'rust',?2,?3,?4,?5)",rusqlite::params![snapshot.workspace_id.as_str(),snapshot.generation.get(),key.as_slice(),snapshot.revision,id]).unwrap();
        conn.execute("INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete) VALUES(?1,?2,?3,'2021','std',jsonb('[]'),1,1,1)",rusqlite::params![id,kind,format!("crate{id}")]).unwrap();
    }

    pub(in crate::analyzer::store) fn seed_discovery(
        conn: &rusqlite::Connection,
        snapshot: &super::WorkspaceSnapshotId,
        units: &[([u8; 32], &str)],
    ) {
        super::prepare(conn).unwrap();
        conn.execute_batch("DELETE FROM temp.rust_discovery_feature_packages; DELETE FROM temp.rust_discovery_features;").unwrap();
        let staged = units
            .iter()
            .map(|(key, path)| super::StagedFeatureRow {
                key,
                manifest_path: std::path::Path::new(path),
                configuration_directory: std::path::Path::new(""),
                features_complete: true,
                packages: &[],
            })
            .collect::<Vec<_>>();
        super::stage(conn, &staged).unwrap();
        let rows = super::staged_rows(conn).unwrap();
        let tx =
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
                .unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity) VALUES(?1,?2,?3,?4)",
            rusqlite::params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
                super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                    .as_slice()
            ],
        )
        .unwrap();
        super::publish(&tx, snapshot, &[99; 32], &rows).unwrap();
        tx.execute("INSERT INTO resolution_unit_summary_reads(summary_id,read_ordinal,kind,key_digest,digest)
            SELECT version.summary_id,0,'configuration',rust_feature_projection_read_key(version.unit_key),feature.projection_digest
            FROM resolution_unit_summary_versions version JOIN rust_feature_projections feature ON feature.unit_key=version.unit_key
            WHERE version.workspace_id=?1 AND version.generation=?2 AND feature.input_digest=?3
            ON CONFLICT(summary_id,key_digest) DO NOTHING", rusqlite::params![snapshot.workspace_id.as_str(),snapshot.generation.get(),[99_u8;32].as_slice()]).unwrap();
        tx.commit().unwrap();
    }

    fn roster_snapshot() -> super::WorkspaceSnapshotId {
        super::WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        }
    }

    #[test]
    fn discovery_roster_keeps_unpublished_units() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        let snapshot = roster_snapshot();
        seed_discovery(&conn, &snapshot, &[([1; 32], "Cargo.toml")]);
        let units = super::selected_roster(&conn, &snapshot).unwrap().unwrap();
        assert_eq!(
            units
                .into_iter()
                .map(|unit| (unit.unit_key, unit.summary_id))
                .collect::<Vec<_>>(),
            [([1; 32], None)]
        );
    }

    #[test]
    fn discovery_roster_keeps_detached_units_without_legacy_inventory() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        let snapshot = roster_snapshot();
        seed_summary(&conn, &snapshot, 2, [2; 32], "detached");
        seed_discovery(&conn, &snapshot, &[([2; 32], "orphan.rs")]);
        let units = super::selected_roster(&conn, &snapshot).unwrap().unwrap();
        assert_eq!(
            units
                .into_iter()
                .map(|unit| (unit.unit_key, unit.summary_id))
                .collect::<Vec<_>>(),
            [([2; 32], Some(2))]
        );
    }

    #[test]
    fn discovery_roster_distinguishes_missing_certificate_from_empty_discovery() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        let snapshot = roster_snapshot();
        seed_summary(&conn, &snapshot, 1, [1; 32], "lib");
        assert!(
            super::selected_roster(&conn, &snapshot).unwrap().is_none(),
            "published units without a discovery certificate are unavailable"
        );
        conn.execute("DELETE FROM resolution_unit_summary_versions", [])
            .unwrap();
        seed_discovery(&conn, &snapshot, &[]);
        assert!(
            super::selected_roster(&conn, &snapshot)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        conn.execute(
            "UPDATE rust_crate_reconciliations SET derivation_identity=zeroblob(32)",
            [],
        )
        .unwrap();
        assert!(super::selected_roster(&conn, &snapshot).unwrap().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: a deleted published projection certified a smaller Rust inventory"
    )]
    fn discovery_roster_rejects_damaged_published_projection_identity() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        let snapshot = roster_snapshot();
        seed_summary(&conn, &snapshot, 1, [1; 32], "lib");
        for damage in [
            "DELETE FROM rust_feature_projections",
            "UPDATE rust_feature_projections SET projection_digest=zeroblob(32)",
            "UPDATE rust_feature_projections SET unit_key=zeroblob(32)",
            "UPDATE rust_crate_reconciliations SET derivation_identity=zeroblob(32)",
            "DELETE FROM rust_feature_discoveries",
        ] {
            seed_discovery(&conn, &snapshot, &[([1; 32], "Cargo.toml")]);
            assert!(super::selected_roster(&conn, &snapshot).unwrap().is_some());
            conn.execute(damage, []).unwrap();
            assert!(
                super::selected_roster(&conn, &snapshot).unwrap().is_none(),
                "{damage}"
            );
        }
        // #14151: the unchanged input-only certificate does not independently
        // bind unpublished extra keys or metadata outside projection_digest.
        seed_discovery(&conn, &snapshot, &[([1; 32], "Cargo.toml")]);
        conn.execute(
            "UPDATE rust_feature_projections SET manifest_path='tampered'",
            [],
        )
        .unwrap();
        assert!(super::selected_roster(&conn, &snapshot).unwrap().is_some());
        conn.execute("INSERT INTO rust_feature_projections SELECT workspace_id,generation,input_digest,zeroblob(32),projection_digest,complete,reason,manifest_path,configuration_directory FROM rust_feature_projections", []).unwrap();
        assert_eq!(
            super::selected_roster(&conn, &snapshot)
                .unwrap()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn completed_discovery_certifies_empty_rust_selection() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("rust", "empty-rust-discovery")
            .unwrap();
        let snapshot = store
            .sync_workspace_inputs_with_rust_listing(
                &WorkspaceId("a".repeat(64)),
                "rust",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                Some(RustListingInput::new(
                    rust_source_listing_derivation_identity(),
                    Vec::new(),
                )),
            )
            .unwrap();
        let read_certificate = || certificate(&store.conn.lock().unwrap(), &snapshot).unwrap();
        assert!(matches!(
            read_certificate(),
            RustFeatureCertificate::NotCurrent
        ));

        let discovery = store.reconcile_rust_crates(&snapshot).unwrap();
        assert!(
            !discovery.cancelled && discovery.failed.is_empty(),
            "{discovery:?}"
        );
        assert_eq!(discovery.units, 0);
        assert!(matches!(
            read_certificate(),
            RustFeatureCertificate::NoSelectedUnits
        ));

        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let probes = Arc::new(AtomicUsize::new(0));
        let probe_counter = Arc::clone(&probes);
        let _listener = store.conn.execute(move |conn| {
            attach_listener(
                conn,
                Arc::new(move |event| {
                    if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                        && sql == super::CURRENT_INPUT_DIGEST_SQL
                    {
                        probe_counter.fetch_add(1, Ordering::Relaxed);
                    }
                }),
            )
        });
        let statements = Arc::new(AtomicUsize::new(0));
        *store.crate_statement_counter.lock().unwrap() = Some(Arc::clone(&statements));
        let warm = store.reconcile_rust_unit_summaries(&snapshot).unwrap();
        *store.crate_statement_counter.lock().unwrap() = None;
        assert!(!warm.cancelled && warm.failed.is_empty(), "{warm:?}");
        assert_eq!(warm.units, 0);
        assert_eq!(
            probes.load(Ordering::Relaxed),
            2,
            "preflight and staging each use one probe"
        );
        assert_eq!(
            statements.load(Ordering::Relaxed),
            warm.statements,
            "warm retry must stay on the shared summary path"
        );
    }
    #[test]
    fn feature_discovery_certificate_seeks_projections() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let pin = pinned_plans::pinned("rust_feature_discovery_certificate");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = pinned_plans::explain_pin(&conn, &pin);
            eprintln!("feature discovery {state}: {plan:#?}");
            assert!(
                plan.iter()
                    .any(|row| row.contains("SEARCH projection USING PRIMARY KEY")),
                "{state}: {plan:?}"
            );
            assert!(
                !plan.iter().any(|row| row.contains("SCAN projection")
                    || row.contains("SCAN rust_feature_projections")),
                "{state}: {plan:?}"
            );
        }
    }

    #[test]
    fn unchanged_compare_seeks_persisted_rows_by_key_prefix() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&conn, &Default::default())
            .unwrap();
        let query = pinned_queries()
            .into_iter()
            .find(|query| query.name == "rust_feature_projection_unchanged")
            .unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {}", query.sql))
                .unwrap()
                .query_map(rusqlite::params_from_iter(query.params.iter()), |row| {
                    row.get::<_, String>(3)
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            for table in [
                "rust_feature_projections",
                "rust_feature_projection_packages",
            ] {
                let searches = plan
                    .iter()
                    .filter(|step| {
                        step.starts_with(&format!("SEARCH {table} USING PRIMARY KEY"))
                            && step.contains("workspace_id=? AND generation=? AND input_digest=?")
                    })
                    .count();
                assert_eq!(searches, 2, "{state:?}: {table} seeks: {plan:?}");
                assert!(
                    !plan
                        .iter()
                        .any(|step| step.starts_with(&format!("SCAN {table}"))),
                    "{state:?}: {table} is scanned: {plan:?}"
                );
            }
        }
    }
}
