//! Package-owned route evidence for targets that cannot publish a topology.
use super::*;
use std::collections::BTreeMap;

/// Request-local ownership. Healthy members come from the published module
/// walk; rejected targets run that same walk without publishing a topology.
#[derive(Default)]
pub(super) struct TargetMap {
    pub unavailable: Vec<PreparedCrate>,
    pub claims: BTreeMap<CrateKey, BTreeSet<PathBuf>>,
    pub manifests: BTreeMap<PathBuf, (i64, Oid)>,
    pub boundaries: BTreeSet<PathBuf>,
    pub owners: BTreeMap<CrateKey, PathBuf>,
    pub claimed_paths: BTreeSet<PathBuf>,
    pub configurations: BTreeMap<CrateKey, [u8; 32]>,
}

impl TargetMap {
    pub fn suppresses_detached(&self, path: &Path) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        super::super::rust_claim_work::observe("membership", |work| work.membership_probes += 1);
        if self.claimed_paths.contains(path) {
            return true;
        }
        Self::admitted_by_package(
            path,
            &self.boundaries,
            self.unavailable
                .iter()
                .map(|unit| unit.target.manifest_path.as_path()),
        )
    }

    fn package_owner(path: &Path, boundaries: &BTreeSet<PathBuf>) -> Option<PathBuf> {
        path.parent()
            .into_iter()
            .flat_map(Path::ancestors)
            .map(|directory| directory.join("Cargo.toml"))
            .find(|manifest| boundaries.contains(manifest))
    }

    fn admitted_by_package<'a>(
        path: &Path,
        boundaries: &BTreeSet<PathBuf>,
        mut unavailable: impl Iterator<Item = &'a Path>,
    ) -> bool {
        Self::package_owner(path, boundaries)
            .is_some_and(|owner| unavailable.any(|manifest| manifest == owner.as_path()))
    }

    // Lexical bounds only seek normalized directory paths in the sorted input.
    // Ownership itself always uses Path components and manifest boundaries.
    fn directory_bounds(directory: &Path) -> (String, Option<String>) {
        if directory.as_os_str().is_empty() {
            (String::new(), None)
        } else {
            let directory = stable_path(directory);
            (format!("{directory}/"), Some(format!("{directory}0")))
        }
    }

    fn directory_sources<'a>(
        sources: &'a [(String, String)],
        directory: &Path,
    ) -> &'a [(String, String)] {
        let (lower, upper) = Self::directory_bounds(directory);
        let start = sources.partition_point(|(path, _)| path < &lower);
        let end = upper.map_or(sources.len(), |upper| {
            sources.partition_point(|(path, _)| path < &upper)
        });
        &sources[start..end]
    }

    fn package_sources<'a>(
        sources: &'a [(String, String)],
        manifest: &Path,
        boundaries: &BTreeSet<PathBuf>,
    ) -> impl Iterator<Item = &'a (String, String)> {
        let mut remaining =
            Self::directory_sources(sources, manifest.parent().expect("manifest directory"));
        std::iter::from_fn(move || {
            loop {
                let first = remaining.first()?;
                let owner = Self::package_owner(Path::new(&first.0), boundaries)
                    .expect("the package manifest bounds its directory");
                if owner == manifest {
                    remaining = &remaining[1..];
                    return Some(first);
                }
                // Jump over a nested package's entire indexed directory, rather
                // than visiting its sources while processing the outer package.
                let skipped =
                    Self::directory_sources(remaining, owner.parent().expect("manifest directory"))
                        .len();
                assert!(skipped > 0, "a nested package owns the first source");
                remaining = &remaining[skipped..];
            }
        })
    }

    pub fn reseed_released_admissions(
        &self,
        source: &Connection,
        schedule: &Connection,
        snapshot: &WorkspaceSnapshotId,
        previous_revision: i64,
        sources: &[(String, String)],
    ) -> Result<()> {
        let mut previous: BTreeMap<PathBuf, BTreeSet<CrateKey>> = BTreeMap::new();
        let mut old = source.prepare_cached(
            "SELECT package.manifest_path,target.unit_key
             FROM rust_package_route_versions package
             JOIN rust_package_unavailable_targets target USING(route_set_id)
             WHERE package.workspace_id=?1 AND package.generation=?2
               AND package.derivation_identity=?4 AND package.valid_from<=?3
               AND (package.valid_until IS NULL OR ?3<package.valid_until)",
        )?;
        for row in old.query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                previous_revision,
                derivation_identity()
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, CrateKey>(1)?)),
        )? {
            let (manifest, key) = row?;
            previous
                .entry(PathBuf::from(manifest))
                .or_default()
                .insert(key);
        }
        let mut current: BTreeMap<&Path, BTreeSet<CrateKey>> = BTreeMap::new();
        for unit in &self.unavailable {
            current
                .entry(&unit.target.manifest_path)
                .or_default()
                .insert(unit.key);
        }
        for (manifest, old_targets) in previous {
            if current.get(manifest.as_path()) == Some(&old_targets) {
                continue;
            }
            let directory = manifest.parent().expect("manifest directory");
            let (lower, upper) = Self::directory_bounds(directory);
            let mut boundaries = BTreeSet::from([manifest.clone()]);
            let mut selected = source.prepare_cached(
                "SELECT rel_path FROM workspace_file_versions
                 WHERE workspace_id=?1 AND lang='rust' AND generation=?2
                   AND input_kind='configuration' AND file_present=1
                   AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until)
                   AND rel_path>=?4 AND (?5 IS NULL OR rel_path<?5)",
            )?;
            for path in selected.query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    previous_revision,
                    lower,
                    upper
                ],
                |row| row.get::<_, String>(0),
            )? {
                let path = PathBuf::from(path?);
                if path.starts_with(directory)
                    && path.file_name().is_some_and(|name| name == "Cargo.toml")
                {
                    boundaries.insert(path);
                }
            }
            let released = Self::package_sources(sources, &manifest, &boundaries)
                .filter(|(path, _)| {
                    Self::admitted_by_package(
                        Path::new(path),
                        &boundaries,
                        std::iter::once(manifest.as_path()),
                    ) && !self.suppresses_detached(Path::new(path))
                })
                .map(|(path, _)| path)
                .collect::<Vec<_>>();
            schedule.prepare_cached("INSERT OR IGNORE INTO temp.rust_schedule_paths SELECT value FROM json_each(?1)")?.execute([serde_json::to_string(&released).expect("source paths serialize")],
            )?;
        }
        Ok(())
    }

    /// The legacy scheduler still evaluates claims across the whole selection.
    /// Stage witnesses from that same evaluation and its final healthy topologies.
    pub(super) fn prepare_inputs(
        &mut self,
        store: &AnalyzerStore,
        source: &Connection,
        snapshot: &WorkspaceSnapshotId,
        selected_sources: &[(String, String)],
        witnesses: &Connection,
    ) -> Result<(BTreeMap<CrateKey, route_inputs::PreparedUnitInput>, bool)> {
        // A refused source could satisfy a missing walk question. Retain the
        // selected witnesses but withhold the workspace's negative certificate.
        let refused: bool = source.prepare_cached(REFUSED_INPUTS_SQL)?.query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
            ],
            |row| row.get(0),
        )?;
        if self.unavailable.is_empty() {
            return Ok((BTreeMap::new(), !refused));
        }
        let sources = selected_sources
            .iter()
            .map(|(path, oid)| Ok((path.as_str(), Oid::from_str(oid)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let mut folded = BTreeMap::<_, Vec<_>>::new();
        for (path, oid) in &sources {
            let key = brokk_bifrost_rust::cargo_routes::rust_case_fold_key(path);
            folded.entry(key).or_default().push((*path, *oid));
        }
        let tx = witnesses.unchecked_transaction()?;
        let mut inputs = BTreeMap::new();
        let mut complete = true;
        for unit in &self.unavailable {
            let (witness, claims, walked) = route_inputs::unavailable_input(
                store,
                source,
                unit,
                self.configurations[&unit.key],
                &tx,
                &sources,
                &folded,
            )?;
            complete &= walked;
            inputs.insert(unit.key, witness);
            self.claims.insert(unit.key, claims);
        }
        tx.commit()?;
        Ok((inputs, complete && !refused))
    }

    pub(super) fn finish_inputs(
        &self,
        schedule: &Connection,
        source: &Connection,
        snapshot: &WorkspaceSnapshotId,
        selected_sources: &[(String, String)],
        mut units: BTreeMap<CrateKey, route_inputs::PreparedUnitInput>,
        witnesses: &Connection,
    ) -> Result<(BTreeMap<PathBuf, PreparedPackageInputs>, bool)> {
        let mut live = schedule
            .prepare_cached("SELECT crate_key, topology_id FROM temp.rust_schedule_live")?;
        for row in live.query_map([], |row| Ok((row.get::<_, CrateKey>(0)?, row.get(1)?)))? {
            let (key, topology) = row?;
            if self.owners.contains_key(&key) {
                units.insert(
                    key,
                    route_inputs::PreparedUnitInput {
                        configuration: self.configurations[&key],
                        value: route_inputs::PreparedUnitValue::Healthy { topology },
                    },
                );
            }
        }
        let complete = self.owners.keys().all(|key| units.contains_key(key));
        let mut by_package = BTreeMap::<_, BTreeMap<_, _>>::new();
        for (key, input) in units {
            by_package
                .entry(&self.owners[&key])
                .or_default()
                .insert(key, input);
        }
        let tx = witnesses.unchecked_transaction()?;
        {
            let mut insert = tx.prepare_cached("INSERT INTO boundary_inputs VALUES(?1,?2,?3)")?;
            let mut selected = source.prepare_cached(BOUNDARY_INPUTS_SQL)?;
            for row in selected.query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    snapshot.revision,
                ],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )? {
                let (path, oid) = row?;
                let boundary = Path::new(&path);
                if self.boundaries.contains(boundary)
                    && let Some(owner) = boundary
                        .parent()
                        .and_then(|dir| Self::package_owner(dir, &self.boundaries))
                {
                    insert.execute(params![stable_path(&owner), path, oid])?;
                }
            }
        }
        tx.commit()?;
        let mut packages = BTreeMap::new();
        for (manifest, (_, oid)) in &self.manifests {
            let sources = self.package_source_inputs(selected_sources, manifest)?;
            packages.insert(
                manifest.clone(),
                PreparedPackageInputs::new(
                    manifest.clone(),
                    *oid,
                    by_package.remove(manifest).unwrap_or_default(),
                    &sources,
                    witnesses,
                )?,
            );
        }
        Ok((packages, complete))
    }

    fn package_source_inputs<'a>(
        &self,
        selected_sources: &'a [(String, String)],
        manifest: &Path,
    ) -> Result<Vec<(&'a str, Oid)>> {
        Self::package_sources(selected_sources, manifest, &self.boundaries)
            .map(|(path, oid)| Ok((path.as_str(), Oid::from_str(oid)?)))
            .collect()
    }

    pub fn publish(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        prepared_inputs: &BTreeMap<PathBuf, PreparedPackageInputs>,
        selected_sources: &[(String, String)],
        witnesses: &Connection,
    ) -> Result<()> {
        let mut claims_by_package: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (unit, paths) in &self.claims {
            if let Some(manifest) = self.owners.get(unit) {
                claims_by_package
                    .entry(manifest)
                    .or_default()
                    .push((unit, paths));
            }
        }
        let mut unavailable_by_package: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for unit in &self.unavailable {
            unavailable_by_package
                .entry(&unit.target.manifest_path)
                .or_default()
                .push(unit);
        }
        for (manifest, (version, manifest_oid)) in &self.manifests {
            let units = unavailable_by_package
                .get(manifest)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let claims = claims_by_package
                .get(manifest)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let inputs = &prepared_inputs[manifest];
            inputs.publish(conn, snapshot, *version, witnesses, || {
                self.package_source_inputs(selected_sources, manifest)
            })?;
            let mut output = Sha256::new();
            hash_cell(&mut output, b"rust-package-route-output:v2");
            hash_cell(&mut output, manifest_oid.as_bytes());
            for unit in units {
                let gap = unit
                    .target
                    .root_unavailable
                    .as_ref()
                    .expect("unavailable target");
                hash_cell(&mut output, &unit.key);
                hash_cell(&mut output, target_kind(unit.target.kind).as_bytes());
                hash_cell(&mut output, unit.target.name.as_bytes());
                hash_cell(&mut output, self.configurations[&unit.key].as_slice());
                hash_cell(&mut output, &[u8::from(gap.normalized_root.is_some())]);
                if let Some(root) = &gap.normalized_root {
                    hash_cell(&mut output, stable_path(root).as_bytes());
                }
                hash_cell(&mut output, gap.reason.label().as_bytes());
                hash_cell(&mut output, stable_path(&gap.declared_root).as_bytes());
            }
            for (unit, paths) in claims {
                hash_cell(&mut output, unit.as_slice());
                for path in *paths {
                    hash_claim_path(&mut output, manifest, stable_path(path).as_bytes());
                }
            }
            let output_digest: [u8; 32] = output.finalize().into();
            let manifest_path = stable_path(manifest);
            // Equal output and binding carry the output interval untouched.
            let unchanged: bool = conn.prepare_cached(OUTPUT_CARRY_SQL)?.query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    manifest_path,
                    version,
                    derivation_identity(),
                    output_digest,
                    snapshot.revision,
                ],
                |row| row.get(0),
            )?;
            if unchanged {
                continue;
            }
            conn.prepare_cached("DELETE FROM rust_package_route_versions WHERE workspace_id=?1 AND generation=?2 AND manifest_path=?3 AND valid_from=?4")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.0,manifest_path,snapshot.revision])?;
            conn.prepare_cached("UPDATE rust_package_route_versions SET valid_until=?4 WHERE workspace_id=?1 AND generation=?2 AND manifest_path=?3 AND valid_from<?4 AND (valid_until IS NULL OR ?4<valid_until)")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.0,manifest_path,snapshot.revision])?;
            conn.prepare_cached("INSERT INTO rust_package_route_versions(workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,valid_until,derivation_identity,input_digest,output_digest) VALUES(?1,?2,?3,?4,?5,(SELECT min(valid_from) FROM rust_package_route_versions WHERE workspace_id=?1 AND generation=?2 AND manifest_path=?3 AND valid_from>?5),?6,?7,?8)")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.0,manifest_path,version,snapshot.revision,derivation_identity(),inputs.digest.as_slice(),output_digest.as_slice()])?;
            let id = conn.last_insert_rowid();
            for unit in units {
                let gap = unit
                    .target
                    .root_unavailable
                    .as_ref()
                    .expect("unavailable target");
                conn.prepare_cached(
                    "INSERT INTO rust_package_unavailable_targets VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                )?
                .execute(params![
                    id,
                    unit.key.as_slice(),
                    target_kind(unit.target.kind),
                    unit.target.name,
                    stable_path(&gap.declared_root),
                    gap.normalized_root.as_deref().map(stable_path),
                    self.configurations[&unit.key].as_slice(),
                    gap.reason.label()
                ])?;
            }
            for (unit, paths) in claims {
                for path in *paths {
                    conn.prepare_cached("INSERT INTO rust_package_target_claims VALUES(?1,?2,?3)")?
                        .execute(params![id, unit.as_slice(), stable_path(path)])?;
                }
            }
        }
        let manifests = serde_json::to_string(
            &self
                .manifests
                .keys()
                .map(|path| stable_path(path))
                .collect::<Vec<_>>(),
        )
        .expect("manifest paths serialize");
        conn.prepare_cached("DELETE FROM rust_package_route_versions WHERE workspace_id=?1 AND generation=?2 AND valid_from=?3 AND manifest_path NOT IN (SELECT value FROM json_each(?4))")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.0,snapshot.revision,manifests])?;
        conn.prepare_cached("UPDATE rust_package_route_versions SET valid_until=?3 WHERE workspace_id=?1 AND generation=?2 AND valid_from<?3 AND (valid_until IS NULL OR ?3<valid_until) AND manifest_path NOT IN (SELECT value FROM json_each(?4))")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.0,snapshot.revision,manifests])?;
        let selection = params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
            manifests
        ];
        conn.prepare_cached(route_inputs::RETIRE_INPUT_ATTEMPT_SQL)?
            .execute(selection)?;
        conn.prepare_cached(route_inputs::RETIRE_INPUT_HISTORY_SQL)?
            .execute(selection)?;
        Ok(())
    }
}

fn hash_claim_path(digest: &mut Sha256, manifest: &Path, path: &[u8]) {
    #[cfg(any(test, feature = "test-support"))]
    super::super::rust_claim_work::observe(&stable_path(manifest), |work| {
        work.claim_path_bytes_hashed += 8 + path.len();
    });
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = manifest;
    hash_cell(digest, path);
}

#[path = "rust_package_route_inputs.rs"]
pub(super) mod route_inputs;
use route_inputs::PreparedPackageInputs;

#[path = "rust_target_claims.rs"]
mod target_claims;
#[cfg(any(test, feature = "test-support"))]
pub(super) use target_claims::STAGE_SQL as CLAIM_STAGE_SQL;

const REFUSED_INPUTS_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM workspace_source_refusals WHERE workspace_id=?1 AND lang='rust' AND generation=?2
 AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until))";

const BOUNDARY_INPUTS_SQL: &str = "SELECT rel_path, blob_oid FROM workspace_file_versions
 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND input_kind='configuration'
 AND file_present=1 AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until)
 ORDER BY rel_path";

const OUTPUT_CARRY_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM rust_package_route_versions WHERE workspace_id=?1 AND generation=?2
 AND manifest_path=?3 AND manifest_file_version_id=?4 AND derivation_identity=?5 AND output_digest=?6
 AND valid_from<=?7 AND (valid_until IS NULL OR ?7<valid_until))";

const RECEIPT_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM rust_package_route_publications
 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3 AND derivation_identity=?4 AND complete=1
 AND NOT EXISTS(SELECT 1 FROM rust_package_route_active_attempts AS active
                WHERE active.workspace_id=?1 AND active.generation=?2 AND active.revision=?3))";

/// A complete receipt certifies the route output, input witness and claim
/// projection intervals for the exact revision and producer. A partial receipt
/// records a finished attempt.
///
/// The reconcile marker and feature projection describe the current attempt.
/// `covered_base` checks the marker separately. `current_publication_finished`
/// joins the marker and feature discovery at the requested revision. An
/// unfinished same-revision attempt leaves the receipt stored but blocks
/// reuse until a complete transaction certifies the topology again.
/// Rust unit summaries have their own publications.
#[doc(hidden)]
pub fn rust_package_route_publication_exists(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    producer: &[u8; 32],
) -> Result<bool> {
    assert_eq!(snapshot.lang, "rust");
    Ok(conn.prepare_cached(RECEIPT_SQL)?.query_row(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
            producer
        ],
        |row| row.get(0),
    )?)
}

const FINISHED_RECEIPT_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM rust_package_route_publications
 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3 AND derivation_identity=?4
 AND NOT EXISTS(SELECT 1 FROM rust_package_route_active_attempts AS active
                WHERE active.workspace_id=?1 AND active.generation=?2 AND active.revision=?3))";

const NEWER_PUBLICATION_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM rust_crate_reconciliations
 WHERE workspace_id=?1 AND generation=?2 AND revision>?3
) OR EXISTS(
 SELECT 1 FROM rust_package_route_publications
 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision>?3)";

/// Even an incomplete later reconciliation settles topology intervals at its
/// revision. Its marker fences late writers whether it issued a receipt or not.
pub(in crate::analyzer::store) fn require_no_newer_route_publication(
    tx: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<()> {
    assert_eq!(snapshot.lang, "rust");
    super::super::require_current_generation(tx, "rust", snapshot.generation)?;
    let later: bool = tx.prepare_cached(NEWER_PUBLICATION_SQL)?.query_row(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision
        ],
        |row| row.get(0),
    )?;
    if later {
        return Err(PublicationBase::stale(snapshot));
    }
    Ok(())
}

const WITHDRAW_ROUTE_RECEIPTS_SQL: &str = "DELETE FROM rust_package_route_publications
 WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision>=?3";

pub(in crate::analyzer::store) fn withdraw_route_receipts_from(
    tx: &rusqlite::Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
) -> Result<()> {
    tx.prepare_cached(WITHDRAW_ROUTE_RECEIPTS_SQL)?
        .execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
        ])?;
    Ok(())
}

const EXPECTED_TOPOLOGIES_SCHEMA: &str =
    "CREATE TEMP TABLE IF NOT EXISTS rust_route_expected_topologies(
 crate_key BLOB PRIMARY KEY, topology_id INTEGER NOT NULL
) WITHOUT ROWID, STRICT";

// M6b carries published summary attachments in the absence of a legacy
// compatibility interval. Their sealed topology is still visible to the pass.
// A conflicting or extra compatibility interval must fail the comparison.
const TOPOLOGY_SET_DIFFERS_SQL: &str = "WITH compatibility AS MATERIALIZED (
 SELECT crate_key,topology_id FROM rust_crate_versions
 WHERE workspace_id=?1 AND lang='rust' AND generation=?2
   AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until)
), visible AS MATERIALIZED (
 SELECT crate_key,topology_id FROM compatibility
 UNION ALL
 SELECT version.unit_key,attachment.topology_id
 FROM resolution_unit_summary_versions AS version
 JOIN rust_resolution_unit_summary_versions AS attachment
   USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
 JOIN resolution_unit_summaries AS summary ON summary.summary_id=version.summary_id
 JOIN rust_resolution_unit_summary_contexts AS context ON context.summary_id=summary.summary_id
 JOIN rust_crate_topologies AS topology
   ON topology.topology_id=attachment.topology_id AND topology.crate_key=version.unit_key
 WHERE version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
   AND version.profile_digest=zeroblob(32)
   AND version.valid_from<=?3 AND (version.valid_until IS NULL OR ?3<version.valid_until)
   AND summary.lang='rust' AND summary.unit_kind='rust_crate' AND summary.unit_key=version.unit_key
   AND summary.publication_state='complete' AND summary.derivation_identity=?4
   AND summary.producer_epoch=(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust')
   AND NOT EXISTS(SELECT 1 FROM compatibility WHERE crate_key=version.unit_key)
)
SELECT EXISTS(
 SELECT crate_key,topology_id FROM visible
 EXCEPT SELECT crate_key,topology_id FROM temp.rust_route_expected_topologies
) OR EXISTS(
 SELECT crate_key,topology_id FROM temp.rust_route_expected_topologies
 EXCEPT SELECT crate_key,topology_id FROM visible
) OR (SELECT count(*) FROM visible)<>(SELECT count(*) FROM temp.rust_route_expected_topologies)";

pub(super) fn topology_set_matches(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    schedule: &Connection,
) -> Result<bool> {
    conn.prepare_cached(EXPECTED_TOPOLOGIES_SCHEMA)?
        .execute([])?;
    let mut staged =
        schedule.prepare_cached("SELECT crate_key, topology_id FROM temp.rust_schedule_live")?;
    let mut rows = staged.query_map([], |row| {
        Ok((row.get::<_, CrateKey>(0)?, row.get::<_, i64>(1)?))
    })?;
    let cancellation = crate::CancellationToken::default();
    loop {
        let batch = rows
            .by_ref()
            .take(64)
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if batch.is_empty() {
            break;
        }
        assert!(super::super::row_batch::insert_typed_rows(
            conn,
            "INSERT INTO temp.rust_route_expected_topologies VALUES",
            "(?,?)",
            &batch,
            &cancellation,
        )?);
    }
    let differs: bool = conn.prepare_cached(TOPOLOGY_SET_DIFFERS_SQL)?.query_row(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
            derivation_identity(),
        ],
        |row| row.get(0),
    )?;
    conn.prepare_cached("DELETE FROM temp.rust_route_expected_topologies")?
        .execute([])?;
    Ok(!differs)
}

const PUBLISH_RECEIPT_SQL: &str =
    "INSERT INTO rust_package_route_publications(workspace_id,generation,revision,derivation_identity,complete)
     VALUES(?1,?2,?3,?4,?5)";
pub(super) fn finish_publication(
    tx: &rusqlite::Transaction<'_>,
    snapshot: &WorkspaceSnapshotId,
    complete: bool,
) -> Result<()> {
    target_claims::publish_projection(tx, snapshot)?;
    // Final topology retirements and route replacement can supersede an
    // existing attempt. Withdraw its receipts in the same transaction.
    withdraw_route_receipts_from(tx, snapshot)?;
    tx.prepare_cached(PUBLISH_RECEIPT_SQL)?.execute(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision,
        derivation_identity(),
        complete,
    ])?;
    Ok(())
}

const CURRENT_PUBLICATION_SQL: &str = "SELECT marker.route_publication_attempt
 FROM rust_package_route_publications AS receipt
 JOIN rust_crate_reconciliations AS marker USING(workspace_id,generation,revision,derivation_identity)
 JOIN rust_feature_discoveries AS feature USING(workspace_id,generation)
 WHERE receipt.workspace_id=?1 AND receipt.lang='rust' AND receipt.generation=?2
 AND receipt.revision=?3 AND receipt.derivation_identity=?4 AND feature.publication_revision=?3
 AND marker.route_publication_attempt IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM rust_package_route_active_attempts AS active
                WHERE active.workspace_id=?1 AND active.generation=?2 AND active.revision=?3)
 AND EXISTS(SELECT 1 FROM rust_unit_manifest_binding_receipts
            WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3
              AND derivation_identity=?4 AND roster='cargo')
 AND EXISTS(SELECT 1 FROM rust_unit_manifest_binding_receipts
            WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3
              AND derivation_identity=?4 AND roster='detached')";

// A partial receipt still records a successful attempt at the identical
// revision. Scoped carry continues to require the complete-receipt lookup.
pub(in crate::analyzer::store) fn current_publication_finished(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Option<PublicationFence>> {
    let producer = derivation_identity();
    Ok(conn
        .prepare_cached(CURRENT_PUBLICATION_SQL)?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                producer,
            ],
            |row| row.get::<_, [u8; 16]>(0),
        )
        .optional()?
        .map(|attempt| PublicationFence::published(snapshot, producer, attempt)))
}

pub(super) fn covered_base(conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<bool> {
    let producer = derivation_identity();
    let current = conn
        .prepare_cached(SQL_RUST_CRATE_RECONCILIATION_CURRENT)?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                producer
            ],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    Ok(current && rust_package_route_publication_exists(conn, snapshot, &producer)?)
}

const PUBLICATION_BASE_SQL: &str =
    "SELECT marker.revision, marker.derivation_identity, marker.route_publication_attempt
     FROM workspace_heads AS head LEFT JOIN rust_crate_reconciliations AS marker USING(workspace_id,generation)
     WHERE head.workspace_id=?1 AND head.lang='rust' AND head.generation=?2 AND head.revision=?3";

const PUBLICATION_FENCE_SQL: &str = "SELECT EXISTS(
 SELECT 1 FROM workspace_heads AS head
 LEFT JOIN rust_crate_reconciliations AS marker USING(workspace_id,generation)
 WHERE head.workspace_id=?1 AND head.lang='rust' AND head.generation=?2 AND head.revision=?6
   AND marker.revision IS ?3 AND marker.derivation_identity IS ?4
   AND marker.route_publication_attempt IS ?5
)";

// Gate even a full replay on the staged marker. A legacy or missing marker
// can be replaced, but the stage may not advance from a different base.
const ADVANCE_PUBLICATION_SQL: &str =
    "INSERT INTO rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity,route_publication_attempt)
     SELECT ?1,?2,?3,?4,?8 FROM workspace_heads AS head
     LEFT JOIN rust_crate_reconciliations AS marker USING(workspace_id,generation)
     WHERE head.workspace_id=?1 AND head.lang='rust' AND head.generation=?2 AND head.revision=?3
       AND marker.revision IS ?5 AND marker.derivation_identity IS ?6
       AND marker.route_publication_attempt IS ?7
     ON CONFLICT(workspace_id,generation) DO UPDATE SET
       revision=excluded.revision, derivation_identity=excluded.derivation_identity,
       route_publication_attempt=excluded.route_publication_attempt";

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) struct PublicationFence {
    revision: Option<i64>,
    producer: Option<[u8; 32]>,
    attempt: Option<[u8; 16]>,
}

impl PublicationFence {
    fn published(snapshot: &WorkspaceSnapshotId, producer: [u8; 32], attempt: [u8; 16]) -> Self {
        Self {
            revision: Some(snapshot.revision),
            producer: Some(producer),
            attempt: Some(attempt),
        }
    }

    pub(in crate::analyzer::store) fn require_current(
        self,
        tx: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<()> {
        let matches: bool = tx.prepare_cached(PUBLICATION_FENCE_SQL)?.query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                self.revision,
                self.producer,
                self.attempt,
                snapshot.revision,
            ],
            |row| row.get(0),
        )?;
        if !matches {
            return Err(PublicationBase::stale(snapshot));
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn require_finished_receipt(
        self,
        tx: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<()> {
        let exists: bool = tx.prepare_cached(FINISHED_RECEIPT_SQL)?.query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                self.producer
                    .expect("published summary fence has a route producer"),
            ],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(PublicationBase::stale(snapshot));
        }
        Ok(())
    }
}

const CLAIM_ACTIVE_SQL: &str =
    "INSERT INTO rust_package_route_active_attempts(workspace_id,generation,revision,incarnation,attempt_id)
     VALUES(?1,?2,?3,?4,?5)
     ON CONFLICT(workspace_id,generation) DO UPDATE SET
       revision=excluded.revision, incarnation=excluded.incarnation, attempt_id=excluded.attempt_id";

const ACTIVE_CURRENT_SQL: &str = "SELECT 1 FROM rust_package_route_active_attempts AS active
     JOIN workspace_heads AS head USING(workspace_id,lang,generation,revision)
     WHERE active.workspace_id=?1 AND active.generation=?2 AND active.revision=?3
       AND active.incarnation=?4 AND active.attempt_id=?5";

const CLEAR_ACTIVE_SQL: &str = "DELETE FROM rust_package_route_active_attempts
     WHERE workspace_id=?1 AND generation=?2 AND revision=?3 AND incarnation=?4 AND attempt_id=?5";

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) struct ActiveAttempt {
    id: [u8; 16],
    incarnation: super::super::WorkspaceProjectionIncarnation,
    acquired: Option<[u8; 32]>,
}

impl ActiveAttempt {
    pub(in crate::analyzer::store) fn require_current(
        self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<()> {
        super::super::require_current_generation(conn, "rust", snapshot.generation)?;
        super::super::require_workspace_projection_incarnation(conn, snapshot, self.incarnation)?;
        if !conn.prepare_cached(ACTIVE_CURRENT_SQL)?.exists(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            self.incarnation.get(),
            self.id
        ])? || PublicationBase::acquired(conn, snapshot)? != self.acquired
        {
            return Err(PublicationBase::stale(snapshot));
        }
        Ok(())
    }

    pub(super) fn clear(
        self,
        tx: &rusqlite::Transaction<'_>,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<()> {
        if tx.prepare_cached(CLEAR_ACTIVE_SQL)?.execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            self.incarnation.get(),
            self.id
        ])? != 1
        {
            return Err(PublicationBase::stale(snapshot));
        }
        Ok(())
    }
}

pub(in crate::analyzer::store) struct PublicationBase {
    fence: PublicationFence,
    acquired: Option<[u8; 32]>,
}

impl PublicationBase {
    pub(super) fn capture(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        scope: &CrateReconcileScope,
    ) -> Result<Self> {
        let Some((revision, producer, attempt)) = conn
            .prepare_cached(PUBLICATION_BASE_SQL)?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    snapshot.revision
                ],
                |row| {
                    Ok((
                        row.get::<_, Option<i64>>(0)?,
                        row.get::<_, Option<[u8; 32]>>(1)?,
                        row.get::<_, Option<[u8; 16]>>(2)?,
                    ))
                },
            )
            .optional()?
        else {
            return Err(Self::stale(snapshot));
        };
        if let CrateReconcileScope::Reached { from_revision, .. } = scope {
            let base = WorkspaceSnapshotId {
                revision: *from_revision,
                ..snapshot.clone()
            };
            if revision != Some(*from_revision) || !covered_base(conn, &base)? {
                return Err(Self::stale(snapshot));
            }
        }
        Ok(Self {
            fence: PublicationFence {
                revision,
                producer,
                attempt,
            },
            acquired: Self::acquired(conn, snapshot)?,
        })
    }

    pub(super) fn claim(
        &self,
        tx: &rusqlite::Transaction<'_>,
        snapshot: &WorkspaceSnapshotId,
        incarnation: super::super::WorkspaceProjectionIncarnation,
    ) -> Result<ActiveAttempt> {
        super::super::require_current_generation(tx, "rust", snapshot.generation)?;
        super::super::require_workspace_projection_incarnation(tx, snapshot, incarnation)?;
        self.fence.require_current(tx, snapshot)?;
        let attempt = ActiveAttempt {
            id: *uuid::Uuid::new_v4().as_bytes(),
            incarnation,
            acquired: self.acquired,
        };
        tx.prepare_cached(CLAIM_ACTIVE_SQL)?.execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            incarnation.get(),
            attempt.id,
        ])?;
        Ok(attempt)
    }

    fn acquired(conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<Option<[u8; 32]>> {
        super::super::rust_acquired_cargo_config::selected_digest(
            conn,
            snapshot,
            &super::super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
        )
    }

    pub(in crate::analyzer::store) fn stale(snapshot: &WorkspaceSnapshotId) -> StoreError {
        StoreError::stale_generation(format!(
            "stale Rust package route publication at {}:{}:{}",
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
        ))
    }

    pub(super) fn advance(
        &self,
        tx: &rusqlite::Transaction<'_>,
        snapshot: &WorkspaceSnapshotId,
        active: ActiveAttempt,
    ) -> Result<()> {
        // The final transaction already verified the active attempt before
        // retiring any rows. CAS against the completed marker captured at claim.
        let updated = tx
            .prepare_cached(ADVANCE_PUBLICATION_SQL)?
            .execute(params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                derivation_identity(),
                self.fence.revision,
                self.fence.producer,
                self.fence.attempt,
                active.id,
            ])?;
        if updated != 1 {
            return Err(Self::stale(snapshot));
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn prepare_expected_topologies_pin_context(conn: &Connection) -> Result<()> {
    conn.prepare_cached(EXPECTED_TOPOLOGIES_SCHEMA)?
        .execute([])?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn sql_pins() -> Vec<(&'static str, &'static str, usize)> {
    let mut pins = target_claims::sql_pins();
    pins.extend([
        ("rust_route_publication_base", PUBLICATION_BASE_SQL, 3),
        ("rust_route_publication_fence", PUBLICATION_FENCE_SQL, 6),
        ("rust_route_publication_advance", ADVANCE_PUBLICATION_SQL, 8),
        ("rust_route_active_claim", CLAIM_ACTIVE_SQL, 5),
        ("rust_route_active_current", ACTIVE_CURRENT_SQL, 5),
        ("rust_route_active_clear", CLEAR_ACTIVE_SQL, 5),
        ("rust_route_inputs_refused", REFUSED_INPUTS_SQL, 3),
        ("rust_route_inputs_boundaries", BOUNDARY_INPUTS_SQL, 3),
        ("rust_route_output_carry", OUTPUT_CARRY_SQL, 7),
        ("rust_route_receipt", RECEIPT_SQL, 4),
        ("rust_route_finished_receipt", FINISHED_RECEIPT_SQL, 4),
        ("rust_route_newer_publication", NEWER_PUBLICATION_SQL, 3),
        (
            "rust_route_withdraw_from_revision",
            WITHDRAW_ROUTE_RECEIPTS_SQL,
            3,
        ),
        (
            "rust_route_topology_set_differs",
            TOPOLOGY_SET_DIFFERS_SQL,
            4,
        ),
        ("rust_route_current", CURRENT_PUBLICATION_SQL, 4),
        ("rust_route_receipt_publish", PUBLISH_RECEIPT_SQL, 5),
        ("rust_route_input_delete", route_inputs::DELETE_INPUT_SQL, 4),
        ("rust_route_input_close", route_inputs::CLOSE_INPUT_SQL, 4),
        ("rust_route_input_insert", route_inputs::INSERT_INPUT_SQL, 7),
        (
            "rust_route_inputs_retire_attempt",
            route_inputs::RETIRE_INPUT_ATTEMPT_SQL,
            4,
        ),
        (
            "rust_route_inputs_retire_history",
            route_inputs::RETIRE_INPUT_HISTORY_SQL,
            4,
        ),
    ]);
    pins
}
