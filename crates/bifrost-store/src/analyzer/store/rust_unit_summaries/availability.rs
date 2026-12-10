//! The route layer's single interpretation of selected unit availability.
use super::*;
use brokk_bifrost_rust::selected_context::RustTargetRootUnavailableReason;
use std::path::Path;

pub use brokk_bifrost_resolution::inventory::{
    RustFileUnitAvailabilityEntry, RustUnavailableUnitCause, RustUnitAvailability,
};

// The selected crate interval owns the manifest binding. A reused summary
// retains its original publication inputs across meaning-preserving edits.
// The roster owns the selected units; the admitted summary owns the
// publication. A manifest file version is read live so a stale binding is
// Stale rather than Published.
pub(super) const NORMAL_AVAILABILITY: &str = "SELECT binding.unit_key,
    header.summary_id, header.publication_state, header.derivation_identity,
    header.producer_epoch = (SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust'),
    EXISTS(SELECT 1 FROM resolution_producer_epochs e WHERE e.lang='rust' AND e.producer_epoch=header.producer_epoch),
    context.broad_complete, header.summary_digest,
    (binding.manifest_file_version_id IS NULL OR EXISTS(SELECT 1 FROM workspace_file_versions f
      WHERE f.file_version_id=binding.manifest_file_version_id AND f.workspace_id=?1
        AND f.lang='rust' AND f.generation=?2 AND f.input_kind='configuration'
        AND f.file_present=1 AND f.valid_from<=?3 AND (f.valid_until IS NULL OR ?3<f.valid_until))),
    unverified.summary_id IS NULL, (live.summary_id IS NOT NULL AND live_rust.summary_id IS NOT NULL),
    EXISTS(SELECT 1 FROM main.resolution_unit_summary_versions existing
      WHERE existing.workspace_id=?1 AND existing.lang='rust' AND existing.generation=?2
        AND existing.unit_key=binding.unit_key AND existing.valid_from<=?3
        AND (existing.valid_until IS NULL OR ?3<existing.valid_until))
    FROM temp.selected_rust_roster_bindings binding
    LEFT JOIN temp.selected_rust_unit_summaries chosen ON chosen.unit_key=binding.unit_key
    -- The selection is a cache: a withdrawn or replaced summary is not live.
    LEFT JOIN main.resolution_unit_summary_versions live
      ON live.workspace_id=?1 AND live.lang='rust' AND live.generation=?2
     AND live.unit_key=chosen.unit_key AND live.summary_id=chosen.summary_id
     AND live.valid_from=chosen.valid_from
     AND live.valid_from<=?3 AND (live.valid_until IS NULL OR ?3<live.valid_until)
    LEFT JOIN main.rust_resolution_unit_summary_versions live_rust
      ON live_rust.workspace_id=live.workspace_id AND live_rust.lang=live.lang
     AND live_rust.generation=live.generation AND live_rust.unit_key=live.unit_key
     AND live_rust.profile_digest=live.profile_digest AND live_rust.valid_from=live.valid_from
     AND live_rust.summary_id=live.summary_id
    LEFT JOIN main.resolution_unit_summaries header ON header.summary_id=chosen.summary_id
    LEFT JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=chosen.summary_id
    LEFT JOIN temp.selected_rust_unverified_summaries unverified
      ON unverified.summary_id=chosen.summary_id
    WHERE binding.eligible=1";

fn normal_availability(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<([u8; 32], RustUnitAvailability)> {
    let key = row.get(0)?;
    let summary: Option<i64> = row.get(1)?;
    let state: Option<String> = row.get(2)?;
    let identity: Option<Vec<u8>> = row.get(3)?;
    let epoch_current: Option<bool> = row.get(4)?;
    let epoch_row: bool = row.get(5)?;
    let inventory: Option<bool> = row.get(6)?;
    let digest: Option<[u8; 32]> = row.get(7)?;
    let manifest_current: bool = row.get(8)?;
    let attached: bool = row.get(9)?;
    let live: bool = row.get(10)?;
    let existing: bool = row.get(11)?;
    if live && (summary.is_none() || state.as_deref() != Some("complete") || inventory.is_none()) {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Integer,
            Box::new(StoreError::corrupt(format!(
                "live selected Rust unit {key:02x?} has an invalid summary"
            ))),
        ));
    }
    let Some(inventory) = inventory else {
        return Ok((
            key,
            if existing {
                RustUnitAvailability::Stale
            } else {
                RustUnitAvailability::Unpublished
            },
        ));
    };
    let availability =
        if summary.is_none() || state.as_deref() != Some("complete") || !attached || !live {
            RustUnitAvailability::Unpublished
        } else if identity.as_deref() != Some(rust_unit_summary_derivation_identity().as_slice())
            || epoch_current != Some(true)
            || !epoch_row
            || !manifest_current
        {
            RustUnitAvailability::Stale
        } else {
            RustUnitAvailability::Published {
                input: digest.expect("published summary digest"),
                complete: inventory,
            }
        };
    Ok((key, availability))
}

pub(super) fn rust_published_units_availability(
    c: &Connection,
    s: &WorkspaceSnapshotId,
) -> Result<Vec<([u8; 32], RustUnitAvailability)>> {
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    let mut states = c
        .prepare_cached(NORMAL_AVAILABILITY)?
        .query_map(
            params![s.workspace_id.as_str(), s.generation.0, s.revision],
            normal_availability,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // Deliberately unavailable bindings are part of the known membership only
    // while their carrier is current. A stale or missing carrier is unknown.
    let mut unavailable = c
        .prepare_cached("SELECT unit_key FROM temp.selected_rust_roster_bindings WHERE eligible=0")?
        .query_map([], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for key in unavailable.drain(..) {
        let key: [u8; 32] = key.try_into().map_err(|key: Vec<u8>| {
            StoreError::corrupt(format!("unit key is {} bytes", key.len()))
        })?;
        let state =
            unavailable_unit_availability(c, s, &key)?.unwrap_or(RustUnitAvailability::Unpublished);
        states.push((key, state));
    }
    Ok(states)
}

/// None means no selected unit, never an intentionally unavailable target.
pub fn rust_unit_availability(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
) -> Result<Option<RustUnitAvailability>> {
    check_rust_summary_selection(c, s)?;
    super::super::require_current_generation(c, "rust", s.generation)?;
    let roster = crate::analyzer::store::rust_roster_state(c, s)?;
    unit_availability_with_verified_roster(c, s, unit, &roster)
}

pub(in crate::analyzer::store) fn unit_availability_with_verified_roster(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
    roster: &super::super::RustRosterState,
) -> Result<Option<RustUnitAvailability>> {
    if *roster == super::super::RustRosterState::Unpublished {
        // Unknown roster: every unit's membership is unknown, never absent.
        return Ok(Some(RustUnitAvailability::Stale));
    }
    let eligible: Option<bool> = c
        .prepare_cached(
            "SELECT eligible FROM temp.selected_rust_roster_bindings WHERE unit_key=?1",
        )?
        .query_row([unit], |row| row.get(0))
        .optional()?;
    let Some(eligible) = eligible else {
        // A key omitted by incomplete discovery may still name a real unit.
        // This point query has no path with which to narrow the failure scope.
        return Ok(
            if *roster == super::super::RustRosterState::CertifiedComplete {
                None
            } else {
                Some(RustUnitAvailability::Unknown)
            },
        );
    };
    if eligible {
        let normal = c
            .prepare_cached(&format!("{NORMAL_AVAILABILITY} AND binding.unit_key=?4"))?
            .query_row(
                params![
                    s.workspace_id.as_str(),
                    s.generation.0,
                    s.revision,
                    unit.as_slice()
                ],
                normal_availability,
            )
            .optional()?
            .map(|(_, state)| state);
        return Ok(Some(normal.unwrap_or(RustUnitAvailability::Unpublished)));
    }
    Ok(Some(
        unavailable_unit_availability(c, s, unit)?.unwrap_or(RustUnitAvailability::Unpublished),
    ))
}

// Autocommit readers can observe a new receipt between statements.
fn batch_roster(
    c: &Connection,
    s: &WorkspaceSnapshotId,
) -> Result<Option<super::super::RustRosterState>> {
    if c.is_autocommit() {
        return Ok(None);
    }
    check_rust_summary_selection(c, s)?;
    super::super::require_current_generation(c, "rust", s.generation)?;
    Ok(Some(crate::analyzer::store::rust_roster_state(c, s)?))
}

fn selected_unit_availability(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
    roster: Option<&super::super::RustRosterState>,
) -> Result<Option<RustUnitAvailability>> {
    match roster {
        Some(roster) => unit_availability_with_verified_roster(c, s, unit, roster),
        None => rust_unit_availability(c, s, unit),
    }
}

/// The route carrier's deliberately-unavailable target, with its existing
/// producer, manifest and reconciliation freshness checks.
fn unavailable_unit_availability(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
) -> Result<Option<RustUnitAvailability>> {
    let unavailable = c.query_row(
        "SELECT p.manifest_path,u.target_name,u.declared_root,u.reason,p.output_digest,p.derivation_identity,
         EXISTS(SELECT 1 FROM workspace_file_versions f WHERE f.file_version_id=p.manifest_file_version_id AND f.workspace_id=p.workspace_id AND f.generation=p.generation AND f.rel_path=p.manifest_path AND f.valid_from<=?4 AND (f.valid_until IS NULL OR ?4<f.valid_until))
         FROM rust_package_route_versions p JOIN rust_package_unavailable_targets u USING(route_set_id)
         WHERE p.workspace_id=?1 AND p.generation=?2 AND u.unit_key=?3 AND p.valid_from<=?4 AND (p.valid_until IS NULL OR ?4<p.valid_until)",
        params![s.workspace_id.as_str(),s.generation.0,unit.as_slice(),s.revision],
        |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,[u8;32]>(4)?,r.get::<_,[u8;32]>(5)?,r.get::<_,bool>(6)?)),
    ).optional()?;
    let Some((manifest, target_name, root, reason, evidence, producer, manifest_current)) =
        unavailable
    else {
        return Ok(None);
    };
    let reconciled:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM rust_crate_reconciliations WHERE workspace_id=?1 AND generation=?2 AND revision>=?3 AND derivation_identity=?4)",params![s.workspace_id.as_str(),s.generation.0,s.revision,super::super::rust_crates::derivation_identity()],|row|row.get(0))?;
    if producer != super::super::rust_crates::derivation_identity()
        || !manifest_current
        || !reconciled
    {
        return Ok(Some(RustUnitAvailability::Stale));
    }
    let reason = match reason.as_str() {
        "outside_workspace" => RustTargetRootUnavailableReason::OutsideWorkspace,
        "outside_package_unsupported" => RustTargetRootUnavailableReason::OutsidePackageUnsupported,
        _ => {
            return Err(StoreError::corrupt(format!(
                "unknown Rust target root reason {reason:?}"
            )));
        }
    };
    Ok(Some(RustUnitAvailability::IntentionallyUnavailable {
        cause: RustUnavailableUnitCause {
            manifest: manifest.into(),
            target_name,
            declared_root: root.into(),
            reason,
        },
        evidence,
    }))
}

/// Exact claims and unavailable targets in their selected dependency closure,
/// or the nearest package's gap when the file has no healthy owner.
/// This is local coverage, not the exhaustive owners-of-file union.
pub fn rust_file_unit_availability(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
) -> Result<Vec<([u8; 32], RustUnitAvailability)>> {
    rust_file_unit_availability_with_roster(c, s, path, None)
}

pub(in crate::analyzer::store) fn rust_file_unit_availability_with_roster(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
    verified: Option<&super::super::RustRosterState>,
) -> Result<Vec<([u8; 32], RustUnitAvailability)>> {
    let roster = match verified {
        Some(roster) => Some(*roster),
        None => batch_roster(c, s)?,
    };
    selected_files_unit_availability(c, s, &[path.to_owned()], roster.as_ref())
}

/// Classify every direct owner and claim, including missing claims and unpublished units.
/// Glob receipts verify consulted dependencies through RustSelectedUnitContentIdentity.
/// A file's receipt therefore needs only direct ownership and claims here.
pub fn rust_file_unit_availability_all(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
) -> Result<Vec<([u8; 32], RustFileUnitAvailabilityEntry)>> {
    rust_file_unit_availability_all_with_roster(c, s, path, None)
}

pub(in crate::analyzer::store) fn rust_file_unit_availability_all_with_roster(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
    verified: Option<&super::super::RustRosterState>,
) -> Result<Vec<([u8; 32], RustFileUnitAvailabilityEntry)>> {
    let FileUnitKeys { keys, healthy } = direct_file_unit_keys(c, s, path, verified)?;
    let roster = match verified {
        Some(roster) => Some(*roster),
        None => batch_roster(c, s)?,
    };
    let mut states = Vec::new();
    for unit in keys {
        match selected_unit_availability(c, s, &unit, roster.as_ref())? {
            None => states.push((unit, RustFileUnitAvailabilityEntry::MissingClaim)),
            Some(state)
                if healthy.contains(&unit)
                    || !matches!(state, RustUnitAvailability::Published { .. }) =>
            {
                states.push((unit, RustFileUnitAvailabilityEntry::Available(state)));
            }
            Some(_) => {}
        }
    }
    Ok(states)
}

/// Share claims, nearest-package admission, and dependency-closure coverage
/// between point file questions and all files selected by a package name.
fn selected_files_unit_availability(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    paths: &[String],
    roster: Option<&super::super::RustRosterState>,
) -> Result<Vec<([u8; 32], RustUnitAvailability)>> {
    let FileUnitKeys { keys, healthy } = selected_files_unit_keys(c, s, paths, roster)?;
    let mut states = Vec::new();
    for unit in keys {
        let state = selected_unit_availability(c, s, &unit, roster)?.ok_or_else(|| {
            StoreError::stale_generation(format!(
                "selected target claim {unit:02x?} has no current unit"
            ))
        })?;
        state.require_published_or_stale(&unit)?;
        // A healthy claim is discovery evidence, not proof of compilation at
        // the selected mount. Classify it before discarding it: a stale summary
        // (the window between a binary upgrade and reconcile) is reported to the
        // caller, which counts it as incomplete, and never turns its owner into
        // complete emptiness.
        if healthy.contains(&unit) || !matches!(state, RustUnitAvailability::Published { .. }) {
            states.push((unit, state));
        }
    }
    Ok(states)
}
struct FileUnitKeys {
    keys: BTreeSet<[u8; 32]>,
    healthy: BTreeSet<[u8; 32]>,
}

pub(in crate::analyzer::store) const DIRECT_FILE_UNIT_KEYS: &str = "SELECT v.unit_key
     FROM main.resolution_unit_summary_members m INDEXED BY resolution_unit_summary_members_path
     CROSS JOIN main.resolution_unit_summary_versions v
       INDEXED BY resolution_unit_summary_versions_summary ON v.summary_id=m.summary_id
     WHERE m.rel_path=?4 AND v.workspace_id=?1 AND v.lang='rust' AND v.generation=?2
       AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until)
     UNION ALL
     SELECT claim.unit_key
     FROM main.rust_package_target_claims claim INDEXED BY rust_package_claims_path
     CROSS JOIN main.rust_package_route_versions p USING(route_set_id)
     WHERE claim.rel_path=?4 AND p.workspace_id=?1 AND p.generation=?2
       AND p.valid_from<=?3 AND (p.valid_until IS NULL OR ?3<p.valid_until)";

fn files_units(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    paths: &[String],
    verified: Option<&super::super::RustRosterState>,
) -> Result<Vec<([u8; 32], String)>> {
    if verified.is_some() {
        super::route_questions::rust_files_units_checked(c, paths)
    } else {
        super::route_questions::rust_files_units(c, s, paths)
    }
}

fn direct_file_unit_keys(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
    verified: Option<&super::super::RustRosterState>,
) -> Result<FileUnitKeys> {
    let healthy: BTreeSet<_> = files_units(c, s, &[path.to_owned()], verified)?
        .into_iter()
        .map(|(unit, _)| unit)
        .collect();
    let mut keys = healthy.clone();
    let mut direct = c.prepare_cached(DIRECT_FILE_UNIT_KEYS)?;
    for key in direct.query_map(
        params![s.workspace_id.as_str(), s.generation.0, s.revision, path],
        |row| row.get::<_, [u8; 32]>(0),
    )? {
        keys.insert(key?);
    }

    if healthy.is_empty() {
        let manifests: Vec<_> = Path::new(path)
            .parent()
            .into_iter()
            .flat_map(Path::ancestors)
            .map(|directory| super::super::rust_crates::stable_path(&directory.join("Cargo.toml")))
            .collect();
        let encoded = serde_json::to_string(&manifests).expect("manifest paths serialize");
        let mut unavailable = c.prepare_cached(
            "SELECT u.unit_key FROM main.rust_package_unavailable_targets u
             WHERE u.route_set_id=(
                 SELECT p.route_set_id FROM main.rust_package_route_versions p
                 WHERE p.workspace_id=?1 AND p.generation=?2
                   AND p.valid_from<=?3 AND (p.valid_until IS NULL OR ?3<p.valid_until)
                   AND p.manifest_path IN (SELECT value FROM json_each(?4))
                 ORDER BY length(p.manifest_path) DESC LIMIT 1
             )",
        )?;
        for key in unavailable.query_map(
            params![s.workspace_id.as_str(), s.generation.0, s.revision, encoded],
            |row| row.get::<_, [u8; 32]>(0),
        )? {
            keys.insert(key?);
        }
    }

    Ok(FileUnitKeys { keys, healthy })
}

/// Collect the claims and the subset backed by selected member rows.
fn selected_files_unit_keys(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    paths: &[String],
    verified: Option<&super::super::RustRosterState>,
) -> Result<FileUnitKeys> {
    let memberships = files_units(c, s, paths, verified)?;
    let healthy: BTreeSet<_> = memberships.iter().map(|(unit, _)| *unit).collect();
    let owned: BTreeSet<_> = memberships.iter().map(|(_, path)| path.as_str()).collect();
    let mut keys = healthy.clone();
    // A file with a healthy selected owner does not borrow its nearest
    // package's unrelated gap. Explicit claims and dependencies still apply.
    let requested: Vec<_> = paths
        .iter()
        .map(|path| {
            let manifests: Vec<_> = if owned.contains(path.as_str()) {
                Vec::new()
            } else {
                Path::new(path)
                    .parent()
                    .into_iter()
                    .flat_map(Path::ancestors)
                    .map(|directory| {
                        super::super::rust_crates::stable_path(&directory.join("Cargo.toml"))
                    })
                    .collect()
            };
            (path, manifests)
        })
        .collect();
    let encoded = serde_json::to_string(&requested).expect("requested paths serialize");
    let mut rows = c.prepare_cached("WITH RECURSIVE files(rel_path,manifest_path) AS (
        SELECT requested.value->>0,(
            SELECT p.manifest_path FROM rust_package_route_versions p
            WHERE p.workspace_id=?1 AND p.generation=?2 AND p.valid_from<=?3 AND (p.valid_until IS NULL OR ?3<p.valid_until)
            AND p.manifest_path IN (SELECT value FROM json_each(requested.value->1))
            ORDER BY length(p.manifest_path) DESC LIMIT 1
        ) FROM json_each(?4) requested
    ), reached(unit_key) AS (
        SELECT v.unit_key FROM resolution_unit_summary_versions v
        JOIN resolution_unit_summary_members m ON m.summary_id=v.summary_id
        WHERE v.workspace_id=?1 AND v.lang='rust' AND v.generation=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until) AND m.rel_path IN (SELECT rel_path FROM files)
        UNION
        SELECT d.dependency_unit_key FROM reached r
        JOIN resolution_unit_summary_versions v ON v.unit_key=r.unit_key AND v.workspace_id=?1 AND v.lang='rust' AND v.generation=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until)
        JOIN resolution_unit_summary_dependencies d ON d.summary_id=v.summary_id AND d.boundary='workspace'
        WHERE d.dependency_unit_key IS NOT NULL
    )
    SELECT claim.unit_key FROM rust_package_target_claims claim JOIN rust_package_route_versions p USING(route_set_id) WHERE claim.rel_path IN (SELECT rel_path FROM files) AND p.workspace_id=?1 AND p.generation=?2 AND p.valid_from<=?3 AND (p.valid_until IS NULL OR ?3<p.valid_until)
    UNION SELECT u.unit_key FROM rust_package_route_versions p JOIN rust_package_unavailable_targets u USING(route_set_id) WHERE p.workspace_id=?1 AND p.generation=?2 AND p.valid_from<=?3 AND (p.valid_until IS NULL OR ?3<p.valid_until) AND p.manifest_path IN (SELECT manifest_path FROM files)
    UNION SELECT u.unit_key FROM reached r
        JOIN rust_package_unavailable_targets u ON u.unit_key=r.unit_key
        JOIN rust_package_route_versions p USING(route_set_id)
        WHERE p.workspace_id=?1 AND p.generation=?2 AND p.valid_from<=?3 AND (p.valid_until IS NULL OR ?3<p.valid_until)")?;
    for key in rows.query_map(
        params![s.workspace_id.as_str(), s.generation.0, s.revision, encoded],
        |r| r.get::<_, [u8; 32]>(0),
    )? {
        keys.insert(key?);
    }
    Ok(FileUnitKeys { keys, healthy })
}

/// Name-scoped coverage for package/root naming questions. The dotted name is
/// an analyzer value, not source syntax; matching it never parses source text.
pub fn rust_name_unit_availability(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    name: &str,
) -> Result<Vec<([u8; 32], RustUnitAvailability)>> {
    rust_name_unit_availability_with_roster(c, s, name, None)
}

pub(in crate::analyzer::store) fn rust_name_unit_availability_with_roster(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    name: &str,
    verified: Option<&super::super::RustRosterState>,
) -> Result<Vec<([u8; 32], RustUnitAvailability)>> {
    if verified.is_none() {
        check_rust_summary_selection(c, s)?;
        super::super::require_current_generation(c, "rust", s.generation)?;
    }
    let mut rows=c.prepare_cached("SELECT u.unit_key FROM rust_package_route_versions p JOIN rust_package_unavailable_targets u USING(route_set_id) WHERE p.workspace_id=?1 AND p.generation=?2 AND p.valid_from<=?3 AND (p.valid_until IS NULL OR ?3<p.valid_until) AND (u.target_name=?4 OR substr(?4,1,length(u.target_name)+1)=u.target_name||'.' OR EXISTS(
        SELECT 1 FROM resolution_unit_summary_dependency_names n
        JOIN resolution_unit_summary_dependencies d ON d.summary_id=n.summary_id AND d.dependency_ordinal=n.dependency_ordinal AND d.boundary='workspace'
        JOIN resolution_unit_summary_versions parent ON parent.summary_id=n.summary_id AND parent.workspace_id=p.workspace_id AND parent.lang='rust' AND parent.generation=p.generation AND parent.valid_from<=?3 AND (parent.valid_until IS NULL OR ?3<parent.valid_until)
        WHERE d.dependency_unit_key=u.unit_key AND (n.name=?4 OR substr(?4,1,length(n.name)+1)=n.name||'.')
    )) ORDER BY u.unit_key")?;
    let keys = rows
        .query_map(
            params![s.workspace_id.as_str(), s.generation.0, s.revision, name],
            |r| r.get::<_, [u8; 32]>(0),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let roster = match verified {
        Some(roster) => Some(*roster),
        None => batch_roster(c, s)?,
    };
    let mut states = keys
        .into_iter()
        .map(|unit| {
            let state = selected_unit_availability(c, s, &unit, roster.as_ref())?
                .expect("selected unavailable target has a state");
            state.require_published_or_stale(&unit)?;
            Ok((unit, state))
        })
        .collect::<Result<std::collections::BTreeMap<_, _>>>()?;

    // These are selected naming rows, not names inferred from source paths or
    // target spelling. Seek each ancestor package through the naming index.
    let components: Vec<_> = brokk_bifrost_core::analyzer::fq_name::joined_segments(name, ".")
        .map(str::to_owned)
        .collect();
    let mut package =
        brokk_bifrost_core::analyzer::fq_name::FqName::from_package_components(&components);
    let mut names = Vec::new();
    loop {
        names.push(package.display(brokk_bifrost_core::analyzer::fq_name::segment_interner()));
        let Some(parent) = package.parent().filter(|parent| !parent.is_empty()) else {
            break;
        };
        package = parent;
    }
    let names = serde_json::to_string(&names).expect("package names serialize");
    let paths = c.prepare_cached("SELECT DISTINCT f.rel_path FROM workspace_file_package_rows n INDEXED BY idx_workspace_file_package_rows_name
        CROSS JOIN workspace_file_versions f ON f.file_version_id=n.file_version_id
        WHERE n.package_name IN (SELECT value FROM json_each(?4))
        AND f.workspace_id=?1 AND f.lang='rust' AND f.generation=?2 AND f.input_kind='source'
        AND f.valid_from<=?3 AND (f.valid_until IS NULL OR ?3<f.valid_until)
        AND EXISTS(SELECT 1 FROM rust_package_route_versions p JOIN rust_package_unavailable_targets u USING(route_set_id)
            WHERE p.workspace_id=?1 AND p.generation=?2 AND p.valid_from<=?3 AND (p.valid_until IS NULL OR ?3<p.valid_until))
        ORDER BY f.rel_path")?
        .query_map(params![s.workspace_id.as_str(),s.generation.0,s.revision,names], |r| r.get::<_,String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if !paths.is_empty() {
        states.extend(selected_files_unit_availability(
            c,
            s,
            &paths,
            roster.as_ref(),
        )?);
    }
    Ok(states.into_iter().collect())
}
