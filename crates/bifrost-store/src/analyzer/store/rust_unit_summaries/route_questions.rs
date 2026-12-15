use super::{check_rust_summary_selection, rust_unit_summary_derivation_identity};
use crate::analyzer::store::resolution_operation::rust_crate_access::RustBlobActivity;
use crate::analyzer::store::{self, AnalyzerStore, Result, StoreError, WorkspaceSnapshotId};
use crate::hash::HashMap;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use rusqlite::{Connection, OptionalExtension, params};

/// Exact selected overlay-added edge membership check for a target file.
pub const RUST_ADDED_EDGE_TARGET_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM temp.selected_rust_added_edges WHERE target_path=?1)";

/// Whether the selected overlay mounts `path` through an added module or include edge.
pub fn rust_added_edge_targets_path(c: &Connection, path: &str) -> Result<bool> {
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    Ok(c.query_row(RUST_ADDED_EDGE_TARGET_SQL, [path], |row| row.get(0))?)
}

// A transcript of the actual hashing calls is available only to engine tests.
#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static INPUT_TRACE: std::cell::RefCell<Vec<(String, Vec<u8>)>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(any(test, feature = "test-support"))]
pub fn take_rust_unit_inputs_trace() -> Vec<(String, Vec<u8>)> {
    INPUT_TRACE.with(|trace| std::mem::take(&mut *trace.borrow_mut()))
}

struct InputHasher(brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher);
impl InputHasher {
    fn field(&mut self, name: &str, value: &[u8]) {
        #[cfg(any(test, feature = "test-support"))]
        INPUT_TRACE.with(|trace| trace.borrow_mut().push((name.to_owned(), value.to_vec())));
        self.0.field(name, value);
    }
    fn sequence(&mut self, name: &str, values: &[Vec<u8>]) {
        #[cfg(any(test, feature = "test-support"))]
        INPUT_TRACE.with(|trace| {
            let mut trace = trace.borrow_mut();
            trace.push((format!("{name}.len"), values.len().to_string().into_bytes()));
            for value in values {
                trace.push((name.to_owned(), value.clone()));
            }
        });
        self.0.sequence(name, values, |hash, row| hash.value(row));
    }
}

/// Content identity of the selected live Rust unit and its route-bearing version.
/// A version that exists but is not publishable is unknown, not absent.
pub fn rust_unit_inputs(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
) -> Result<Option<([u8; 32], bool)>> {
    rust_unit_inputs_with_roster(c, s, unit, None)
}

pub(in crate::analyzer::store) fn rust_unit_inputs_with_roster(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
    verified: Option<&super::super::RustRosterState>,
) -> Result<Option<([u8; 32], bool)>> {
    use super::RustUnitAvailability;
    let roster = if let Some(roster) = verified {
        Some(*roster)
    } else if c.is_autocommit() {
        None
    } else {
        check(c, s)?;
        Some(store::rust_roster_state(c, s)?)
    };
    let availability = match roster.as_ref() {
        Some(roster) => {
            super::availability::unit_availability_with_verified_roster(c, s, unit, roster)?
        }
        None => super::rust_unit_availability(c, s, unit)?,
    };
    match availability {
        Some(RustUnitAvailability::Published { .. }) => match roster {
            Some(_) => published_unit_inputs_verified(c, s, unit),
            None => published_unit_inputs(c, s, unit),
        },
        Some(RustUnitAvailability::IntentionallyUnavailable { evidence, .. }) => {
            Ok(Some((evidence, false)))
        }
        Some(RustUnitAvailability::Unknown) => {
            let mut hash = CanonicalHasher::new(b"rust-unit-inputs:unknown-roster:v1");
            hash.value(unit);
            Ok(Some((hash.finish(), false)))
        }
        // A stale unit (after a derivation change, before reconcile rewrites it)
        // has no content identity to report, and it may be an unavailable target
        // with no summary row at all, so this point read fails. Stale is the
        // normal upgrade window, not a store fault. Only the membership
        // questions report a stale unit as partial.
        Some(RustUnitAvailability::Stale) => Err(StoreError::new(format!(
            "stale selected Rust unit {unit:02x?}: derivation or reconcile pending"
        ))),
        Some(RustUnitAvailability::Unpublished) => Err(StoreError::stale_resolution(format!(
            "unpublished selected Rust unit {unit:02x?}"
        ))),
        None => Ok(None),
    }
}

pub fn published_unit_inputs_digest(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
) -> Result<Option<[u8; 32]>> {
    Ok(published_unit_inputs(c, s, unit)?.map(|(digest, _)| digest))
}

pub(super) fn published_unit_inputs(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
) -> Result<Option<([u8; 32], bool)>> {
    check(c, s)?;
    if store::rust_roster_state(c, s)? == super::super::RustRosterState::Unpublished {
        return Err(StoreError::corrupt("Rust roster is unpublished"));
    }
    published_unit_inputs_verified(c, s, unit)
}

fn published_unit_inputs_verified(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
) -> Result<Option<([u8; 32], bool)>> {
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    let row = c
        .query_row(
            r#"SELECT x.summary_digest,x.summary_digest,m.rel_path,m.blob_oid,
                x.complete,x.publication_state,x.derivation_identity,e.lang,
                binding.manifest_file_version_id,x.unit_kind,x.publication_state,ctx.broad_complete,
                (binding.eligible=1 AND admitted.summary_id IS NOT NULL AND unverified.summary_id IS NULL)
         FROM temp.selected_workspace_revisions selected
         JOIN main.resolution_unit_summary_versions v
           ON v.workspace_id=selected.workspace_id AND v.lang=selected.lang
          AND v.generation=selected.generation AND v.unit_key=?2
          AND v.valid_from<=selected.revision
          AND (v.valid_until IS NULL OR selected.revision<v.valid_until)
         JOIN main.resolution_unit_summaries x ON x.summary_id=v.summary_id
         LEFT JOIN main.resolution_producer_epochs e
           ON e.lang=v.lang AND e.producer_epoch=x.producer_epoch
         LEFT JOIN temp.selected_rust_roster_bindings binding ON binding.unit_key=v.unit_key
         LEFT JOIN temp.selected_rust_unit_summaries admitted
           ON admitted.unit_key=v.unit_key AND admitted.summary_id=v.summary_id
          AND admitted.workspace_id=v.workspace_id AND admitted.generation=v.generation
          AND admitted.valid_from=v.valid_from
         LEFT JOIN temp.selected_rust_unverified_summaries unverified ON unverified.summary_id=admitted.summary_id
         LEFT JOIN main.rust_resolution_unit_summary_contexts ctx ON ctx.summary_id=x.summary_id
         LEFT JOIN main.workspace_file_versions m ON m.file_version_id=binding.manifest_file_version_id
           AND m.workspace_id=v.workspace_id AND m.lang=v.lang AND m.generation=v.generation
           AND m.valid_from<=selected.revision
           AND (m.valid_until IS NULL OR selected.revision<m.valid_until)
         WHERE selected.lang='rust' AND selected.workspace_id=?1"#,
            params![s.workspace_id.as_str(), unit.as_slice()],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Option<Vec<u8>>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, bool>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, [u8; 32]>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, Option<bool>>(11)?,
                    r.get::<_, Option<bool>>(12)?,
                ))
            },
        )
        .optional()?;
    let Some((
        summary,
        consumed_summary,
        path,
        oid,
        complete,
        state,
        version,
        epoch,
        manifest_id,
        kind,
        publication_state,
        inventory_complete,
        admitted_current,
    )) = row
    else {
        return Ok(None);
    };
    if state != "complete"
        || kind != "rust_crate"
        || version != rust_unit_summary_derivation_identity()
        || epoch.is_none()
        || consumed_summary.is_none()
        || publication_state.as_deref() != Some("complete")
        || inventory_complete.is_none()
        || admitted_current != Some(true)
        || (manifest_id.is_some() != path.is_some())
        || (manifest_id.is_some() != oid.is_some())
    {
        return Err(StoreError::corrupt(format!(
            "Rust unit {unit:?} has an unpublished or stale selected summary"
        )));
    }
    #[cfg(any(test, feature = "test-support"))]
    INPUT_TRACE.with(|trace| trace.borrow_mut().clear());
    let mut hash = InputHasher(
        brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"derivation:rust_unit_inputs:v4",
        ),
    );
    hash.field("summary", &summary);
    hash.field("complete", &[u8::from(complete)]);
    hash.field("consumed-summary", consumed_summary.as_ref().unwrap());
    hash.field(
        "inventory-complete",
        &[u8::from(inventory_complete.unwrap())],
    );
    match (path, oid) {
        (Some(path), Some(oid)) => {
            hash.field("manifest-present", &[1]);
            hash.field("manifest-path", path.as_bytes());
            hash.field("manifest-oid", oid.as_bytes());
        }
        (None, None) => hash.field("manifest-present", &[0]),
        _ => unreachable!("manifest presence checked above"),
    }
    // The route derivations read the selected content, so the token must see
    // the selected blob of each member (an overlay moves it) and whether the
    // selection still places the member.
    let package_rows = AnalyzerStore::rust_selected_package_rows_for_unit(c, s, unit)?;
    let cargo_rows = AnalyzerStore::rust_summary_cargo_route_rows_for_unit(c, s, unit)?;
    if package_rows.is_empty() || cargo_rows.is_empty() {
        return Err(StoreError::corrupt(format!(
            "Rust unit {unit:?} has filtered or incomplete selected route rows"
        )));
    }
    let mut package_content = package_rows
        .iter()
        .map(|r| {
            serde_json::to_vec(&(
                &r.rel_path,
                &r.package_components,
                &r.crate_name,
                &r.target_kind,
                &r.blob_oid,
                r.is_root_member,
                r.unplaced_by_selection,
            ))
            .expect("package row fields serialize")
        })
        .collect::<Vec<_>>();
    package_content.sort_unstable();
    hash.sequence("package-rows", &package_content);
    let mut cargo_content = cargo_rows
        .iter()
        .map(|r| {
            serde_json::to_vec(&(
                r.unit_key,
                &r.manifest_rel_path,
                &r.target_kind,
                &r.crate_name,
                &r.edition,
                r.development_capable,
                &r.root_rel_path,
                &r.root_package_components,
                &r.dependency_extern_name,
                &r.dependency_kind,
                &r.dependency_boundary,
                &r.dependency_unit_key,
                &r.dependency_target_kind,
                &r.dependency_root_rel_path,
                &r.dependency_root_package_components,
                &r.dependency_manifest_rel_path,
            ))
            .expect("Cargo route row fields serialize")
        })
        .collect::<Vec<_>>();
    cargo_content.sort_unstable();
    hash.sequence("cargo-rows", &cargo_content);
    let placements = rust_broad_placement_rows(c, s, unit)?;
    let mut placement_content = placements
        .iter()
        .map(|r| serde_json::to_vec(r).expect("placement serializes"))
        .collect::<Vec<_>>();
    placement_content.sort_unstable();
    hash.sequence("broad-placements", &placement_content);
    // Route composition also reads activity derived from the placement gaps.
    // Broad placement rows alone do not cover those answers: changing a gap's
    // path can change activity while the unit remains broadly incomplete.
    // Hash the decoded answers, not the gap JSON or its storage order.
    let activity_code = |activity| match activity {
        RustBlobActivity::Active => 1u8,
        RustBlobActivity::Inactive => 0,
        RustBlobActivity::Unknown => 2,
    };
    let mut file_activity = rust_unit_file_activity(c, s, unit)?
        .into_iter()
        .map(|(path, activity)| {
            let mut row = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"rust-unit-input-file-activity:v1",
            );
            row.field("path", path.as_bytes());
            row.field("activity", &[activity_code(activity)]);
            row.finish().to_vec()
        })
        .collect::<Vec<_>>();
    file_activity.sort_unstable();
    hash.sequence("file-activity", &file_activity);
    let mut placement_activity = rust_unit_placement_activity(c, s, unit)?
        .into_iter()
        .map(|(path, module_path, activity, selected, is_root)| {
            let mut row = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"rust-unit-input-placement-activity:v1",
            );
            row.field("path", path.as_bytes());
            row.field("module", module_path.as_bytes());
            row.field("activity", &[activity_code(activity)]);
            row.field("selected", &[u8::from(selected)]);
            row.field("declared-root", &[u8::from(is_root)]);
            row.finish().to_vec()
        })
        .collect::<Vec<_>>();
    placement_activity.sort_unstable();
    hash.sequence("placement-activity", &placement_activity);
    // Module facts are selected using this content key, never a reusable blob row id.
    hash.field("module-generation", &s.generation.0.to_be_bytes());
    hash.field("module-parse-variant", b"");
    Ok(Some((hash.0.finish(), inventory_complete.unwrap())))
}

const LIVE: &str = r#"WITH live AS (
 SELECT v.workspace_id,v.generation,v.summary_id,v.unit_key
 FROM temp.selected_workspace_revisions s
 JOIN main.resolution_unit_summary_versions v ON v.workspace_id=s.workspace_id AND v.lang=s.lang AND v.generation=s.generation
 JOIN main.resolution_unit_summaries x ON x.summary_id=v.summary_id
 JOIN main.resolution_producer_epochs e ON e.lang=v.lang AND e.producer_epoch=x.producer_epoch
 JOIN main.rust_resolution_unit_summary_versions rv ON rv.workspace_id=v.workspace_id AND rv.lang=v.lang AND rv.generation=v.generation AND rv.unit_key=v.unit_key AND rv.profile_digest=v.profile_digest AND rv.valid_from=v.valid_from AND rv.summary_id=v.summary_id
 WHERE s.lang='rust' AND v.valid_from<=s.revision AND (v.valid_until IS NULL OR s.revision<v.valid_until)
 AND x.lang='rust' AND x.unit_kind='rust_crate' AND x.unit_key=v.unit_key AND x.publication_state='complete' AND x.derivation_identity=?1
) "#;
fn check(c: &Connection, s: &WorkspaceSnapshotId) -> Result<()> {
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    store::require_current_generation(c, "rust", s.generation)?;
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    check_rust_summary_selection(c, s)
}
fn key(v: Vec<u8>) -> Result<[u8; 32]> {
    v.try_into()
        .map_err(|v: Vec<u8>| StoreError::corrupt(format!("unit key has {} bytes", v.len())))
}

#[derive(Clone, Copy)]
enum RouteQuestion {
    Dependents,
    FileUnits,
    BroadFileUnits,
    DetachedFileUnits,
    PackageUnits,
    CrateNameUnits,
}

fn route_sql(question: RouteQuestion) -> String {
    match question {
        RouteQuestion::Dependents => format!(
            "{LIVE} SELECT live.unit_key,n.role FROM main.resolution_unit_summary_dependencies d INDEXED BY resolution_unit_summary_dependencies_unit JOIN live ON live.summary_id=d.summary_id JOIN main.resolution_unit_summary_dependency_names n ON n.summary_id=d.summary_id AND n.dependency_ordinal=d.dependency_ordinal WHERE d.dependency_unit_key=?2 AND d.boundary='workspace' ORDER BY live.unit_key,n.role"
        ),
        RouteQuestion::FileUnits => format!(
            "{LIVE} SELECT DISTINCT live.unit_key,m.rel_path FROM main.resolution_unit_summary_members m INDEXED BY resolution_unit_summary_members_path JOIN live ON live.summary_id=m.summary_id JOIN temp.selected_workspace_file_versions f ON f.workspace_id=live.workspace_id AND f.lang='rust' AND f.generation=live.generation AND f.rel_path=m.rel_path CROSS JOIN temp.selected_unit_member_blobs attachment ON attachment.summary_id=m.summary_id AND attachment.member_ordinal=m.member_ordinal JOIN main.blobs b ON b.id=attachment.blob_id AND b.blob_oid=f.blob_oid AND b.lang=f.lang AND b.generation=f.generation WHERE m.rel_path IN (SELECT value FROM json_each(?2)) ORDER BY live.unit_key,m.rel_path"
        ),
        RouteQuestion::BroadFileUnits | RouteQuestion::DetachedFileUnits => {
            // A file's synthetic detached unit is not an ancestor witness.
            let target = match question {
                RouteQuestion::BroadFileUnits => "ctx.target_kind<>'detached'",
                _ => "ctx.target_kind='detached' AND EXISTS (
                    SELECT 1 FROM main.resolution_unit_summary_placements AS root
                    JOIN main.resolution_unit_summary_members AS member USING(summary_id,member_ordinal)
                    WHERE root.summary_id=live.summary_id AND root.container_path=''
                      AND member.source_role='declared' AND member.rel_path<>?2
                )",
            };
            format!(
                "{}, broad_paths AS NOT MATERIALIZED (SELECT m.summary_id,m.rel_path FROM main.resolution_unit_summary_members m INDEXED BY resolution_unit_summary_members_path CROSS JOIN main.resolution_unit_summary_placements p ON p.summary_id=m.summary_id AND p.member_ordinal=m.member_ordinal WHERE m.rel_path=?2 UNION ALL SELECT i.summary_id,i.rel_path FROM main.resolution_unit_summary_input_files i INDEXED BY resolution_unit_summary_input_files_path CROSS JOIN main.rust_resolution_unit_summary_inactive_placements p ON p.summary_id=i.summary_id AND p.input_file_ordinal=i.input_ordinal WHERE i.rel_path=?2) SELECT DISTINCT live.unit_key FROM broad_paths p CROSS JOIN live ON live.summary_id=p.summary_id {ADMITTED_SUMMARY_JOIN} JOIN main.rust_resolution_unit_summary_contexts ctx ON ctx.summary_id=live.summary_id WHERE p.rel_path=?2 AND {target} ORDER BY live.unit_key",
                live_not_materialized()
            )
        }
        RouteQuestion::PackageUnits => format!(
            "{LIVE} SELECT live.unit_key,n.member_ordinal FROM main.rust_resolution_unit_summary_file_naming n INDEXED BY rust_resolution_unit_summary_file_naming_package JOIN live ON live.summary_id=n.summary_id JOIN main.resolution_unit_summary_members m ON m.summary_id=n.summary_id AND m.member_ordinal=n.member_ordinal JOIN temp.selected_workspace_file_versions f ON f.workspace_id=live.workspace_id AND f.lang='rust' AND f.generation=live.generation AND f.rel_path=m.rel_path CROSS JOIN temp.selected_unit_member_blobs attachment ON attachment.summary_id=m.summary_id AND attachment.member_ordinal=m.member_ordinal JOIN main.blobs b ON b.id=attachment.blob_id AND b.blob_oid=f.blob_oid AND b.lang=f.lang AND b.generation=f.generation WHERE n.package_path=?2 ORDER BY live.unit_key,n.member_ordinal"
        ),
        RouteQuestion::CrateNameUnits => format!(
            r#"{}, candidate AS (
 SELECT live.unit_key,t.target_kind,root.rel_path FROM main.rust_resolution_unit_summary_contexts t INDEXED BY rust_resolution_unit_summary_contexts_name_kind
 CROSS JOIN live ON live.summary_id=t.summary_id JOIN main.resolution_unit_summary_placements p ON p.summary_id=live.summary_id AND p.container_path=''
 JOIN main.resolution_unit_summary_members root ON root.summary_id=p.summary_id AND root.member_ordinal=p.member_ordinal
 JOIN temp.selected_workspace_file_versions f ON f.workspace_id=live.workspace_id AND f.lang='rust' AND f.generation=live.generation AND f.rel_path=root.rel_path
 CROSS JOIN temp.selected_unit_member_blobs attachment ON attachment.summary_id=root.summary_id AND attachment.member_ordinal=root.member_ordinal JOIN main.blobs b ON b.id=attachment.blob_id AND b.blob_oid=f.blob_oid AND b.lang=f.lang AND b.generation=f.generation
 WHERE t.crate_name=?2 AND t.target_kind IN ('lib','bin')
 UNION
 SELECT child.unit_key,t.target_kind,root.rel_path FROM main.resolution_unit_summary_dependency_names n INDEXED BY resolution_unit_summary_dependency_names_name
 CROSS JOIN main.resolution_unit_summary_dependencies d ON d.summary_id=n.summary_id AND d.dependency_ordinal=n.dependency_ordinal AND d.boundary='workspace'
 CROSS JOIN live parent ON parent.summary_id=n.summary_id CROSS JOIN live child ON child.workspace_id=parent.workspace_id AND child.generation=parent.generation AND child.unit_key=d.dependency_unit_key
 JOIN main.rust_resolution_unit_summary_contexts t ON t.summary_id=child.summary_id
 JOIN main.resolution_unit_summary_placements p ON p.summary_id=child.summary_id AND p.container_path=''
 JOIN main.resolution_unit_summary_members root ON root.summary_id=p.summary_id AND root.member_ordinal=p.member_ordinal
 JOIN temp.selected_workspace_file_versions f ON f.workspace_id=child.workspace_id AND f.lang='rust' AND f.generation=child.generation AND f.rel_path=root.rel_path
 CROSS JOIN temp.selected_unit_member_blobs attachment ON attachment.summary_id=root.summary_id AND attachment.member_ordinal=root.member_ordinal JOIN main.blobs b ON b.id=attachment.blob_id AND b.blob_oid=f.blob_oid AND b.lang=f.lang AND b.generation=f.generation
 WHERE n.name=?2 AND t.target_kind IN ('lib','bin')
) SELECT unit_key,target_kind,rel_path FROM (
  SELECT unit_key,target_kind,rel_path,
         ROW_NUMBER() OVER (PARTITION BY rel_path,target_kind ORDER BY unit_key) AS rn
  FROM candidate
) WHERE rn=1 ORDER BY rel_path,unit_key,target_kind"#,
            live_not_materialized()
        ),
    }
}

// The crate-name question seeks its candidates by name and then validates each
// one against `live`. It references `live` more than once, so SQLite would
// materialize it, which builds a row for every live unit in the workspace.
// NOT MATERIALIZED keeps `live` a keyed lookup after the candidate seek.
fn live_not_materialized() -> String {
    let live = LIVE.replacen("live AS (", "live AS NOT MATERIALIZED (", 1);
    assert_ne!(live, LIVE, "LIVE no longer starts its CTE with `live AS (`");
    live
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn rust_broad_file_units_sql() -> String {
    route_sql(RouteQuestion::BroadFileUnits)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn rust_crate_name_units_sql() -> String {
    route_sql(RouteQuestion::CrateNameUnits)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn explain_rust_route_questions(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    target: &[u8; 32],
    path: &str,
    name: &str,
    package: &str,
) -> Result<Vec<(String, Vec<String>)>> {
    check(c, s)?;
    let mut plans = Vec::new();
    for (kind, label, value) in [
        (
            RouteQuestion::Dependents,
            "dependents",
            rusqlite::types::Value::Blob(target.to_vec()),
        ),
        (
            RouteQuestion::FileUnits,
            "file_units",
            rusqlite::types::Value::Text(serde_json::to_string(&[path]).expect("paths serialize")),
        ),
        (
            RouteQuestion::CrateNameUnits,
            "crate_name_units",
            rusqlite::types::Value::Text(name.to_string()),
        ),
        (
            RouteQuestion::PackageUnits,
            "package_units",
            rusqlite::types::Value::Text(package.to_string()),
        ),
    ] {
        let query = format!("EXPLAIN QUERY PLAN {}", route_sql(kind));
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
        let details = c
            .prepare(&query)?
            .query_map(
                params![rust_unit_summary_derivation_identity(), value],
                |r| r.get::<_, String>(3),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        plans.push((label.to_string(), details));
    }
    Ok(plans)
}

pub use brokk_bifrost_resolution::inventory::RustSelectedUnitsPublication;

type SummaryScope = Option<(i64, String, String)>;

/// Successful answers for one continuously bound selection read.
#[derive(Default)]
pub(in crate::analyzer::store) struct RustMembershipAnswers {
    publication: Option<RustSelectedUnitsPublication>,
    listing_complete: Option<([u8; 32], bool)>,
    verified_roster: Option<([u8; 32], super::super::RustRosterState)>,
    summary_scopes: HashMap<[u8; 32], SummaryScope>,
}

impl RustMembershipAnswers {
    pub(in crate::analyzer::store) fn verified_roster_in_pinned_read(
        &mut self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<super::super::RustRosterState> {
        debug_assert!(!conn.is_autocommit());
        let identity = rust_unit_summary_derivation_identity();
        if let Some((key, roster)) = self.verified_roster
            && key == identity
        {
            return Ok(roster);
        }
        check_rust_summary_selection(conn, snapshot)?;
        store::require_current_generation(conn, "rust", snapshot.generation)?;
        let roster = store::rust_roster_state(conn, snapshot)?;
        self.publication = None;
        self.summary_scopes.clear();
        self.verified_roster = Some((identity, roster));
        Ok(roster)
    }

    pub(in crate::analyzer::store) fn publication_in_pinned_read(
        &mut self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<RustSelectedUnitsPublication> {
        debug_assert!(!conn.is_autocommit());
        let roster = self.verified_roster_in_pinned_read(conn, snapshot)?;
        if let Some(answer) = &self.publication {
            return Ok(answer.clone());
        }
        let answer = rust_selected_units_known_with_roster(conn, snapshot, &roster, Some(&roster))?;
        self.publication = Some(answer.clone());
        Ok(answer)
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "direct reads must retain live checks")
    )]
    pub(in crate::analyzer::store) fn publication(
        &mut self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<RustSelectedUnitsPublication> {
        // Receipts and active attempts are live even while the binding roster
        // is cached for this selection. Never reuse a complete publication
        // after either live certificate check starts refusing it.
        if let Some(RustSelectedUnitsPublication::Published { partial, .. }) = &self.publication {
            let state = super::super::rust_roster_state(conn, snapshot)?;
            if state != super::super::RustRosterState::Unpublished {
                return Ok(RustSelectedUnitsPublication::Published {
                    partial: partial.clone(),
                    discovery_complete: state == super::super::RustRosterState::CertifiedComplete,
                });
            }
            return rust_selected_units_known(conn, snapshot);
        }
        let answer = rust_selected_units_known(conn, snapshot)?;
        self.publication = Some(answer.clone());
        Ok(answer)
    }

    pub(in crate::analyzer::store) fn publication_for_path_in_pinned_read(
        &mut self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        path: &str,
    ) -> Result<RustSelectedUnitsPublication> {
        debug_assert!(!conn.is_autocommit());
        let publication = self.publication_in_pinned_read(conn, snapshot)?;
        self.filter_publication_for_path(conn, snapshot, path, publication)
    }

    fn filter_publication_for_path(
        &mut self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        path: &str,
        publication: RustSelectedUnitsPublication,
    ) -> Result<RustSelectedUnitsPublication> {
        filter_rust_selected_units_for_path(conn, snapshot, path, publication, |unit| {
            if let Some(scope) = self.summary_scopes.get(unit) {
                return Ok(scope.clone());
            }
            let scope = rust_selected_unit_summary_scope(conn, snapshot, unit)?;
            self.summary_scopes.insert(*unit, scope.clone());
            Ok(scope)
        })
    }

    pub(in crate::analyzer::store) fn listing_complete(
        &mut self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        identity: [u8; 32],
    ) -> Result<bool> {
        if let Some((cached_identity, complete)) = self.listing_complete
            && cached_identity == identity
        {
            return Ok(complete);
        }
        let complete =
            AnalyzerStore::rust_source_listing_complete_on_connection(conn, snapshot, identity)?;
        self.listing_complete = Some((identity, complete));
        Ok(complete)
    }
}

pub fn rust_selected_units_known(
    c: &Connection,
    s: &WorkspaceSnapshotId,
) -> Result<RustSelectedUnitsPublication> {
    check(c, s)?;
    let roster = crate::analyzer::store::rust_roster_state(c, s)?;
    rust_selected_units_known_with_roster(c, s, &roster, None)
}

fn rust_selected_units_known_with_roster(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    roster: &super::super::RustRosterState,
    verified: Option<&super::super::RustRosterState>,
) -> Result<RustSelectedUnitsPublication> {
    if *roster == super::super::RustRosterState::Unpublished {
        // Unknown roster: every bound unit's membership is unknown, never a
        // complete set. An empty unpublished list would certify absence.
        let mut unpublished = Vec::new();
        for row in c
            .prepare_cached(
                "SELECT unit_key FROM temp.selected_rust_roster_bindings ORDER BY unit_key",
            )?
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
        {
            unpublished.push(key(row?)?);
        }
        return Ok(RustSelectedUnitsPublication::Unpublished(unpublished));
    }

    let mut partial = Vec::new();
    let mut unpublished = Vec::new();
    for (unit, state) in super::availability::rust_published_units_availability(c, s)? {
        match state {
            super::RustUnitAvailability::Published { complete, .. } => {
                if !complete {
                    partial.push(unit)
                }
            }
            // A stale row is not current, so membership is unknown exactly as for
            // an unpublished one; the upgrade window before reconcile is normal.
            super::RustUnitAvailability::Unpublished | super::RustUnitAvailability::Stale => {
                unpublished.push(unit)
            }
            super::RustUnitAvailability::IntentionallyUnavailable { .. } => {}
            super::RustUnitAvailability::Unknown => partial.push(unit),
        }
    }
    // A complete selected summary's workspace dependency on a crate with no
    // selected version means that child's membership is unknown unless it is a
    // current intentionally-unavailable target. Unknown children remain partial;
    // other unversioned children are unpublished.
    let mut unversioned_children = c.prepare_cached(
        r#"SELECT DISTINCT dependency.dependency_unit_key
 FROM temp.selected_workspace_revisions sel
 JOIN main.resolution_unit_summary_versions v
  ON v.workspace_id=sel.workspace_id AND v.lang=sel.lang
 AND v.generation=sel.generation AND v.valid_from<=sel.revision
 AND (v.valid_until IS NULL OR sel.revision<v.valid_until)
 JOIN main.resolution_unit_summaries x ON x.summary_id=v.summary_id
 JOIN main.resolution_producer_epochs e
  ON e.lang=v.lang AND e.producer_epoch=x.producer_epoch
 JOIN main.rust_resolution_unit_summary_versions rv
  ON rv.workspace_id=v.workspace_id AND rv.lang=v.lang
 AND rv.generation=v.generation AND rv.unit_key=v.unit_key
 AND rv.valid_from=v.valid_from AND rv.summary_id=v.summary_id
 JOIN main.rust_resolution_unit_summary_contexts ctx ON ctx.summary_id=v.summary_id
 JOIN main.resolution_unit_summary_dependencies dependency
  ON dependency.summary_id=v.summary_id AND dependency.boundary='workspace'
 WHERE sel.lang='rust' AND sel.workspace_id=?1
 AND x.lang='rust' AND x.unit_kind='rust_crate'
 AND x.publication_state='complete' AND x.derivation_identity=?2
 AND NOT EXISTS (
  SELECT 1 FROM temp.selected_rust_roster_bindings child
  WHERE child.unit_key=dependency.dependency_unit_key)"#,
    )?;
    for child in unversioned_children.query_map(
        params![
            s.workspace_id.as_str(),
            rust_unit_summary_derivation_identity()
        ],
        |r| r.get::<_, Vec<u8>>(0),
    )? {
        let child = key(child?)?;
        let state = match verified {
            Some(roster) => {
                super::availability::unit_availability_with_verified_roster(c, s, &child, roster)?
            }
            None => super::availability::rust_unit_availability(c, s, &child)?,
        };
        match state {
            Some(super::RustUnitAvailability::IntentionallyUnavailable { .. }) => {}
            Some(super::RustUnitAvailability::Unknown) => partial.push(child),
            _ => unpublished.push(child),
        }
    }
    unpublished.sort_unstable();
    unpublished.dedup();
    if !unpublished.is_empty() {
        return Ok(RustSelectedUnitsPublication::Unpublished(unpublished));
    }
    partial.sort_unstable();
    partial.dedup();
    Ok(RustSelectedUnitsPublication::Published {
        partial,
        discovery_complete: *roster == super::super::RustRosterState::CertifiedComplete,
    })
}

fn rust_folded_path_under_dir(folded_path: &str, workspace_root_dir: &str) -> bool {
    if workspace_root_dir.is_empty() {
        return true;
    }
    let folded_dir = brokk_bifrost_rust::cargo_routes::rust_case_fold_key(workspace_root_dir);
    folded_path == folded_dir
        || folded_path
            .strip_prefix(&folded_dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

const SELECTED_UNIT_SUMMARY_SCOPE: &str = r#"SELECT selected.summary_id, context.broad_partial_scope, context.workspace_root_dir
 FROM temp.selected_rust_unit_summaries selected
 JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=selected.summary_id
 WHERE selected.workspace_id=?1 AND selected.unit_key=?2
   AND NOT EXISTS(SELECT 1 FROM temp.selected_rust_unverified_summaries unverified
                  WHERE unverified.summary_id=selected.summary_id)
 LIMIT 1"#;

#[cfg(test)]
pub(in crate::analyzer::store) fn rust_membership_sql_runs(conn: &Connection) -> (i32, i32) {
    use rusqlite::StatementStatus::Run;
    (
        conn.prepare_cached(super::availability::NORMAL_AVAILABILITY)
            .unwrap()
            .get_status(Run),
        conn.prepare_cached(SELECTED_UNIT_SUMMARY_SCOPE)
            .unwrap()
            .get_status(Run),
    )
}

fn rust_selected_unit_summary_scope(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
) -> Result<SummaryScope> {
    let mut stmt = c.prepare_cached(SELECTED_UNIT_SUMMARY_SCOPE)?;
    Ok(stmt
        .query_row(params![s.workspace_id.as_str(), unit.as_slice()], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .optional()?)
}

fn rust_summary_probes_or_owns_path(
    c: &Connection,
    summary_id: i64,
    path: &str,
    folded_path: &str,
) -> Result<bool> {
    let probed: bool = c
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_path_probes WHERE summary_id = ?1 AND probe_key = ?2)",
        )?
        .query_row(params![summary_id, folded_path], |row| row.get(0))?;
    if probed {
        return Ok(true);
    }
    let owned: bool = c
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM main.resolution_unit_summary_members member JOIN main.resolution_unit_summary_placements placement USING(summary_id,member_ordinal) WHERE member.summary_id = ?1 AND member.rel_path = ?2)",
        )?
        .query_row(params![summary_id, path], |row| row.get(0))?;
    Ok(owned)
}

/// Path-scoped variant of `rust_selected_units_known`.
///
/// Preserves global `Unpublished` fail-closed semantics, has a zero-extra-SQL
/// fast path when no selected units are partial, and otherwise filters `partial`
/// to only those partial units whose `broad_partial_scope` can affect `path`.
pub fn rust_selected_units_known_for_path(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
) -> Result<RustSelectedUnitsPublication> {
    let published = rust_selected_units_known(c, s)?;
    filter_rust_selected_units_for_path(c, s, path, published, |unit| {
        rust_selected_unit_summary_scope(c, s, unit)
    })
}

fn filter_rust_selected_units_for_path(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
    published: RustSelectedUnitsPublication,
    mut partial_unit_scope: impl FnMut(&[u8; 32]) -> Result<SummaryScope>,
) -> Result<RustSelectedUnitsPublication> {
    let RustSelectedUnitsPublication::Published {
        partial,
        discovery_complete,
    } = published
    else {
        return Ok(published);
    };
    let discovery_complete =
        discovery_complete || !super::super::rust_roster_failure_affects_path(c, s, Some(path))?;
    if partial.is_empty() {
        return Ok(RustSelectedUnitsPublication::Published {
            partial: Vec::new(),
            discovery_complete,
        });
    }
    let folded_path = brokk_bifrost_rust::cargo_routes::rust_case_fold_key(path);
    let mut affecting = Vec::new();
    for unit in partial {
        let Some((summary_id, scope, workspace_root_dir)) = partial_unit_scope(&unit)? else {
            // Missing admitted summary: fail closed.
            affecting.push(unit);
            continue;
        };
        let affects = match scope.as_str() {
            "global" => true,
            "manifest" => {
                if rust_folded_path_under_dir(&folded_path, &workspace_root_dir)
                    || rust_summary_probes_or_owns_path(c, summary_id, path, &folded_path)?
                {
                    true
                } else {
                    let mut visited = std::collections::HashSet::new();
                    let mut queue = std::collections::VecDeque::new();
                    visited.insert(unit);
                    queue.push_back(unit);
                    let mut hit = false;
                    while let Some(current) = queue.pop_front() {
                        for (dep_key, _) in rust_unit_dependents(c, s, &current)? {
                            if !visited.insert(dep_key) {
                                continue;
                            }
                            let Some((dep_summary_id, dep_scope, dep_workspace_root_dir)) =
                                rust_selected_unit_summary_scope(c, s, &dep_key)?
                            else {
                                hit = true;
                                break;
                            };
                            if dep_scope == "global"
                                || rust_folded_path_under_dir(&folded_path, &dep_workspace_root_dir)
                                || rust_summary_probes_or_owns_path(
                                    c,
                                    dep_summary_id,
                                    path,
                                    &folded_path,
                                )?
                            {
                                hit = true;
                                break;
                            }
                            queue.push_back(dep_key);
                        }
                        if hit {
                            break;
                        }
                    }
                    hit
                }
            }
            // Unexpected/unknown scope or 'none' on a partial unit: fail closed.
            _ => true,
        };
        if affects {
            affecting.push(unit);
        }
    }
    Ok(RustSelectedUnitsPublication::Published {
        partial: affecting,
        discovery_complete,
    })
}

pub fn rust_unit_dependents(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    target: &[u8; 32],
) -> Result<Vec<([u8; 32], String)>> {
    check(c, s)?;
    let sql = route_sql(RouteQuestion::Dependents);
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    let rows = c
        .prepare_cached(&sql)?
        .query_map(
            params![rust_unit_summary_derivation_identity(), target.as_slice()],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter().map(|(k, v)| Ok((key(k)?, v))).collect()
}

pub fn rust_file_units(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
) -> Result<Vec<[u8; 32]>> {
    Ok(rust_files_units(c, s, &[path.to_owned()])?
        .into_iter()
        .map(|(unit, _)| unit)
        .collect())
}

/// The published owners visible in this operation's selected summaries.
pub fn rust_selected_file_unit_keys(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
) -> Result<Vec<[u8; 32]>> {
    check(c, s)?;
    let mut statement = c.prepare_cached(
        "SELECT DISTINCT owner.unit_key FROM selected_rust_unit_summaries owner
         JOIN main.resolution_unit_summary_members member USING(summary_id)
         WHERE member.rel_path=?1 ORDER BY owner.unit_key",
    )?;
    statement
        .query_map([path], |row| row.get::<_, Vec<u8>>(0))?
        .map(|row| key(row?))
        .collect()
}

pub(in crate::analyzer::store) const RUST_CONSULTED_UNIT_READS_PATHS_SQL: &str =
    "WITH paths AS (SELECT value FROM json_each(?2))
                 SELECT EXISTS(SELECT 1 FROM main.resolution_unit_summary_members
                   WHERE summary_id=?1 AND rel_path IN paths)
                 OR EXISTS(SELECT 1 FROM main.resolution_unit_summary_input_files
                   WHERE summary_id=?1 AND rel_path IN paths)
                 OR EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_gaps
                   WHERE summary_id=?1
                   AND gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement'))
                 OR EXISTS(SELECT 1 FROM main.rust_package_route_versions p
                   JOIN main.rust_package_target_claims claim USING(route_set_id)
                   WHERE p.workspace_id=?3 AND p.generation=?4 AND p.valid_from<=?5
                   AND (p.valid_until IS NULL OR ?5<p.valid_until)
                   AND claim.unit_key=?6 AND claim.rel_path IN paths)";

/// Whether a source-path change can alter a consulted unit on this reader.
pub fn rust_units_read_paths(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit_keys: &[[u8; 32]],
    paths: &[String],
) -> Result<bool> {
    if paths.is_empty() || unit_keys.is_empty() {
        return Ok(false);
    }
    check(c, s)?;
    let paths = serde_json::to_string(paths).expect("paths serialize");
    let mut selected =
        c.prepare_cached("SELECT summary_id FROM selected_rust_unit_summaries WHERE unit_key=?1")?;
    for unit in unit_keys {
        let summary: Option<i64> = selected
            .query_row([unit.as_slice()], |row| row.get(0))
            .optional()?;
        if let Some(summary) = summary {
            // A gap belongs to this unit even when another unit lists the changed path.
            if c.prepare_cached(RUST_CONSULTED_UNIT_READS_PATHS_SQL)?
                .query_row(
                    params![
                        summary,
                        paths,
                        s.workspace_id.as_str(),
                        s.generation.0,
                        s.revision,
                        unit.as_slice()
                    ],
                    |row| row.get::<_, bool>(0),
                )?
            {
                return Ok(true);
            }
        } else {
            // Only a positively classified external or standard dependency is
            // independent of local source edits when its summary is absent.
            let strictly_external = c
                .prepare_cached(
                    "WITH route_sets AS (
                   SELECT route_set_id FROM main.rust_package_route_versions
                   WHERE workspace_id=?1 AND generation=?2 AND valid_from<=?3
                   AND (valid_until IS NULL OR ?3<valid_until)
                 ), certified AS (
                   SELECT count(*)=2 AND coalesce(min(discovery_complete),0)=1 AS ok
                   FROM main.rust_unit_manifest_binding_receipts
                   WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3
                     AND derivation_identity=?5 AND roster IN ('cargo','detached')
                     AND NOT EXISTS(SELECT 1 FROM main.rust_package_route_active_attempts
                       WHERE workspace_id=?1 AND generation=?2 AND revision=?3)
                     AND EXISTS(SELECT 1 FROM temp.selected_rust_roster_state NOT INDEXED WHERE roster_bindings_valid=1)
                 ), selected_references AS (
                   SELECT dependency.boundary FROM selected_rust_unit_summaries owner
                   JOIN main.resolution_unit_summary_dependencies dependency USING(summary_id)
                   WHERE dependency.dependency_unit_key=?4
                 )
                 SELECT (SELECT ok FROM certified)
                 AND NOT EXISTS(SELECT 1 FROM temp.selected_rust_roster_bindings
                   WHERE unit_key=?4)
                 AND NOT EXISTS(SELECT 1 FROM main.rust_package_target_claims
                   WHERE unit_key=?4 AND route_set_id IN route_sets)
                 AND NOT EXISTS(SELECT 1 FROM main.rust_package_unavailable_targets
                   WHERE unit_key=?4 AND route_set_id IN route_sets)
                 AND EXISTS(SELECT 1 FROM selected_references)
                 AND NOT EXISTS(SELECT 1 FROM selected_references WHERE boundary='workspace')",
                )?
                .query_row(
                    params![
                        s.workspace_id.as_str(),
                        s.generation.0,
                        s.revision,
                        unit.as_slice(),
                        rust_unit_summary_derivation_identity().as_slice()
                    ],
                    |row| row.get::<_, bool>(0),
                )?;
            if !strictly_external {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The same selected membership seek for a set of paths, retaining the path
/// so availability can distinguish healthy owners from unowned package files.
pub(super) fn rust_files_units(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    paths: &[String],
) -> Result<Vec<([u8; 32], String)>> {
    check(c, s)?;
    rust_files_units_checked(c, paths)
}

pub(super) fn rust_files_units_checked(
    c: &Connection,
    paths: &[String],
) -> Result<Vec<([u8; 32], String)>> {
    let sql = route_sql(RouteQuestion::FileUnits);
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    let paths = serde_json::to_string(paths).expect("paths serialize");

    let rows = c
        .prepare_cached(&sql)?
        .query_map(
            params![rust_unit_summary_derivation_identity(), paths],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter()
        .map(|(k, path)| Ok((key(k)?, path)))
        .collect()
}

/// Whether the selection holds Rust state the persisted units never saw: an
/// overlay's content mount, or a mask over (or removal of) a revision file.
/// A path that no persisted unit holds may then belong to a unit through a
/// declaration the persisted units do not carry.
pub fn rust_selection_has_overlay(c: &Connection) -> Result<bool> {
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    Ok(c.query_row(
        "SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_overlay_masks WHERE storage_language='rust') OR EXISTS(SELECT 1 FROM temp.selected_resolution_mounts WHERE storage_language='rust' AND file_version_id IS NULL)",
        [],
        |row| row.get::<_, bool>(0),
    )?)
}

/// The Rust paths the selection overlays: an overlay's content mount, or a mask
/// over (or removal of) a revision file. The same rows `rust_selection_has_overlay`
/// tests for existence.
pub fn rust_selection_overlay_paths(c: &Connection) -> Result<Vec<String>> {
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    let mut statement = c.prepare_cached(
        "SELECT persisted_relative_path FROM temp.selected_resolution_overlay_masks WHERE storage_language='rust'
         UNION SELECT persisted_relative_path FROM temp.selected_resolution_mounts WHERE storage_language='rust' AND file_version_id IS NULL
         ORDER BY 1",
    )?;
    Ok(statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Whether changing any of `paths` can change what the units holding `file`
/// export to a local glob, so that an answer read from the persisted summaries
/// cannot stand for the selected content.
///
/// The closure is the workspace-dependency closure of those units, which the
/// glob's module walk and the units' recorded inputs stay inside. A path is
/// read when a closure summary lists it as a member or an input file. A path
/// no selected summary lists (a new file, or one outside every crate) reads
/// nothing, unless a closure unit holds a module the summaries could not place
/// or an unknown cfg activation: the new file could be that module. No unit
/// holding `file` means no closure, which is refused.
pub fn rust_local_glob_closure_reads_paths(
    c: &Connection,
    file: &str,
    paths: &[String],
) -> Result<bool> {
    let paths = serde_json::to_string(paths).expect("paths are strings");
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    Ok(c.prepare_cached(
        "WITH roots(unit_key) AS (
           SELECT unit.unit_key FROM selected_rust_unit_summaries unit
           JOIN main.resolution_unit_summary_members m ON m.summary_id=unit.summary_id
           WHERE m.rel_path=?1),
         closure(summary_id) AS (
           SELECT summary_id FROM temp.selected_rust_unit_closure
           WHERE root_unit_key IN (SELECT unit_key FROM roots)),
         changed(path) AS (SELECT value FROM json_each(?2)),
         listed(path,in_closure) AS (
           SELECT m.rel_path, m.summary_id IN (SELECT summary_id FROM closure)
           FROM changed JOIN main.resolution_unit_summary_members m ON m.rel_path=changed.path
           JOIN selected_rust_unit_summaries unit ON unit.summary_id=m.summary_id
           UNION ALL
           SELECT i.rel_path, i.summary_id IN (SELECT summary_id FROM closure)
           FROM changed JOIN main.resolution_unit_summary_input_files i ON i.rel_path=changed.path
           JOIN selected_rust_unit_summaries unit ON unit.summary_id=i.summary_id)
         SELECT NOT EXISTS(SELECT 1 FROM roots)
            OR EXISTS(SELECT 1 FROM listed WHERE in_closure)
            OR (EXISTS(SELECT 1 FROM changed WHERE path NOT IN (SELECT path FROM listed))
                AND EXISTS(SELECT 1 FROM closure
                  JOIN main.rust_resolution_unit_summary_gaps gap ON gap.summary_id=closure.summary_id
                  WHERE gap.gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement')))",
    )?
    .query_row(params![file, paths], |row| row.get::<_, bool>(0))?)
}

pub fn rust_broad_file_units(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
) -> Result<Vec<[u8; 32]>> {
    rust_units_for_route_question(c, s, path, RouteQuestion::BroadFileUnits)
}

/// Detached units whose module walk placed `path` below their root, including
/// inactive or undecided placements. The placement query proves activation.
pub fn rust_detached_file_units(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
) -> Result<Vec<[u8; 32]>> {
    rust_units_for_route_question(c, s, path, RouteQuestion::DetachedFileUnits)
}

fn rust_units_for_route_question(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    path: &str,
    question: RouteQuestion,
) -> Result<Vec<[u8; 32]>> {
    check(c, s)?;
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    let rows = c
        .prepare_cached(&route_sql(question))?
        .query_map(
            params![rust_unit_summary_derivation_identity(), path,],
            |r| r.get::<_, Vec<u8>>(0),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter().map(key).collect()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn rust_broad_placement_rows_sql() -> String {
    broad_placement_rows_sql()
}

/// A live version is usable only when the retained selection admitted its
/// summary and verified every member attachment.
const ADMITTED_SUMMARY_JOIN: &str = " JOIN temp.selected_rust_unit_summaries admitted
 ON admitted.workspace_id=live.workspace_id AND admitted.generation=live.generation
 AND admitted.unit_key=live.unit_key AND admitted.summary_id=live.summary_id
 AND NOT EXISTS(SELECT 1 FROM temp.selected_rust_unverified_summaries unverified
                WHERE unverified.summary_id=admitted.summary_id)";

fn broad_placement_rows_sql() -> String {
    let live = live_not_materialized();
    format!(
        "{live}, broad AS (SELECT m.summary_id,m.rel_path,CASE p.container_path WHEN '' THEN 'crate' ELSE p.container_path END AS module_path,m.source_role AS placement,1 AS activation FROM main.resolution_unit_summary_placements p INDEXED BY resolution_unit_summary_placements_member CROSS JOIN main.resolution_unit_summary_members m ON m.summary_id=p.summary_id AND m.member_ordinal=p.member_ordinal WHERE p.summary_id IN (SELECT summary_id FROM live WHERE unit_key=?2) UNION SELECT i.summary_id,i.rel_path,p.module_path,p.placement,p.activation FROM main.rust_resolution_unit_summary_inactive_placements p CROSS JOIN main.resolution_unit_summary_input_files i ON i.summary_id=p.summary_id AND i.input_ordinal=p.input_file_ordinal WHERE p.summary_id IN (SELECT summary_id FROM live WHERE unit_key=?2)) SELECT p.rel_path,p.module_path,p.placement,p.activation,f.blob_oid FROM live{ADMITTED_SUMMARY_JOIN} JOIN broad p ON p.summary_id=live.summary_id LEFT JOIN temp.selected_resolution_mounts f ON f.storage_language='rust' AND f.persisted_relative_path=p.rel_path WHERE live.unit_key=?2 ORDER BY p.rel_path,p.module_path,p.placement,p.activation"
    )
}

/// Every placement for the selected current topology, including inactive routes.
/// The returned tuple binds route, activation, and source content.
/// The source content is the selected mount's blob (an overlay's content, never
/// the revision's blob for a masked path), sought by the mounts' unique
/// (storage_language, persisted_relative_path) key; `None` when the selection
/// mounts no content at the path. The placements come from the unit summary's
/// placement tables, which carry no mount site, so none is returned.
#[allow(clippy::type_complexity)]
pub fn rust_broad_placement_rows(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
) -> Result<Vec<(String, String, String, i64, Option<String>)>> {
    check(c, s)?;
    let sql = broad_placement_rows_sql();
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    let rows = c
        .prepare_cached(&sql)?
        .query_map(
            params![rust_unit_summary_derivation_identity(), unit.as_slice(),],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if rows.is_empty() {
        return Err(StoreError::corrupt(format!(
            "selected Rust unit {unit:?} has no current broad placements"
        )));
    }
    Ok(rows)
}

/// The activity of every file of one selected live unit with a stored
/// placement, by the single definition in `rust_file_activity.sql` (#11639).
/// Paths are workspace-relative. A path the unit stores no placement of is
/// absent, and a unit that is not live yields no rows.
pub fn rust_unit_file_activity(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
) -> Result<Vec<(String, RustBlobActivity)>> {
    check(c, s)?;
    let live = live_not_materialized();
    let sql = format!(
        "{live}, probe(summary_id, rel_path) AS (
 SELECT live.summary_id, member.rel_path FROM live{ADMITTED_SUMMARY_JOIN}
 JOIN main.resolution_unit_summary_members member ON member.summary_id=live.summary_id
 WHERE live.unit_key=?2
 UNION
 SELECT live.summary_id, input.rel_path FROM live{ADMITTED_SUMMARY_JOIN}
 JOIN main.rust_resolution_unit_summary_inactive_placements inactive ON inactive.summary_id=live.summary_id
 JOIN main.resolution_unit_summary_input_files input
  ON input.summary_id=inactive.summary_id AND input.input_ordinal=inactive.input_file_ordinal
 WHERE live.unit_key=?2
 UNION
 SELECT live.summary_id, json_extract(gap.detail, '$.path') FROM live{ADMITTED_SUMMARY_JOIN}
 JOIN main.rust_resolution_unit_summary_gaps gap
  ON gap.summary_id=live.summary_id
 AND gap.gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement')
 WHERE live.unit_key=?2 AND json_extract(gap.detail, '$.path') IS NOT NULL
), {} SELECT rel_path, activation FROM file_activity ORDER BY rel_path",
        include_str!("../resolution_operation/rust_file_activity.sql")
    );
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    c.prepare_cached(&sql)?
        .query_map(
            params![rust_unit_summary_derivation_identity(), unit.as_slice()],
            |r| Ok((r.get(0)?, RustBlobActivity::from_activation(r.get(1)?))),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

pub(in crate::analyzer::store) fn rust_unit_placement_activity_sql() -> String {
    let live = live_not_materialized();
    format!(
        "{live}, placement_probe(summary_id, rel_path, module_path) AS (
 SELECT live.summary_id, member.rel_path,
        CASE placement.container_path WHEN '' THEN 'crate' ELSE placement.container_path END
 FROM live{ADMITTED_SUMMARY_JOIN}
 JOIN main.resolution_unit_summary_placements placement ON placement.summary_id=live.summary_id
 JOIN main.resolution_unit_summary_members member
  ON member.summary_id=placement.summary_id AND member.member_ordinal=placement.member_ordinal
 WHERE live.unit_key=?2
 UNION
 SELECT live.summary_id, input.rel_path, inactive.module_path
 FROM live{ADMITTED_SUMMARY_JOIN}
 JOIN main.rust_resolution_unit_summary_inactive_placements inactive ON inactive.summary_id=live.summary_id
 JOIN main.resolution_unit_summary_input_files input
  ON input.summary_id=inactive.summary_id AND input.input_ordinal=inactive.input_file_ordinal
 WHERE live.unit_key=?2
), {}
 SELECT activity.rel_path, activity.module_path, activity.activation,
        CASE WHEN activity.activation=1 THEN EXISTS (
          SELECT 1
          FROM temp.selected_resolution_mounts AS mount
          CROSS JOIN main.resolution_unit_summary_members AS member
            ON member.summary_id=activity.summary_id AND member.rel_path=mount.persisted_relative_path
          CROSS JOIN temp.rust_unit_summary_placements AS placement
            ON placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal
           AND placement.module_path=activity.module_path
          WHERE mount.storage_language='rust' AND mount.persisted_relative_path=activity.rel_path
        ) ELSE 0 END,
        CASE WHEN activity.module_path='crate' THEN EXISTS (
          SELECT 1 FROM main.resolution_unit_summary_members AS member
          CROSS JOIN main.resolution_unit_summary_placements AS root
            ON root.summary_id=member.summary_id AND root.member_ordinal=member.member_ordinal
           AND root.container_path=''
          WHERE member.summary_id=activity.summary_id AND member.rel_path=activity.rel_path
            AND member.source_role='declared'
        ) ELSE 0 END
 FROM placement_activity AS activity ORDER BY activity.rel_path, activity.module_path",
        include_str!("../resolution_operation/rust_file_activity.sql")
    )
}

/// The activity of every stored placement of one selected live unit, by the
/// placement grain of the single definition in `rust_file_activity.sql`
/// (#11639): one verdict per (workspace-relative path, module path), where the
/// module path is `crate` for the root. The first flag proves an active
/// placement survives in the selected tree. The last flag identifies the
/// declared root file, including when other files are included at `crate`.
#[allow(clippy::type_complexity)]
pub fn rust_unit_placement_activity(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
) -> Result<Vec<(String, String, RustBlobActivity, bool, bool)>> {
    check(c, s)?;
    let sql = rust_unit_placement_activity_sql();
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    c.prepare_cached(&sql)?
        .query_map(
            params![rust_unit_summary_derivation_identity(), unit.as_slice()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    RustBlobActivity::from_activation(r.get(2)?),
                    r.get(3)?,
                    r.get(4)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

pub fn rust_package_units(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    package: &str,
) -> Result<Vec<([u8; 32], u32)>> {
    check(c, s)?;
    let sql = route_sql(RouteQuestion::PackageUnits);
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    let rows = c
        .prepare_cached(&sql)?
        .query_map(
            params![rust_unit_summary_derivation_identity(), package],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u32>(1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter().map(|(k, v)| Ok((key(k)?, v))).collect()
}

/// One selected unit's package rows and whether its member listing is
/// complete, read from the unit's summary rows alone: no module facts and no
/// route rows. `None` when the unit is not live at the selection.
pub fn rust_unit_package_rows(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    unit: &[u8; 32],
) -> Result<Option<(Vec<super::RustSummaryPackageRow>, bool)>> {
    check(c, s)?;
    match super::rust_unit_availability(c, s, unit)? {
        Some(
            super::RustUnitAvailability::IntentionallyUnavailable { .. }
            | super::RustUnitAvailability::Unknown,
        ) => {
            return Ok(Some((Vec::new(), false)));
        }
        // A stale unit may be an unavailable target with no summary row, which
        // the query below would answer as not live, so this point read fails.
        // Stale is the normal upgrade window, not a store fault.
        Some(super::RustUnitAvailability::Stale) => {
            return Err(StoreError::new(format!(
                "stale selected Rust unit {unit:02x?}: derivation or reconcile pending"
            )));
        }
        Some(state) => state.require_published_or_stale(unit)?,
        None => return Ok(None),
    }
    let sql = format!(
        "{LIVE} SELECT ctx.broad_complete FROM live{ADMITTED_SUMMARY_JOIN} JOIN main.rust_resolution_unit_summary_contexts ctx ON ctx.summary_id=live.summary_id WHERE live.unit_key=?2"
    );
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    let complete = c
        .prepare_cached(&sql)?
        .query_row(
            params![rust_unit_summary_derivation_identity(), unit.as_slice()],
            |r| r.get::<_, Option<bool>>(0),
        )
        .optional()?;
    let Some(complete) = complete else {
        return Ok(None);
    };
    let complete = complete.ok_or_else(|| {
        StoreError::corrupt(format!(
            "Rust unit {unit:?} has no current published inventory completeness"
        ))
    })?;
    let rows = AnalyzerStore::rust_selected_package_rows_for_unit(c, s, unit)?;
    Ok(Some((rows, complete)))
}

/// The lib and bin crate roots under a crate name: one row per root path and
/// target kind, so a library and a binary that share a name and a root file
/// both stay visible and the caller selects the kinds it needs.
pub fn rust_crate_name_units(
    c: &Connection,
    s: &WorkspaceSnapshotId,
    name: &str,
) -> Result<Vec<([u8; 32], String, String)>> {
    check(c, s)?;
    let sql = route_sql(RouteQuestion::CrateNameUnits);
    brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
        brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
        1,
    );
    let rows = c
        .prepare_cached(&sql)?
        .query_map(
            params![rust_unit_summary_derivation_identity(), name],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter()
        .map(|(k, t, p)| Ok((key(k)?, t, p)))
        .collect()
}

#[cfg(test)]
mod selected_closure_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon(
        "#12820: a dependency edge to an unversioned child was dropped from the known-units count"
    )]
    fn selected_known_units_detects_unversioned_workspace_children() {
        selected_known_units_unversioned_child(false, |_, _, _, _, _| {});
    }

    #[test]
    #[hardwon("#16776: a legitimately withdrawn Rust summary was reported as corrupt")]
    fn retained_selected_summary_withdrawal_is_retryable() {
        selected_known_units_unversioned_child(false, check_retained_withdrawal);
    }

    #[test]
    fn unknown_workspace_dependency_remains_partial_outside_failure_scope() {
        selected_known_units_unversioned_child(true, |_, _, _, _, _| {});
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: fixture directly inspects selected workspace state"
    )]
    fn selected_known_units_unversioned_child(
        unknown: bool,
        after_setup: impl FnOnce(&Connection, &Connection, &WorkspaceSnapshotId, &str, &[u8; 32]),
    ) {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.db");
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        // An independent writer, as in workspace_selection_tests: the store's
        // own connection authorizes no direct writes to published rows.
        let w = crate::cache_db::open_unified_connection(&path).unwrap();
        let c = store.read_conn().unwrap();
        crate::analyzer::store::ensure_revisioned_workspace_views(&c).unwrap();
        let workspace = "a".repeat(64);
        c.execute(
            "INSERT INTO temp.selected_workspace_revisions VALUES (?1,'rust',0,1)",
            [&workspace],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.analysis_epochs(lang,epoch,generation) VALUES ('rust','epoch',0)",
            [],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.resolution_producer_epochs VALUES ('rust','epoch')",
            [],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.workspace_revisions(workspace_id,lang,generation,revision) VALUES (?1,'rust',0,1)",
            [&workspace],
        )
        .unwrap();
        let summary_identity = rust_unit_summary_derivation_identity();
        for roster in ["cargo", "detached"] {
            w.execute(
                "INSERT INTO main.rust_unit_manifest_binding_receipts(workspace_id,lang,generation,revision,roster,derivation_identity,discovery_complete) VALUES (?1,'rust',0,1,?2,?3,1)",
                params![workspace, roster, summary_identity.as_slice()],
            )
            .unwrap();
        }
        let snapshot = WorkspaceSnapshotId {
            workspace_id: crate::analyzer::store::WorkspaceId(workspace.clone()),
            lang: "rust".into(),
            generation: crate::analyzer::store::GenerationId(0),
            revision: 1,
        };
        crate::analyzer::store::fill_selected_rust_units(&c).unwrap();
        assert!(
            matches!(rust_selected_units_known(&c,&snapshot).unwrap(),RustSelectedUnitsPublication::Published {partial, ..} if partial.is_empty())
        );
        // A retained membership answer must recheck the live receipt and
        // active-attempt gates even when its selection does not refill.
        let mut memo = RustMembershipAnswers::default();
        assert!(matches!(
            memo.publication(&c, &snapshot).unwrap(),
            RustSelectedUnitsPublication::Published { .. }
        ));
        w.execute("UPDATE rust_unit_manifest_binding_receipts SET discovery_complete=0 WHERE roster='cargo'", []).unwrap();
        assert!(matches!(
            memo.publication(&c, &snapshot).unwrap(),
            RustSelectedUnitsPublication::Published {
                discovery_complete: false,
                ..
            }
        ));
        w.execute("UPDATE rust_unit_manifest_binding_receipts SET discovery_complete=1 WHERE roster='cargo'", []).unwrap();
        assert!(matches!(
            memo.publication(&c, &snapshot).unwrap(),
            RustSelectedUnitsPublication::Published { .. }
        ));
        w.execute("INSERT INTO rust_package_route_active_attempts(workspace_id,lang,generation,revision,incarnation,attempt_id) VALUES(?1,'rust',0,1,0,zeroblob(16))", [&workspace]).unwrap();
        assert!(matches!(
            memo.publication(&c, &snapshot).unwrap(),
            RustSelectedUnitsPublication::Unpublished(_)
        ));
        w.execute("DELETE FROM rust_package_route_active_attempts", [])
            .unwrap();
        assert!(matches!(
            memo.publication(&c, &snapshot).unwrap(),
            RustSelectedUnitsPublication::Published { .. }
        ));
        let parent = [b'p'; 32];
        let child = [b'c'; 32];
        let identity = rust_unit_summary_derivation_identity();
        w.execute("INSERT INTO main.resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES (1,'rust','rust_crate',?1,?2,'epoch',?3,1,?2,'complete')",params![parent.as_slice(),[2u8;32].as_slice(),identity.as_slice()]).unwrap();
        w.execute("INSERT INTO main.resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES (?1,'rust',0,?2,1,1)",params![workspace,parent.as_slice()]).unwrap();
        w.execute("INSERT INTO main.rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES (?1,'rust',0,?2,1,1)",params![workspace,parent.as_slice()]).unwrap();
        w.execute("INSERT INTO main.rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete) VALUES (1,'lib','parent','2021','std',jsonb('[]'),1,0,1)",[]).unwrap();
        w.execute("INSERT INTO main.resolution_unit_summary_dependencies VALUES (1,0,?1,?2,'workspace',NULL)",params![child.as_slice(),[3u8;32].as_slice()]).unwrap();
        w.execute("INSERT INTO main.resolution_unit_summary_dependency_names VALUES(1,'normal','child',0)", []).unwrap();
        crate::analyzer::store::ensure_revisioned_workspace_views(&w).unwrap();
        w.execute(
            "INSERT INTO temp.selected_workspace_revisions VALUES (?1,'rust',0,1)",
            [&workspace],
        )
        .unwrap();
        let sql = route_sql(RouteQuestion::Dependents);
        for state in brokk_bifrost_core::cache_gc::PlannerStatisticsState::BOTH {
            state.install(&w);
            let rows = w
                .prepare(&sql)
                .unwrap()
                .query_map(params![identity.as_slice(), child.as_slice()], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                rows,
                vec![(parent.to_vec(), "normal".to_owned())],
                "{state:?}"
            );
            let plan = w
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map(params![identity.as_slice(), child.as_slice()], |row| {
                    row.get::<_, String>(3)
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                plan.iter()
                    .any(|step| step.contains("resolution_unit_summary_dependencies_unit")),
                "{state:?}: {plan:?}"
            );
            assert!(
                plan.iter().all(|step| !step.contains("AUTOMATIC")),
                "{state:?}: {plan:?}"
            );
        }
        w.execute(
            "INSERT INTO main.rust_summary_coordinate_families VALUES(1,'placement_impl',?1)",
            [super::super::super::surface_relations::surface_list_digest("rust").as_slice()],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES (?1,'rust',0,?2,1,1)",
            params![workspace, parent.as_slice()],
        )
        .unwrap();
        crate::analyzer::store::fill_selected_rust_units(&c).unwrap();
        assert!(
            matches!(rust_selected_units_known(&c,&snapshot).unwrap(),RustSelectedUnitsPublication::Unpublished(keys) if keys==[child])
        );
        if unknown {
            w.execute("UPDATE rust_unit_manifest_binding_receipts SET discovery_complete=0 WHERE roster='cargo'", []).unwrap();
            w.execute("INSERT INTO rust_unit_manifest_binding_receipt_failures(workspace_id,lang,generation,revision,roster,derivation_identity,scope_path,category) VALUES(?1,'rust',0,1,'cargo',?2,'broken','manifest')", params![workspace, identity.as_slice()]).unwrap();
            assert!(matches!(
                super::super::availability::rust_unit_availability(&c, &snapshot, &child).unwrap(),
                Some(super::super::RustUnitAvailability::Unknown)
            ));
            assert!(
                matches!(rust_selected_units_known(&c, &snapshot).unwrap(), RustSelectedUnitsPublication::Published { partial, discovery_complete: false } if partial == [child])
            );
            assert!(
                matches!(rust_selected_units_known_for_path(&c, &snapshot, "elsewhere/src/lib.rs").unwrap(), RustSelectedUnitsPublication::Published { partial, discovery_complete: true } if partial == [child])
            );
            return;
        }
        // A discovered eligible child without a summary remains unpublished.
        w.execute("INSERT INTO main.rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES (?1,'rust',0,?2,1,1)",params![workspace,child.as_slice()]).unwrap();
        assert!(
            matches!(rust_selected_units_known(&c,&snapshot).unwrap(),RustSelectedUnitsPublication::Unpublished(keys) if keys==[child])
        );
        assert!(
            c.prepare("PRAGMA foreign_key_check")
                .unwrap()
                .query([])
                .unwrap()
                .next()
                .unwrap()
                .is_none()
        );
        after_setup(&c, &w, &snapshot, &workspace, &child);
    }

    fn check_retained_withdrawal(
        c: &Connection,
        w: &Connection,
        snapshot: &WorkspaceSnapshotId,
        workspace: &str,
        child: &[u8; 32],
    ) {
        w.execute("INSERT OR IGNORE INTO main.rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES (?1,'rust',0,?2,1,1)", params![workspace, child.as_slice()]).unwrap();
        w.execute("INSERT INTO main.resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) SELECT 2,lang,unit_kind,?1,?2,producer_epoch,derivation_identity,complete,?2,publication_state FROM main.resolution_unit_summaries WHERE summary_id=1", params![child.as_slice(), [5u8;32].as_slice()]).unwrap();
        w.execute("INSERT INTO main.resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES (?1,'rust',0,?2,1,2)",params![workspace,child.as_slice()]).unwrap();
        w.execute("INSERT INTO main.rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES (?1,'rust',0,?2,1,2)",params![workspace,child.as_slice()]).unwrap();
        w.execute("INSERT INTO main.rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete) SELECT 2,target_kind,'child',edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete FROM main.rust_resolution_unit_summary_contexts WHERE summary_id=1",[]).unwrap();
        w.execute("INSERT INTO main.rust_summary_coordinate_families SELECT 2, family, list_digest FROM main.rust_summary_coordinate_families WHERE summary_id=1", []).unwrap();
        crate::analyzer::store::fill_selected_rust_units(c).unwrap();
        assert!(matches!(
            super::super::availability::rust_unit_availability(c, snapshot, child).unwrap(),
            Some(super::super::RustUnitAvailability::Published { .. })
        ));
        w.execute(
            "DELETE FROM main.rust_resolution_unit_summary_contexts WHERE summary_id=2",
            [],
        )
        .unwrap();
        let corrupt =
            super::super::availability::rust_unit_availability(c, snapshot, child).unwrap_err();
        assert!(corrupt.is_corrupt(), "{corrupt:?}");
        w.execute("INSERT INTO main.rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete) SELECT 2,target_kind,'child',edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete FROM main.rust_resolution_unit_summary_contexts WHERE summary_id=1",[]).unwrap();
        // Attach a blob after selection so the production replacement hook can
        // withdraw this retained publication without refilling the selection.
        w.execute(
            "INSERT INTO main.blobs(id,blob_oid,lang) VALUES (1,'1677600000000000000000000000000000000000','rust')",
            [],
        )
        .unwrap();
        w.execute("INSERT INTO main.resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES (2,0,1,'child/src/lib.rs','root')", []).unwrap();
        crate::analyzer::store::unit_summaries::withdraw_versions_of_replaced_blob(
            w,
            "1677600000000000000000000000000000000000",
            "rust",
            crate::analyzer::store::ParseVariant::Empty,
        )
        .unwrap();
        let state = super::super::availability::rust_unit_availability(c, snapshot, child).unwrap();
        assert!(
            matches!(state, Some(super::super::RustUnitAvailability::Unpublished)),
            "{state:?}"
        );
        let err = rust_unit_inputs(c, snapshot, child).unwrap_err();
        assert!(err.is_stale_resolution() && !err.is_corrupt(), "{err:?}");
        let err = state
            .unwrap()
            .require_published_or_stale(child)
            .unwrap_err();
        assert!(err.is_stale_resolution() && !err.is_corrupt(), "{err:?}");
        w.execute("INSERT INTO main.resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES (?1,'rust',0,?2,1,2)",params![workspace,child.as_slice()]).unwrap();
        w.execute("INSERT INTO main.rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES (?1,'rust',0,?2,1,2)",params![workspace,child.as_slice()]).unwrap();
        w.execute(
            "DELETE FROM main.resolution_unit_summary_members WHERE summary_id=2",
            [],
        )
        .unwrap();
        crate::analyzer::store::fill_selected_rust_units(c).unwrap();
        assert!(matches!(
            super::super::availability::rust_unit_availability(c, snapshot, child).unwrap(),
            Some(super::super::RustUnitAvailability::Published { complete: true, .. })
        ));
        c.execute_batch("PRAGMA ignore_check_constraints=ON; INSERT INTO temp.selected_rust_roster_bindings(unit_key,eligible) VALUES(x'01',0); PRAGMA ignore_check_constraints=OFF;").unwrap();
        let error =
            super::super::availability::rust_published_units_availability(c, snapshot).unwrap_err();
        assert!(error.is_corrupt(), "{error:?}");
        c.execute(
            "DELETE FROM temp.selected_rust_roster_bindings WHERE unit_key=x'01'",
            [],
        )
        .unwrap();
    }

    #[test]
    #[hardwon(
        "#12820: a dependency on an intentionally unavailable Rust target made selected units unpublished"
    )]
    fn selected_known_units_handles_intentionally_unavailable_child_availability() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("cache.db");
        let _store = AnalyzerStore::open_persistent(&path).unwrap();
        let w = crate::cache_db::open_unified_connection(&path).unwrap();
        let c = crate::cache_db::open_unified_connection(&path).unwrap();
        crate::analyzer::store::ensure_revisioned_workspace_views(&c).unwrap();
        let workspace = "a".repeat(64);
        c.execute(
            "INSERT INTO temp.selected_workspace_revisions VALUES (?1,'rust',0,1)",
            [&workspace],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.analysis_epochs(lang,epoch,generation) VALUES ('rust','epoch',0)",
            [],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.resolution_producer_epochs VALUES ('rust','epoch')",
            [],
        )
        .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: crate::analyzer::store::WorkspaceId(workspace.clone()),
            lang: "rust".into(),
            generation: crate::analyzer::store::GenerationId(0),
            revision: 1,
        };
        let parent = [b'p'; 32];
        let child = [b'c'; 32];
        let summary_identity = rust_unit_summary_derivation_identity();
        let crate_identity = crate::analyzer::store::rust_crates::derivation_identity();
        w.execute(
            "INSERT INTO main.resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES (1,'rust','rust_crate',?1,?2,'epoch',?3,1,?2,'complete')",
            params![
                parent.as_slice(),
                [2u8; 32].as_slice(),
                summary_identity.as_slice()
            ],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES (?1,'rust',0,?2,1,1)",
            params![workspace, parent.as_slice()],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES (?1,'rust',0,?2,1,1)",
            params![workspace, parent.as_slice()],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete) VALUES (1,'lib','parent','2021','std',jsonb('[]'),1,0,1)",
            [],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.resolution_unit_summary_dependencies VALUES (1,0,?1,?2,'workspace',NULL)",
            params![child.as_slice(), [3u8; 32].as_slice()],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.workspace_revisions(workspace_id,lang,generation,revision) VALUES (?1,'rust',0,1),(?1,'rust',0,2)",
            [&workspace],
        )
        .unwrap();
        for roster in ["cargo", "detached"] {
            w.execute(
                "INSERT INTO main.rust_unit_manifest_binding_receipts(workspace_id,lang,generation,revision,roster,derivation_identity,discovery_complete) VALUES (?1,'rust',0,1,?2,?3,1)",
                params![workspace, roster, summary_identity.as_slice()],
            )
            .unwrap();
        }
        w.execute(
            "INSERT INTO main.workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,input_kind,valid_from,valid_until,file_present) VALUES (1,?1,'rust',0,'child/Cargo.toml',?2,'configuration',1,NULL,1)",
            params![workspace, "0".repeat(40)],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.rust_package_route_versions(route_set_id,workspace_id,generation,manifest_path,manifest_file_version_id,valid_from,valid_until,derivation_identity,input_digest,output_digest) VALUES (1,?1,0,'child/Cargo.toml',1,1,NULL,?2,?3,?4)",
            params![
                workspace,
                crate_identity.as_slice(),
                [5u8; 32].as_slice(),
                [6u8; 32].as_slice()
            ],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.rust_package_unavailable_targets(route_set_id,unit_key,target_kind,target_name,declared_root,normalized_workspace_root,configuration_digest,reason) VALUES (1,?1,'lib','child','../shared.rs',NULL,?2,'outside_package_unsupported')",
            params![child.as_slice(), [7u8; 32].as_slice()],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.rust_crate_reconciliations(workspace_id,generation,revision,derivation_identity) VALUES (?1,0,1,?2)",
            params![workspace, crate_identity.as_slice()],
        )
        .unwrap();

        w.execute(
            "INSERT INTO main.workspace_heads(workspace_id,lang,generation,revision)
             VALUES (?1,'rust',0,2)",
            [&workspace],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible) VALUES (?1,'rust',0,?2,1,1),(?1,'rust',0,?3,1,0)",
            params![workspace, parent.as_slice(), child.as_slice()],
        )
        .unwrap();
        w.execute(
            "UPDATE main.rust_unit_manifest_bindings SET manifest_file_version_id=1 WHERE unit_key=?1",
            [child.as_slice()],
        )
        .unwrap();
        w.execute(
            "INSERT INTO main.rust_summary_coordinate_families VALUES(1,'placement_impl',?1)",
            [super::super::super::surface_relations::surface_list_digest("rust").as_slice()],
        )
        .unwrap();
        crate::analyzer::store::fill_selected_rust_units(&c).unwrap();
        let file_availability = || {
            super::super::rust_file_unit_availability_all(&c, &snapshot, "child/src/lib.rs")
                .unwrap()
        };
        use super::super::{RustFileUnitAvailabilityEntry as Entry, RustUnitAvailability};
        assert!(matches!(file_availability().as_slice(), [
            (key, Entry::Available(RustUnitAvailability::IntentionallyUnavailable { .. }))
        ] if *key == child));
        // The strict lookup sees the owner's unavailable dependency. The
        // glob lookup leaves that dependency to the consulted-unit receipts.
        w.execute(
            "INSERT INTO main.resolution_unit_summary_members
             (summary_id, member_ordinal, rel_path, source_role)
             VALUES (1, 0, 'parent/src/lib.rs', 'root')",
            [],
        )
        .unwrap();
        assert!(matches!(
            super::super::rust_file_unit_availability(&c, &snapshot, "parent/src/lib.rs")
                .unwrap()
                .as_slice(),
            [(key, RustUnitAvailability::IntentionallyUnavailable { .. })] if *key == child
        ));
        let direct = || {
            super::super::rust_file_unit_availability_all(&c, &snapshot, "parent/src/lib.rs")
                .unwrap()
        };
        assert!(direct().is_empty());

        // (1) Current intentionally-unavailable child is not reported unpublished.
        assert!(
            matches!(
                rust_selected_units_known(&c, &snapshot).unwrap(),
                RustSelectedUnitsPublication::Published { partial, .. } if partial.is_empty()
            ),
            "current intentionally-unavailable child must yield Published"
        );

        // (2) Non-current manifest makes availability Stale -> Unpublished([child]).
        w.execute(
            "UPDATE main.workspace_file_versions SET valid_from=2 WHERE file_version_id=1",
            [],
        )
        .unwrap();
        assert!(
            matches!(
                rust_selected_units_known(&c, &snapshot).unwrap(),
                RustSelectedUnitsPublication::Unpublished(keys) if keys == [child]
            ),
            "a stale carrier manifest for the unavailable child must yield Unpublished([child])"
        );

        assert!(
            matches!(file_availability().as_slice(), [
            (key, Entry::Available(RustUnitAvailability::Stale))
        ] if *key == child),
            "a non-head selection must not treat a stale carrier as absent"
        );

        // Restore current manifest, then (3) remove reconciliation row -> Unpublished([child]).
        w.execute(
            "UPDATE main.workspace_file_versions SET valid_from=1 WHERE file_version_id=1",
            [],
        )
        .unwrap();
        w.execute("DELETE FROM main.rust_crate_reconciliations", [])
            .unwrap();
        assert!(
            matches!(
                rust_selected_units_known(&c, &snapshot).unwrap(),
                RustSelectedUnitsPublication::Unpublished(keys) if keys == [child]
            ),
            "missing reconciliation row for unavailable child must yield Unpublished([child])"
        );

        // Neither failure has a target claim for this path. The live summary
        // membership itself must keep both failures visible to the glob reader.
        w.execute(
            "UPDATE main.resolution_unit_summaries SET derivation_identity=zeroblob(32)
             WHERE summary_id=1",
            [],
        )
        .unwrap();
        assert!(matches!(direct().as_slice(), [
            (key, Entry::Available(RustUnitAvailability::Stale))
        ] if *key == parent));
        w.execute(
            "DELETE FROM main.rust_resolution_unit_summary_versions WHERE summary_id=1",
            [],
        )
        .unwrap();
        assert!(matches!(direct().as_slice(), [
            (key, Entry::Available(RustUnitAvailability::Unpublished))
        ] if *key == parent));

        assert!(
            c.prepare("PRAGMA foreign_key_check")
                .unwrap()
                .query([])
                .unwrap()
                .next()
                .unwrap()
                .is_none()
        );
    }
}
