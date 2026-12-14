//! Root reference endpoints from settled Rust bindings and the selected file interior.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::rc::Rc;
use std::sync::LazyLock;

use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};
use rusqlite::{Connection, OptionalExtension, params};

use super::{Result, StoreError, WorkspaceSnapshotId, rust_feature_projections, sealed_families};

#[path = "rust_placement_root_routes_incremental.rs"]
mod incremental;

#[cfg(test)]
#[path = "rust_placement_root_routes_state_tests.rs"]
mod state_tests;

#[cfg(any(test, feature = "test-support"))]
type RootRouteMeasurements = HashMap<usize, (std::sync::Weak<()>, Vec<(UnitKey, String)>)>;

#[cfg(any(test, feature = "test-support"))]
static ROOT_ROUTE_MEASUREMENTS: LazyLock<std::sync::Mutex<RootRouteMeasurements>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

#[cfg(any(test, feature = "test-support"))]
pub(super) fn take_rust_root_route_measurements_for_test(
    conn_key: usize,
    lifetime: std::sync::Weak<()>,
) -> Vec<(UnitKey, String)> {
    let mut records = ROOT_ROUTE_MEASUREMENTS.lock().unwrap();
    records.retain(|_, (owner, _)| owner.strong_count() > 0);
    if let Some((owner, collected)) = records.get_mut(&conn_key)
        && std::sync::Weak::ptr_eq(owner, &lifetime)
    {
        return std::mem::take(collected);
    }
    records.insert(conn_key, (lifetime, Vec::new()));
    Vec::new()
}

#[cfg(any(test, feature = "test-support"))]
fn record_root_route_measurement(conn_key: usize, unit: UnitKey, path: &str) {
    if let Some((owner, records)) = ROOT_ROUTE_MEASUREMENTS.lock().unwrap().get_mut(&conn_key)
        && owner.strong_count() > 0
    {
        records.push((unit, path.to_owned()));
    }
}

#[cfg(test)]
#[test]
fn root_route_measurements_are_isolated_by_store() {
    let first = super::AnalyzerStore::open_ephemeral().unwrap();
    let second = super::AnalyzerStore::open_ephemeral().unwrap();
    assert!(
        first
            .take_rust_root_route_measurements_for_test()
            .is_empty()
    );
    assert!(
        second
            .take_rust_root_route_measurements_for_test()
            .is_empty()
    );
    record_root_route_measurement(first.conn.conn_key(), [1; 32], "first.rs");
    record_root_route_measurement(second.conn.conn_key(), [2; 32], "second.rs");
    assert_eq!(
        first.take_rust_root_route_measurements_for_test(),
        vec![([1; 32], "first.rs".into())]
    );
    assert_eq!(
        second.take_rust_root_route_measurements_for_test(),
        vec![([2; 32], "second.rs".into())]
    );
}

type UnitKey = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UnitContext {
    summary: i64,
    edition_2015: bool,
}

type UnitWitnesses = BTreeMap<UnitKey, Option<UnitContext>>;

pub(super) static RUST_SURFACE_LIST: LazyLock<[u8; 32]> =
    LazyLock::new(|| super::surface_relations::surface_list_digest("rust"));

pub(super) fn placements_sql() -> String {
    let verified =
        super::surface_relations::rust_member_attachment_equals_sql("member", "attached", "?5");
    let current = super::surface_relations::current_surface_sql("surface", "attached");
    PLACEMENTS_SQL
        .replace(":verified_member", &verified)
        .replace(":current_surface", &current)
}

pub(super) fn placements_by_path_sql() -> String {
    // Seek this member first, then only its placements. The unscoped query
    // remains the bulk path for a newly selected owner.
    placements_sql()
        .replace(
            "FROM resolution_unit_summary_placements placement",
            "FROM resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_path
CROSS JOIN resolution_unit_summary_placements placement INDEXED BY resolution_unit_summary_placements_member USING(summary_id,member_ordinal)",
        )
        .replace("JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)\n", "")
        .replace("WHERE placement.summary_id=?1", "WHERE placement.summary_id=?1 AND member.rel_path=?6")
}

const PLACEMENTS_SQL: &str = r#"
SELECT member.rel_path, attached.id, placement.member_ordinal,
       attributes.module_path, member.source_role, attributes.placement, attributes.source_kind,
       placement.scope_surface_ordinal, interior.interior_digest, scope.ordinal,
       container.parent_container_path, manifest.publication_state
FROM resolution_unit_summary_placements placement
LEFT JOIN rust_resolution_unit_summary_placement_attributes_surface attributes
 USING(summary_id,container_path,member_ordinal)
JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
JOIN resolution_unit_summary_containers container USING(summary_id,container_path)
LEFT JOIN main.workspace_file_versions file INDEXED BY idx_workspace_file_versions_snapshot_kind
 ON file.workspace_id=?2 AND file.lang='rust' AND file.generation=?3
 AND file.input_kind='source' AND file.rel_path=member.rel_path
 AND file.valid_from<=?4 AND (file.valid_until IS NULL OR ?4<file.valid_until)
LEFT JOIN main.blobs attached ON attached.blob_oid=file.blob_oid
 AND attached.lang=file.lang AND attached.generation=file.generation AND attached.parse_variant=x''
 AND :verified_member
LEFT JOIN resolution_fragment_interiors interior
 ON interior.blob_id=attached.id AND interior.publication_state='complete'
 AND interior.producer_epoch=(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust')
LEFT JOIN source_fact_manifests manifest ON manifest.blob_id=attached.id
LEFT JOIN surface_sets surface ON surface.blob_id=attached.id AND surface.list_digest=?5 AND :current_surface
LEFT JOIN surface_ids dense ON dense.set_id=surface.set_id AND dense.id_space=7
 AND dense.surface_ordinal=placement.scope_surface_ordinal
LEFT JOIN source_rust_module_scopes scope ON scope.blob_id=attached.id AND scope.ordinal=dense.dense_id
WHERE placement.summary_id=?1
 AND (attributes.placement IS NULL OR attributes.placement<>'enum_declaration')
ORDER BY member.rel_path,placement.member_ordinal,attributes.module_path
"#;

// The inner-scope exclusion matches rust_crate_root_sources.sql. Inactive
// module bodies are excluded from an enclosing module as well.
#[cfg(test)]
const SOURCE_ROUTES: &str = r#"
SELECT terminal.path_key,terminal.reference_source_site,terminal.terminal_spelling,site.namespace,
       COALESCE(anchor.identity_digest=?3,0),segment.segment,
       CASE WHEN site.namespace='macro' THEN (
         SELECT invocation.invocation_occurrence_id FROM source_rust_item_macro_expansions invocation
         WHERE invocation.blob_id=terminal.blob_id
          AND invocation.invocation_start_byte<=terminal.reference_start_byte
          AND terminal.reference_end_byte<=invocation.invocation_end_byte
         ORDER BY invocation.invocation_end_byte-invocation.invocation_start_byte,
                  invocation.invocation_occurrence_id LIMIT 1
       ) END
FROM source_fact_manifests manifest
JOIN source_rust_module_scopes scope ON scope.blob_id=manifest.blob_id AND scope.ordinal=?2
LEFT JOIN source_rust_module_declarations declaration
 ON declaration.blob_id=scope.blob_id AND declaration.declaration_id=scope.declaration_id
CROSS JOIN resolution_root_route_segments terminal ON terminal.blob_id=manifest.blob_id
 AND terminal.terminal_spelling IS NOT NULL
JOIN resolution_semantic_sites site ON site.blob_id=terminal.blob_id AND site.source_site=terminal.reference_source_site
JOIN resolution_paths path ON path.blob_id=terminal.blob_id AND path.path=terminal.path_key
LEFT JOIN resolution_semantic_catalog anchor ON anchor.blob_id=path.blob_id
 AND anchor.local_key=json_extract(path.end_fixed_key,'$[0][0]')
LEFT JOIN resolution_root_route_segments segment ON segment.blob_id=terminal.blob_id
 AND segment.path_key=terminal.path_key AND segment.position<terminal.position
WHERE manifest.blob_id=?1 AND manifest.publication_state='complete'
 AND terminal.reference_start_byte>=COALESCE(declaration.body_start_byte,0)
 AND terminal.reference_end_byte<=COALESCE(declaration.body_end_byte,manifest.source_bytes)
 AND NOT EXISTS(
  SELECT 1 FROM source_rust_module_scopes inner_scope
  JOIN source_rust_module_declarations inner_decl
    ON inner_decl.blob_id=inner_scope.blob_id AND inner_decl.declaration_id=inner_scope.declaration_id
  WHERE inner_scope.blob_id=scope.blob_id AND inner_scope.ordinal<>scope.ordinal
    AND inner_decl.body_start_byte>=COALESCE(declaration.body_start_byte,0)
    AND inner_decl.body_end_byte<=COALESCE(declaration.body_end_byte,manifest.source_bytes)
    AND terminal.reference_start_byte>=inner_decl.body_start_byte
    AND terminal.reference_end_byte<=inner_decl.body_end_byte)
ORDER BY terminal.path_key,segment.position
"#;

pub(super) const ALTERNATIVES: &str = r#"
SELECT alternative.target_unit_key,alternative.target_module_path,alternative.target_name,
       alternative.visibility,alternative.restricted_module_path
FROM rust_resolution_unit_summary_binding_owners owner
CROSS JOIN rust_resolution_unit_summary_binding_names name USING(summary_id,owner_handle)
CROSS JOIN rust_resolution_unit_summary_binding_alternatives alternative INDEXED BY rust_summary_alternatives_owner
 USING(summary_id,owner_handle,namespace,name)
WHERE owner.summary_id=?1 AND owner.kind='module' AND owner.module_path=?2
 AND name.name=?3 AND name.namespace=?4
"#;

// A module can have a nonzero native scope, especially an inline module.
// Translate the old placement on its derived-from member because the published
// import routes still carry that member's native binder ordinal.
const MODULE_IMPORT_SCOPES: &str = r#"
WITH module_import_scopes AS (
 SELECT p.member_ordinal, member.blob_id, scope.resolution_scope
 FROM resolution_unit_summary_placements p
 JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
 JOIN surface_sets surface ON surface.blob_id=member.blob_id AND surface.list_digest=?3
 JOIN surface_ids dense ON dense.set_id=surface.set_id AND dense.id_space=7
  AND dense.surface_ordinal=p.scope_surface_ordinal
 JOIN source_rust_module_scopes scope ON scope.blob_id=member.blob_id AND scope.ordinal=dense.dense_id
 WHERE p.summary_id=?1 AND p.container_path=CASE ?2 WHEN 'crate' THEN '' ELSE ?2 END
)
"#;

pub(super) static EXPORTS_AND_IMPORTS: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{MODULE_IMPORT_SCOPES} {}",
        r#"
SELECT COALESCE(target_unit_key,?6),COALESCE(target_module_path,module_path),
       COALESCE(target_name,name),visibility,restricted_module_path
FROM rust_resolution_unit_summary_exports_surface
WHERE summary_id=?1 AND module_path=?2 AND name=?4 AND namespace=?5 AND origin<>'glob_reexport'
UNION
SELECT target_unit_key,target_module_path,target_name,visibility,restricted_module_path
FROM rust_resolution_unit_summary_reexport_routes
WHERE summary_id=?1 AND module_path=?2 AND bound_name=?4 AND ?5='type'
UNION
SELECT route.target_unit_key,route.target_module_path,route.target_name,
       CASE effective.visibility_kind WHEN 'module' THEN 'restricted' ELSE effective.visibility_kind END,
       effective.visibility_module_path
FROM rust_resolution_unit_summary_import_routes route
JOIN module_import_scopes scope ON scope.member_ordinal=route.member_ordinal
 AND scope.resolution_scope=route.binder_scope
JOIN rust_resolution_unit_summary_effective_bindings effective
 INDEXED BY rust_resolution_unit_summary_effective_bindings_module_name
 ON effective.summary_id=route.summary_id AND effective.member_ordinal=route.member_ordinal
 AND effective.source_import_id=route.import_id AND effective.name=route.bound_name
 AND effective.namespace=route.namespace AND effective.module_path=route.module_path
 AND effective.target_unit_key=route.target_unit_key AND effective.target_module_path=route.target_module_path
 AND effective.target_name=route.target_name AND effective.binder_scope=route.binder_scope
WHERE route.summary_id=?1 AND route.module_path=?2 AND route.bound_name=?4
 AND route.namespace=?5
"#
    )
});

pub(super) static GLOBS: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{MODULE_IMPORT_SCOPES} {}",
        r#"
SELECT target_unit_key,target_module_path,visibility,restricted_module_path
FROM rust_resolution_unit_summary_glob_reexport_routes WHERE summary_id=?1 AND module_path=?2
UNION
SELECT target_unit_key,target_module_path,'private',NULL
-- SQLite never reorders CROSS JOIN, so this loop order does not depend on sqlite_stat1.
FROM module_import_scopes scope
CROSS JOIN rust_resolution_unit_summary_glob_imports route
WHERE scope.member_ordinal=route.member_ordinal
 AND scope.resolution_scope=route.binder_scope
 AND route.summary_id=?1 AND route.module_path=?2
"#
    )
});

// Start from both ownership paths. A carried summary can be selected after
// the revision stopped mounting its original member blob.
const BLOB_PUBLICATION_KEYS: &str = r#"
 SELECT publication.workspace_id,publication.lang,publication.generation,publication.revision
 FROM blobs blob
 CROSS JOIN workspace_file_versions file INDEXED BY idx_workspace_file_versions_blob_root
  ON file.blob_oid=blob.blob_oid AND file.lang=blob.lang AND file.generation=blob.generation
  AND file.input_kind='source'
 CROSS JOIN rust_placement_root_route_publications publication
  ON publication.workspace_id=file.workspace_id AND publication.lang=file.lang
  AND publication.generation=file.generation AND publication.revision>=file.valid_from
  AND (file.valid_until IS NULL OR publication.revision<file.valid_until)
 WHERE blob.id=?1
 UNION
 SELECT publication.workspace_id,publication.lang,publication.generation,publication.revision
 FROM resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_blob
 CROSS JOIN resolution_unit_summary_versions version INDEXED BY resolution_unit_summary_versions_summary
  ON version.summary_id=member.summary_id
 CROSS JOIN rust_placement_root_route_publications publication
  ON publication.workspace_id=version.workspace_id AND publication.lang=version.lang
  AND publication.generation=version.generation AND publication.revision>=version.valid_from
  AND (version.valid_until IS NULL OR publication.revision<version.valid_until)
 WHERE member.blob_id=?1 AND version.lang='rust'
 UNION
 SELECT publication.workspace_id,publication.lang,publication.generation,publication.revision
 FROM resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_blob
 CROSS JOIN rust_placement_root_route_selections selection INDEXED BY rust_placement_root_route_selections_product
  ON selection.summary_id=member.summary_id
 CROSS JOIN rust_placement_root_route_publications publication
  ON publication.workspace_id=selection.workspace_id AND publication.lang=selection.lang
  AND publication.generation=selection.generation AND publication.revision>=selection.valid_from
  AND (selection.valid_until IS NULL OR publication.revision<selection.valid_until)
 WHERE member.blob_id=?1
"#;

const REVOKE_BLOB_PUBLICATIONS: &str = "DELETE FROM rust_placement_root_route_publications
 WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4";

/// Revoke coverage before a repair changes a mounted blob or withdraws
/// summaries derived from it. Discard that blob's placement products as well.
pub(super) fn revoke_blob(conn: &Connection, blob: i64) -> Result<()> {
    let _cascade = super::sealed_families::CascadeDelete::new(conn);
    let select = || -> rusqlite::Result<Vec<(String, String, i64, i64)>> {
        let mut statement = conn.prepare_cached(BLOB_PUBLICATION_KEYS)?;
        let rows = statement.query_map([blob], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
    };
    #[cfg(any(test, feature = "test-support"))]
    let keys = super::test_support::with_blob_summary_invalidation_prepare_audit_scope(select)?;
    #[cfg(not(any(test, feature = "test-support")))]
    let keys = select()?;
    let revoke = || -> rusqlite::Result<()> {
        let mut statement = sealed_families::prepare_cached(conn, REVOKE_BLOB_PUBLICATIONS)?;
        for (workspace, lang, generation, revision) in keys {
            statement.execute(params![workspace, lang, generation, revision])?;
        }
        Ok(())
    };
    #[cfg(any(test, feature = "test-support"))]
    super::test_support::with_blob_summary_invalidation_prepare_audit_scope(revoke)?;
    #[cfg(not(any(test, feature = "test-support")))]
    revoke()?;
    let delete_sql = "DELETE FROM rust_placement_root_route_seals WHERE blob_id=?1";
    let delete = || sealed_families::prepare_cached(conn, delete_sql)?.execute([blob]);
    #[cfg(any(test, feature = "test-support"))]
    super::test_support::with_blob_cascade_prepare_audit_scope(delete)?;
    #[cfg(not(any(test, feature = "test-support")))]
    delete()?;
    Ok(())
}

/// A changed input or selected summary invalidates certificates from this
/// revision onward. The uncertified intervals are harmless and can be reused
/// by incremental installation; leaving them alone also preserves the exact
/// predecessor intervals needed by candidate rollback.
pub(super) fn revoke_from(conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
    let _cascade = super::sealed_families::CascadeDelete::new(conn);
    sealed_families::prepare_cached(
        conn,
        "DELETE FROM rust_placement_root_route_publications
         WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision>=?3",
    )?
    .execute(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision
    ])?;
    Ok(())
}

#[cfg(test)]
mod revoke_interval_tests {
    use super::*;

    fn fixture() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.execute_batch(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,printf('%040x',1),'rust'),(2,printf('%040x',2),'rust');
             INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
             VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete');
             INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
             VALUES(1,0,1,'src/lib.rs','declared');
             INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
             VALUES(printf('%064x',1),'rust',0,1),(printf('%064x',1),'rust',0,2),
                   (printf('%064x',1),'rust',0,3),(printf('%064x',2),'rust',0,1);
             INSERT INTO rust_placement_root_route_seals
             VALUES(1,'src/lib.rs',2,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,0);
             INSERT INTO rust_placement_root_route_selections VALUES
             (printf('%064x',1),'rust',0,zeroblob(32),'src/lib.rs',1,2,1,2,zeroblob(32)),
             (printf('%064x',1),'rust',0,zeroblob(32),'src/lib.rs',2,3,1,2,zeroblob(32)),
             (printf('%064x',2),'rust',0,zeroblob(32),'src/lib.rs',1,NULL,1,2,zeroblob(32));
             INSERT INTO rust_placement_root_route_publications
             SELECT workspace_id,lang,generation,revision,0,zeroblob(32),zeroblob(32),1 FROM workspace_revisions;",
        ).unwrap();
        conn
    }

    #[test]
    fn repair_revokes_covered_certificates_for_original_member_without_versions() {
        let conn = fixture();
        revoke_blob(&conn, 1).unwrap();
        let certificates: Vec<(String, i64)> = conn.prepare("SELECT workspace_id,revision FROM rust_placement_root_route_publications ORDER BY workspace_id,revision").unwrap().query_map([], |r| Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(certificates, vec![(format!("{:064x}", 1), 3)]);
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM rust_placement_root_route_selections",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            3
        );
    }

    #[test]
    fn forward_revoke_keeps_interval_boundaries_for_candidate_rollback() {
        let conn = fixture();
        conn.execute_batch(
            "CREATE TRIGGER no_selection_update BEFORE UPDATE ON rust_placement_root_route_selections BEGIN SELECT RAISE(ABORT,'selection updated'); END;
             CREATE TRIGGER no_selection_delete BEFORE DELETE ON rust_placement_root_route_selections BEGIN SELECT RAISE(ABORT,'selection deleted'); END;
             CREATE TRIGGER no_selection_insert BEFORE INSERT ON rust_placement_root_route_selections BEGIN SELECT RAISE(ABORT,'selection inserted'); END;",
        ).unwrap();
        let before: Vec<(i64, Option<i64>)> = conn.prepare("SELECT valid_from,valid_until FROM rust_placement_root_route_selections WHERE workspace_id=printf('%064x',1) ORDER BY valid_from").unwrap().query_map([], |r| Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId(format!("{:064x}", 1)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 2,
        };
        revoke_from(&conn, &snapshot).unwrap();
        let after: Vec<(i64, Option<i64>)> = conn.prepare("SELECT valid_from,valid_until FROM rust_placement_root_route_selections WHERE workspace_id=printf('%064x',1) ORDER BY valid_from").unwrap().query_map([], |r| Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(after, before);
        let revisions: Vec<i64> = conn.prepare("SELECT revision FROM rust_placement_root_route_publications WHERE workspace_id=printf('%064x',1) ORDER BY revision").unwrap().query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(revisions, vec![1]);
    }
}

pub(super) static EXTERNS: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{MODULE_IMPORT_SCOPES} {}",
        r#"
, aliases AS (
 SELECT DISTINCT route.target_unit_key
 FROM rust_resolution_unit_summary_import_routes route
 JOIN module_import_scopes scope ON scope.member_ordinal=route.member_ordinal
  AND scope.resolution_scope=route.binder_scope
 JOIN source_rust_import_targets source ON source.blob_id=scope.blob_id
  AND source.ordinal=route.route_ordinal AND source.source_import_id=route.import_id
 WHERE route.summary_id=?1 AND route.module_path=?2 AND route.bound_name=?4
  AND route.namespace='type' AND source.is_extern_crate=1
)
SELECT target_unit_key FROM aliases
UNION
SELECT dependency.dependency_unit_key
FROM rust_unit_summary_dependency_names name
JOIN resolution_unit_summary_dependencies dependency USING(summary_id,dependency_ordinal)
WHERE name.summary_id=?1 AND name.extern_name=?4 AND dependency.boundary='workspace'
 AND NOT EXISTS(SELECT 1 FROM aliases)
"#
    )
});

pub(super) const STRONG_TYPE_NAME: &str = r#"
SELECT 1 FROM rust_resolution_unit_summary_binding_owners owner
CROSS JOIN rust_resolution_unit_summary_binding_alternatives alternative INDEXED BY rust_summary_alternatives_owner
 USING(summary_id,owner_handle)
WHERE owner.summary_id=?1 AND owner.kind='module' AND owner.module_path=?2
 AND alternative.name=?3 AND alternative.namespace='type' AND alternative.origin<>'glob'
UNION ALL
SELECT 1 FROM rust_resolution_unit_summary_exports_surface
WHERE summary_id=?1 AND module_path=?2 AND name=?3 AND namespace='type' AND origin<>'glob_reexport'
"#;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Module {
    unit: UnitKey,
    path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Endpoint {
    module: Module,
    name: String,
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct Binding {
    endpoint: Endpoint,
    visibility: String,
    restriction: Option<String>,
}

fn binding(row: &rusqlite::Row<'_>) -> rusqlite::Result<Binding> {
    binding_at(row, 0)
}

/// The five binding columns that start at `first`.
fn binding_at(row: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<Binding> {
    Ok(Binding {
        endpoint: Endpoint {
            module: Module {
                unit: row.get(first)?,
                path: row.get(first + 1)?,
            },
            name: row.get(first + 2)?,
        },
        visibility: row.get(first + 3)?,
        restriction: row.get(first + 4)?,
    })
}

/// A wildcard edge out of a module and the visibility its importers see it with.
#[derive(Debug, PartialEq, Eq, Hash)]
struct Glob {
    target: Module,
    visibility: String,
    restriction: Option<String>,
}

/// The four glob columns that start at `first`.
fn glob_at(row: &rusqlite::Row<'_>, first: usize) -> rusqlite::Result<Glob> {
    Ok(Glob {
        target: Module {
            unit: row.get(first)?,
            path: row.get(first + 1)?,
        },
        visibility: row.get(first + 2)?,
        restriction: row.get(first + 3)?,
    })
}

fn visible(
    requester: &Module,
    owner: &Module,
    visibility: &str,
    restriction: Option<&str>,
) -> bool {
    if visibility == "public" {
        return true;
    }
    if requester.unit != owner.unit {
        return false;
    }
    let boundary = match visibility {
        "private" => owner.path.as_str(),
        "crate" => "crate",
        "restricted" => restriction.expect("restricted binding has a scope"),
        _ => unreachable!("unknown Rust binding visibility: {visibility}"),
    };
    requester.path == boundary
        || requester
            .path
            .strip_prefix(boundary)
            .is_some_and(|suffix| suffix.starts_with("::"))
}

// The point statements below are the lookups of the transient overlay, and the
// reference that the publisher's per-summary preload must agree with. Each
// preload statement is the point statement of the same name minus its point
// predicates (module path, name, namespace), which it projects instead.

// Unindexed external bindings do not lead to selected workspace modules. A
// missing explanation or any workspace blocker stays open.
const LISTED: &str = "SELECT name.complete OR (?5
    AND EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_blockers blocker
     WHERE blocker.summary_id=name.summary_id AND blocker.owner_handle=name.owner_handle
      AND blocker.namespace=name.namespace AND blocker.name=name.name)
    AND NOT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_blockers blocker
     WHERE blocker.summary_id=name.summary_id AND blocker.owner_handle=name.owner_handle
      AND blocker.namespace=name.namespace AND blocker.name IN (name.name,'')
      AND blocker.boundary<>'external_declared_unindexed'))
 FROM rust_resolution_unit_summary_binding_owners owner
 JOIN rust_resolution_unit_summary_binding_names name USING(summary_id,owner_handle)
 WHERE owner.summary_id=?1 AND owner.kind='module' AND owner.module_path=?2
 AND name.name=?3 AND name.namespace=?4";

// The blocker verdict is loaded beside `complete`, so that one row answers both
// demands: listed = complete OR (prefix demand AND blocked).
pub(super) const PRELOAD_NAMES: &str = r#"
SELECT owner.module_path,name.name,name.namespace,name.complete,
       EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_blockers blocker
        WHERE blocker.summary_id=name.summary_id AND blocker.owner_handle=name.owner_handle
         AND blocker.namespace=name.namespace AND blocker.name=name.name)
       AND NOT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_blockers blocker
        WHERE blocker.summary_id=name.summary_id AND blocker.owner_handle=name.owner_handle
         AND blocker.namespace=name.namespace AND blocker.name IN (name.name,'')
         AND blocker.boundary<>'external_declared_unindexed')
FROM rust_resolution_unit_summary_binding_owners owner
JOIN rust_resolution_unit_summary_binding_names name USING(summary_id,owner_handle)
WHERE owner.summary_id=?1 AND owner.kind='module'
"#;

pub(super) const PRELOAD_ALTERNATIVES: &str = r#"
SELECT owner.module_path,name.name,name.namespace,
       alternative.target_unit_key,alternative.target_module_path,alternative.target_name,
       alternative.visibility,alternative.restricted_module_path
FROM rust_resolution_unit_summary_binding_owners owner
JOIN rust_resolution_unit_summary_binding_names name USING(summary_id,owner_handle)
JOIN rust_resolution_unit_summary_binding_alternatives alternative USING(summary_id,owner_handle,namespace,name)
WHERE owner.summary_id=?1 AND owner.kind='module'
"#;

// MODULE_IMPORT_SCOPES for every container of a summary. The point statements
// bind the module to its own container. A preload has to keep that pairing:
// each route is joined only to the placements of the container that its own
// module path names, with the same 'crate' to '' translation. Joining a route
// to the placements of any container would let a member placed in another
// module lend its native scopes.
const PRELOAD_IMPORT_SCOPES: &str = r#"
WITH module_import_scopes AS (
 SELECT p.container_path, p.member_ordinal, member.blob_id, scope.resolution_scope
 FROM resolution_unit_summary_placements p
 JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
 JOIN surface_sets surface ON surface.blob_id=member.blob_id AND surface.list_digest=?2
 JOIN surface_ids dense ON dense.set_id=surface.set_id AND dense.id_space=7
  AND dense.surface_ordinal=p.scope_surface_ordinal
 JOIN source_rust_module_scopes scope ON scope.blob_id=member.blob_id AND scope.ordinal=dense.dense_id
 WHERE p.summary_id=?1
)
"#;

pub(super) static PRELOAD_DIRECT: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{PRELOAD_IMPORT_SCOPES} {}",
        r#"
SELECT module_path,name,namespace,COALESCE(target_unit_key,?3),COALESCE(target_module_path,module_path),
       COALESCE(target_name,name),visibility,restricted_module_path
FROM rust_resolution_unit_summary_exports_surface
WHERE summary_id=?1 AND origin<>'glob_reexport'
UNION ALL
SELECT module_path,bound_name,'type',target_unit_key,target_module_path,target_name,visibility,restricted_module_path
FROM rust_resolution_unit_summary_reexport_routes
WHERE summary_id=?1
UNION ALL
SELECT route.module_path,route.bound_name,route.namespace,
       route.target_unit_key,route.target_module_path,route.target_name,
       CASE effective.visibility_kind WHEN 'module' THEN 'restricted' ELSE effective.visibility_kind END,
       effective.visibility_module_path
FROM rust_resolution_unit_summary_import_routes route
JOIN module_import_scopes scope ON scope.member_ordinal=route.member_ordinal
 AND scope.resolution_scope=route.binder_scope
 AND scope.container_path=CASE route.module_path WHEN 'crate' THEN '' ELSE route.module_path END
JOIN rust_resolution_unit_summary_effective_bindings effective
 ON effective.summary_id=route.summary_id AND effective.member_ordinal=route.member_ordinal
 AND effective.source_import_id=route.import_id AND effective.name=route.bound_name
 AND effective.namespace=route.namespace AND effective.module_path=route.module_path
 AND effective.target_unit_key=route.target_unit_key AND effective.target_module_path=route.target_module_path
 AND effective.target_name=route.target_name AND effective.binder_scope=route.binder_scope
WHERE route.summary_id=?1
"#
    )
});

pub(super) static PRELOAD_GLOBS: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{PRELOAD_IMPORT_SCOPES} {}",
        r#"
SELECT module_path,target_unit_key,target_module_path,visibility,restricted_module_path
FROM rust_resolution_unit_summary_glob_reexport_routes WHERE summary_id=?1
UNION ALL
SELECT route.module_path,target_unit_key,target_module_path,'private',NULL
FROM rust_resolution_unit_summary_glob_imports route
JOIN module_import_scopes scope ON scope.member_ordinal=route.member_ordinal
 AND scope.resolution_scope=route.binder_scope
 AND scope.container_path=CASE route.module_path WHEN 'crate' THEN '' ELSE route.module_path END
WHERE route.summary_id=?1
"#
    )
});

const PARENT: &str =
    "SELECT CASE parent_container_path WHEN '' THEN 'crate' ELSE parent_container_path END
 FROM resolution_unit_summary_containers
 WHERE summary_id=?1 AND container_path=?2 AND parent_container_path IS NOT NULL";

pub(super) const PRELOAD_PARENTS: &str = r#"
SELECT container_path,CASE parent_container_path WHEN '' THEN 'crate' ELSE parent_container_path END
FROM resolution_unit_summary_containers
WHERE summary_id=?1 AND parent_container_path IS NOT NULL
"#;

pub(super) const PRELOAD_STRONG_TYPE_NAMES: &str = r#"
SELECT owner.module_path,alternative.name FROM rust_resolution_unit_summary_binding_owners owner
JOIN rust_resolution_unit_summary_binding_alternatives alternative USING(summary_id,owner_handle)
WHERE owner.summary_id=?1 AND owner.kind='module'
 AND alternative.namespace='type' AND alternative.origin<>'glob'
UNION ALL
SELECT module_path,name FROM rust_resolution_unit_summary_exports_surface
WHERE summary_id=?1 AND namespace='type' AND origin<>'glob_reexport'
"#;

const CONTAINER: &str = "SELECT 1 FROM rust_resolution_unit_summary_container_attributes
 WHERE summary_id=?1 AND module_path=?2 AND kind IN ('module','enum')";

pub(super) const PRELOAD_CONTAINERS: &str = r#"
SELECT module_path FROM rust_resolution_unit_summary_container_attributes
WHERE summary_id=?1 AND kind IN ('module','enum')
"#;

// An invocation's callee cannot depend on that invocation's own expansion.
// Keep any other open inventory evidence in scope. The detail compares JSON
// values with `IS` and no affinity (the text "12" is not the integer 12), so
// the statement is never reimplemented: `Authority::gap_open` caches it.
pub(super) const GAP: &str = "SELECT 1 FROM rust_resolution_unit_summary_gaps gap
 WHERE summary_id=?1 AND subject IN (?2,?2 || '::' || ?3)
   AND gap_kind IN ('open_export_inventory','unknown_activation','unplaced_module',
                    'duplicate_placement','unresolved_visibility','unresolved_import','unresolved_reexport')
   AND (gap_kind<>'open_export_inventory' OR ?5 IS NULL
     OR COALESCE(json_array_length(detail,'$.evidence'),0)=0
     OR EXISTS(SELECT 1 FROM json_each(detail,'$.evidence') evidence
       WHERE NOT (evidence.value->>'reason' IS 'UnsupportedMacroGeneratedModule'
         AND evidence.value->>'member_blob' IS ?4
         AND evidence.value->>'invocation_occurrence' IS ?5)))";

type NameKey = (String, String, String);
type PointKey = (i64, String, String, String);
type TraversalKey = (Module, Module, String, String, bool);
type SourceGapKey = (i64, String, String, i64, i64);
type Bindings = Rc<[Binding]>;
type Globs = Rc<[Glob]>;
type Cache<K, V> = RefCell<HashMap<K, V>>;

/// Bytes that a memo entry costs beyond its key and value: the hash table's own
/// slot and control bytes.
const ENTRY_OVERHEAD: usize = 32;

/// How much of its owner's retention budget a memo leases at a time.
const RETENTION_LEASE_BYTES: usize = 1024 * 1024;

/// A byte budget shared by every memo of one authority. `charge` accounts one
/// entry and says whether it fits; an entry that does not fit is simply not
/// remembered, and the caller still returns its complete answer.
///
/// Within the local budget, an authority that has an owner's `RetentionBudget`
/// also leases its bytes from it, a block at a time. The owner may refuse a
/// lease, which refuses the entry; the leases are returned when the meter drops.
struct Meter {
    used: Cell<usize>,
    budget: usize,
    retention: Option<RetentionBudget>,
    leased: Cell<usize>,
    leases: RefCell<Vec<AllocationCharge>>,
}

impl Meter {
    fn new(budget: usize, retention: Option<RetentionBudget>) -> Self {
        Meter {
            used: Cell::new(0),
            budget,
            retention,
            leased: Cell::new(0),
            leases: RefCell::default(),
        }
    }

    fn charge(&self, bytes: usize) -> bool {
        let total = self
            .used
            .get()
            .saturating_add(bytes)
            .saturating_add(ENTRY_OVERHEAD);
        if total > self.budget {
            return false;
        }
        if let Some(retention) = &self.retention
            && total > self.leased.get()
        {
            let block = (total - self.leased.get()).max(RETENTION_LEASE_BYTES);
            let lease = AllocationCharge::acquire(retention, block);
            if !lease.is_charged() {
                return false;
            }
            self.leased.set(self.leased.get() + block);
            self.leases.borrow_mut().push(lease);
        }
        self.used.set(total);
        true
    }
}

fn string_bytes(text: &str) -> usize {
    size_of::<String>() + text.len()
}

fn point_key_bytes(key: &PointKey) -> usize {
    size_of::<i64>() + string_bytes(&key.1) + string_bytes(&key.2) + string_bytes(&key.3)
}

fn name_key_bytes(key: &NameKey) -> usize {
    string_bytes(&key.0) + string_bytes(&key.1) + string_bytes(&key.2)
}

fn binding_bytes(row: &Binding) -> usize {
    size_of::<Binding>()
        + row.endpoint.module.path.len()
        + row.endpoint.name.len()
        + row.visibility.len()
        + row.restriction.as_ref().map_or(0, String::len)
}

fn bindings_bytes(rows: &[Binding]) -> usize {
    2 * size_of::<usize>() + rows.iter().map(binding_bytes).sum::<usize>()
}

fn glob_bytes(row: &Glob) -> usize {
    size_of::<Glob>()
        + row.target.path.len()
        + row.visibility.len()
        + row.restriction.as_ref().map_or(0, String::len)
}

fn globs_bytes(rows: &[Glob]) -> usize {
    2 * size_of::<usize>() + rows.iter().map(glob_bytes).sum::<usize>()
}

fn shared<K: Eq + Hash, T>(rows: HashMap<K, Vec<T>>) -> HashMap<K, Rc<[T]>> {
    rows.into_iter()
        .map(|(key, rows)| (key, Rc::<[T]>::from(rows)))
        .collect()
}

/// Like `shared`, for rows that were deduplicated in sets. Their order is that
/// of the set; a consumer treats a summary's rows as a set.
fn shared_sets<K: Eq + Hash, T: Eq + Hash>(rows: HashMap<K, HashSet<T>>) -> HashMap<K, Rc<[T]>> {
    rows.into_iter()
        .map(|(key, rows)| (key, Rc::<[T]>::from(rows.into_iter().collect::<Vec<_>>())))
        .collect()
}

/// How many rows `each_row` reads between looks at the cancellation token.
const CANCELLATION_ROW_INTERVAL: usize = 256;

/// Calls `visit` for every row of `sql`, until it returns `false` or the token
/// is cancelled. The result says whether every row was visited. The token is
/// looked at before the statement runs and every `CANCELLATION_ROW_INTERVAL`
/// rows.
fn each_row(
    conn: &Connection,
    cancellation: &crate::CancellationToken,
    sql: &str,
    params: impl rusqlite::Params,
    mut visit: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<bool>,
) -> Result<bool> {
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    let mut query = conn.prepare_cached(sql)?;
    let mut rows = query.query(params)?;
    let mut read = 0usize;
    while let Some(row) = rows.next()? {
        read += 1;
        if read.is_multiple_of(CANCELLATION_ROW_INTERVAL) && cancellation.is_cancelled() {
            return Ok(false);
        }
        if !visit(row)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// What reading one summary whole came to.
enum Loaded {
    /// The facts and the estimated bytes they hold.
    Facts(Box<SummaryFacts>, usize),
    /// The rows read passed the budget that was left.
    OverBudget,
    /// The request was cancelled. Nothing about the summary is known.
    Cancelled,
}

/// Everything one summary says about its modules, read once. The statements
/// are the point statements without their point predicates, so joins, UNION
/// and COALESCE stay in SQL and only the grouping by module and name is Rust.
#[derive(Default)]
struct SummaryFacts {
    /// `(complete, blocked)` of each listed name.
    names: HashMap<NameKey, (bool, bool)>,
    alternatives: HashMap<NameKey, Bindings>,
    direct: HashMap<NameKey, Bindings>,
    globs: HashMap<String, Globs>,
    parents: HashMap<String, String>,
    strong_type_names: HashSet<(String, String)>,
    containers: HashSet<String>,
}

impl SummaryFacts {
    /// Reads `summary` while the estimated bytes of the rows read stay within
    /// `remaining`. The estimate charges each kept row its whole key and value,
    /// so it never undercounts. The first row that passes `remaining` stops the
    /// read: the statements that follow do not run, nothing read is kept, and
    /// the result is `OverBudget`. A cancelled token stops it the same way,
    /// between statements and every few rows, and the result is `Cancelled`.
    ///
    /// The direct and glob statements are UNION ALL, so a row that an earlier
    /// row repeats is dropped here, before it is charged. The rows of a name
    /// are held in a hash set until the read ends, so a repeat costs one hash
    /// lookup and not a scan.
    ///
    /// `unit` is the key of the unit that owns `summary`: an unqualified export
    /// targets its own unit.
    fn load(
        conn: &Connection,
        cancellation: &crate::CancellationToken,
        summary: i64,
        unit: UnitKey,
        remaining: usize,
    ) -> Result<Loaded> {
        let stopped = || {
            if cancellation.is_cancelled() {
                Loaded::Cancelled
            } else {
                Loaded::OverBudget
            }
        };
        let mut facts = SummaryFacts::default();
        let mut used = size_of::<SummaryFacts>();
        let mut admit = |bytes: usize| {
            used = used.saturating_add(bytes + ENTRY_OVERHEAD);
            used <= remaining
        };
        if !admit(0) {
            return Ok(Loaded::OverBudget);
        }
        if !each_row(conn, cancellation, PRELOAD_NAMES, params![summary], |row| {
            let key: NameKey = (row.get(0)?, row.get(1)?, row.get(2)?);
            if !admit(name_key_bytes(&key) + size_of::<(bool, bool)>()) {
                return Ok(false);
            }
            facts.names.insert(key, (row.get(3)?, row.get(4)?));
            Ok(true)
        })? {
            return Ok(stopped());
        }
        let mut alternatives: HashMap<NameKey, Vec<Binding>> = HashMap::new();
        if !each_row(
            conn,
            cancellation,
            PRELOAD_ALTERNATIVES,
            params![summary],
            |row| {
                let key: NameKey = (row.get(0)?, row.get(1)?, row.get(2)?);
                let binding = binding_at(row, 3)?;
                if !admit(name_key_bytes(&key) + binding_bytes(&binding)) {
                    return Ok(false);
                }
                alternatives.entry(key).or_default().push(binding);
                Ok(true)
            },
        )? {
            return Ok(stopped());
        }
        facts.alternatives = shared(alternatives);
        let mut direct: HashMap<NameKey, HashSet<Binding>> = HashMap::new();
        if !each_row(
            conn,
            cancellation,
            &PRELOAD_DIRECT,
            params![summary, *RUST_SURFACE_LIST, unit],
            |row| {
                let key: NameKey = (row.get(0)?, row.get(1)?, row.get(2)?);
                let binding = binding_at(row, 3)?;
                let bytes = name_key_bytes(&key) + binding_bytes(&binding);
                let rows = direct.entry(key).or_default();
                if rows.contains(&binding) {
                    return Ok(true);
                }
                if !admit(bytes) {
                    return Ok(false);
                }
                rows.insert(binding);
                Ok(true)
            },
        )? {
            return Ok(stopped());
        }
        facts.direct = shared_sets(direct);
        let mut globs: HashMap<String, HashSet<Glob>> = HashMap::new();
        if !each_row(
            conn,
            cancellation,
            &PRELOAD_GLOBS,
            params![summary, *RUST_SURFACE_LIST],
            |row| {
                let path: String = row.get(0)?;
                let glob = glob_at(row, 1)?;
                let bytes = string_bytes(&path) + glob_bytes(&glob);
                let rows = globs.entry(path).or_default();
                if rows.contains(&glob) {
                    return Ok(true);
                }
                if !admit(bytes) {
                    return Ok(false);
                }
                rows.insert(glob);
                Ok(true)
            },
        )? {
            return Ok(stopped());
        }
        facts.globs = shared_sets(globs);
        if !each_row(
            conn,
            cancellation,
            PRELOAD_PARENTS,
            params![summary],
            |row| {
                let (path, parent): (String, String) = (row.get(0)?, row.get(1)?);
                if !admit(string_bytes(&path) + string_bytes(&parent)) {
                    return Ok(false);
                }
                facts.parents.insert(path, parent);
                Ok(true)
            },
        )? {
            return Ok(stopped());
        }
        if !each_row(
            conn,
            cancellation,
            PRELOAD_STRONG_TYPE_NAMES,
            params![summary],
            |row| {
                let (path, name): (String, String) = (row.get(0)?, row.get(1)?);
                if !admit(string_bytes(&path) + string_bytes(&name)) {
                    return Ok(false);
                }
                facts.strong_type_names.insert((path, name));
                Ok(true)
            },
        )? {
            return Ok(stopped());
        }
        if !each_row(
            conn,
            cancellation,
            PRELOAD_CONTAINERS,
            params![summary],
            |row| {
                let path: String = row.get(0)?;
                if !admit(string_bytes(&path)) {
                    return Ok(false);
                }
                facts.containers.insert(path);
                Ok(true)
            },
        )? {
            return Ok(stopped());
        }
        Ok(Loaded::Facts(Box::new(facts), used))
    }
}

/// The most bytes of summary facts that a publisher retains.
const PRELOAD_SUMMARY_BYTE_BUDGET: usize = 128 * 1024 * 1024;

struct RetainedFacts {
    facts: Rc<SummaryFacts>,
    /// The owner's retention budget holds these bytes until the facts drop.
    _charge: AllocationCharge,
}

#[derive(Default)]
struct PreloadState {
    /// The estimated bytes of `retained`; never above the budget.
    bytes: usize,
    retained: HashMap<(i64, UnitKey), RetainedFacts>,
    /// Summaries that did not fit the budget left when they were first read, or
    /// that the owner's retention budget refused. They are attempted once;
    /// their questions go to point statements.
    point_fallback: HashSet<(i64, UnitKey)>,
    /// No further summary is read: the budget left cannot hold even an empty
    /// one, or `point_fallback` is full. Every unretained summary then goes to
    /// point statements without a read and without a new entry.
    exhausted: bool,
    /// How many summaries were read, however far.
    #[cfg(test)]
    attempts: usize,
}

/// The most summaries `point_fallback` names. Past it the cache stops reading.
const MAX_POINT_FALLBACK_SUMMARIES: usize = 4096;

/// What asking for a whole summary came to.
enum Preload {
    Facts(Rc<SummaryFacts>),
    /// The summary is not retained: the caller asks point statements.
    Fallback,
    /// The request was cancelled: the caller gives up, and asks nothing.
    Cancelled,
}

/// The summaries a publisher has read whole, admitted in the order they are
/// first reached for as long as they fit the budget. Nothing is evicted, so a
/// summary is read at most once per authority.
struct PreloadCache {
    budget: usize,
    /// The owner whose retention budget is charged for what is admitted.
    retention: Option<RetentionBudget>,
    state: RefCell<PreloadState>,
}

impl PreloadCache {
    fn new(budget: usize, retention: Option<RetentionBudget>) -> Self {
        PreloadCache {
            budget,
            retention,
            state: RefCell::default(),
        }
    }

    fn mark_fallback(&self, key: (i64, UnitKey)) {
        let mut state = self.state.borrow_mut();
        if state.point_fallback.len() < MAX_POINT_FALLBACK_SUMMARIES {
            state.point_fallback.insert(key);
        } else {
            state.exhausted = true;
        }
    }

    /// The facts of `key`. A summary that is not retained is read once with the
    /// budget that remains. If it does not fit that budget, or the owner's
    /// retention budget refuses its bytes, it is not retained and the caller
    /// asks point statements, now and for every later question. A cancelled
    /// read records nothing, so no partial read is ever kept or taken for a
    /// summary that did not fit.
    fn get(
        &self,
        key: (i64, UnitKey),
        load: impl FnOnce(usize) -> Result<Loaded>,
    ) -> Result<Preload> {
        let remaining = {
            let state = self.state.borrow();
            if let Some(retained) = state.retained.get(&key) {
                return Ok(Preload::Facts(Rc::clone(&retained.facts)));
            }
            if state.exhausted || state.point_fallback.contains(&key) {
                return Ok(Preload::Fallback);
            }
            let local = self.budget.saturating_sub(state.bytes);
            // The owner cannot hold more than its capacity less what the process
            // requires. Evictable entries are not subtracted: charging the
            // summary reclaims them, as for every other cache.
            let owner = self.retention.as_ref().map_or(usize::MAX, |retention| {
                let ceiling = retention
                    .capacity_bytes()
                    .saturating_sub(retention.process_required_bytes());
                usize::try_from(ceiling)
                    .unwrap_or(usize::MAX)
                    .saturating_sub(state.bytes)
            });
            local.min(owner)
        };
        if remaining < size_of::<SummaryFacts>() + ENTRY_OVERHEAD {
            // Not even an empty summary fits: read nothing, now or later.
            self.state.borrow_mut().exhausted = true;
            return Ok(Preload::Fallback);
        }
        #[cfg(test)]
        {
            self.state.borrow_mut().attempts += 1;
        }
        let (facts, bytes) = match load(remaining)? {
            Loaded::Facts(facts, bytes) => (facts, bytes),
            Loaded::OverBudget => {
                self.mark_fallback(key);
                return Ok(Preload::Fallback);
            }
            Loaded::Cancelled => return Ok(Preload::Cancelled),
        };
        let charge = match &self.retention {
            Some(retention) => AllocationCharge::acquire(retention, bytes),
            None => AllocationCharge::default(),
        };
        let mut state = self.state.borrow_mut();
        if self.retention.is_some() && !charge.is_charged() {
            drop(state);
            self.mark_fallback(key);
            return Ok(Preload::Fallback);
        }
        debug_assert!(state.bytes + bytes <= self.budget);
        let facts = Rc::new(*facts);
        state.bytes += bytes;
        state.retained.insert(
            key,
            RetainedFacts {
                facts: Rc::clone(&facts),
                _charge: charge,
            },
        );
        Ok(Preload::Facts(facts))
    }
}

/// Memoized SQL point lookups. The overlay answers one request for the few
/// names its files mention, so it never loads a whole summary. A publisher
/// uses them for a summary that its preload budget does not retain.
#[derive(Default)]
struct PointMemo {
    listed: Cache<(PointKey, bool), Option<bool>>,
    alternatives: Cache<PointKey, Bindings>,
    direct: Cache<(PointKey, UnitKey), Bindings>,
    globs: Cache<(i64, String), Globs>,
    parents: Cache<(i64, String), Option<String>>,
    strong_type_names: Cache<(i64, String, String), bool>,
    containers: Cache<(i64, String), bool>,
}

/// Where an `Authority` reads the bindings of a summary.
enum Lookups {
    /// The overlay: one memoized point statement for each distinct question.
    Point,
    /// The publisher: each summary is read once, when first reached, if it fits
    /// the budget that is left, and by point statements otherwise.
    Preload(PreloadCache),
    /// Test oracle: the point statements with no memo of any kind, and the
    /// glob traversal that runs them again for every demand.
    #[cfg(test)]
    Reference,
}

impl Lookups {
    fn point() -> Self {
        Lookups::Point
    }

    /// The publisher's lookups, charged to `retention`.
    fn preload(retention: &RetentionBudget) -> Self {
        Lookups::Preload(PreloadCache::new(
            PRELOAD_SUMMARY_BYTE_BUDGET,
            Some(retention.clone()),
        ))
    }

    /// A preload within `budget` bytes that no owner is charged for.
    #[cfg(test)]
    fn preload_within(budget: usize) -> Self {
        Lookups::Preload(PreloadCache::new(budget, None))
    }
}

/// The source-independent result of one whole glob traversal, and the effects
/// that a source must replay on every use of it.
struct Traversal {
    endpoints: Rc<BTreeSet<Endpoint>>,
    /// An incomplete listed name was reached while resolving a prefix.
    open: bool,
    /// The `(summary, module path)` of each module that was searched for a
    /// prefix name without finding a binding, with the path shared through the
    /// authority's interner. Whether that leaves the prefix open depends on
    /// the source's own invocation.
    gap_sites: Vec<(i64, Rc<str>)>,
    /// Every selected or missing unit consulted while walking the globs.
    units: UnitWitnesses,
}

impl Traversal {
    /// What a cancelled traversal returns. The caller discards it and remembers
    /// nothing of it.
    fn cancelled() -> Self {
        Traversal {
            endpoints: Rc::new(BTreeSet::new()),
            open: false,
            gap_sites: Vec::new(),
            units: UnitWitnesses::new(),
        }
    }
}

/// The extern roots of one name and whether one of them has no selected unit.
struct Externs {
    roots: BTreeSet<Module>,
    missing: bool,
    units: UnitWitnesses,
}

/// The most bytes that every memo of an authority may retain together: point
/// lookups, whole traversals, extern roots, gap answers and the shared module
/// paths. The bytes are an estimate that depends only on keys and results, so a
/// run is reproducible. An entry that would pass the budget is returned but not
/// remembered: asking again recomputes the same complete answer, from summary
/// facts or point statements, and never truncates it.
const MEMO_BYTE_BUDGET: usize = 32 * 1024 * 1024;

struct Memo {
    meter: Meter,
    point: PointMemo,
    /// Whole traversals only, stored after they complete.
    traversals: Cache<TraversalKey, Rc<Traversal>>,
    /// Module paths shared by the gap sites of every remembered traversal.
    paths: RefCell<HashSet<Rc<str>>>,
    externs: Cache<(i64, String), Rc<Externs>>,
    /// Whether any source can see a gap at `(summary, module path, name)`.
    gaps: Cache<(i64, String, String), bool>,
    /// The gap answer for a source that has an invocation.
    source_gaps: Cache<SourceGapKey, bool>,
    /// Only active during a file-group capture; overlay resolution does not
    /// retain an operation-wide set of witnesses.
    unit_witnesses: RefCell<Option<UnitWitnesses>>,
}

impl Default for Memo {
    fn default() -> Self {
        Memo::new(MEMO_BYTE_BUDGET, None)
    }
}

impl Memo {
    /// The memos of an authority that is charged to `retention`.
    fn retained(retention: &RetentionBudget) -> Self {
        Memo::new(MEMO_BYTE_BUDGET, Some(retention.clone()))
    }

    #[cfg(test)]
    fn within(budget: usize) -> Self {
        Memo::new(budget, None)
    }

    fn new(budget: usize, retention: Option<RetentionBudget>) -> Self {
        Memo {
            meter: Meter::new(budget, retention),
            point: PointMemo::default(),
            traversals: Cache::default(),
            paths: RefCell::default(),
            externs: Cache::default(),
            gaps: Cache::default(),
            source_gaps: Cache::default(),
            unit_witnesses: RefCell::new(None),
        }
    }

    /// The shared handle of `path`. Past the budget the handle is not shared.
    fn intern(&self, path: &str) -> Rc<str> {
        let mut paths = self.paths.borrow_mut();
        if let Some(shared) = paths.get(path) {
            return Rc::clone(shared);
        }
        let shared = Rc::<str>::from(path);
        if self
            .meter
            .charge(size_of::<Rc<str>>() + 2 * size_of::<usize>() + path.len())
        {
            paths.insert(Rc::clone(&shared));
        }
        shared
    }

    /// Remembers `traversal` unless that would pass the byte budget. A gap site
    /// is charged with its whole path, as if the path were not shared.
    fn remember_traversal(&self, key: TraversalKey, traversal: &Rc<Traversal>) {
        let endpoints: usize = traversal
            .endpoints
            .iter()
            .map(|endpoint| {
                size_of::<Endpoint>() + endpoint.module.path.len() + endpoint.name.len()
            })
            .sum();
        let sites: usize = traversal
            .gap_sites
            .iter()
            .map(|(_, path)| size_of::<(i64, Rc<str>)>() + path.len())
            .sum();
        let bytes = size_of::<TraversalKey>()
            + key.0.path.len()
            + key.1.path.len()
            + key.2.len()
            + key.3.len()
            + size_of::<Traversal>()
            + endpoints
            + sites
            + traversal.units.len()
                * (size_of::<UnitKey>()
                    + size_of::<Option<UnitContext>>()
                    + 3 * size_of::<usize>());
        if self.meter.charge(bytes) {
            self.traversals
                .borrow_mut()
                .insert(key, Rc::clone(traversal));
        }
    }
}

struct Authority<'a> {
    conn: &'a Connection,
    cancellation: &'a crate::CancellationToken,
    find_unit: &'a dyn Fn(&UnitKey) -> Result<Option<UnitContext>>,
    lookups: Lookups,
    memo: Memo,
    open_prefix: Cell<bool>,
    missing_authority: Cell<bool>,
}

fn point_key(summary: i64, module: &Module, name: &str, namespace: &str) -> PointKey {
    (
        summary,
        module.path.clone(),
        name.to_owned(),
        namespace.to_owned(),
    )
}

fn name_key(module: &Module, name: &str, namespace: &str) -> NameKey {
    (module.path.clone(), name.to_owned(), namespace.to_owned())
}

fn no_bindings() -> Bindings {
    Rc::<[Binding]>::from(Vec::new())
}

impl Authority<'_> {
    /// Begin a file group's capture. A previous capture must be consumed first.
    fn begin_unit_witnesses(&self) {
        let previous = self.memo.unit_witnesses.replace(Some(UnitWitnesses::new()));
        assert!(previous.is_none(), "unit witness capture already active");
    }

    /// Take the file group's complete keyed observations, or None when no
    /// capture is active or the request was cancelled.
    fn take_unit_witnesses(&self) -> Option<UnitWitnesses> {
        let witnesses = self.memo.unit_witnesses.borrow_mut().take();
        if self.cancellation.is_cancelled() {
            None
        } else {
            witnesses
        }
    }

    fn replay_unit_witnesses(&self, units: &UnitWitnesses) {
        if let Some(capture) = self.memo.unit_witnesses.borrow_mut().as_mut() {
            for (&unit, &context) in units {
                if let Some(previous) = capture.insert(unit, context) {
                    assert_eq!(previous, context, "unit selection changed during capture");
                }
            }
        }
    }

    fn unit(&self, key: &UnitKey) -> Result<Option<UnitContext>> {
        let context = (self.find_unit)(key)?;
        if let Some(capture) = self.memo.unit_witnesses.borrow_mut().as_mut()
            && let Some(previous) = capture.insert(*key, context)
        {
            assert_eq!(previous, context, "unit selection changed during capture");
        }
        Ok(context)
    }

    fn unit_in(&self, key: &UnitKey, units: &mut UnitWitnesses) -> Result<Option<UnitContext>> {
        let context = self.unit(key)?;
        if let Some(previous) = units.insert(*key, context) {
            assert_eq!(previous, context, "unit selection changed during traversal");
        }
        Ok(context)
    }

    /// The estimated bytes that the preload and the memos hold now. Both only
    /// grow, so these are also their peaks.
    fn retained_bytes(&self) -> (usize, usize) {
        let preloaded = match &self.lookups {
            Lookups::Preload(cache) => cache.state.borrow().bytes,
            Lookups::Point => 0,
            #[cfg(test)]
            Lookups::Reference => 0,
        };
        (preloaded, self.memo.meter.used.get())
    }

    /// The whole summary of a publisher. `Fallback` when this authority does
    /// not read whole summaries or the summary is not retained: the caller then
    /// asks point statements. `Cancelled` when the request was: the caller
    /// gives up without asking anything.
    fn preloaded(&self, summary: i64, unit: UnitKey) -> Result<Preload> {
        let Lookups::Preload(cache) = &self.lookups else {
            return Ok(Preload::Fallback);
        };
        cache.get((summary, unit), |remaining| {
            let _timing = crate::profiling::scope(
                "rust_crates.reconcile.publish_placement_root_routes.preload",
            );
            SummaryFacts::load(self.conn, self.cancellation, summary, unit, remaining)
        })
    }

    /// The memo of point lookups. The reference has none.
    fn point_memo(&self) -> Option<&PointMemo> {
        match &self.lookups {
            Lookups::Point | Lookups::Preload(_) => Some(&self.memo.point),
            #[cfg(test)]
            Lookups::Reference => None,
        }
    }

    /// `remember` for this authority's memo, which keeps nothing that a
    /// cancelled request read only in part.
    fn remember<K: Eq + Hash, V: Clone>(
        &self,
        cache: &Cache<K, V>,
        key: K,
        load: impl FnOnce() -> Result<V>,
        bytes: impl FnOnce(&K, &V) -> usize,
    ) -> Result<V> {
        if let Some(value) = cache.borrow().get(&key) {
            return Ok(value.clone());
        }
        let value = load()?;
        if !self.cancellation.is_cancelled() && self.memo.meter.charge(bytes(&key, &value)) {
            cache.borrow_mut().insert(key, value.clone());
        }
        Ok(value)
    }

    fn listed_sql(
        &self,
        summary: i64,
        module: &Module,
        name: &str,
        namespace: &str,
        is_prefix: bool,
    ) -> Result<Option<bool>> {
        Ok(self
            .conn
            .prepare_cached(LISTED)?
            .query_row(
                params![summary, module.path, name, namespace, is_prefix],
                |row| row.get::<_, bool>(0),
            )
            .optional()?)
    }

    fn alternatives_sql(
        &self,
        summary: i64,
        module: &Module,
        name: &str,
        namespace: &str,
    ) -> Result<Vec<Binding>> {
        let mut query = self.conn.prepare_cached(ALTERNATIVES)?;
        let mut rows = query.query(params![summary, module.path, name, namespace])?;
        let mut found = Vec::new();
        while let Some(row) = rows.next()? {
            if self.cancellation.is_cancelled() {
                // A cancelled read is partial; `remember` keeps no such answer.
                return Ok(Vec::new());
            }
            found.push(binding(row)?);
        }
        Ok(found)
    }

    fn direct_sql(
        &self,
        summary: i64,
        module: &Module,
        name: &str,
        namespace: &str,
    ) -> Result<Vec<Binding>> {
        let mut query = self.conn.prepare_cached(&EXPORTS_AND_IMPORTS)?;
        let mut rows = query.query(params![
            summary,
            module.path,
            *RUST_SURFACE_LIST,
            name,
            namespace,
            module.unit
        ])?;
        let mut found = Vec::new();
        while let Some(row) = rows.next()? {
            if self.cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            found.push(binding(row)?);
        }
        Ok(found)
    }

    fn globs_sql(&self, summary: i64, module: &Module) -> Result<Vec<Glob>> {
        let mut query = self.conn.prepare_cached(&GLOBS)?;
        let mut rows = query.query(params![summary, module.path, *RUST_SURFACE_LIST])?;
        let mut globs = Vec::new();
        while let Some(row) = rows.next()? {
            if self.cancellation.is_cancelled() {
                return Ok(Vec::new());
            }
            globs.push(glob_at(row, 0)?);
        }
        Ok(globs)
    }

    fn parent_sql(&self, summary: i64, path: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .prepare_cached(PARENT)?
            .query_row(params![summary, path], |row| row.get::<_, String>(0))
            .optional()?)
    }

    fn strong_type_name_sql(&self, summary: i64, path: &str, name: &str) -> Result<bool> {
        Ok(self
            .conn
            .prepare_cached(STRONG_TYPE_NAME)?
            .exists(params![summary, path, name])?)
    }

    fn container_sql(&self, summary: i64, path: &str) -> Result<bool> {
        Ok(self
            .conn
            .prepare_cached(CONTAINER)?
            .exists(params![summary, path])?)
    }

    fn gap_sql(
        &self,
        summary: i64,
        module_path: &str,
        name: &str,
        blob: Option<i64>,
        invocation: Option<i64>,
    ) -> Result<bool> {
        Ok(self.conn.prepare_cached(GAP)?.exists(params![
            summary,
            module_path,
            name,
            blob,
            invocation
        ])?)
    }

    /// Whether the module lists `name`, and if so whether that listing settles
    /// the name (`Some(true)`) or leaves it open.
    fn listed(
        &self,
        summary: i64,
        module: &Module,
        name: &str,
        namespace: &str,
        is_prefix: bool,
    ) -> Result<Option<bool>> {
        match self.preloaded(summary, module.unit)? {
            Preload::Facts(facts) => {
                return Ok(facts
                    .names
                    .get(&name_key(module, name, namespace))
                    .map(|&(complete, blocked)| complete || (is_prefix && blocked)));
            }
            Preload::Cancelled => return Ok(None),
            Preload::Fallback => {}
        }
        let load = || self.listed_sql(summary, module, name, namespace, is_prefix);
        match self.point_memo() {
            Some(memo) => self.remember(
                &memo.listed,
                (point_key(summary, module, name, namespace), is_prefix),
                load,
                |key, _| point_key_bytes(&key.0) + size_of::<Option<bool>>(),
            ),
            None => load(),
        }
    }

    fn alternatives(
        &self,
        summary: i64,
        module: &Module,
        name: &str,
        namespace: &str,
    ) -> Result<Bindings> {
        match self.preloaded(summary, module.unit)? {
            Preload::Facts(facts) => {
                return Ok(facts
                    .alternatives
                    .get(&name_key(module, name, namespace))
                    .cloned()
                    .unwrap_or_else(no_bindings));
            }
            Preload::Cancelled => return Ok(no_bindings()),
            Preload::Fallback => {}
        }
        let load = || -> Result<Bindings> {
            Ok(Rc::<[Binding]>::from(
                self.alternatives_sql(summary, module, name, namespace)?,
            ))
        };
        match self.point_memo() {
            Some(memo) => self.remember(
                &memo.alternatives,
                point_key(summary, module, name, namespace),
                load,
                |key, rows| point_key_bytes(key) + bindings_bytes(rows),
            ),
            None => load(),
        }
    }

    /// The named bindings (exports, re-export routes and imports) that a module
    /// has for `name`, whether or not they are visible.
    fn direct(
        &self,
        summary: i64,
        module: &Module,
        name: &str,
        namespace: &str,
    ) -> Result<Bindings> {
        match self.preloaded(summary, module.unit)? {
            Preload::Facts(facts) => {
                return Ok(facts
                    .direct
                    .get(&name_key(module, name, namespace))
                    .cloned()
                    .unwrap_or_else(no_bindings));
            }
            Preload::Cancelled => return Ok(no_bindings()),
            Preload::Fallback => {}
        }
        let load = || -> Result<Bindings> {
            Ok(Rc::<[Binding]>::from(
                self.direct_sql(summary, module, name, namespace)?,
            ))
        };
        match self.point_memo() {
            Some(memo) => self.remember(
                &memo.direct,
                (point_key(summary, module, name, namespace), module.unit),
                load,
                |key, rows| point_key_bytes(&key.0) + size_of::<UnitKey>() + bindings_bytes(rows),
            ),
            None => load(),
        }
    }

    fn globs(&self, summary: i64, module: &Module) -> Result<Globs> {
        match self.preloaded(summary, module.unit)? {
            Preload::Facts(facts) => {
                return Ok(facts
                    .globs
                    .get(&module.path)
                    .cloned()
                    .unwrap_or_else(|| Rc::<[Glob]>::from(Vec::new())));
            }
            Preload::Cancelled => return Ok(Rc::<[Glob]>::from(Vec::new())),
            Preload::Fallback => {}
        }
        let load = || -> Result<Globs> { Ok(Rc::<[Glob]>::from(self.globs_sql(summary, module)?)) };
        match self.point_memo() {
            Some(memo) => self.remember(
                &memo.globs,
                (summary, module.path.clone()),
                load,
                |key, rows| size_of::<i64>() + string_bytes(&key.1) + globs_bytes(rows),
            ),
            None => load(),
        }
    }

    fn parent_path(&self, summary: i64, module: &Module) -> Result<Option<String>> {
        match self.preloaded(summary, module.unit)? {
            Preload::Facts(facts) => return Ok(facts.parents.get(&module.path).cloned()),
            Preload::Cancelled => return Ok(None),
            Preload::Fallback => {}
        }
        let load = || self.parent_sql(summary, &module.path);
        match self.point_memo() {
            Some(memo) => self.remember(
                &memo.parents,
                (summary, module.path.clone()),
                load,
                |key, parent| {
                    size_of::<i64>()
                        + string_bytes(&key.1)
                        + size_of::<Option<String>>()
                        + parent.as_ref().map_or(0, String::len)
                },
            ),
            None => load(),
        }
    }

    /// Whether a local type-namespace binding or export named `name` exists,
    /// whatever its visibility. It masks the extern prelude.
    fn strong_type_name(&self, summary: i64, module: &Module, name: &str) -> Result<bool> {
        match self.preloaded(summary, module.unit)? {
            Preload::Facts(facts) => {
                return Ok(facts
                    .strong_type_names
                    .contains(&(module.path.clone(), name.to_owned())));
            }
            Preload::Cancelled => return Ok(false),
            Preload::Fallback => {}
        }
        let load = || self.strong_type_name_sql(summary, &module.path, name);
        match self.point_memo() {
            Some(memo) => self.remember(
                &memo.strong_type_names,
                (summary, module.path.clone(), name.to_owned()),
                load,
                |key, _| {
                    size_of::<i64>()
                        + string_bytes(&key.1)
                        + string_bytes(&key.2)
                        + size_of::<bool>()
                },
            ),
            None => load(),
        }
    }

    /// Whether `path` is a module or an enum of the summary.
    fn container(&self, summary: i64, module: &Module) -> Result<bool> {
        match self.preloaded(summary, module.unit)? {
            Preload::Facts(facts) => return Ok(facts.containers.contains(&module.path)),
            Preload::Cancelled => return Ok(false),
            Preload::Fallback => {}
        }
        let load = || self.container_sql(summary, &module.path);
        match self.point_memo() {
            Some(memo) => self.remember(
                &memo.containers,
                (summary, module.path.clone()),
                load,
                |key, _| size_of::<i64>() + string_bytes(&key.1) + size_of::<bool>(),
            ),
            None => load(),
        }
    }

    /// Whether the inventory gap statement finds a gap for this prefix name
    /// that `source` cannot rule out. The statement runs unchanged, in two
    /// tiers. Without an invocation it reduces to "is there any gap row", and
    /// with no gap row at all no source can see one.
    fn gap_open(
        &self,
        summary: i64,
        module_path: &str,
        name: &str,
        source: &SourceRoute,
    ) -> Result<bool> {
        let any = self.remember(
            &self.memo.gaps,
            (summary, module_path.to_owned(), name.to_owned()),
            || self.gap_sql(summary, module_path, name, None, None),
            |key, _| {
                size_of::<i64>() + string_bytes(&key.1) + string_bytes(&key.2) + size_of::<bool>()
            },
        )?;
        let Some(invocation) = source.invocation else {
            return Ok(any);
        };
        if !any {
            return Ok(false);
        }
        self.remember(
            &self.memo.source_gaps,
            (
                summary,
                module_path.to_owned(),
                name.to_owned(),
                source.blob,
                invocation,
            ),
            || {
                self.gap_sql(
                    summary,
                    module_path,
                    name,
                    Some(source.blob),
                    Some(invocation),
                )
            },
            |key, _| {
                3 * size_of::<i64>()
                    + string_bytes(&key.1)
                    + string_bytes(&key.2)
                    + size_of::<bool>()
            },
        )
    }

    /// The endpoints that `name` reaches from `initial` for a requester at
    /// `requester`, with the effects of reaching them. Only a complete
    /// traversal is remembered. A use of a remembered traversal replays its
    /// effects on this source exactly as a first use does.
    fn named(
        &self,
        initial: &Module,
        requester: &Module,
        name: &str,
        namespace: &str,
        prefix: Option<&SourceRoute>,
    ) -> Result<Rc<BTreeSet<Endpoint>>> {
        let traversal = match &self.lookups {
            #[cfg(test)]
            Lookups::Reference => {
                return Ok(Rc::new(
                    self.named_reference(initial, requester, name, namespace, prefix)?,
                ));
            }
            Lookups::Point | Lookups::Preload(_) => {
                let key = (
                    initial.clone(),
                    requester.clone(),
                    name.to_owned(),
                    namespace.to_owned(),
                    prefix.is_some(),
                );
                let remembered = self.memo.traversals.borrow().get(&key).cloned();
                match remembered {
                    Some(traversal) => traversal,
                    None => {
                        let traversal = Rc::new(self.traverse(
                            initial,
                            requester,
                            name,
                            namespace,
                            prefix.is_some(),
                        )?);
                        if self.cancellation.is_cancelled() {
                            // A cancelled traversal is partial: neither remember nor replay it.
                            return Ok(Rc::new(BTreeSet::new()));
                        }
                        self.memo.remember_traversal(key, &traversal);
                        traversal
                    }
                }
            }
        };
        self.replay_unit_witnesses(&traversal.units);
        if traversal.open {
            self.open_prefix.set(true);
        }
        if let Some(source) = prefix {
            for (summary, module_path) in &traversal.gap_sites {
                if self.open_prefix.get() {
                    break;
                }
                if self.gap_open(*summary, module_path, name, source)? {
                    self.open_prefix.set(true);
                }
            }
        }
        Ok(Rc::clone(&traversal.endpoints))
    }

    fn traverse(
        &self,
        initial: &Module,
        requester: &Module,
        name: &str,
        namespace: &str,
        is_prefix: bool,
    ) -> Result<Traversal> {
        let mut pending = vec![(initial.clone(), requester.clone())];
        let mut visited = HashSet::new();
        let mut matches = BTreeSet::new();
        let mut open = false;
        let mut gap_sites = Vec::new();
        let mut units = UnitWitnesses::new();
        while let Some((module, access)) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Ok(Traversal::cancelled());
            }
            if !visited.insert((module.clone(), access.clone())) {
                continue;
            }
            let Some(UnitContext { summary, .. }) = self.unit_in(&module.unit, &mut units)? else {
                continue;
            };
            if let Some(complete) = self.listed(summary, &module, name, namespace, is_prefix)? {
                if !complete && is_prefix {
                    open = true;
                }
                for row in self.alternatives(summary, &module, name, namespace)?.iter() {
                    if self.cancellation.is_cancelled() {
                        return Ok(Traversal::cancelled());
                    }
                    if visible(
                        &access,
                        &module,
                        &row.visibility,
                        row.restriction.as_deref(),
                    ) {
                        matches.insert(row.endpoint.clone());
                    }
                }
                continue;
            }

            // An unlisted demand has no exact name row. Look for named
            // bindings before visiting globs; even an inaccessible named
            // binding masks same-name wildcard candidates.
            let direct = self.direct(summary, &module, name, namespace)?;
            if !direct.is_empty() {
                matches.extend(
                    direct
                        .iter()
                        .filter(|row| {
                            visible(
                                &access,
                                &module,
                                &row.visibility,
                                row.restriction.as_deref(),
                            )
                        })
                        .map(|row| row.endpoint.clone()),
                );
                continue;
            }
            if is_prefix {
                gap_sites.push((summary, self.memo.intern(&module.path)));
            }
            for glob in self.globs(summary, &module)?.iter() {
                if self.cancellation.is_cancelled() {
                    return Ok(Traversal::cancelled());
                }
                if visible(
                    &access,
                    &module,
                    &glob.visibility,
                    glob.restriction.as_deref(),
                ) {
                    pending.push((glob.target.clone(), module.clone()));
                }
            }
        }
        gap_sites.sort();
        gap_sites.dedup();
        Ok(Traversal {
            endpoints: Rc::new(matches),
            open,
            gap_sites,
            units,
        })
    }

    /// The traversal as it ran before lookups were preloaded and traversals
    /// remembered: every demand walks the globs again and asks SQL each time.
    /// Differential tests compare the memoized authorities against it.
    #[cfg(test)]
    fn named_reference(
        &self,
        initial: &Module,
        requester: &Module,
        name: &str,
        namespace: &str,
        prefix: Option<&SourceRoute>,
    ) -> Result<BTreeSet<Endpoint>> {
        let mut pending = vec![(initial.clone(), requester.clone())];
        let mut visited = BTreeSet::new();
        let mut matches = BTreeSet::new();
        while let Some((module, access)) = pending.pop() {
            if self.cancellation.is_cancelled() {
                return Ok(BTreeSet::new());
            }
            if !visited.insert((module.clone(), access.clone())) {
                continue;
            }
            let Some(UnitContext { summary, .. }) = self.unit(&module.unit)? else {
                continue;
            };
            if let Some(complete) =
                self.listed_sql(summary, &module, name, namespace, prefix.is_some())?
            {
                if !complete && prefix.is_some() {
                    self.open_prefix.set(true);
                }
                for row in self.alternatives_sql(summary, &module, name, namespace)? {
                    if self.cancellation.is_cancelled() {
                        return Ok(BTreeSet::new());
                    }
                    if visible(
                        &access,
                        &module,
                        &row.visibility,
                        row.restriction.as_deref(),
                    ) {
                        matches.insert(row.endpoint);
                    }
                }
                continue;
            }
            let direct = self.direct_sql(summary, &module, name, namespace)?;
            if !direct.is_empty() {
                matches.extend(direct.into_iter().filter_map(|row| {
                    visible(
                        &access,
                        &module,
                        &row.visibility,
                        row.restriction.as_deref(),
                    )
                    .then_some(row.endpoint)
                }));
                continue;
            }
            if let Some(source) = prefix
                && self.gap_sql(
                    summary,
                    &module.path,
                    name,
                    Some(source.blob),
                    source.invocation,
                )?
            {
                self.open_prefix.set(true);
            }
            for glob in self.globs_sql(summary, &module)? {
                if self.cancellation.is_cancelled() {
                    return Ok(BTreeSet::new());
                }
                if visible(
                    &access,
                    &module,
                    &glob.visibility,
                    glob.restriction.as_deref(),
                ) {
                    pending.push((glob.target, module.clone()));
                }
            }
        }
        Ok(matches)
    }

    fn parent(&self, module: &Module) -> Result<Option<Module>> {
        let Some(UnitContext { summary, .. }) = self.unit(&module.unit)? else {
            return Ok(None);
        };
        Ok(self.parent_path(summary, module)?.map(|path| Module {
            unit: module.unit,
            path,
        }))
    }

    /// The workspace units that the extern name `name` selects in `summary`. A
    /// root whose unit has no settled summary opens every prefix that uses it
    /// and withholds the seal. The flags are replayed on every use.
    fn extern_roots(&self, summary: i64, name: &str) -> Result<Rc<Externs>> {
        let load = || -> Result<Rc<Externs>> {
            let mut query = self.conn.prepare_cached(&EXTERNS)?;
            let mut rows = query.query(params![summary, "crate", *RUST_SURFACE_LIST, name])?;
            let mut units = Vec::new();
            while let Some(row) = rows.next()? {
                if self.cancellation.is_cancelled() {
                    // A cancelled read is partial; `remember` keeps no such answer.
                    return Ok(Rc::new(Externs {
                        roots: BTreeSet::new(),
                        missing: false,
                        units: UnitWitnesses::new(),
                    }));
                }
                units.push(row.get::<_, UnitKey>(0)?);
            }
            let mut externs = Externs {
                roots: BTreeSet::new(),
                missing: false,
                units: UnitWitnesses::new(),
            };
            for unit in units {
                if self.unit_in(&unit, &mut externs.units)?.is_none() {
                    externs.missing = true;
                } else {
                    externs.roots.insert(Module {
                        unit,
                        path: "crate".into(),
                    });
                }
            }
            Ok(Rc::new(externs))
        };
        let externs = match &self.lookups {
            #[cfg(test)]
            Lookups::Reference => load()?,
            Lookups::Point | Lookups::Preload(_) => self.remember(
                &self.memo.externs,
                (summary, name.to_owned()),
                load,
                |key, externs| {
                    size_of::<i64>()
                        + string_bytes(&key.1)
                        + size_of::<Externs>()
                        + externs
                            .roots
                            .iter()
                            .map(|root| size_of::<Module>() + root.path.len())
                            .sum::<usize>()
                        + externs.units.len()
                            * (size_of::<UnitKey>()
                                + size_of::<Option<UnitContext>>()
                                + 3 * size_of::<usize>())
                },
            )?,
        };
        self.replay_unit_witnesses(&externs.units);
        if externs.missing {
            self.open_prefix.set(true);
            self.missing_authority.set(true);
        }
        Ok(externs)
    }

    fn endpoints(&self, requester: &Module, source: &SourceRoute) -> Result<BTreeSet<Endpoint>> {
        let UnitContext {
            summary,
            edition_2015,
        } = self
            .unit(&requester.unit)?
            .expect("root-route requester has a selected summary");
        let mut reached = BTreeSet::from([requester.clone()]);
        let mut segments = source.segments.iter().enumerate();
        if source.absolute {
            reached.clear();
            if edition_2015 {
                reached.insert(Module {
                    unit: requester.unit,
                    path: "crate".into(),
                });
            } else if let Some((_, head)) = segments.next() {
                reached = self.extern_roots(summary, head)?.roots.clone();
                if self.cancellation.is_cancelled() {
                    return Ok(BTreeSet::new());
                }
            }
        }
        for (position, segment) in segments {
            if self.cancellation.is_cancelled() {
                return Ok(BTreeSet::new());
            }
            let mut next = BTreeSet::new();
            for module in reached {
                if self.cancellation.is_cancelled() {
                    return Ok(BTreeSet::new());
                }
                match segment.as_str() {
                    "crate" if position == 0 => {
                        next.insert(Module {
                            unit: module.unit,
                            path: "crate".into(),
                        });
                    }
                    "crate" => {}
                    "self" => {
                        next.insert(module);
                    }
                    "super" => next.extend(self.parent(&module)?),
                    name => {
                        // The edition does not change the relative prelude
                        // fallback. A strong local binding masks this tier.
                        if position == 0 {
                            let masked = self.strong_type_name(summary, &module, name)?;
                            if self.cancellation.is_cancelled() {
                                return Ok(BTreeSet::new());
                            }
                            if !masked {
                                next.extend(
                                    self.extern_roots(summary, name)?.roots.iter().cloned(),
                                );
                                if self.cancellation.is_cancelled() {
                                    return Ok(BTreeSet::new());
                                }
                            }
                        }
                        for target in self
                            .named(&module, requester, name, "type", Some(source))?
                            .iter()
                        {
                            if self.cancellation.is_cancelled() {
                                return Ok(BTreeSet::new());
                            }
                            let Some(UnitContext {
                                summary: target_summary,
                                ..
                            }) = self.unit(&target.module.unit)?
                            else {
                                self.open_prefix.set(true);
                                self.missing_authority.set(true);
                                continue;
                            };
                            let path = if target.name == "self" {
                                target.module.path.clone()
                            } else {
                                format!("{}::{}", target.module.path, target.name)
                            };
                            let target_module = Module {
                                unit: target.module.unit,
                                path,
                            };
                            if self.container(target_summary, &target_module)? {
                                next.insert(target_module);
                            }
                        }
                    }
                }
            }
            reached = next;
        }
        let mut result = BTreeSet::new();
        for module in reached {
            if self.cancellation.is_cancelled() {
                return Ok(BTreeSet::new());
            }
            let name = &source.name;
            if matches!(name.as_str(), "crate" | "self" | "super") {
                if let Some(parent) = self.parent(&module)? {
                    let declared = module
                        .path
                        .strip_prefix(&parent.path)
                        .and_then(|suffix| suffix.strip_prefix("::"))
                        .expect("selected module parent prefixes the container");
                    result.insert(Endpoint {
                        module: parent,
                        name: declared.into(),
                    });
                }
                continue;
            }
            let namespaces: &[&str] = match source.namespace.as_str() {
                "callable" | "constant" => &["value"],
                "constructor" | "type_or_value" => &["type", "value"],
                "type" => &["type"],
                "value" => &["value"],
                "macro" => &["macro"],
                _ => &[],
            };
            let mut admitted = false;
            let mut present = false;
            // Match the legacy namespace test, which examines existence
            // independently of visibility at the terminal.
            for namespace in ["type", "value", "macro"] {
                if self.cancellation.is_cancelled() {
                    return Ok(BTreeSet::new());
                }
                let exists = !self
                    .named(&module, &module, name, namespace, None)?
                    .is_empty();
                if self.cancellation.is_cancelled() {
                    return Ok(BTreeSet::new());
                }
                present |= exists;
                admitted |= exists && namespaces.contains(&namespace);
            }
            if !present || admitted {
                result.insert(Endpoint {
                    module,
                    name: name.clone(),
                });
            }
        }
        Ok(result)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SourceRoute {
    blob: i64,
    invocation: Option<i64>,
    key: i64,
    site: i64,
    name: String,
    namespace: String,
    absolute: bool,
    segments: Vec<String>,
}

struct Placement {
    member: i64,
    module: String,
    role: String,
    kind: String,
    source_kind: String,
    scope_surface: i64,
    scope: i64,
    parent: Option<String>,
}

struct FileGroup {
    interior: [u8; 32],
    placements: Vec<Placement>,
}

pub(super) fn revision_incarnation(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached(
            "SELECT COALESCE(i.incarnation,0) FROM workspace_revisions r
         LEFT JOIN workspace_revision_incarnations i USING(workspace_id,lang,generation,revision)
         WHERE r.workspace_id=?1 AND r.lang='rust' AND r.generation=?2 AND r.revision=?3",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision
            ],
            |row| row.get(0),
        )
        .optional()?)
}

/// What [`publish`] left in the transaction for its revision.
#[must_use]
pub(super) enum RootRoutePublication {
    /// Coverage was written, or withheld because the revision's selected
    /// authority is incomplete. Readers of an uncovered revision fail closed,
    /// exactly as they would after a fresh build of the same inputs.
    Settled,
    /// The request was cancelled after the old coverage was revoked. The
    /// caller must not commit the transaction.
    Cancelled,
}

/// Runs within final reconciliation's writer transaction, after the feature
/// certificate and the route marker for this revision are published in the
/// same transaction and selected summary versions have settled. The caller
/// commits coverage and its immutable children together or rolls them back
/// on [`RootRoutePublication::Cancelled`].
pub(super) fn publish(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    expected_incarnation: Option<i64>,
    cancellation: &crate::CancellationToken,
    retention: &RetentionBudget,
) -> Result<RootRoutePublication> {
    publish_with(
        conn,
        snapshot,
        expected_incarnation,
        cancellation,
        retention,
        Lookups::preload(retention),
    )
}

/// `publish` over the SQL reference: no preload and no memo. A differential
/// test publishes a copy of a store with this and with `publish`, and compares
/// the sealed rows, which must be identical.
#[cfg(test)]
#[allow(dead_code, reason = "entry point of the real-store differential test")]
pub(super) fn publish_reference(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    expected_incarnation: Option<i64>,
    cancellation: &crate::CancellationToken,
    retention: &RetentionBudget,
) -> Result<()> {
    publish_with(
        conn,
        snapshot,
        expected_incarnation,
        cancellation,
        retention,
        Lookups::Reference,
    )
    .map(|_| ())
}

/// The units that a revision's routes are resolved against, and the identity
/// of that authority.
#[derive(Clone)]
struct SelectedAuthority {
    units: BTreeMap<UnitKey, UnitContext>,
    states: BTreeMap<UnitKey, ([u8; 32], String, [u8; 32])>,
    unavailable: BTreeMap<UnitKey, Vec<([u8; 32], String)>>,
    derivation: [u8; 32],
    digest: [u8; 32],
}

/// The canonical inspectable state of one consulted key. This same value is
/// hashed into the in-memory product identity and written to the witness row.
enum ConsultedState<'a> {
    Selected {
        summary: &'a [u8; 32],
        edition: &'a str,
        feature: &'a [u8; 32],
        unavailable: Option<[u8; 32]>,
    },
    Unavailable([u8; 32]),
    Absent,
}

type ConsultedColumns<'a> = (
    &'static str,
    Option<&'a [u8; 32]>,
    Option<&'a str>,
    Option<&'a [u8; 32]>,
    Option<&'a [u8; 32]>,
);

impl ConsultedState<'_> {
    fn digest(&self, unit: &UnitKey) -> [u8; 32] {
        let mut hash = CanonicalHasher::new(b"rust-placement-root-route-unit-state:v2");
        hash.field("unit", unit);
        match self {
            Self::Selected {
                summary,
                edition,
                feature,
                unavailable,
            } => {
                hash.field("state", b"selected");
                hash.field("summary", *summary);
                hash.field("edition", edition.as_bytes());
                hash.field("features", *feature);
                if let Some(unavailable) = unavailable {
                    hash.field("unavailable", unavailable);
                }
            }
            Self::Unavailable(unavailable) => {
                hash.field("state", b"unavailable");
                hash.field("unavailable", unavailable);
            }
            Self::Absent => hash.field("state", b"absent"),
        }
        hash.finish()
    }

    fn columns(&self) -> ConsultedColumns<'_> {
        match self {
            Self::Selected {
                summary,
                edition,
                feature,
                unavailable,
            } => (
                "selected",
                Some(*summary),
                Some(*edition),
                Some(*feature),
                unavailable.as_ref(),
            ),
            Self::Unavailable(unavailable) => ("unavailable", None, None, None, Some(unavailable)),
            Self::Absent => ("absent", None, None, None, None),
        }
    }
}

impl SelectedAuthority {
    // Presence, a miss, and every unavailable configuration are all reads.
    fn consulted_state(&self, unit: &UnitKey) -> ConsultedState<'_> {
        let unavailable = self
            .unavailable
            .get(unit)
            .filter(|rows| !rows.is_empty())
            .map(|rows| {
                // Do not rely on the source query's order: all producers and tests
                // must encode the same multiset in configuration/reason order.
                let mut ordered: Vec<_> = rows.iter().collect();
                ordered.sort_unstable();
                let mut hash = CanonicalHasher::new(b"rust-placement-root-route-unavailable:v1");
                for (configuration, reason) in ordered {
                    hash.field("configuration", configuration);
                    hash.field("reason", reason.as_bytes());
                }
                hash.finish()
            });
        match (self.states.get(unit), unavailable) {
            (Some((summary, edition, feature)), unavailable) => ConsultedState::Selected {
                summary,
                edition,
                feature,
                unavailable,
            },
            (None, Some(unavailable)) => ConsultedState::Unavailable(unavailable),
            (None, None) => ConsultedState::Absent,
        }
    }

    fn unit_state_digest(&self, unit: &UnitKey) -> [u8; 32] {
        self.consulted_state(unit).digest(unit)
    }
}

/// `None` when discovery or a unit's summary is not settled, or the request is
/// cancelled.
fn selected_authority(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    cancellation: &crate::CancellationToken,
) -> Result<Option<SelectedAuthority>> {
    let Some(roster) = rust_feature_projections::selected_roster(conn, snapshot)? else {
        return Ok(None);
    };
    let authority_timing =
        crate::profiling::scope("rust_crates.reconcile.publish_placement_root_routes.authority");
    let mut observations = BTreeMap::new();
    for unit in roster {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(summary) = unit.summary_id else {
            // Discovery knows a unit for which no current authority settled.
            return Ok(None);
        };
        let (digest, edition, feature): ([u8; 32], String, [u8; 32]) = conn
            .prepare_cached(
                "SELECT summary.summary_digest,context.edition,projection.projection_digest
             FROM resolution_unit_summaries summary
             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             JOIN rust_feature_discoveries discovery ON discovery.workspace_id=?2
              AND discovery.generation=?3 AND discovery.publication_revision=?4
             JOIN rust_feature_projections projection USING(workspace_id,generation,input_digest)
             WHERE summary.summary_id=?1 AND projection.unit_key=summary.unit_key",
            )?
            .query_row(
                params![
                    summary,
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    snapshot.revision
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
        if observations
            .insert(unit.unit_key, (summary, digest, edition, feature))
            .is_some()
        {
            return Ok(None);
        }
    }
    let result = finish_authority(conn, snapshot, cancellation, observations);
    drop(authority_timing);
    result
}

// Both current discovery and historical summary reads use exactly this fold.
// Ordering by unit key and by unavailable tuple is part of the certificate.
type UnitObservation = (i64, [u8; 32], String, [u8; 32]);

fn finish_authority(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    cancellation: &crate::CancellationToken,
    observations: BTreeMap<UnitKey, UnitObservation>,
) -> Result<Option<SelectedAuthority>> {
    let derivation = super::rust_unit_summaries::rust_unit_summary_derivation_identity();
    let mut hash = CanonicalHasher::new(b"rust-placement-root-route-authority:v1");
    hash.field("producer", &derivation);
    let mut units = BTreeMap::new();
    let mut states = BTreeMap::new();
    for (unit, (summary, digest, edition, feature)) in observations {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        hash.field("unit", &unit);
        hash.field("summary", &digest);
        hash.field("edition", edition.as_bytes());
        hash.field("features", &feature);
        units.insert(
            unit,
            UnitContext {
                summary,
                edition_2015: edition == "2015",
            },
        );
        states.insert(unit, (digest, edition, feature));
    }
    let mut unavailable_rows = BTreeMap::<UnitKey, Vec<([u8; 32], String)>>::new();
    let mut unavailable = conn.prepare_cached(
        "SELECT target.unit_key,target.configuration_digest,target.reason
         FROM rust_package_route_versions version
         JOIN rust_package_unavailable_targets target USING(route_set_id)
         WHERE version.workspace_id=?1 AND version.generation=?2
          AND version.valid_from<=?3 AND (version.valid_until IS NULL OR ?3<version.valid_until)
         ORDER BY target.unit_key,target.configuration_digest,target.reason",
    )?;
    for row in unavailable.query_map(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision
        ],
        |row| {
            Ok((
                row.get::<_, [u8; 32]>(0)?,
                row.get::<_, [u8; 32]>(1)?,
                row.get::<_, String>(2)?,
            ))
        },
    )? {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let (key, config, reason) = row?;
        hash.field("unavailable", &key);
        hash.field("configuration", &config);
        hash.field("reason", reason.as_bytes());
        unavailable_rows
            .entry(key)
            .or_default()
            .push((config, reason));
    }
    Ok(Some(SelectedAuthority {
        units,
        states,
        unavailable: unavailable_rows,
        derivation,
        digest: hash.finish(),
    }))
}

fn publish_with(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    expected_incarnation: Option<i64>,
    cancellation: &crate::CancellationToken,
    retention: &RetentionBudget,
    lookups: Lookups,
) -> Result<RootRoutePublication> {
    let _timing = crate::profiling::scope("rust_crates.reconcile.publish_placement_root_routes");
    // A mismatch means the revision was dropped and reopened; committing
    // would certify the wrong revision (#15966).
    let actual = revision_incarnation(conn, snapshot)?;
    if expected_incarnation.is_none() || actual != expected_incarnation {
        return Err(StoreError::stale_generation(format!(
            "Rust root-route publication for {snapshot:?} expected incarnation \
             {expected_incarnation:?}, found {actual:?}"
        )));
    }
    let incarnation = actual.expect("checked equal to a known incarnation");
    if cancellation.is_cancelled() {
        return Ok(RootRoutePublication::Cancelled);
    }
    let _owner =
        super::sealed_families::Scope::new(conn, super::sealed_families::Owner::UnitSummary);
    let revision = params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision
    ];
    // Capture a usable prior certificate before revoking this revision. This
    // permits an unchanged same-revision retry without re-resolving files.
    let selected = selected_authority(conn, snapshot, cancellation)?;
    let base = if let Some(selected) = &selected {
        incremental::base(conn, snapshot, selected, cancellation)?
    } else {
        None
    };
    sealed_families::prepare_cached(
        conn,
        "DELETE FROM rust_placement_root_route_publications
         WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3",
    )?
    .execute(revision)?;
    let Some(selected) = selected else {
        if cancellation.is_cancelled() {
            return Ok(RootRoutePublication::Cancelled);
        }
        if matches!(
            rust_feature_projections::certificate(conn, snapshot)?,
            rust_feature_projections::RustFeatureCertificate::NotCurrent
        ) {
            return Err(StoreError::new(format!(
                "Rust root-route publication for {snapshot:?} ran before feature discovery published the revision"
            )));
        }
        return Ok(RootRoutePublication::Settled);
    };
    let authority = Authority {
        conn,
        cancellation,
        find_unit: &|key| Ok(selected.units.get(key).copied()),
        lookups,
        memo: Memo::retained(retention),
        open_prefix: Cell::new(false),
        missing_authority: Cell::new(false),
    };
    let (mut products, owners, dirty) = if let Some((base_revision, old, products)) = base {
        let (owners, mut dirty) =
            incremental::affected(conn, snapshot, base_revision, &old, &selected)?;
        incremental::validate_carried(
            conn,
            snapshot,
            base_revision,
            &selected,
            &products,
            &mut dirty,
        )?;
        (products, owners, dirty)
    } else {
        (
            incremental::Products::new(),
            selected.units.keys().copied().collect(),
            BTreeSet::new(),
        )
    };
    // `dirty` is ordered by (unit, path), so each unit's borrowed path list
    // is sorted and can also be searched without cloning product paths.
    let mut dirty_by_unit = BTreeMap::<UnitKey, Vec<&str>>::new();
    for (unit, path) in &dirty {
        dirty_by_unit.entry(*unit).or_default().push(path.as_str());
    }
    let mut inspect_units = owners.clone();
    inspect_units.extend(dirty_by_unit.keys().copied());
    products.retain(|(unit, path), _| {
        !owners.contains(unit)
            && !dirty_by_unit
                .get(unit)
                .is_some_and(|paths| paths.binary_search(&path.as_str()).is_ok())
    });
    for unit in inspect_units {
        if cancellation.is_cancelled() {
            return Ok(RootRoutePublication::Cancelled);
        }
        let Some(UnitContext { summary, .. }) = selected.units.get(&unit).copied() else {
            continue;
        };
        let whole_owner = owners.contains(&unit);
        let dirty_paths = dirty_by_unit.get(&unit).filter(|_| !whole_owner);
        let paths = whole_owner
            .then_some(None)
            .into_iter()
            .chain(dirty_paths.into_iter().flatten().copied().map(Some));
        for path in paths {
            let source_inputs_timing = crate::profiling::scope(
                "rust_crates.reconcile.publish_placement_root_routes.source_inputs",
            );
            let Some(groups) = files_scoped(conn, snapshot, summary, path, cancellation)? else {
                return Ok(if cancellation.is_cancelled() {
                    RootRoutePublication::Cancelled
                } else {
                    RootRoutePublication::Settled
                });
            };
            drop(source_inputs_timing);
            for ((rel_path, blob), group) in groups {
                let Some(digest) = publish_file(
                    &authority,
                    unit,
                    summary,
                    &rel_path,
                    blob,
                    &selected,
                    group,
                    cancellation,
                )?
                else {
                    return Ok(if cancellation.is_cancelled() {
                        RootRoutePublication::Cancelled
                    } else {
                        RootRoutePublication::Settled
                    });
                };
                products.insert(
                    (unit, rel_path),
                    incremental::Product {
                        summary,
                        blob,
                        digest,
                    },
                );
            }
        }
    }

    if cancellation.is_cancelled() {
        return Ok(RootRoutePublication::Cancelled);
    }
    let (preloaded, memoized) = authority.retained_bytes();
    crate::profiling::note_with(|| {
        format!(
            "rust_crates.reconcile.publish_placement_root_routes retained preload_bytes={preloaded} memo_bytes={memoized}"
        )
    });
    let coverage_timing =
        crate::profiling::scope("rust_crates.reconcile.publish_placement_root_routes.coverage");
    incremental::install(conn, snapshot, &products)?;
    sealed_families::prepare_cached(
        conn,
        "INSERT INTO rust_placement_root_route_publications
         VALUES(?1,'rust',?2,?3,?4,?5,?6,?7)",
    )?
    .execute(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision,
        incarnation,
        selected.derivation,
        selected.digest,
        super::usize_to_i64(products.len())?
    ])?;
    drop(coverage_timing);
    Ok(RootRoutePublication::Settled)
}

#[cfg(test)]
fn files(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    summary: i64,
    cancellation: &crate::CancellationToken,
) -> Result<Option<BTreeMap<(String, i64), FileGroup>>> {
    files_scoped(conn, snapshot, summary, None, cancellation)
}

fn files_scoped(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    summary: i64,
    path: Option<&str>,
    cancellation: &crate::CancellationToken,
) -> Result<Option<BTreeMap<(String, i64), FileGroup>>> {
    let sql = if path.is_some() {
        placements_by_path_sql()
    } else {
        placements_sql()
    };
    let mut query = conn.prepare_cached(&sql)?;
    let mut rows = if let Some(path) = path {
        query.query(params![
            summary,
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
            *RUST_SURFACE_LIST,
            path
        ])?
    } else {
        query.query(params![
            summary,
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
            *RUST_SURFACE_LIST
        ])?
    };
    let mut groups = BTreeMap::new();
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if row.get::<_, Option<String>>(5)?.is_none()
            || row.get::<_, Option<String>>(11)?.as_deref() != Some("complete")
        {
            return Ok(None);
        }
        let (Some(blob), Some(scope_surface), Some(interior), Some(scope)) = (
            row.get::<_, Option<i64>>(1)?,
            row.get(7)?,
            row.get(8)?,
            row.get(9)?,
        ) else {
            return Ok(None);
        };
        let group = groups
            .entry((row.get(0)?, blob))
            .or_insert_with(|| FileGroup {
                interior,
                placements: Vec::new(),
            });
        group.placements.push(Placement {
            member: row.get(2)?,
            module: row.get(3)?,
            role: row.get(4)?,
            kind: row.get(5)?,
            source_kind: row.get(6)?,
            scope_surface,
            scope,
            parent: row.get(10)?,
        });
    }
    Ok(Some(groups))
}

// The durable publisher and transient overlay index use the exact same
// source ownership, anchors, and binding walk.
#[cfg(test)]
fn legacy_sources_in_scope_for_differential(
    conn: &Connection,
    blob: i64,
    scope: i64,
    cancellation: &crate::CancellationToken,
) -> Result<Option<BTreeMap<i64, SourceRoute>>> {
    let absolute = crate::analyzer::resolution::root_import_anchor_semantic_identity(
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor::Absolute,
    )
    .fragment_local_digest();
    let mut query = conn.prepare_cached(SOURCE_ROUTES)?;
    let mut rows = query.query(params![blob, scope, absolute.as_slice()])?;
    let mut sources: BTreeMap<i64, SourceRoute> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let key = row.get(0)?;
        let route = match sources.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => entry.insert(SourceRoute {
                blob,
                invocation: row.get(6)?,
                key,
                site: row.get(1)?,
                name: row.get(2)?,
                namespace: row.get(3)?,
                absolute: row.get(4)?,
                segments: Vec::new(),
            }),
        };
        route.segments.extend(row.get::<_, Option<String>>(5)?);
    }
    Ok(Some(sources))
}

// All SQL work is bounded by this blob. Scope ownership intentionally uses
// exact interval containment, including crossing and equal bodies.
pub(super) const SOURCE_TERMINALS: &str = r#"
SELECT terminal.path_key,terminal.reference_source_site,terminal.terminal_spelling,
 site.namespace,COALESCE(anchor.identity_digest=?2,0),
 terminal.reference_start_byte,terminal.reference_end_byte,terminal.position
FROM source_fact_manifests manifest
CROSS JOIN resolution_root_route_segments terminal ON terminal.blob_id=manifest.blob_id
JOIN resolution_semantic_sites site ON site.blob_id=terminal.blob_id
 AND site.source_site=terminal.reference_source_site
JOIN resolution_paths path ON path.blob_id=terminal.blob_id AND path.path=terminal.path_key
LEFT JOIN resolution_semantic_catalog anchor ON anchor.blob_id=path.blob_id
 AND anchor.local_key=json_extract(path.end_fixed_key,'$[0][0]')
WHERE manifest.blob_id=?1 AND manifest.publication_state='complete'
 AND terminal.terminal_spelling IS NOT NULL
ORDER BY terminal.path_key
"#;
pub(super) const SOURCE_SCOPES: &str = r#"
SELECT scope.ordinal,COALESCE(declaration.body_start_byte,0),
 COALESCE(declaration.body_end_byte,manifest.source_bytes),
 declaration.body_start_byte,declaration.body_end_byte
FROM source_fact_manifests manifest
CROSS JOIN source_rust_module_scopes scope ON scope.blob_id=manifest.blob_id
LEFT JOIN source_rust_module_declarations declaration
 ON declaration.blob_id=scope.blob_id AND declaration.declaration_id=scope.declaration_id
WHERE manifest.blob_id=?1 AND manifest.publication_state='complete'
"#;
pub(super) const SOURCE_SEGMENTS: &str = "SELECT path_key,position,segment
 FROM resolution_root_route_segments WHERE blob_id=?1 ORDER BY path_key,position";
pub(super) const SOURCE_INVOCATIONS: &str = "SELECT invocation_occurrence_id,
 invocation_start_byte,invocation_end_byte FROM source_rust_item_macro_expansions
 INDEXED BY sqlite_autoindex_source_rust_item_macro_expansions_1 WHERE blob_id=?1";

struct BlobSources {
    // (route, reference start/end). Each route is assembled only once.
    terminals: Vec<(SourceRoute, i64, i64)>,
    // Fully resolved during loading, including empty active scopes.
    eligible: HashMap<i64, Vec<usize>>,
    invocations: Option<Vec<(i64, i64, i64)>>,
    matched_macros: BTreeSet<usize>,
}

// Flat interval indexes retain linear space even for deeply nested modules.
// They are loaded only when the terminal query yields its first row.
struct ScopeIndex {
    active: Vec<(i64, i64, i64)>,
    active_prefix_max_b: Vec<i64>,
    real_bodies: Vec<(i64, i64, i64)>,
    real_prefix_max_b: Vec<i64>,
}

impl ScopeIndex {
    fn load(
        conn: &Connection,
        blob: i64,
        active_scopes: &BTreeSet<i64>,
        cancellation: &crate::CancellationToken,
    ) -> Result<Option<Self>> {
        let mut active = Vec::new();
        let mut real_bodies = Vec::new();
        if !each_row(conn, cancellation, SOURCE_SCOPES, [blob], |row| {
            let ordinal: i64 = row.get(0)?;
            if active_scopes.contains(&ordinal) {
                active.push((row.get(1)?, row.get(2)?, ordinal));
            }
            let start: Option<i64> = row.get(3)?;
            let end: Option<i64> = row.get(4)?;
            if let Some((a, b)) = start.zip(end) {
                real_bodies.push((a, b, ordinal));
            }
            Ok(true)
        })? {
            return Ok(None);
        }
        let Some(active_prefix_max_b) = Self::sort_with_prefix_max_b(&mut active, cancellation)
        else {
            return Ok(None);
        };
        let Some(real_prefix_max_b) = Self::sort_with_prefix_max_b(&mut real_bodies, cancellation)
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            active,
            active_prefix_max_b,
            real_bodies,
            real_prefix_max_b,
        }))
    }

    fn sort_with_prefix_max_b(
        bodies: &mut [(i64, i64, i64)],
        cancellation: &crate::CancellationToken,
    ) -> Option<Vec<i64>> {
        if cancellation.is_cancelled() {
            return None;
        }
        let mut comparisons = 0usize;
        let mut cancelled = false;
        bodies.sort_unstable_by(|left, right| {
            if comparisons.is_multiple_of(CANCELLATION_ROW_INTERVAL) {
                cancelled |= cancellation.is_cancelled();
            }
            comparisons += 1;
            // Keep the comparator total after cancellation, then discard the
            // local sort instead of publishing a partial interval index.
            left.cmp(right)
        });
        if cancelled {
            return None;
        }
        let mut prefix = Vec::with_capacity(bodies.len());
        let mut max_b = i64::MIN;
        for (index, &(_, b, _)) in bodies.iter().enumerate() {
            if index.is_multiple_of(CANCELLATION_ROW_INTERVAL) && cancellation.is_cancelled() {
                return None;
            }
            max_b = max_b.max(b);
            prefix.push(max_b);
        }
        if cancellation.is_cancelled() {
            return None;
        }
        Some(prefix)
    }

    fn owners(
        &self,
        start: i64,
        end: i64,
        cancellation: &crate::CancellationToken,
    ) -> Option<Vec<i64>> {
        let mut owners = Vec::new();
        let mut steps = 0usize;
        let mut i = self.active.partition_point(|&(a, _, _)| a <= start);
        while i > 0 {
            i -= 1;
            if steps.is_multiple_of(CANCELLATION_ROW_INTERVAL) && cancellation.is_cancelled() {
                return None;
            }
            steps += 1;
            if self.active_prefix_max_b[i] < end {
                break;
            }
            let (a, b, ordinal) = self.active[i];
            if b < end {
                continue;
            }
            let mut excluded = false;
            let mut j = self.real_bodies.partition_point(|&(ia, _, _)| ia <= start);
            while j > 0 {
                j -= 1;
                if steps.is_multiple_of(CANCELLATION_ROW_INTERVAL) && cancellation.is_cancelled() {
                    return None;
                }
                steps += 1;
                let (ia, ib, id) = self.real_bodies[j];
                // Earlier starts cannot be inside this body; earlier ends
                // cannot contain the reference when their prefix max is short.
                if ia < a || self.real_prefix_max_b[j] < end {
                    break;
                }
                if id != ordinal && end <= ib && ib <= b {
                    excluded = true;
                    break;
                }
            }
            if !excluded {
                owners.push(ordinal);
            }
        }
        Some(owners)
    }
}

impl BlobSources {
    fn load(
        conn: &Connection,
        blob: i64,
        active_scopes: &BTreeSet<i64>,
        cancellation: &crate::CancellationToken,
    ) -> Result<Option<Self>> {
        let mut eligible = HashMap::new();
        for (index, &ordinal) in active_scopes.iter().enumerate() {
            if index.is_multiple_of(CANCELLATION_ROW_INTERVAL) && cancellation.is_cancelled() {
                return Ok(None);
            }
            eligible.insert(ordinal, Vec::new());
        }
        let mut scope_index = None;
        let absolute = crate::analyzer::resolution::root_import_anchor_semantic_identity(
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor::Absolute,
        )
        .fragment_local_digest();
        let mut terminals = Vec::new();
        let mut terminal_indices = HashMap::new();
        let mut previous_key = None;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mut query = conn.prepare_cached(SOURCE_TERMINALS)?;
        let mut rows = query.query(params![blob, absolute.as_slice()])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let key: i64 = row.get(0)?;
            // The SQL orders by path_key, so checking adjacent keys validates
            // even inactive terminals without retaining their payloads or keys.
            if previous_key == Some(key) {
                return Err(StoreError::corrupt(format!(
                    "multiple Rust root terminals for {blob}/{key}"
                )));
            }
            previous_key = Some(key);
            let start: i64 = row.get(5)?;
            let end: i64 = row.get(6)?;
            if scope_index.is_none() {
                let Some(index) = ScopeIndex::load(conn, blob, active_scopes, cancellation)? else {
                    return Ok(None);
                };
                scope_index = Some(index);
            }
            let Some(owners) =
                scope_index
                    .as_ref()
                    .expect("loaded scope index")
                    .owners(start, end, cancellation)
            else {
                return Ok(None);
            };
            if owners.is_empty() {
                continue;
            }
            // Decode strings only after ownership admits this reference into
            // at least one active placement. Prefixes use the same retained map.
            let route = SourceRoute {
                blob,
                invocation: None,
                key,
                site: row.get(1)?,
                name: row.get(2)?,
                namespace: row.get(3)?,
                absolute: row.get(4)?,
                segments: Vec::new(),
            };
            let index = terminals.len();
            terminals.push((route, start, end, row.get::<_, i64>(7)?));
            terminal_indices.insert(key, index);
            for ordinal in owners {
                eligible
                    .get_mut(&ordinal)
                    .expect("resolved active scope")
                    .push(index);
            }
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mut query = conn.prepare_cached(SOURCE_SEGMENTS)?;
        let mut rows = query.query([blob])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let key: i64 = row.get(0)?;
            if let Some(&index) = terminal_indices.get(&key) {
                let (route, _, _, terminal_position) = &mut terminals[index];
                if row.get::<_, i64>(1)? < *terminal_position {
                    route.segments.extend(row.get::<_, Option<String>>(2)?);
                }
            }
        }
        let terminals = terminals
            .into_iter()
            .map(|(route, start, end, _)| (route, start, end))
            .collect();
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        Ok(Some(Self {
            terminals,
            eligible,
            invocations: None,
            matched_macros: BTreeSet::new(),
        }))
    }

    fn in_scope(
        &mut self,
        conn: &Connection,
        ordinal: i64,
        cancellation: &crate::CancellationToken,
    ) -> Result<Option<std::vec::IntoIter<&SourceRoute>>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let indices = self
            .eligible
            .get(&ordinal)
            .expect("scope was not included in blob source loading");
        // Eligibility is complete. Stage only new invocation decisions locally;
        // a cancelled request must never retain partial macro results.
        let mut loaded_invocations = None;
        let mut choices = Vec::new();
        for &index in indices {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let (route, start, end) = &self.terminals[index];
            if route.namespace != "macro" || self.matched_macros.contains(&index) {
                continue;
            }
            if self.invocations.is_none() && loaded_invocations.is_none() {
                let mut invocations = Vec::new();
                if !each_row(
                    conn,
                    cancellation,
                    SOURCE_INVOCATIONS,
                    [route.blob],
                    |row| {
                        invocations.push((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                        ));
                        Ok(true)
                    },
                )? {
                    return Ok(None);
                }
                loaded_invocations = Some(invocations);
            }
            let invocations = self
                .invocations
                .as_ref()
                .or(loaded_invocations.as_ref())
                .expect("loaded macro invocations");
            let mut choice = None;
            for (invocation_index, &(id, a, b)) in invocations.iter().enumerate() {
                if invocation_index.is_multiple_of(CANCELLATION_ROW_INTERVAL)
                    && cancellation.is_cancelled()
                {
                    return Ok(None);
                }
                if a <= *start && *end <= b {
                    let candidate = (b - a, id);
                    if choice.is_none_or(|previous| candidate < previous) {
                        choice = Some(candidate);
                    }
                }
            }
            choices.push((index, choice.map(|(_, id)| id)));
        }
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if loaded_invocations.is_some() {
            self.invocations = loaded_invocations;
        }
        for (index, invocation) in choices {
            self.terminals[index].0.invocation = invocation;
            self.matched_macros.insert(index);
        }
        let routes = indices
            .iter()
            .map(|&index| &self.terminals[index].0)
            .collect::<Vec<_>>();
        Ok(Some(routes.into_iter()))
    }
}

// Seek one replacement's sealed placements, then translate their stable
// scope ordinals through the replacement's matching surface.
fn overlay_placements_sql() -> String {
    let current = super::surface_relations::current_surface_sql("surface", "current_blob");
    OVERLAY_PLACEMENTS_SQL.replace(":current_surface", &current)
}

const OVERLAY_PLACEMENTS_SQL: &str = r#"
SELECT current.blob_id, unit.unit_key, attributes.module_path, scope.ordinal
FROM temp.selected_resolution_overlay_masks mask
CROSS JOIN temp.selected_resolution_mounts current
 ON current.storage_language=mask.storage_language AND current.persisted_relative_path=mask.persisted_relative_path
CROSS JOIN main.blobs current_blob ON current_blob.id=current.blob_id
 AND current_blob.lang='rust' AND current_blob.generation=current.generation AND current_blob.parse_variant=x''
CROSS JOIN main.blobs base
 ON base.blob_oid=mask.masked_blob_oid AND base.lang='rust' AND base.generation=current.generation
 AND base.parse_variant=x''
CROSS JOIN temp.selected_rust_base_root_route_coverage coverage ON coverage.authority_digest=?2
CROSS JOIN main.rust_placement_root_route_selections selection
 ON selection.workspace_id=coverage.workspace_id AND selection.lang='rust'
 AND selection.generation=coverage.generation AND selection.rel_path=mask.persisted_relative_path
 AND selection.blob_id=base.id AND selection.valid_from<=coverage.revision
 AND (selection.valid_until IS NULL OR coverage.revision<selection.valid_until)
CROSS JOIN temp.selected_rust_unit_summaries unit
 ON unit.summary_id=selection.summary_id AND unit.unit_key=selection.unit_key
CROSS JOIN main.rust_placement_root_route_seals seal
 ON seal.summary_id=selection.summary_id AND seal.rel_path=selection.rel_path
 AND seal.blob_id=selection.blob_id AND seal.authority_digest=selection.product_digest
 AND seal.derivation_identity=coverage.derivation_identity
CROSS JOIN main.resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_path
 ON member.rel_path=seal.rel_path AND member.summary_id=seal.summary_id
CROSS JOIN main.resolution_unit_summary_placements placed
 ON placed.summary_id=member.summary_id AND placed.member_ordinal=member.member_ordinal
CROSS JOIN main.rust_resolution_unit_summary_placement_attributes_surface attributes
 ON attributes.summary_id=placed.summary_id AND attributes.member_ordinal=placed.member_ordinal
 AND attributes.container_path=placed.container_path
LEFT JOIN main.surface_sets surface ON surface.blob_id=current.blob_id AND surface.list_digest=?3 AND :current_surface
LEFT JOIN main.surface_ids dense ON dense.set_id=surface.set_id AND dense.id_space=7
 AND dense.surface_ordinal=placed.scope_surface_ordinal
LEFT JOIN main.source_rust_module_scopes scope ON scope.blob_id=current.blob_id AND scope.ordinal=dense.dense_id
WHERE mask.storage_language='rust' AND mask.persisted_relative_path=?1 AND current.file_version_id IS NULL
 AND attributes.placement<>'enum_declaration'
"#;

#[derive(Default)]
pub(super) struct OverlayRoutes {
    endpoints: BTreeMap<Endpoint, BTreeSet<(String, i64, u32)>>,
    open_names: BTreeSet<String>,
    open_anchor: bool,
}

impl OverlayRoutes {
    pub(super) fn candidates(
        &self,
        unit: UnitKey,
        module: &str,
        name: &str,
    ) -> impl Iterator<Item = &(String, i64, u32)> {
        self.endpoints
            .get(&Endpoint {
                module: Module {
                    unit,
                    path: module.into(),
                },
                name: name.into(),
            })
            .into_iter()
            .flatten()
    }

    pub(super) fn can_reach_open_prefix(&self, name: &str) -> bool {
        self.open_anchor || self.open_names.contains(name)
    }
}

pub(super) fn resolve_overlay_routes(
    conn: &Connection,
    authority_digest: &[u8; 32],
    cancellation: &crate::CancellationToken,
    retention: &RetentionBudget,
) -> Result<Option<OverlayRoutes>> {
    let units = RefCell::new(BTreeMap::new());
    let authority = Authority {
        conn,
        cancellation,
        find_unit: &|key| {
            if let Some(unit) = units.borrow().get(key) {
                return Ok(*unit);
            }
            let unit = conn.prepare_cached(
                "SELECT unit.summary_id,context.edition='2015' FROM temp.selected_rust_unit_summaries unit
                 CROSS JOIN main.rust_resolution_unit_summary_contexts context USING(summary_id)
                 WHERE unit.unit_key=?1",
            )?.query_row([key], |row| Ok(UnitContext { summary: row.get(0)?, edition_2015: row.get(1)? })).optional()?;
            units.borrow_mut().insert(*key, unit);
            Ok(unit)
        },
        lookups: Lookups::point(),
        memo: Memo::retained(retention),
        open_prefix: Cell::new(false),
        missing_authority: Cell::new(false),
    };
    let mut index = OverlayRoutes::default();
    let mut masked = conn.prepare_cached(
        "SELECT mount.persisted_relative_path
         FROM temp.selected_resolution_overlay_masks mask
         CROSS JOIN temp.selected_resolution_mounts mount
          ON mount.storage_language=mask.storage_language
          AND mount.persisted_relative_path=mask.persisted_relative_path
         WHERE mask.storage_language='rust' AND mount.file_version_id IS NULL",
    )?;
    let mut paths = masked.query([])?;
    let sql = overlay_placements_sql();
    let mut query = conn.prepare_cached(&sql)?;
    while let Some(row) = paths.next()? {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let path = row.get::<_, String>(0)?;
        let mut placements = query.query(params![path, authority_digest, *RUST_SURFACE_LIST])?;
        let mut active_placements = Vec::new();
        let mut active_scopes: BTreeMap<i64, BTreeSet<i64>> = BTreeMap::new();
        while let Some(row) = placements.next()? {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let (blob, unit, module, scope) = (
                row.get::<_, i64>(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get::<_, Option<i64>>(3)?,
            );
            let Some(scope) = scope else { return Ok(None) };
            active_scopes.entry(blob).or_default().insert(scope);
            active_placements.push((blob, Module { unit, path: module }, scope));
        }
        if active_placements.is_empty() {
            return Ok(None);
        }
        let mut source_tables = BTreeMap::new();
        for (blob, requester, scope) in active_placements {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let source_table = match source_tables.entry(blob) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let Some(sources) =
                        BlobSources::load(conn, blob, &active_scopes[&blob], cancellation)?
                    else {
                        return Ok(None);
                    };
                    entry.insert(sources)
                }
            };
            let Some(sources) = source_table.in_scope(conn, scope, cancellation)? else {
                return Ok(None);
            };
            for source in sources {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                authority.open_prefix.set(false);
                let endpoints = authority.endpoints(&requester, source)?;
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                for endpoint in endpoints {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    let site = u32::try_from(source.site).expect("root route sites are u32");
                    index
                        .endpoints
                        .entry(endpoint)
                        .or_default()
                        .insert((path.clone(), blob, site));
                }
                if authority.open_prefix.get() {
                    if matches!(source.name.as_str(), "crate" | "self" | "super") {
                        index.open_anchor = true;
                    } else {
                        index.open_names.insert(source.name.clone());
                    }
                }
            }
        }
    }
    Ok(Some(index))
}

#[allow(clippy::too_many_arguments)]
fn publish_file(
    authority: &Authority<'_>,
    unit: UnitKey,
    summary: i64,
    rel_path: &str,
    blob: i64,
    selected: &SelectedAuthority,
    group: FileGroup,
    cancellation: &crate::CancellationToken,
) -> Result<Option<[u8; 32]>> {
    let _timing =
        crate::profiling::scope("rust_crates.reconcile.publish_placement_root_routes.file_group");
    let conn = authority.conn;
    let mut hash = CanonicalHasher::new(b"rust-placement-root-route-placements:v1");
    for p in &group.placements {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        hash.field("member", &p.member.to_le_bytes());
        hash.field("module", p.module.as_bytes());
        hash.field("role", p.role.as_bytes());
        hash.field("placement", p.kind.as_bytes());
        hash.field("source-kind", p.source_kind.as_bytes());
        hash.field("scope", &p.scope_surface.to_le_bytes());
        hash.field("parent", p.parent.as_deref().unwrap_or_default().as_bytes());
    }
    let placement = hash.finish();
    let count = super::usize_to_i64(group.placements.len())?;
    authority.begin_unit_witnesses();
    // Even a file with no root references depends on its owner.
    let _ = authority.unit(&unit)?;
    #[cfg(any(test, feature = "test-support"))]
    record_root_route_measurement(super::candidate_isolation::conn_key(conn), unit, rel_path);

    let mut source_count = 0usize;
    let mut payload_bytes = 128 + rel_path.len();
    let mut routes = BTreeSet::new();
    let source_inputs_timing = crate::profiling::scope(
        "rust_crates.reconcile.publish_placement_root_routes.source_inputs",
    );
    let active_scopes = group.placements.iter().map(|p| p.scope).collect();
    let Some(mut source_table) = BlobSources::load(conn, blob, &active_scopes, cancellation)?
    else {
        return Ok(None);
    };
    drop(source_inputs_timing);
    for p in &group.placements {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let requester = Module {
            unit,
            path: p.module.clone(),
        };
        let source_inputs_timing = crate::profiling::scope(
            "rust_crates.reconcile.publish_placement_root_routes.source_inputs",
        );
        let Some(sources) = source_table.in_scope(conn, p.scope, cancellation)? else {
            return Ok(None);
        };
        drop(source_inputs_timing);
        let resolve_timing =
            crate::profiling::scope("rust_crates.reconcile.publish_placement_root_routes.resolve");
        for source in sources {
            source_count += 1;
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let endpoints = authority.endpoints(&requester, source)?;
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            for endpoint in endpoints {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                if routes.insert((
                    p.member,
                    p.module.clone(),
                    source.key,
                    source.site,
                    endpoint.clone(),
                )) {
                    payload_bytes += 64
                        + rel_path.len()
                        + p.module.len()
                        + endpoint.module.path.len()
                        + endpoint.name.len();
                }
            }
        }
        drop(resolve_timing);
    }
    // The seal certifies enumeration of candidates from settled bindings.
    // An open source prefix is a site-level obligation for the selected
    // inventory and forward resolver. It cannot invalidate other candidates
    // from this file or a sibling placement. Missing binding authority is
    // different: the publisher cannot finish enumerating those candidates.
    if cancellation.is_cancelled() || authority.missing_authority.get() {
        return Ok(None);
    }
    let witnesses = authority.take_unit_witnesses();
    let mut product_hash = CanonicalHasher::new(b"rust-placement-root-route-product:v2");
    product_hash.field("derivation", &selected.derivation);
    product_hash.field("unit", &unit);
    product_hash.field("interior", &group.interior);
    product_hash.field("placements", &placement);
    product_hash.field(
        "source-count",
        &super::usize_to_i64(source_count)?.to_le_bytes(),
    );
    for (member, module, key, site, endpoint) in &routes {
        product_hash.field("member", &member.to_le_bytes());
        product_hash.field("module", module.as_bytes());
        product_hash.field("route", &key.to_le_bytes());
        product_hash.field("site", &site.to_le_bytes());
        product_hash.field("target-unit", &endpoint.module.unit);
        product_hash.field("target-module", endpoint.module.path.as_bytes());
        product_hash.field("target-name", endpoint.name.as_bytes());
    }
    if let Some(units) = &witnesses {
        product_hash.field("witnesses", b"complete");
        for key in units.keys() {
            product_hash.field("unit", key);
            product_hash.field("state", &selected.unit_state_digest(key));
        }
    } else {
        product_hash.field("witnesses", b"incomplete");
        product_hash.field("authority", &selected.digest);
    }
    let digest = product_hash.finish();
    let existing: Option<bool> = conn.prepare_cached(
        "SELECT derivation_identity=?5 AND interior_digest=?6 AND placement_digest=?7 AND placement_count=?8
         FROM rust_placement_root_route_seals
         WHERE summary_id=?1 AND rel_path=?2 AND blob_id=?3 AND authority_digest=?4")?
        .query_row(params![summary, rel_path, blob, digest, selected.derivation,
                           group.interior, placement, count], |row| row.get(0)).optional()?;
    if let Some(matches) = existing {
        if matches {
            return Ok(Some(digest));
        }
        return Err(StoreError::corrupt(format!(
            "conflicting Rust placement root route seal for {summary}/{rel_path}/{blob}"
        )));
    }
    let write_timing =
        crate::profiling::scope("rust_crates.reconcile.publish_placement_root_routes.write");
    sealed_families::prepare_cached(
        conn,
        "INSERT INTO rust_placement_root_route_seals VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
    )?
    .execute(params![
        summary,
        rel_path,
        blob,
        digest,
        selected.derivation,
        group.interior,
        placement,
        count,
        super::usize_to_i64(source_count)?,
        super::usize_to_i64(routes.len())?,
        super::usize_to_i64(payload_bytes)?
    ])?;
    let mut insert = sealed_families::prepare_cached(
        conn,
        "INSERT INTO rust_placement_root_routes VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
    )?;
    for (member, module, key, site, endpoint) in routes {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        insert.execute(params![
            summary,
            rel_path,
            blob,
            digest,
            member,
            module,
            key,
            site,
            endpoint.module.unit,
            endpoint.module.path,
            endpoint.name
        ])?;
    }
    if let Some(units) = witnesses {
        let mut insert_witness = sealed_families::prepare_cached(
            conn,
            "INSERT INTO rust_placement_root_route_witnesses(summary_id,rel_path,blob_id,product_digest,consulted_unit_key,state,summary_digest,edition,feature_projection_digest,unavailable_digest) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        )?;
        for key in units.keys() {
            let witness = selected.consulted_state(key);
            let (state, summary_digest, edition, feature_projection_digest, unavailable_digest) =
                witness.columns();
            insert_witness.execute(params![
                summary,
                rel_path,
                blob,
                digest,
                key,
                state,
                summary_digest,
                edition,
                feature_projection_digest,
                unavailable_digest
            ])?;
        }
    }
    drop(write_timing);
    Ok(Some(digest))
}

#[cfg(test)]
mod tests {
    include!("rust_placement_root_routes_incremental_tests.rs");
    use super::*;
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_statement_listener};
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    type StatisticsState = brokk_bifrost_core::cache_gc::PlannerStatisticsState;

    #[test]
    #[hardwon("#16766: overlay placement translated a foreign surface")]
    fn placement_scope_refuses_withdrawn_surface_for_exact_member() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE resolution_unit_summary_placements(summary_id INTEGER, container_path TEXT, member_ordinal INTEGER, scope_surface_ordinal INTEGER);
          CREATE TABLE rust_resolution_unit_summary_placement_attributes_surface(summary_id INTEGER,container_path TEXT,member_ordinal INTEGER,module_path TEXT,placement TEXT,source_kind TEXT);
          CREATE TABLE resolution_unit_summary_members(summary_id INTEGER,member_ordinal INTEGER,blob_id INTEGER,rel_path TEXT,source_role TEXT,member_surface_fingerprint BLOB,member_no_facts_oid TEXT);
          CREATE TABLE resolution_unit_summary_containers(summary_id INTEGER,container_path TEXT,parent_container_path TEXT);
          CREATE TABLE workspace_file_versions(workspace_id TEXT,lang TEXT,generation INTEGER,input_kind TEXT,rel_path TEXT,valid_from INTEGER,valid_until INTEGER,blob_oid TEXT);
          CREATE INDEX idx_workspace_file_versions_snapshot_kind ON workspace_file_versions(workspace_id,lang,generation,input_kind,rel_path);
          CREATE TABLE blobs(id INTEGER PRIMARY KEY,blob_oid TEXT,lang TEXT,generation INTEGER,parse_variant BLOB);
          CREATE TABLE analysis_epochs(lang TEXT PRIMARY KEY,generation INTEGER);
          CREATE TABLE blob_meta(blob_id INTEGER PRIMARY KEY,is_complete INTEGER,source_facts_version INTEGER,publication_witness INTEGER);
          CREATE TABLE source_fact_manifests(blob_id INTEGER PRIMARY KEY,publication_state TEXT,facts_version INTEGER,structural_format_identity BLOB);
          CREATE TABLE source_fact_readiness(blob_id INTEGER PRIMARY KEY,available INTEGER);
          CREATE TABLE resolution_fragment_interiors(blob_id INTEGER PRIMARY KEY,publication_state TEXT,producer_epoch TEXT,interior_digest BLOB);
          CREATE TABLE resolution_producer_epochs(lang TEXT PRIMARY KEY,producer_epoch TEXT);
          CREATE TABLE surface_sets(set_id INTEGER PRIMARY KEY,blob_id INTEGER,list_digest BLOB,generation INTEGER,source_facts_version INTEGER,go_source_version INTEGER,producer_epoch TEXT,publication_witness INTEGER,fingerprint BLOB,admitted INTEGER NOT NULL DEFAULT 1,format_tag BLOB);
          CREATE TABLE surface_ids(set_id INTEGER,id_space INTEGER,surface_ordinal INTEGER,dense_id INTEGER);
          CREATE TABLE source_rust_module_scopes(blob_id INTEGER,ordinal INTEGER);
          INSERT INTO resolution_unit_summary_placements VALUES(1,'',0,0);
          INSERT INTO rust_resolution_unit_summary_placement_attributes_surface VALUES(1,'',0,'crate','root','declared');
          INSERT INTO resolution_unit_summary_members VALUES(1,0,1,'src/lib.rs','declared',NULL,NULL);
          INSERT INTO resolution_unit_summary_containers VALUES(1,'',NULL);
          INSERT INTO workspace_file_versions VALUES('workspace','rust',1,'source','src/lib.rs',1,NULL,'oid');
          INSERT INTO blobs VALUES(1,'oid','rust',1,x'');
          INSERT INTO analysis_epochs VALUES('rust',1);
          INSERT INTO source_fact_readiness VALUES(1,1);
          INSERT INTO surface_ids VALUES(1,7,0,0);
          INSERT INTO source_rust_module_scopes VALUES(1,0);").unwrap();
        let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
            crate::analyzer::Language::Rust,
        );
        let epoch =
            super::super::resolution::resolution_bundle_epoch(crate::analyzer::Language::Rust);
        conn.execute(
            "INSERT INTO blob_meta VALUES(1,1,?1,7)",
            [identity.facts_version],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests VALUES(1,'complete',?1,?2)",
            params![
                identity.facts_version,
                identity.witness.as_ref().map(|w| w.as_slice())
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors VALUES(1,'complete',?1,zeroblob(32))",
            [epoch],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_producer_epochs VALUES('rust',?1)",
            [epoch],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO surface_sets(set_id,blob_id,list_digest,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,fingerprint,format_tag) VALUES(1,1,?1,1,?2,NULL,?3,7,zeroblob(32),?4)",
            params![
                *RUST_SURFACE_LIST,
                identity.facts_version,
                epoch,
                identity.witness.as_ref().map(|w| w.as_slice())
            ],
        )
        .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("workspace".into()),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(1),
            revision: 1,
        };
        let token = crate::CancellationToken::new();
        assert_eq!(
            files(&conn, &snapshot, 1, &token).unwrap().unwrap().len(),
            1
        );
        conn.execute("UPDATE blob_meta SET is_complete=0 WHERE blob_id=1", [])
            .unwrap();
        conn.execute("UPDATE surface_sets SET admitted=0 WHERE blob_id=1", [])
            .unwrap();
        assert!(files(&conn, &snapshot, 1, &token).unwrap().is_none());
        conn.execute("UPDATE blob_meta SET is_complete=1 WHERE blob_id=1", [])
            .unwrap();
        conn.execute("UPDATE surface_sets SET admitted=1 WHERE blob_id=1", [])
            .unwrap();
        let other = identity
            .witness
            .map(|mut witness| {
                witness[0] ^= 1;
                witness
            })
            .unwrap_or([2; 32]);
        conn.execute(
            "UPDATE source_fact_manifests SET structural_format_identity=?1 WHERE blob_id=1",
            [other.as_slice()],
        )
        .unwrap();
        conn.execute(
            "UPDATE surface_sets SET format_tag=?1 WHERE blob_id=1",
            [other.as_slice()],
        )
        .unwrap();
        assert!(files(&conn, &snapshot, 1, &token).unwrap().is_none());

        // The overlay keeps its upstream changed-file semantics while refusing
        // a surface that belongs to another structural format.
        conn.execute(
            "UPDATE source_fact_manifests SET structural_format_identity=?1 WHERE blob_id=1",
            [identity.witness.as_ref().map(|w| w.as_slice())],
        )
        .unwrap();
        conn.execute(
            "UPDATE surface_sets SET format_tag=?1 WHERE blob_id=1",
            [identity.witness.as_ref().map(|w| w.as_slice())],
        )
        .unwrap();
        conn.execute_batch("CREATE INDEX resolution_unit_summary_members_path ON resolution_unit_summary_members(rel_path,summary_id);
          CREATE TEMP TABLE selected_resolution_overlay_masks(storage_language TEXT,persisted_relative_path TEXT,masked_blob_oid TEXT);
          CREATE TEMP TABLE selected_resolution_mounts(storage_language TEXT,persisted_relative_path TEXT,blob_id INTEGER,generation INTEGER,file_version_id INTEGER);
          CREATE TEMP TABLE selected_rust_base_root_route_coverage(authority_digest BLOB,workspace_id TEXT,generation INTEGER,revision INTEGER,derivation_identity BLOB);
          CREATE TEMP VIEW selected_rust_unit_summaries AS SELECT 1 AS summary_id,x'03' AS unit_key;
          CREATE TABLE rust_placement_root_route_selections(workspace_id TEXT,lang TEXT,generation INTEGER,rel_path TEXT,blob_id INTEGER,valid_from INTEGER,valid_until INTEGER,summary_id INTEGER,unit_key BLOB,product_digest BLOB);
          CREATE TABLE rust_placement_root_route_seals(summary_id INTEGER,rel_path TEXT,blob_id INTEGER,authority_digest BLOB,derivation_identity BLOB);
          INSERT INTO blobs VALUES(2,'base','rust',1,x'');
          UPDATE resolution_unit_summary_members SET blob_id=2;
          INSERT INTO selected_resolution_overlay_masks VALUES('rust','src/lib.rs','base');
          INSERT INTO selected_resolution_mounts VALUES('rust','src/lib.rs',1,1,NULL);
          INSERT INTO selected_rust_base_root_route_coverage VALUES(x'01','workspace',1,1,x'02');
          INSERT INTO rust_placement_root_route_selections VALUES('workspace','rust',1,'src/lib.rs',2,1,NULL,1,x'03',x'04');
          INSERT INTO rust_placement_root_route_seals VALUES(1,'src/lib.rs',2,x'04',x'02');").unwrap();
        let overlay_sql = overlay_placements_sql();
        let read_overlay = || {
            conn.query_row(
                &overlay_sql,
                params!["src/lib.rs", [1u8].as_slice(), *RUST_SURFACE_LIST],
                |row| row.get::<_, Option<i64>>(3),
            )
            .unwrap()
        };
        assert_eq!(read_overlay(), Some(0));
        let marker = brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity::TOKENIZED_MARKER;
        let foreign_version = if identity.witness.is_some() {
            identity.facts_version
        } else {
            marker + identity.facts_version
        };
        conn.execute("UPDATE source_fact_manifests SET facts_version=?1,structural_format_identity=?2 WHERE blob_id=1", params![foreign_version, other.as_slice()]).unwrap();
        conn.execute(
            "UPDATE blob_meta SET source_facts_version=?1 WHERE blob_id=1",
            [foreign_version],
        )
        .unwrap();
        conn.execute(
            "UPDATE surface_sets SET source_facts_version=?1,format_tag=?2 WHERE blob_id=1",
            params![foreign_version, other.as_slice()],
        )
        .unwrap();
        assert_eq!(read_overlay(), None);
    }

    fn binding_plan(
        conn: &Connection,
        sql: &str,
        parameters: &[rusqlite::types::Value],
    ) -> Vec<String> {
        conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map(rusqlite::params_from_iter(parameters.iter()), |row| {
                row.get(3)
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    }

    fn assert_binding_plan(
        conn: &Connection,
        sql: &str,
        parameters: &[rusqlite::types::Value],
        owners: usize,
        state: &str,
        query_name: &str,
    ) {
        let plan = binding_plan(conn, sql, parameters);
        let expected = "SEARCH alternative USING INDEX rust_summary_alternatives_owner (summary_id=? AND owner_handle=? AND namespace=? AND name=?)";
        let alternative = plan.iter().position(|step| step == expected);
        assert!(
            alternative.is_some(),
            "{query_name}, owners={owners}, {state}: expected `{expected}`, got {plan:?}"
        );
        let owner = plan.iter().position(|step| {
            step.starts_with("SEARCH owner USING") && step.contains("rust_summary_module_owner")
        });
        assert!(
            owner.is_some_and(|owner| owner < alternative.unwrap()),
            "{query_name}, owners={owners}, {state}: owner lookup must precede alternative seek: {plan:?}"
        );
        if query_name == "ALTERNATIVES" {
            let name = plan
                .iter()
                .position(|step| step.starts_with("SEARCH name USING PRIMARY KEY"));
            assert!(
                name.is_some_and(|name| owner.unwrap() < name && name < alternative.unwrap()),
                "{query_name}, owners={owners}, {state}: expected owner, name, alternative join order: {plan:?}"
            );
        }
        assert!(
            plan.iter().all(|step| {
                !step.contains("AUTOMATIC")
                    && !step.starts_with("SCAN")
                    && !step.contains("alternative USING PRIMARY KEY")
            }),
            "{query_name}, owners={owners}, {state}: unexpected scan or automatic/primary-key plan: {plan:?}"
        );
        eprintln!("root-route-plan query={query_name} owners={owners} state={state} plan={plan:?}");
    }

    fn binding_query_parameters(
        owners: usize,
    ) -> (
        Vec<rusqlite::types::Value>,
        Vec<rusqlite::types::Value>,
        String,
    ) {
        use rusqlite::types::Value;

        let owner = owners - 1;
        let module_path = format!("module_{owner:03}");
        let name = format!("name_{owner:03}_31");
        (
            vec![
                Value::Integer(1),
                Value::Text(module_path.clone()),
                Value::Text(name.clone()),
                Value::Text("type".into()),
            ],
            vec![
                Value::Integer(1),
                Value::Text(module_path),
                Value::Text(name.clone()),
            ],
            name,
        )
    }

    fn verify_binding_queries(conn: &Connection, owners: usize, state: &str) -> (u64, u64) {
        use rusqlite::StatementStatus;

        let (alternative_parameters, strong_parameters, expected_name) =
            binding_query_parameters(owners);
        assert_binding_plan(
            conn,
            ALTERNATIVES,
            &alternative_parameters,
            owners,
            state,
            "ALTERNATIVES",
        );
        let mut alternatives = conn.prepare(ALTERNATIVES).unwrap();
        let rows = alternatives
            .query_map(
                rusqlite::params_from_iter(alternative_parameters.iter()),
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                    ))
                },
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![(
                vec![0; 32],
                "crate".into(),
                expected_name.clone(),
                "public".into(),
                None,
            )],
            "ALTERNATIVES, owners={owners}, {state}"
        );
        let alternative_steps = alternatives.get_status(StatementStatus::VmStep) as u64;

        assert_binding_plan(
            conn,
            STRONG_TYPE_NAME,
            &strong_parameters,
            owners,
            state,
            "STRONG_TYPE_NAME",
        );
        let mut strong = conn.prepare(STRONG_TYPE_NAME).unwrap();
        let rows = strong
            .query_map(
                rusqlite::params_from_iter(strong_parameters.iter()),
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(rows, vec![1], "STRONG_TYPE_NAME, owners={owners}, {state}");
        let strong_steps = strong.get_status(StatementStatus::VmStep) as u64;
        (alternative_steps, strong_steps)
    }

    fn seed_binding_owners(conn: &Connection, owners: usize) {
        for owner in 0..owners {
            let module_path = format!("module_{owner:03}");
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_binding_owners(
                     summary_id,owner_handle,module_path,kind,closed
                 ) VALUES(1,?1,?2,'module',1)",
                rusqlite::params![owner, module_path],
            )
            .unwrap();
            for name_ordinal in 0..32 {
                let name = format!("name_{owner:03}_{name_ordinal:02}");
                conn.execute(
                    "INSERT INTO rust_resolution_unit_summary_binding_names(
                         summary_id,owner_handle,namespace,name,complete
                     ) VALUES(1,?1,'type',?2,1)",
                    rusqlite::params![owner, name],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO rust_resolution_unit_summary_binding_alternatives(
                         summary_id,alternative_handle,owner_handle,namespace,name,
                         target_unit_key,target_module_path,target_name,origin,target_form,
                         visibility,provider_form
                     ) VALUES(1,?1,?2,'type',?3,zeroblob(32),'crate',?3,
                              'declaration','anchor','public','none')",
                    rusqlite::params![owner * 32 + name_ordinal, owner, name],
                )
                .unwrap();
            }
        }
    }

    fn assert_owner_scale(owners: &[usize], steps: &[(u64, u64)], state: &str) {
        let alternatives: Vec<_> = steps.iter().map(|steps| steps.0).collect();
        let strong: Vec<_> = steps.iter().map(|steps| steps.1).collect();
        for (query, values) in [("ALTERNATIVES", alternatives), ("STRONG_TYPE_NAME", strong)] {
            assert!(
                values.iter().all(|value| *value < 1_000),
                "{query}, {state}: VM steps must remain below 1,000: {owners:?} owners -> {values:?}"
            );
            assert!(
                values.iter().all(|value| value.abs_diff(values[0]) <= 50),
                "{query}, {state}: VM steps grew with owner count: {owners:?} owners -> {values:?}"
            );
        }
        eprintln!("root-route-vm-steps state={state} owners={owners:?} values={steps:?}");
    }

    fn binding_alternative_queries_scale_with_owner_count() {
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let stat1_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='sqlite_stat1')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            !stat1_exists,
            "fresh cache DB unexpectedly has sqlite_stat1"
        );
        conn.execute(
            "INSERT INTO resolution_unit_summaries(
                 summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
                 derivation_identity,complete,output_digest,publication_state
             ) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',
                      zeroblob(32),1,zeroblob(32),'complete')",
            [],
        )
        .unwrap();

        let owner_counts = [32, 128, 405];
        let mut cold = Vec::new();
        let mut representative = Vec::new();
        let mut analyzed = Vec::new();
        for (index, owners) in owner_counts.iter().copied().enumerate() {
            seed_binding_owners(&conn, owners);
            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                let measurements = verify_binding_queries(&conn, owners, &state.to_string());
                if state == PlannerStatisticsState::Absent {
                    cold.push(measurements);
                } else {
                    representative.push(measurements);
                }
            }
            conn.execute_batch("ANALYZE;").unwrap();
            let stat1_rows: i64 = conn
                .query_row("SELECT count(*) FROM sqlite_stat1", [], |row| row.get(0))
                .unwrap();
            assert!(stat1_rows > 0, "ANALYZE must populate sqlite_stat1");
            analyzed.push(verify_binding_queries(&conn, owners, "after ANALYZE"));
            if index + 1 < owner_counts.len() {
                conn.execute_batch("DELETE FROM sqlite_stat1;").unwrap();
                let has_stat4: bool = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='sqlite_stat4')",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                if has_stat4 {
                    conn.execute_batch("DELETE FROM sqlite_stat4;").unwrap();
                }
                conn.execute_batch("ANALYZE sqlite_schema;").unwrap();
                conn.execute(
                    "DELETE FROM rust_resolution_unit_summary_binding_owners WHERE summary_id=1",
                    [],
                )
                .unwrap();
            }
        }
        assert_owner_scale(&owner_counts, &cold, "with no planner statistics");
        assert_owner_scale(
            &owner_counts,
            &representative,
            "with representative planner statistics",
        );
        assert_owner_scale(&owner_counts, &analyzed, "after ANALYZE");
    }

    #[test]
    #[hardwon("#15818: cancellation rolls back partial placement-root route writes")]
    fn cancelled_placement_root_publication_does_not_commit_partial_routes() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        let snapshot = super::super::WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        let unit_key = [0; 32];
        let cancellation = crate::CancellationToken::new();
        let mut writer_cancelled = false;

        {
            let mut conn = Connection::open(&path).unwrap();
            brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
            super::super::rust_unit_summaries::register_digest_functions(&conn).unwrap();
            super::super::rust_feature_projections::tests::seed_summary(
                &conn, &snapshot, 1, unit_key, "lib",
            );
            let identity =
                brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                    crate::analyzer::Language::Rust,
                );
            let epoch =
                super::super::resolution::resolution_bundle_epoch(crate::analyzer::Language::Rust);
            conn.execute(
                "UPDATE resolution_unit_summaries SET producer_epoch=?1 WHERE summary_id=1",
                [epoch],
            )
            .unwrap();
            conn.execute(
                "UPDATE resolution_producer_epochs SET producer_epoch=?1 WHERE lang='rust'",
                [epoch],
            )
            .unwrap();
            super::super::rust_feature_projections::tests::seed_discovery(
                &conn,
                &snapshot,
                &[(unit_key, "src/lib.rs")],
            );
            let witness_sql = identity
                .witness
                .map(|w| {
                    format!(
                        "x'{}'",
                        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&w)
                    )
                })
                .unwrap_or_else(|| "NULL".to_owned());
            let fixture = format!(
                "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,'1111111111111111111111111111111111111111','rust');
                 INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,
                    range_count,signature_count,signature_metadata_count,supertype_count,child_count,
                    import_statement_count,type_identifier_count,is_complete,source_facts_version)
                 VALUES(1,'rust',0,'',0,0,0,0,0,0,0,0,1,{facts});
                 INSERT INTO source_fact_manifests(
                    blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,
                    declaration_unit_count,node_count,role_count,occurrence_role_count,
                    logical_rows,payload_bytes,publication_state)
                 VALUES(1,{facts},{witness_sql},2,0,0,0,0,0,0,1,0,'building');
                 INSERT INTO resolution_fragment_interiors(
                    blob_id,lang,semantic_language,producer_epoch,interior_digest,
                    expected_semantic_site_count,expected_root_route_segment_count,
                    logical_rows,payload_bytes,publication_state)
                 VALUES(1,'rust','rust',(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust'),zeroblob(32),2,2,1,0,'building');
                 INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version)
                 VALUES(1,1,0,0,2,0,2,4,0,1,1,1,1,0,0,1);
                 INSERT INTO source_rust_module_scopes
                 VALUES(1,0,NULL,NULL,'',1,NULL);
                 INSERT INTO source_rust_module_inventory
                 VALUES(1,0,0,NULL,'');
                 INSERT INTO source_rust_item_syntax(blob_id,occurrence_id,has_error) VALUES(1,0,0);
                 INSERT INTO source_rust_item_contexts(blob_id,occurrence_id,ordinal,context_kind,start_byte,end_byte,provenance) VALUES(1,0,0,0,0,0,0);
                 INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
                 VALUES(1,0,1,'src/lib.rs','declared');
                 INSERT INTO resolution_unit_summary_containers VALUES(1,'',NULL);
                 INSERT INTO resolution_unit_summary_placements VALUES(1,'',0,0);
                 INSERT INTO rust_resolution_unit_summary_placement_attributes_surface(
                    summary_id,container_path,member_ordinal,placement,source_kind)
                 VALUES(1,'',0,'root','declared');
                 INSERT INTO rust_resolution_unit_summary_binding_owners(
                    summary_id,owner_handle,module_path,kind,closed)
                 VALUES(1,0,'crate','module',1);
                 INSERT INTO rust_resolution_unit_summary_binding_names(
                    summary_id,owner_handle,namespace,name,complete)
                 VALUES(1,0,'type','TargetA',1),(1,0,'type','TargetB',1);
                 INSERT INTO rust_resolution_unit_summary_binding_alternatives(
                    summary_id,alternative_handle,owner_handle,namespace,name,target_unit_key,
                    target_module_path,target_name,origin,target_form,visibility,provider_form)
                 VALUES(1,0,0,'type','TargetA',zeroblob(32),'crate','TargetA','declaration','anchor','public','none'),
                       (1,1,0,'type','TargetB',zeroblob(32),'crate','TargetB','declaration','anchor','public','none');
                 INSERT INTO resolution_semantic_sites(blob_id,source_site,namespace,semantic_role,semantic_key)
                 VALUES(1,1,'type','reference',1),(1,2,'type','reference',2);
                 INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,body)
                 VALUES(1,1,-1,0,0,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]')),
                       (1,2,-1,0,0,0,jsonb('[[],null,[],null,[],null,[],null,[],[],[]]'));
                 INSERT INTO resolution_root_route_segments(
                    blob_id,path_key,position,terminal_spelling,reference_source_site,
                    reference_start_byte,reference_end_byte)
                 VALUES(1,1,0,'TargetA',1,0,1),(1,2,0,'TargetB',2,1,2);
                 UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=1;
                 UPDATE resolution_fragment_interiors SET publication_state='complete' WHERE blob_id=1;
                 ", facts = identity.facts_version);
            conn.execute_batch(&fixture).unwrap();
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint,format_tag) SELECT 1,1,0,?2,NULL,?3,publication_witness,?1,zeroblob(32),(SELECT structural_format_identity FROM source_fact_manifests WHERE blob_id=1) FROM blob_meta WHERE blob_id=1",
                params![*RUST_SURFACE_LIST, identity.facts_version, epoch],
            )
            .unwrap();
            conn.execute("INSERT INTO surface_ids VALUES(1,7,0,0)", [])
                .unwrap();
            conn.execute(
                "INSERT INTO workspace_file_versions(
                    workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
                 VALUES(?1,'rust',0,'src/lib.rs',
                    '1111111111111111111111111111111111111111',
                    '2222222222222222222222222222222222222222222222222222222222222222',1)",
                [snapshot.workspace_id.as_str()],
            )
            .unwrap();
            let incarnation = revision_incarnation(&conn, &snapshot).unwrap();
            assert!(incarnation.is_some());
            let roster = rust_feature_projections::selected_roster(&conn, &snapshot)
                .unwrap()
                .expect("fixture discovery must be current");
            assert_eq!(roster.len(), 1);
            assert_eq!(roster[0].summary_id, Some(1));
            let files = files(&conn, &snapshot, 1, &cancellation)
                .unwrap()
                .expect("fixture placements must be selected");
            assert_eq!(files.len(), 1, "fixture file routes must be selected");

            // A healthy same-revision republication carries the selected product
            // without reading route bodies or rewriting seals and routes.
            assert!(matches!(
                publish(
                    &conn,
                    &snapshot,
                    incarnation,
                    &cancellation,
                    &RetentionBudget::for_tests(),
                )
                .unwrap(),
                RootRoutePublication::Settled
            ));
            let selected_count: i64 = conn
                .query_row(
                    "SELECT count(*) FROM rust_placement_root_route_selections",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(selected_count, 1);
            conn.flush_prepared_statement_cache();
            conn.authorizer(Some(|context: rusqlite::hooks::AuthContext<'_>| {
                use rusqlite::hooks::{AuthAction, Authorization};
                match context.action {
                    AuthAction::Read {
                        table_name: "resolution_root_route_segments",
                        ..
                    }
                    | AuthAction::Insert {
                        table_name: "rust_placement_root_route_seals",
                    }
                    | AuthAction::Insert {
                        table_name: "rust_placement_root_routes",
                    } => Authorization::Deny,
                    _ => Authorization::Allow,
                }
            }))
            .unwrap();
            assert!(matches!(
                publish(
                    &conn,
                    &snapshot,
                    incarnation,
                    &cancellation,
                    &RetentionBudget::for_tests(),
                )
                .unwrap(),
                RootRoutePublication::Settled
            ));
            conn.authorizer(
                None::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>,
            )
            .unwrap();
            revoke_blob(&conn, 1).unwrap();

            let inserted_routes = Arc::new(AtomicUsize::new(0));
            let route_writes = Arc::clone(&inserted_routes);
            let cancel_after_first_route = cancellation.clone();
            conn.create_scalar_function(
                "cancel_after_first_placement_route",
                0,
                rusqlite::functions::FunctionFlags::SQLITE_UTF8
                    | rusqlite::functions::FunctionFlags::SQLITE_INNOCUOUS,
                move |_| {
                    route_writes.fetch_add(1, Ordering::SeqCst);
                    cancel_after_first_route.cancel();
                    Ok(1_i64)
                },
            )
            .unwrap();
            conn.execute_batch(
                "CREATE TEMP TRIGGER cancel_after_first_placement_route
                 AFTER INSERT ON rust_placement_root_routes
                 BEGIN SELECT cancel_after_first_placement_route(); END;",
            )
            .unwrap();

            let tx = conn.transaction().unwrap();
            assert!(matches!(
                publish(
                    &tx,
                    &snapshot,
                    incarnation,
                    &cancellation,
                    &RetentionBudget::for_tests(),
                )
                .unwrap(),
                RootRoutePublication::Cancelled
            ));
            let writer_counts: (i64, i64, i64) = tx
                .query_row(
                    "SELECT (SELECT count(*) FROM rust_placement_root_route_publications),
                            (SELECT count(*) FROM rust_placement_root_route_seals),
                            (SELECT count(*) FROM rust_placement_root_routes)",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert!(
                cancellation.is_cancelled(),
                "publish returned before route writes (publications, seals, routes)={writer_counts:?}"
            );
            assert_eq!(
                inserted_routes.load(Ordering::SeqCst),
                1,
                "the writer must stop after its first route row"
            );
            let partial_routes: i64 = tx
                .query_row(
                    "SELECT count(*) FROM rust_placement_root_routes",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                partial_routes, 1,
                "the test must observe partial writes before rollback"
            );

            if cancellation.is_cancelled() {
                writer_cancelled = true;
            } else {
                tx.commit().unwrap();
            }
        }

        assert!(
            writer_cancelled,
            "the reconciliation writer must return cancelled"
        );
        let conn = Connection::open(&path).unwrap();
        let (publications, seals, routes): (i64, i64, i64) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM rust_placement_root_route_publications),
                        (SELECT count(*) FROM rust_placement_root_route_seals),
                        (SELECT count(*) FROM rust_placement_root_routes)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!((publications, seals, routes), (0, 0, 0));
    }

    // A small relational fixture exercises the SQL/Rust boundary without the
    // unrelated publication triggers. Production keys and join columns remain.
    fn source_fixture() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_fact_manifests(blob_id INTEGER PRIMARY KEY,source_bytes INTEGER,publication_state TEXT) WITHOUT ROWID;
        CREATE TABLE source_rust_module_scopes(blob_id INTEGER,ordinal INTEGER,declaration_id INTEGER,PRIMARY KEY(blob_id,ordinal)) WITHOUT ROWID;
        CREATE TABLE source_rust_module_declarations(blob_id INTEGER,declaration_id INTEGER,body_start_byte INTEGER,body_end_byte INTEGER,PRIMARY KEY(blob_id,declaration_id)) WITHOUT ROWID;
        CREATE TABLE resolution_root_route_segments(blob_id INTEGER,path_key INTEGER,position INTEGER,segment TEXT,terminal_spelling TEXT,reference_source_site INTEGER,reference_start_byte INTEGER,reference_end_byte INTEGER,PRIMARY KEY(blob_id,path_key,position)) WITHOUT ROWID;
        CREATE TABLE resolution_semantic_sites(blob_id INTEGER,source_site INTEGER,namespace TEXT,PRIMARY KEY(blob_id,source_site)) WITHOUT ROWID;
        CREATE TABLE resolution_paths(blob_id INTEGER,path INTEGER,end_fixed_key BLOB,PRIMARY KEY(blob_id,path)) WITHOUT ROWID;
        CREATE TABLE resolution_semantic_catalog(blob_id INTEGER,local_key INTEGER,identity_digest BLOB,PRIMARY KEY(blob_id,local_key)) WITHOUT ROWID;
        CREATE TABLE source_rust_item_macro_expansions(blob_id INTEGER,invocation_occurrence_id INTEGER,invocation_start_byte INTEGER,invocation_end_byte INTEGER,PRIMARY KEY(blob_id,invocation_occurrence_id)) WITHOUT ROWID;
        INSERT INTO source_fact_manifests VALUES(1,100000,'complete');
        INSERT INTO source_rust_module_scopes VALUES(1,0,NULL);").unwrap();
        conn
    }

    fn add_terminal(conn: &Connection, key: i64, start: i64, end: i64, ns: &str) {
        conn.execute(
            "INSERT INTO resolution_root_route_segments VALUES(1,?1,2,NULL,'name',?1,?2,?3)",
            params![key, start, end],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_semantic_sites VALUES(1,?1,?2)",
            params![key, ns],
        )
        .unwrap();
        conn.execute("INSERT INTO resolution_paths VALUES(1,?1,NULL)", [key])
            .unwrap();
    }

    fn assert_source_parity(conn: &Connection, scopes: &[i64]) {
        let mut flat = BlobSources::load(conn, 1, &scopes.iter().copied().collect(), live_token())
            .unwrap()
            .unwrap();
        let mut old_count = 0;
        let mut new_count = 0;
        for &scope in scopes {
            let old = legacy_sources_in_scope_for_differential(conn, 1, scope, live_token())
                .unwrap()
                .unwrap();
            assert_eq!(
                flat.eligible[&scope]
                    .iter()
                    .map(|&i| flat.terminals[i].0.key)
                    .collect::<Vec<_>>(),
                old.keys().copied().collect::<Vec<_>>()
            );
            let new: BTreeMap<_, _> = flat
                .in_scope(conn, scope, live_token())
                .unwrap()
                .unwrap()
                .map(|r| (r.key, r.clone()))
                .collect();
            old_count += old.len();
            new_count += new.len();
            assert_eq!(old, new, "scope {scope}");
        }
        assert_eq!(old_count, new_count);
    }

    #[test]
    fn flat_sources_match_interval_and_macro_edges() {
        let conn = source_fixture();
        for (id, start, end) in [
            (1, Some(100), Some(200)),
            (2, Some(100), Some(200)),
            (3, Some(300), Some(700)),
            (4, Some(400), Some(500)),
            (5, Some(600), Some(800)),
            (6, None, None),
        ] {
            conn.execute(
                "INSERT INTO source_rust_module_declarations VALUES(1,?1,?2,?3)",
                params![id, start, end],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_rust_module_scopes VALUES(1,?1,?1)",
                [id],
            )
            .unwrap();
        }
        for (key, start, end, ns) in [
            (1, 110, 120, "macro"),
            (2, 450, 460, "macro"),
            (3, 650, 660, "type"),
            (4, 50, 60, "type"),
            (5, 800, 800, "type"),
            (6, 100, 200, "type"),
            (7, 20, 30, "macro"),
            (8, 900, 901, "macro"),
        ] {
            add_terminal(&conn, key, start, end, ns);
            conn.execute("INSERT INTO resolution_root_route_segments VALUES(1,?1,1,'second',NULL,NULL,NULL,NULL),(1,?1,0,'first',NULL,NULL,NULL,NULL),(1,?1,3,'after',NULL,NULL,NULL,NULL)", [key]).unwrap();
        }
        for (id, start, end) in [
            (9, 100, 200),
            (7, 100, 200),
            (8, 90, 210),
            (6, 400, 500),
            (11, 10, 40),
            (10, 10, 40),
            (12, 0, 45),
        ] {
            conn.execute(
                "INSERT INTO source_rust_item_macro_expansions VALUES(1,?1,?2,?3)",
                params![id, start, end],
            )
            .unwrap();
        }
        for analyzed in [false, true] {
            if analyzed {
                conn.execute_batch("ANALYZE").unwrap();
            }
            assert_source_parity(&conn, &[0, 1, 2, 3, 4, 5, 6, 0, 6]);
            let mut flat = BlobSources::load(&conn, 1, &BTreeSet::from([0, 1]), live_token())
                .unwrap()
                .unwrap();
            assert!(
                flat.in_scope(&conn, 1, live_token())
                    .unwrap()
                    .unwrap()
                    .next()
                    .is_none()
            );
            let route = flat
                .in_scope(&conn, 0, live_token())
                .unwrap()
                .unwrap()
                .find(|r| r.key == 7)
                .unwrap();
            assert_eq!(route.invocation, Some(10));
            assert_eq!(route.segments, ["first", "second"]);
        }
        conn.execute(
            "INSERT INTO resolution_root_route_segments VALUES(1,7,4,NULL,'duplicate',7,20,30)",
            [],
        )
        .unwrap();
        assert!(BlobSources::load(&conn, 1, &BTreeSet::from([0, 1]), live_token()).is_err());
    }

    #[test]
    fn inactive_source_payloads_are_not_decoded_or_retained() {
        let conn = source_fixture();
        conn.execute_batch(
            "INSERT INTO source_rust_module_declarations VALUES(1,1,100,200);
            INSERT INTO source_rust_module_scopes VALUES(1,1,1);",
        )
        .unwrap();
        for key in 1..=512 {
            add_terminal(&conn, key, 110, 120, "macro");
            // Undecodable UTF-8 proves the loader does not request String
            // values for inactive spellings or prefix segments.
            conn.execute("UPDATE resolution_root_route_segments SET terminal_spelling=CAST(x'80' AS TEXT) WHERE path_key=?1", [key]).unwrap();
            conn.execute("INSERT INTO resolution_root_route_segments VALUES(1,?1,0,CAST(x'80' AS TEXT),NULL,NULL,NULL,NULL)", [key]).unwrap();
        }
        add_terminal(&conn, 513, 10, 20, "type");
        conn.execute("INSERT INTO resolution_root_route_segments VALUES(1,513,0,'active',NULL,NULL,NULL,NULL)", []).unwrap();
        let mut flat = BlobSources::load(&conn, 1, &BTreeSet::from([0]), live_token())
            .unwrap()
            .unwrap();
        assert_eq!(flat.terminals.len(), 1);
        let route = flat
            .in_scope(&conn, 0, live_token())
            .unwrap()
            .unwrap()
            .next()
            .unwrap();
        assert_eq!(route.key, 513);
        assert_eq!(route.name, "name");
        assert_eq!(route.segments, ["active"]);
        assert!(flat.invocations.is_none());
        assert!(flat.matched_macros.is_empty());
        // The deliberately invalid fixture fails decoding if its scope is active.
        assert!(BlobSources::load(&conn, 1, &BTreeSet::from([1]), live_token()).is_err());
        conn.execute(
            "DELETE FROM resolution_root_route_segments WHERE path_key=513",
            [],
        )
        .unwrap();
        let mut flat = BlobSources::load(&conn, 1, &BTreeSet::from([0]), live_token())
            .unwrap()
            .unwrap();
        assert!(flat.terminals.is_empty());
        assert!(
            flat.in_scope(&conn, 0, live_token())
                .unwrap()
                .unwrap()
                .next()
                .is_none()
        );
        assert!(flat.invocations.is_none());
        // S1 validates duplicate terminals even when their bodies are inactive.
        conn.execute(
            "INSERT INTO resolution_root_route_segments VALUES(1,1,3,NULL,'duplicate',1,110,120)",
            [],
        )
        .unwrap();
        assert!(BlobSources::load(&conn, 1, &BTreeSet::from([0]), live_token()).is_err());
    }

    #[test]
    fn inactive_module_macros_do_not_load_or_match_invocations() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

        let conn = source_fixture();
        conn.execute_batch(
            "INSERT INTO source_rust_module_declarations VALUES(1,1,100,200);
            INSERT INTO source_rust_module_scopes VALUES(1,1,1);
            INSERT INTO source_rust_item_macro_expansions VALUES(1,9,100,200);",
        )
        .unwrap();
        add_terminal(&conn, 1, 110, 120, "macro");
        add_terminal(&conn, 2, 10, 20, "type");
        conn.authorizer(Some(|context: AuthContext<'_>| match context.action {
            AuthAction::Read {
                table_name: "source_rust_item_macro_expansions",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();
        let mut flat = BlobSources::load(&conn, 1, &BTreeSet::from([0, 1]), live_token())
            .unwrap()
            .unwrap();
        assert_eq!(
            flat.in_scope(&conn, 0, live_token())
                .unwrap()
                .unwrap()
                .map(|r| r.key)
                .collect::<Vec<_>>(),
            vec![2]
        );
        assert!(flat.invocations.is_none());
        assert!(flat.matched_macros.is_empty());
        conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            .unwrap();
        assert_eq!(
            flat.in_scope(&conn, 1, live_token())
                .unwrap()
                .unwrap()
                .next()
                .unwrap()
                .invocation,
            Some(9)
        );
        assert_eq!(flat.matched_macros, BTreeSet::from([0]));
        // Cache hits must not prepare or read another invocation query.
        conn.flush_prepared_statement_cache();
        conn.authorizer(Some(|context: AuthContext<'_>| match context.action {
            AuthAction::Read {
                table_name: "source_rust_item_macro_expansions",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();
        assert_eq!(
            flat.in_scope(&conn, 1, live_token())
                .unwrap()
                .unwrap()
                .next()
                .unwrap()
                .invocation,
            Some(9)
        );
    }

    #[test]
    fn empty_terminals_do_not_load_scope_intervals() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

        let conn = source_fixture();
        conn.authorizer(Some(|context: AuthContext<'_>| match context.action {
            AuthAction::Read {
                table_name: "source_rust_module_scopes" | "source_rust_module_declarations",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();
        let mut flat = BlobSources::load(&conn, 1, &BTreeSet::from([0]), live_token())
            .unwrap()
            .unwrap();
        assert!(flat.terminals.is_empty());
        assert!(
            flat.in_scope(&conn, 0, live_token())
                .unwrap()
                .unwrap()
                .next()
                .is_none()
        );
        assert!(flat.invocations.is_none());
    }

    #[test]
    fn cancelling_source_evaluation_keeps_no_partial_decisions() {
        let conn = source_fixture();
        for key in 1..=4 {
            add_terminal(&conn, key, 10, 20, "macro");
        }
        // Cancel while constructing the lazy interval index, then after one route
        // has been staged during streaming. Neither returns a partial table.
        for checks in [6, 12] {
            let token = crate::CancellationToken::cancel_after_checks_for_test(checks);
            assert!(
                BlobSources::load(&conn, 1, &BTreeSet::from([0]), &token)
                    .unwrap()
                    .is_none()
            );
            assert!(token.cancel_after_checks_tripped_for_test());
        }
        let mut flat = BlobSources::load(&conn, 1, &BTreeSet::from([0, 1]), live_token())
            .unwrap()
            .unwrap();
        let eligibility = flat.eligible.clone();
        assert_eq!(eligibility[&0], vec![0, 1, 2, 3]);
        // Ownership is already complete. Cancel with some new macro choices
        // staged locally and leave the completed eligibility index untouched.
        let token = crate::CancellationToken::cancel_after_checks_for_test(6);
        assert!(flat.in_scope(&conn, 0, &token).unwrap().is_none());
        assert!(token.cancel_after_checks_tripped_for_test());
        assert_eq!(flat.eligible, eligibility);
        assert!(flat.invocations.is_none());
        assert!(flat.matched_macros.is_empty());

        // One terminal and 1024 invocations: checkpoint 9 is in matching,
        // after the entire lazy SQL fetch and the first 256 comparisons.
        conn.execute(
            "DELETE FROM resolution_root_route_segments WHERE path_key>1",
            [],
        )
        .unwrap();
        for id in 1..=1024 {
            conn.execute(
                "INSERT INTO source_rust_item_macro_expansions VALUES(1,?1,0,100)",
                [id],
            )
            .unwrap();
        }
        let mut flat = BlobSources::load(&conn, 1, &BTreeSet::from([0, 1]), live_token())
            .unwrap()
            .unwrap();
        let eligibility = flat.eligible.clone();
        let token = crate::CancellationToken::cancel_after_checks_for_test(9);
        assert!(flat.in_scope(&conn, 0, &token).unwrap().is_none());
        assert!(token.cancel_after_checks_tripped_for_test());
        assert_eq!(flat.eligible, eligibility);
        assert!(flat.invocations.is_none());
        assert!(flat.matched_macros.is_empty());
        assert_eq!(flat.terminals[0].0.invocation, None);
        assert_eq!(
            flat.in_scope(&conn, 0, live_token())
                .unwrap()
                .unwrap()
                .next()
                .unwrap()
                .invocation,
            Some(1)
        );
        let token = crate::CancellationToken::new();
        token.cancel();
        assert!(
            BlobSources::load(&conn, 1, &BTreeSet::from([0]), &token)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn flat_source_sql_steps_scale_linearly() {
        for analyzed in [false, true] {
            let mut previous = None;
            for n in [32_i64, 128, 405] {
                let conn = source_fixture();
                for j in 1..=n {
                    conn.execute(
                        "INSERT INTO source_rust_module_declarations VALUES(1,?1,?2,?3)",
                        params![j, 10000 + j * 100, 10050 + j * 100],
                    )
                    .unwrap();
                    conn.execute("INSERT INTO source_rust_module_scopes VALUES(1,?1,?1)", [j])
                        .unwrap();
                    add_terminal(&conn, j, j * 10, j * 10 + 5, "type");
                }
                if analyzed {
                    conn.execute_batch("ANALYZE").unwrap();
                }
                assert_source_parity(&conn, &[0]);
                let mut steps = 0_i64;
                for sql in [
                    SOURCE_TERMINALS,
                    SOURCE_SCOPES,
                    SOURCE_SEGMENTS,
                    SOURCE_INVOCATIONS,
                ] {
                    let parameters = if sql == SOURCE_TERMINALS {
                        vec![
                            rusqlite::types::Value::Integer(1),
                            rusqlite::types::Value::Blob(vec![0; 32]),
                        ]
                    } else {
                        vec![rusqlite::types::Value::Integer(1)]
                    };
                    let plan = conn
                        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                        .unwrap()
                        .query_map(rusqlite::params_from_iter(parameters), |row| {
                            row.get::<_, String>(3)
                        })
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    assert!(
                        plan.iter()
                            .all(|step| !step.starts_with("SCAN ") && !step.contains("AUTOMATIC")),
                        "{plan:?}"
                    );
                    let mut stmt = conn.prepare(sql).unwrap();
                    {
                        let mut rows = if sql == SOURCE_TERMINALS {
                            stmt.query(params![1, [0_u8; 32]]).unwrap()
                        } else {
                            stmt.query([1]).unwrap()
                        };
                        while rows.next().unwrap().is_some() {}
                    }
                    steps += i64::from(stmt.get_status(rusqlite::StatementStatus::VmStep));
                }
                if let Some((old_n, old_steps)) = previous {
                    assert!(
                        steps * old_n <= old_steps * n * 12 / 10,
                        "{analyzed}/{n}: {steps}"
                    );
                }
                previous = Some((n, steps));
            }
        }
    }
    #[test]
    #[hardwon("#11173: repair and placement root plans scanned publication or attachment rows")]
    fn placement_root_plans_seek_in_both_statistics_states() {
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use rusqlite::types::Value;

        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let point = include_str!("resolution_operation/rust_crate_point_targets.sql");
        let (_, route_join) = point
            .split_once(" CROSS JOIN main.rust_placement_root_routes AS route")
            .unwrap();
        let (route_join, _) = route_join
            .split_once(" CROSS JOIN temp.selected_rust_unit_summaries AS dependency")
            .unwrap();
        let point_probe = format!(
            "SELECT route.target_name FROM rust_placement_root_route_seals seal
             CROSS JOIN (SELECT ?5 AS member_ordinal, ?6 AS module_path) source
             CROSS JOIN (SELECT ?7 AS source_site) bridge
             CROSS JOIN main.rust_placement_root_routes AS route{route_join}
             WHERE seal.summary_id=?1 AND seal.rel_path=?2
               AND seal.blob_id=?3 AND seal.authority_digest=?4"
        );
        let revision = vec![
            Value::Text(format!("{:064x}", 1)),
            Value::Text("rust".into()),
            Value::Integer(0),
            Value::Integer(1),
        ];
        let pinned_queries = super::super::planner_statistics::pinned_plans::pinned_queries();
        let pinned = |name: &str| {
            pinned_queries
                .iter()
                .find(|query| query.name == name)
                .unwrap_or_else(|| panic!("missing planner-statistics pin {name}"))
        };
        let alternatives = pinned("rust_placement_root_alternatives");
        let strong_type_name = pinned("rust_placement_root_strong_type_name");
        let placements = pinned("rust_root_route_placements");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (sql, parameters, wanted) in [
                (
                    SOURCE_TERMINALS,
                    vec![Value::Integer(1), Value::Blob(vec![0; 32])],
                    "SEARCH terminal USING PRIMARY KEY",
                ),
                (SOURCE_SCOPES, vec![Value::Integer(1)], "SEARCH scope USING"),
                (
                    SOURCE_SEGMENTS,
                    vec![Value::Integer(1)],
                    "SEARCH resolution_root_route_segments USING PRIMARY KEY",
                ),
                (
                    SOURCE_INVOCATIONS,
                    vec![Value::Integer(1)],
                    "SEARCH source_rust_item_macro_expansions USING PRIMARY KEY",
                ),
                (
                    BLOB_PUBLICATION_KEYS,
                    vec![Value::Integer(1)],
                    "SEARCH publication USING PRIMARY KEY",
                ),
                (
                    REVOKE_BLOB_PUBLICATIONS,
                    revision.clone(),
                    "SEARCH rust_placement_root_route_publications USING PRIMARY KEY",
                ),
                (
                    placements.sql.as_str(),
                    placements.params.clone(),
                    "SEARCH attached USING",
                ),
                (
                    &point_probe,
                    vec![
                        Value::Integer(1),
                        Value::Text("src/lib.rs".into()),
                        Value::Integer(1),
                        Value::Blob(vec![0; 32]),
                        Value::Integer(0),
                        Value::Text("crate".into()),
                        Value::Integer(0),
                    ],
                    "authority_digest=? AND member_ordinal=? AND reference_source_site=? AND module_path=?",
                ),
                (
                    alternatives.sql.as_str(),
                    alternatives.params.clone(),
                    "SEARCH alternative USING INDEX rust_summary_alternatives_owner (summary_id=? AND owner_handle=? AND namespace=? AND name=?)",
                ),
                (
                    strong_type_name.sql.as_str(),
                    strong_type_name.params.clone(),
                    "SEARCH alternative USING INDEX rust_summary_alternatives_owner (summary_id=? AND owner_handle=? AND namespace=? AND name=?)",
                ),
            ] {
                let plan = conn
                    .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                    .unwrap()
                    .query_map(rusqlite::params_from_iter(parameters), |row| {
                        row.get::<_, String>(3)
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert!(
                    plan.iter().any(|step| step.contains(wanted)),
                    "{state:?}: {plan:?}"
                );
                assert!(
                    plan.iter().all(|step| !step.contains("AUTOMATIC")
                        && (!step.starts_with("SCAN ")
                            || matches!(
                                step.as_str(),
                                "SCAN source" | "SCAN bridge" | "SCAN CONSTANT ROW"
                            ))),
                    "{state:?}: {plan:?}"
                );
                if sql == alternatives.sql || sql == strong_type_name.sql {
                    let owner = plan
                        .iter()
                        .position(|step| {
                            step.starts_with("SEARCH owner USING")
                                && step.contains("rust_summary_module_owner")
                        })
                        .unwrap_or_else(|| panic!("{state:?}: owner plan missing: {plan:?}"));
                    let alternative = plan.iter().position(|step| step == wanted).unwrap();
                    assert!(
                        owner < alternative,
                        "{state:?}: owner lookup must precede alternative seek: {plan:?}"
                    );
                    assert!(
                        plan.iter().all(|step| !step.starts_with("SCAN ")),
                        "{state:?}: binding query must not scan: {plan:?}"
                    );
                    if sql == alternatives.sql {
                        let name = plan
                            .iter()
                            .position(|step| step.starts_with("SEARCH name USING PRIMARY KEY"))
                            .unwrap();
                        assert!(
                            owner < name && name < alternative,
                            "{state:?}: expected owner, name, alternative join order: {plan:?}"
                        );
                    }
                }
            }
        }
        binding_alternative_queries_scale_with_owner_count();
    }

    #[test]
    #[hardwon(
        "#11173: a body-only selector can traverse a glob cycle without a listed binding name"
    )]
    fn unlisted_glob_route_keeps_the_reached_module_for_a_missing_terminal() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.execute_batch(
            "INSERT INTO resolution_unit_summaries(
                summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
                derivation_identity,complete,output_digest,publication_state)
             VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete'),
                   (2,'rust','rust_crate',unhex(replace(hex(zeroblob(32)),'00','01')),
                    unhex(replace(hex(zeroblob(32)),'00','01')),'test',zeroblob(32),1,zeroblob(32),'complete');
             INSERT INTO resolution_unit_summary_containers
             VALUES(1,'',NULL),(2,'',NULL),(2,'crate::provided','');
             INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind)
             VALUES(1,'','module'),(2,'','module'),(2,'crate::provided','module');
             INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32));
             INSERT INTO rust_resolution_unit_summary_exports_surface(
                summary_id,module_path,namespace,name,identity_id,visibility,origin,declaration_kind)
             VALUES(2,'crate','type','provided',1,'public','declaration','inline_module');
             INSERT INTO rust_resolution_unit_summary_glob_reexport_routes(
                summary_id,module_path,target_unit_key,target_module_path,visibility)
             VALUES(2,'crate',zeroblob(32),'crate','public');
             INSERT INTO blobs(id,blob_oid,lang) VALUES(1,printf('%040x',1),'rust');
             INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,
                 range_count,signature_count,signature_metadata_count,supertype_count,child_count,
                 import_statement_count,type_identifier_count,is_complete)
             VALUES(1,'rust',0,'',0,0,0,0,0,0,0,0,0);
             INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,
                 declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,
                 logical_rows,payload_bytes,publication_state)
             VALUES(1,1,0,0,0,0,0,0,0,1,0,'building');
             INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(1,1,0,0,0,0,2,1,0,1,1,1,1,0,0,1);
             INSERT INTO source_rust_module_scopes VALUES(1,0,NULL,NULL,'',0,7);
             INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
             VALUES(1,0,1,'src/lib.rs','declared');
             INSERT INTO resolution_unit_summary_placements VALUES(1,'',0,0);
             INSERT INTO rust_resolution_unit_summary_glob_imports
             VALUES(1,0,0,0,'crate',7,unhex(replace(hex(zeroblob(32)),'00','01')),NULL,'crate');",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(1,1,0,1,NULL,'test',1,?1,zeroblob(32))",
            [*RUST_SURFACE_LIST],
        )
        .unwrap();
        conn.execute("INSERT INTO surface_ids VALUES(1,7,0,0)", [])
            .unwrap();
        let units = BTreeMap::from([
            (
                [0; 32],
                UnitContext {
                    summary: 1,
                    edition_2015: false,
                },
            ),
            (
                [1; 32],
                UnitContext {
                    summary: 2,
                    edition_2015: false,
                },
            ),
        ]);
        let cancellation = crate::CancellationToken::new();
        let authority = Authority {
            conn: &conn,
            cancellation: &cancellation,
            find_unit: &|key| Ok(units.get(key).copied()),
            lookups: Lookups::point(),
            memo: Memo::default(),
            open_prefix: Cell::new(false),
            missing_authority: Cell::new(false),
        };
        let requester = Module {
            unit: [0; 32],
            path: "crate".into(),
        };
        let mut source = SourceRoute {
            blob: 0,
            invocation: None,
            key: 0,
            site: 0,
            name: "absent".into(),
            namespace: "callable".into(),
            absolute: false,
            segments: vec!["crate".into(), "provided".into()],
        };
        assert_eq!(
            authority.endpoints(&requester, &source).unwrap(),
            BTreeSet::from([Endpoint {
                module: Module {
                    unit: [1; 32],
                    path: "crate::provided".into()
                },
                name: "absent".into()
            }])
        );
        source.segments[1] = "unknown_module".into();
        assert!(authority.endpoints(&requester, &source).unwrap().is_empty());
        assert!(!authority.open_prefix.get());
    }

    #[test]
    #[hardwon("#11173: repairing an old source blob withdraws a summary carried to a new mount")]
    fn repairing_unsealed_original_revokes_the_carried_revision() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.execute_batch(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,printf('%040x',1),'rust'),
                                                       (2,printf('%040x',2),'rust');
             INSERT INTO resolution_unit_summaries(
                 summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
                 derivation_identity,complete,output_digest,publication_state)
             VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',
                    zeroblob(32),1,zeroblob(32),'complete');
             INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
             VALUES(printf('%064x',1),'rust',0,1),(printf('%064x',1),'rust',0,2);
             INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,
                 blob_oid,projection_digest,valid_from,valid_until)
             VALUES(printf('%064x',1),'rust',0,'src/a.rs',printf('%040x',1),printf('%064x',1),1,2),
                   (printf('%064x',1),'rust',0,'src/a.rs',printf('%040x',2),printf('%064x',1),2,NULL);
             INSERT INTO resolution_unit_summary_versions(
                 workspace_id,lang,generation,unit_key,valid_from,summary_id)
             VALUES(printf('%064x',1),'rust',0,zeroblob(32),1,1);
             INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
             VALUES(1,0,1,'src/a.rs','declared');
             INSERT INTO resolution_unit_summary_containers VALUES(1,'',NULL);
             INSERT INTO resolution_unit_summary_placements VALUES(1,'',0,0);
             INSERT INTO rust_resolution_unit_summary_placement_attributes_surface(
                 summary_id,container_path,member_ordinal,placement,source_kind)
             VALUES(1,'',0,'root','declared');
             INSERT INTO rust_placement_root_route_seals
             VALUES(1,'src/a.rs',2,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,0);
             INSERT INTO rust_placement_root_route_selections
             VALUES(printf('%064x',1),'rust',0,zeroblob(32),'src/a.rs',2,NULL,1,2,zeroblob(32));
             INSERT INTO rust_placement_root_route_publications
             VALUES(printf('%064x',1),'rust',0,2,0,zeroblob(32),zeroblob(32),1);
             CREATE TEMP VIEW selected_rust_root_route_coverage AS
             SELECT authority_digest,derivation_identity,expected_file_count,workspace_id,generation,revision
             FROM rust_placement_root_route_publications WHERE revision=2;
             CREATE TEMP VIEW selected_rust_unit_summaries AS
             SELECT summary_id,unit_key FROM resolution_unit_summary_versions WHERE valid_from<=2
              AND (valid_until IS NULL OR 2<valid_until);
             CREATE TEMP TABLE selected_resolution_mounts(storage_language, persisted_relative_path, blob_id);
             INSERT INTO selected_resolution_mounts VALUES('rust','src/a.rs',2);",
        )
        .unwrap();
        let coverage =
            super::super::resolution_operation::rust_reverse_rows::ROOT_ROUTE_COVERAGE_SQL;
        assert!(conn.prepare(coverage).unwrap().exists([]).unwrap());
        super::super::unit_summaries::withdraw_versions_of_replaced_blob(
            &conn,
            &format!("{:040x}", 1),
            "rust",
            super::super::ParseVariant::Empty,
        )
        .unwrap();
        assert!(!conn.prepare(coverage).unwrap().exists([]).unwrap());
        assert!(
            !conn
                .prepare("SELECT 1 FROM rust_placement_root_route_publications")
                .unwrap()
                .exists([])
                .unwrap()
        );
    }

    #[test]
    #[hardwon("#11173: a sealed empty placement survives repair of an unrelated member")]
    fn repair_revokes_coverage_and_preserves_an_untouched_empty_product() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.execute_batch(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,printf('%040x',1),'rust'),
                                                       (2,printf('%040x',2),'rust');
             INSERT INTO resolution_unit_summaries(
                summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
                derivation_identity,complete,output_digest,publication_state)
             VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete');
             INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
             VALUES(printf('%064x',1),'rust',0,1);
             INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,
                                                 projection_digest,valid_from)
             SELECT printf('%064x',1),'rust',0,'src/lib.rs',blob_oid,printf('%064x',1),1
             FROM blobs WHERE id=1;
             INSERT INTO rust_placement_root_route_publications
             VALUES(printf('%064x',1),'rust',0,1,0,zeroblob(32),zeroblob(32),2);",
        ).unwrap();
        let token = crate::CancellationToken::new();
        let authority = Authority {
            conn: &conn,
            cancellation: &token,
            find_unit: &|_| Ok(None),
            lookups: Lookups::point(),
            memo: Memo::default(),
            open_prefix: Cell::new(false),
            missing_authority: Cell::new(false),
        };
        let selected = SelectedAuthority {
            units: BTreeMap::new(),
            states: BTreeMap::new(),
            unavailable: BTreeMap::new(),
            derivation: [0; 32],
            digest: [0; 32],
        };
        let group = || FileGroup {
            interior: [0; 32],
            placements: vec![Placement {
                member: 0,
                module: "crate".into(),
                role: "declared".into(),
                kind: "root".into(),
                source_kind: "declared".into(),
                scope_surface: 0,
                scope: 0,
                parent: None,
            }],
        };
        for (blob, path) in [(1, "src/lib.rs"), (2, "src/unused.rs")] {
            assert!(
                publish_file(
                    &authority,
                    [0; 32],
                    1,
                    path,
                    blob,
                    &selected,
                    group(),
                    &token,
                )
                .unwrap()
                .is_some()
            );
        }
        revoke_blob(&conn, 1).unwrap();
        let (certificates, seals, routes): (i64, i64, i64) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM rust_placement_root_route_publications),
                    (SELECT count(*) FROM rust_placement_root_route_seals),
                    (SELECT count(*) FROM rust_placement_root_routes)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!((certificates, seals, routes), (0, 1, 0));
    }

    // ---- Preloaded lookups and memoized traversals ----------------------------------------

    /// Two selected units (edition 2018 and 2015) and a third unit that no summary settles. Each
    /// module treats each name as one of eleven patterns (see `world_slot`): absent, listed with
    /// zero, one or several alternatives of every visibility, listed incomplete with and without
    /// workspace blockers, declared, re-exported or imported. Glob edges of every visibility form
    /// cycles inside a unit and diamonds across units, and reach the missing unit. The two members
    /// place different native scopes in different containers, so that a module sees only the
    /// import routes of its own container's placements. Gaps vary the inventory evidence.
    const WORLD: &str = r##"
CREATE TEMP TABLE world_unit(u INTEGER PRIMARY KEY, unit_key BLOB NOT NULL);
INSERT INTO world_unit VALUES
 (1,unhex(replace(hex(zeroblob(32)),'00','01'))),
 (2,unhex(replace(hex(zeroblob(32)),'00','02'))),
 (3,unhex(replace(hex(zeroblob(32)),'00','03')));
CREATE TEMP TABLE world_module(mi INTEGER PRIMARY KEY, path TEXT NOT NULL, container TEXT NOT NULL,
 parent TEXT, kind TEXT NOT NULL);
INSERT INTO world_module VALUES
 (0,'crate','',NULL,'module'),
 (1,'crate::a','crate::a','','module'),
 (2,'crate::a::b','crate::a::b','crate::a','module'),
 (3,'crate::e','crate::e','','enum');
CREATE TEMP TABLE world_name(ni INTEGER PRIMARY KEY, name TEXT NOT NULL);
INSERT INTO world_name VALUES (0,'x'),(1,'y'),(2,'z');
CREATE TEMP TABLE world_ns(si INTEGER PRIMARY KEY, namespace TEXT NOT NULL);
INSERT INTO world_ns VALUES (0,'type'),(1,'value'),(2,'macro');
-- One row for each demand slot of a selected unit. The pattern p picks how the module treats the name.
CREATE TEMP VIEW world_slot AS
SELECT unit.u, unit.unit_key, module.mi, module.path, name.ni, name.name, ns.si, ns.namespace,
       (unit.u*7+module.mi*5+name.ni*3+ns.si*11)%11 AS p,
       CASE (unit.u+module.mi+name.ni)%4 WHEN 0 THEN 'public' WHEN 1 THEN 'crate'
            WHEN 2 THEN 'private' ELSE 'restricted' END AS visibility,
       (SELECT key.unit_key FROM world_unit key WHERE key.u=(unit.u+name.ni)%3+1) AS target_unit_key,
       (SELECT target.path FROM world_module target WHERE target.mi=(module.mi+name.ni+1)%4) AS target_module_path
FROM world_unit unit, world_module module, world_name name, world_ns ns
WHERE unit.u<=2;

INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32));
INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
 derivation_identity,complete,output_digest,publication_state)
SELECT u,'rust','rust_crate',unit_key,unhex(replace(hex(zeroblob(32)),'00',printf('%02x',u+16))),'test',
       zeroblob(32),1,zeroblob(32),'complete'
FROM world_unit WHERE u<=2;
INSERT INTO resolution_unit_summary_containers
SELECT unit.u,module.container,module.parent FROM world_unit unit, world_module module WHERE unit.u<=2;
INSERT INTO rust_resolution_unit_summary_container_attributes(summary_id,container_path,kind)
SELECT unit.u,module.container,module.kind FROM world_unit unit, world_module module WHERE unit.u<=2;
INSERT INTO rust_resolution_unit_summary_binding_owners(summary_id,owner_handle,module_path,kind,closed)
SELECT unit.u,module.mi,module.path,'module',1 FROM world_unit unit, world_module module WHERE unit.u<=2;

-- Listed names: complete with zero, one or several alternatives, or incomplete with and without blockers.
INSERT INTO rust_resolution_unit_summary_binding_names
SELECT u,mi,namespace,name,CASE WHEN p IN (6,7,8) THEN 0 ELSE 1 END FROM world_slot WHERE p BETWEEN 2 AND 8;
-- A strong local type named like an extern prelude entry, in module crate::a only.
INSERT INTO rust_resolution_unit_summary_binding_names VALUES(1,1,'type','dep',1);
INSERT INTO rust_resolution_unit_summary_binding_alternatives(summary_id,alternative_handle,owner_handle,
 namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,visibility,
 restricted_module_path,provider_form)
SELECT u,1000+(mi*3+ni)*3+si,mi,namespace,name,target_unit_key,target_module_path,name,'declaration','anchor',
       CASE p WHEN 4 THEN 'private' ELSE 'public' END,NULL,'none'
FROM world_slot WHERE p IN (3,4,8);
INSERT INTO rust_resolution_unit_summary_binding_alternatives(summary_id,alternative_handle,owner_handle,
 namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,visibility,
 restricted_module_path,provider_form)
SELECT u,2000+(mi*3+ni)*3+si,mi,namespace,name,unit_key,path,name,'named_import','anchor','crate',NULL,'none'
FROM world_slot WHERE p=5;
INSERT INTO rust_resolution_unit_summary_binding_alternatives(summary_id,alternative_handle,owner_handle,
 namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,visibility,
 restricted_module_path,provider_form)
SELECT u,3000+(mi*3+ni)*3+si,mi,namespace,name,target_unit_key,target_module_path,'z','named_import','anchor',
       'restricted','crate::a','none'
FROM world_slot WHERE p=5;
INSERT INTO rust_resolution_unit_summary_binding_alternatives(summary_id,alternative_handle,owner_handle,
 namespace,name,target_unit_key,target_module_path,target_name,origin,target_form,visibility,
 restricted_module_path,provider_form)
SELECT 1,4000,1,'type','dep',unit_key,'crate::a','dep','declaration','anchor','public',NULL,'none'
FROM world_unit WHERE u=1;
INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,reason,
 boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form)
SELECT u,mi,namespace,name,'r',CASE p WHEN 6 THEN 'workspace' ELSE 'external_declared_unindexed' END,
       unit_key,path,'declaration',0,'unplaced'
FROM world_slot WHERE p IN (6,7);
-- A blanket blocker (empty name) for one incomplete name, which also blocks its siblings.
INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,reason,
 boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form)
SELECT u,mi,namespace,name,'r','workspace',unit_key,path,'declaration',1,'unplaced'
FROM world_slot WHERE p=7 AND ni=1;
INSERT INTO rust_resolution_unit_summary_binding_blockers(summary_id,owner_handle,namespace,name,reason,
 boundary,evidence_unit_key,evidence_module_path,evidence_kind,blocker_ordinal,evidence_form)
SELECT u,mi,namespace,'','r','workspace',unit_key,path,'declaration',0,'unplaced'
FROM world_slot WHERE p=8 AND ni=2;

-- Unlisted names: declarations, aliased re-exports and type-namespace re-export routes. A direct row masks globs
-- even when its visibility hides it from the requester.
INSERT INTO rust_resolution_unit_summary_exports_surface(summary_id,module_path,namespace,name,identity_id,visibility,
 restricted_module_path,origin,declaration_member_ordinal,declaration_site_surface_ordinal)
SELECT u,path,namespace,name,1,visibility,CASE visibility WHEN 'restricted' THEN 'crate::a' END,'declaration',0,
       mi*9+ni*3+si
FROM world_slot WHERE p=9;
INSERT INTO rust_resolution_unit_summary_exports_surface(summary_id,module_path,namespace,name,identity_id,visibility,
 restricted_module_path,origin,target_unit_key,alias_identity_id,target_module_path,target_name)
SELECT u,path,namespace,name,1,'restricted','crate::a','reexport',target_unit_key,1,target_module_path,name
FROM world_slot WHERE p=10;
INSERT INTO rust_resolution_unit_summary_reexport_routes(summary_id,module_path,bound_name,target_unit_key,
 target_module_path,target_name,visibility,restricted_module_path)
SELECT u,path,name,target_unit_key,target_module_path,name,visibility,
       CASE visibility WHEN 'restricted' THEN 'crate::a' END
FROM world_slot WHERE p=1 AND namespace='type';
-- A glob-origin export never counts as direct.
INSERT INTO rust_resolution_unit_summary_exports_surface(summary_id,module_path,namespace,name,identity_id,visibility,
 restricted_module_path,origin,target_unit_key,alias_identity_id,target_module_path,target_name)
SELECT u,path,namespace,name,1,'public',NULL,'glob_reexport',target_unit_key,1,target_module_path,name
FROM world_slot WHERE p=0 AND si=0;

-- Glob edges of every visibility class: cycles within a unit, diamonds across units, and a missing unit 3.
INSERT INTO rust_resolution_unit_summary_glob_reexport_routes(summary_id,module_path,target_unit_key,
 target_module_path,visibility,restricted_module_path)
SELECT unit.u,module.path,(SELECT key.unit_key FROM world_unit key WHERE key.u=(unit.u+module.mi)%3+1),
       (SELECT target.path FROM world_module target WHERE target.mi=(module.mi+1)%4),
       CASE (unit.u+module.mi)%4 WHEN 0 THEN 'public' WHEN 1 THEN 'crate' WHEN 2 THEN 'private' ELSE 'restricted' END,
       CASE (unit.u+module.mi)%4 WHEN 3 THEN 'crate::a' END
FROM world_unit unit, world_module module WHERE unit.u<=2;
INSERT INTO rust_resolution_unit_summary_glob_reexport_routes(summary_id,module_path,target_unit_key,
 target_module_path,visibility,restricted_module_path)
SELECT unit.u,module.path,unit.unit_key,(SELECT target.path FROM world_module target WHERE target.mi=(module.mi+2)%4),
       'public',NULL
FROM world_unit unit, world_module module WHERE unit.u<=2;

-- Two members, each with two native scopes that resolve to the same scope numbers. A module sees only the
-- member scopes that its own container places.
INSERT INTO blobs(id,blob_oid,lang)
SELECT unit.u*10+member.m,printf('%040x',unit.u*10+member.m),'rust'
FROM world_unit unit, (SELECT 0 AS m UNION ALL SELECT 1) member WHERE unit.u<=2;
INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,
 signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete)
SELECT id,'rust',0,'',0,0,0,0,0,0,0,0,0 FROM blobs;
INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,
 declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state)
SELECT id,1,0,0,0,0,0,0,0,1,0,'building' FROM blobs;
INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version)
SELECT id,1,0,0,0,0,2,1,0,1,1,1,1,0,0,1 FROM blobs;
INSERT INTO source_rust_module_scopes
SELECT blob.id,scope.ordinal,NULL,NULL,CASE scope.ordinal WHEN 0 THEN '' ELSE 'm' END,0,5+scope.ordinal
FROM blobs blob, (SELECT 0 AS ordinal UNION ALL SELECT 1) scope;
INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) SELECT id,id,0,1,NULL,'test',1,?1,zeroblob(32) FROM blobs;
INSERT INTO surface_ids SELECT blob.id,7,scope.ordinal,scope.ordinal
FROM blobs blob, (SELECT 0 AS ordinal UNION ALL SELECT 1) scope;
INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
SELECT unit.u,member.m,unit.u*10+member.m,printf('src/m%d.rs',member.m),'declared'
FROM world_unit unit, (SELECT 0 AS m UNION ALL SELECT 1) member WHERE unit.u<=2;
INSERT INTO resolution_unit_summary_placements
SELECT unit.u,module.container,0,module.mi%2 FROM world_unit unit, world_module module WHERE unit.u<=2;
INSERT INTO resolution_unit_summary_placements
SELECT unit.u,module.container,1,(module.mi+1)%2
FROM world_unit unit, world_module module WHERE unit.u<=2 AND module.mi>=2;

-- Glob imports and named import routes. A route matches its module only through that module's own placements.
INSERT INTO rust_resolution_unit_summary_glob_imports(summary_id,member_ordinal,source_import_id,route_ordinal,
 module_path,binder_scope,target_unit_key,dependency_ordinal,target_module_path)
SELECT unit.u,member.m,module.mi*2+member.m,0,module.path,5+(module.mi+member.m)%2,
       (SELECT key.unit_key FROM world_unit key WHERE key.u=(unit.u+module.mi+member.m)%3+1),NULL,
       (SELECT target.path FROM world_module target WHERE target.mi=(module.mi+member.m+3)%4)
FROM world_unit unit, world_module module, (SELECT 0 AS m UNION ALL SELECT 1) member WHERE unit.u<=2;
INSERT INTO rust_resolution_unit_summary_import_routes(summary_id,member_ordinal,import_id,route_ordinal,module_path,
 binder_scope,namespace,bound_name,target_unit_key,dependency_ordinal,target_module_path,target_name)
SELECT u,mi%2,ni*12+si*4+mi,0,path,5+(ni%2),namespace,name,target_unit_key,NULL,target_module_path,name
FROM world_slot WHERE p IN (0,1) AND (u+mi+ni+si)%3=0;
INSERT INTO rust_resolution_unit_summary_effective_bindings(summary_id,member_ordinal,module_path,binder_scope,name,
 namespace,visibility_kind,visibility_crate_root,visibility_module_path,target_unit_key,target_identity_id,
 target_module_path,target_name,route_provenance_ordinal,source_import_id,source_import_ordinal)
SELECT u,mi%2,path,5+(ni%2),name,namespace,
       CASE (u+mi)%3 WHEN 0 THEN 'public' WHEN 1 THEN 'crate' ELSE 'module' END,
       CASE (u+mi)%3 WHEN 0 THEN NULL ELSE 'crate' END,
       CASE (u+mi)%3 WHEN 2 THEN 'crate::a' END,
       target_unit_key,1,target_module_path,name,ni*12+si*4+mi,ni*12+si*4+mi,0
FROM world_slot WHERE p IN (0,1) AND (u+mi+ni+si)%3=0 AND (u+mi+ni)%5<>0;

-- Rows that UNION ALL repeats: the same glob import under a second import id, and a re-export
-- that is both an export row and a re-export route.
INSERT INTO rust_resolution_unit_summary_glob_imports(summary_id,member_ordinal,source_import_id,route_ordinal,
 module_path,binder_scope,target_unit_key,dependency_ordinal,target_module_path)
SELECT summary_id,member_ordinal,source_import_id+100,route_ordinal,module_path,binder_scope,target_unit_key,
       dependency_ordinal,target_module_path
FROM rust_resolution_unit_summary_glob_imports;
INSERT INTO rust_resolution_unit_summary_exports_surface(summary_id,module_path,namespace,name,identity_id,visibility,
 restricted_module_path,origin,target_unit_key,alias_identity_id,target_module_path,target_name)
SELECT summary_id,module_path,'type',bound_name,1,visibility,restricted_module_path,'reexport',target_unit_key,1,
       target_module_path,target_name
FROM rust_resolution_unit_summary_reexport_routes;

-- Dependencies for the extern prelude, an `extern crate` alias that outranks a same-named dependency, a
-- dependency on the missing unit 3, and an external boundary that never leads to a workspace module.
INSERT INTO resolution_unit_summary_dependencies(summary_id,dependency_ordinal,dependency_unit_key,
 consumed_interface_digest,boundary)
SELECT 1,0,unit_key,zeroblob(32),'workspace' FROM world_unit WHERE u=2;
INSERT INTO resolution_unit_summary_dependencies(summary_id,dependency_ordinal,dependency_unit_key,
 consumed_interface_digest,boundary)
SELECT 1,1,unit_key,zeroblob(32),'workspace' FROM world_unit WHERE u=3;
INSERT INTO resolution_unit_summary_dependencies(summary_id,dependency_ordinal,dependency_unit_key,
 consumed_interface_digest,boundary)
SELECT 1,2,unhex(replace(hex(zeroblob(32)),'00','04')),zeroblob(32),'external';
INSERT INTO resolution_unit_summary_dependencies(summary_id,dependency_ordinal,dependency_unit_key,
 consumed_interface_digest,boundary)
SELECT 2,0,unit_key,zeroblob(32),'workspace' FROM world_unit WHERE u=1;
INSERT INTO resolution_unit_summary_dependency_names(summary_id,role,name,dependency_ordinal)
VALUES (1,'extern','dep',0),(1,'extern','ghost',1),(1,'extern','ext',2),(1,'extern','alias',0),
       (2,'extern','first',0);
INSERT INTO source_imports(blob_id,import_id,statement,is_wildcard,is_global,path_kind,
 declaration_occurrence_id,declaration_start_byte,declaration_end_byte)
VALUES(10,900,'extern crate dep as alias;',0,0,'extern_crate',0,0,10);
INSERT INTO rust_import_targets(blob_id,lang,ordinal,source_import_id,source_context_occurrence_id,module_path,
 bound_name,imported_name,is_glob,visibility,owner_module,owner_start,owner_end,local_start,local_end,cfg_condition,
 is_extern_crate,is_macro_use,leading_absolute,declaration_occurrence_id,target_occurrence_id,alias_occurrence_id)
VALUES(10,'rust',900,900,0,'crate','alias',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL);
INSERT INTO rust_resolution_unit_summary_import_routes(summary_id,member_ordinal,import_id,route_ordinal,module_path,
 binder_scope,namespace,bound_name,target_unit_key,dependency_ordinal,target_module_path,target_name)
SELECT 1,0,900,900,'crate',5,'type','alias',unit_key,NULL,'crate','crate' FROM world_unit WHERE u=2;

-- Inventory gaps. Evidence compares JSON values without affinity: a text "11" is not the integer 11.
INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
VALUES
 (1,'unresolved_import','crate::a',jsonb('{}')),
 (1,'open_export_inventory','crate::a::b::a',jsonb('{}')),
 (1,'open_export_inventory','crate::e::e',jsonb('{"evidence":[]}')),
 (1,'open_export_inventory','crate::a::a',jsonb('{"evidence":[{"reason":"UnsupportedMacroGeneratedModule","member_blob":11,"invocation_occurrence":7}]}')),
 (1,'open_export_inventory','crate::e::a',jsonb('{"evidence":[{"reason":"UnsupportedMacroGeneratedModule","member_blob":"11","invocation_occurrence":7}]}')),
 (2,'open_export_inventory','crate::a::b::b',jsonb('{"evidence":[{"reason":"UnsupportedMacroGeneratedModule","member_blob":21,"invocation_occurrence":7},{"reason":"Other"}]}')),
 (2,'open_export_inventory','crate::a::a',jsonb('{"evidence":[{"reason":"UnsupportedMacroGeneratedModule","member_blob":21,"invocation_occurrence":7}]}')),
 (2,'unknown_activation','crate',jsonb('{}')),
 (2,'not_a_known_kind','crate::a',jsonb('{}'));
"##;

    fn unit_key(n: u8) -> UnitKey {
        [n; 32]
    }

    fn open_world() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
        let digest: String = RUST_SURFACE_LIST
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        conn.execute_batch(&WORLD.replace("?1", &format!("x'{digest}'")))
            .unwrap();
        conn
    }

    fn world_units() -> BTreeMap<UnitKey, UnitContext> {
        BTreeMap::from([
            (
                unit_key(1),
                UnitContext {
                    summary: 1,
                    edition_2015: false,
                },
            ),
            (
                unit_key(2),
                UnitContext {
                    summary: 2,
                    edition_2015: true,
                },
            ),
        ])
    }

    const WORLD_MODULES: [&str; 4] = ["crate", "crate::a", "crate::a::b", "crate::e"];

    fn module_at(unit: u8, path: &str) -> Module {
        Module {
            unit: unit_key(unit),
            path: path.into(),
        }
    }

    /// A token that stays live, for a test that does not cancel.
    fn live_token() -> &'static crate::CancellationToken {
        Box::leak(Box::new(crate::CancellationToken::new()))
    }

    /// The reference (no memo, SQL for every question), the overlay's point lookups, and the
    /// publisher's preload, over one connection.
    fn authorities<'a>(
        conn: &'a Connection,
        find_unit: &'a dyn Fn(&UnitKey) -> Result<Option<UnitContext>>,
    ) -> [Authority<'a>; 3] {
        authorities_within(
            conn,
            find_unit,
            PRELOAD_SUMMARY_BYTE_BUDGET,
            MEMO_BYTE_BUDGET,
        )
    }

    /// The same three authorities with the byte budgets of the publisher's preload and of every
    /// memo lowered.
    fn authorities_within<'a>(
        conn: &'a Connection,
        find_unit: &'a dyn Fn(&UnitKey) -> Result<Option<UnitContext>>,
        preload_budget: usize,
        memo_budget: usize,
    ) -> [Authority<'a>; 3] {
        [
            Lookups::Reference,
            Lookups::point(),
            Lookups::preload_within(preload_budget),
        ]
        .map(|lookups| Authority {
            conn,
            cancellation: live_token(),
            find_unit,
            lookups,
            memo: Memo::within(memo_budget),
            open_prefix: Cell::new(false),
            missing_authority: Cell::new(false),
        })
    }

    fn route(
        blob: i64,
        invocation: Option<i64>,
        absolute: bool,
        segments: &[&str],
        name: &str,
        namespace: &str,
    ) -> SourceRoute {
        SourceRoute {
            blob,
            invocation,
            key: 0,
            site: 0,
            name: name.into(),
            namespace: namespace.into(),
            absolute,
            segments: segments.iter().map(|segment| segment.to_string()).collect(),
        }
    }

    fn world_sources() -> Vec<SourceRoute> {
        let mut sources = Vec::new();
        for name in ["x", "y", "dep", "absent", "self"] {
            for namespace in ["callable", "type", "macro"] {
                sources.push(route(11, None, false, &[], name, namespace));
            }
        }
        let prefixes: [(bool, &[&str]); 13] = [
            (false, &["x"]),
            (false, &["a"]),
            (false, &["a", "b"]),
            (false, &["crate", "a"]),
            (false, &["crate", "e"]),
            (false, &["self", "a"]),
            (false, &["super", "a"]),
            (false, &["dep"]),
            (false, &["alias", "a"]),
            (false, &["ghost"]),
            (false, &["ext"]),
            (true, &["dep", "a"]),
            (true, &["first"]),
        ];
        for (absolute, segments) in prefixes {
            for (blob, invocation) in [(11, None), (11, Some(7)), (11, Some(8)), (21, Some(7))] {
                sources.push(route(
                    blob, invocation, absolute, segments, "absent", "callable",
                ));
            }
            for name in ["x", "super"] {
                for namespace in ["callable", "type"] {
                    sources.push(route(11, Some(7), absolute, segments, name, namespace));
                }
            }
        }
        sources
    }

    fn describe(requester: &Module, source: &SourceRoute) -> String {
        format!(
            "{requester:?} absolute={} segments={:?} name={} namespace={} blob={} invocation={:?}",
            source.absolute,
            source.segments,
            source.name,
            source.namespace,
            source.blob,
            source.invocation
        )
    }

    /// The endpoints of one source and the two flags that every use of the source must set.
    fn answer(
        authority: &Authority<'_>,
        requester: &Module,
        source: &SourceRoute,
    ) -> (BTreeSet<Endpoint>, bool, bool) {
        authority.open_prefix.set(false);
        authority.missing_authority.set(false);
        let endpoints = authority.endpoints(requester, source).unwrap();
        (
            endpoints,
            authority.open_prefix.get(),
            authority.missing_authority.get(),
        )
    }

    /// The text of every statement that starts while `run` executes.
    fn statements_during(conn: &Connection, run: impl FnOnce()) -> Vec<String> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        let guard = attach_statement_listener(
            conn,
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                    recorded.lock().unwrap().push(sql.to_owned());
                }
            }),
        );
        run();
        drop(guard);
        seen.lock().unwrap().clone()
    }

    fn preload_statement_count(statements: &[String]) -> usize {
        let preload = [
            PRELOAD_NAMES.trim(),
            PRELOAD_ALTERNATIVES.trim(),
            PRELOAD_DIRECT.trim(),
            PRELOAD_GLOBS.trim(),
            PRELOAD_PARENTS.trim(),
            PRELOAD_STRONG_TYPE_NAMES.trim(),
            PRELOAD_CONTAINERS.trim(),
        ];
        statements
            .iter()
            .filter(|sql| preload.iter().any(|text| sql.contains(text)))
            .count()
    }

    #[test]
    fn preload_and_gap_plans_seek_in_both_statistics_states() {
        use super::super::planner_statistics::pinned_plans::pinned_queries;

        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let registry = pinned_queries();
        let pins = [
            "rust_root_route_preload_names",
            "rust_root_route_preload_alternatives",
            "rust_root_route_preload_direct",
            "rust_root_route_preload_globs",
            "rust_root_route_preload_parents",
            "rust_root_route_preload_strong_type_names",
            "rust_root_route_preload_containers",
            "rust_root_route_gap_any",
            "rust_root_route_gap_source",
            "rust_root_route_externs",
        ];
        for state in StatisticsState::BOTH {
            state.install(&conn);
            for name in pins {
                let query = registry
                    .iter()
                    .find(|query| query.name == name)
                    .unwrap_or_else(|| panic!("{name} is not registered"));
                let plan = conn
                    .prepare(&format!("EXPLAIN QUERY PLAN {}", query.sql))
                    .unwrap()
                    .query_map(rusqlite::params_from_iter(query.params.iter()), |row| {
                        row.get::<_, String>(3)
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                // Every read starts from a seek on the summary. The only scans are the alias
                // temporary table and the JSON evidence array of a gap row.
                assert!(
                    plan.iter()
                        .any(|step| step.starts_with("SEARCH") && step.contains("summary_id=?")),
                    "{state:?}: {name}: {plan:?}"
                );
                if name.starts_with("rust_root_route_preload_") {
                    // UNION ALL: no sort or hash materializes a whole summary inside SQLite.
                    assert!(
                        plan.iter().all(|step| !step.contains("TEMP B-TREE")),
                        "{state:?}: {name}: {plan:?}"
                    );
                }
                assert!(
                    plan.iter().all(|step| !step.contains("AUTOMATIC")
                        && (!step.starts_with("SCAN ")
                            || step == "SCAN aliases"
                            || step.starts_with("SCAN evidence VIRTUAL TABLE"))),
                    "{state:?}: {name}: {plan:?}"
                );
            }
        }
    }

    fn binding_rows(bindings: &[Binding]) -> BTreeSet<(Endpoint, String, Option<String>)> {
        bindings
            .iter()
            .map(|row| {
                (
                    row.endpoint.clone(),
                    row.visibility.clone(),
                    row.restriction.clone(),
                )
            })
            .collect()
    }

    fn glob_rows(globs: &[Glob]) -> BTreeSet<(Module, String, Option<String>)> {
        globs
            .iter()
            .map(|glob| {
                (
                    glob.target.clone(),
                    glob.visibility.clone(),
                    glob.restriction.clone(),
                )
            })
            .collect()
    }

    #[test]
    fn preloaded_facts_equal_the_point_statements() {
        let conn = open_world();
        let units = world_units();
        let find_unit =
            |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(units.get(key).copied()) };
        let [reference, _, preload] = authorities(&conn, &find_unit);
        let (mut listed, mut direct, mut globs) = (0, 0, 0);
        for unit in [1u8, 2] {
            let summary = units[&unit_key(unit)].summary;
            for path in WORLD_MODULES {
                let module = module_at(unit, path);
                assert_eq!(
                    preload.parent_path(summary, &module).unwrap(),
                    reference.parent_path(summary, &module).unwrap(),
                    "parent of {module:?}"
                );
                assert_eq!(
                    preload.container(summary, &module).unwrap(),
                    reference.container(summary, &module).unwrap(),
                    "container {module:?}"
                );
                // Each module's globs come from its own container's placements.
                let wanted = glob_rows(&reference.globs(summary, &module).unwrap());
                assert_eq!(
                    glob_rows(&preload.globs(summary, &module).unwrap()),
                    wanted,
                    "globs of {module:?}"
                );
                // The preload reads UNION ALL rows and drops the repeats itself, so it keeps
                // exactly the distinct rows that the UNION point statement returns.
                assert_eq!(
                    preload.globs(summary, &module).unwrap().len(),
                    reference.globs(summary, &module).unwrap().len(),
                    "globs of {module:?} repeat a row"
                );
                globs += wanted.len();
                for name in ["x", "y", "z", "dep", "a", "absent"] {
                    assert_eq!(
                        preload.strong_type_name(summary, &module, name).unwrap(),
                        reference.strong_type_name(summary, &module, name).unwrap(),
                        "strong type {name} in {module:?}"
                    );
                    for namespace in ["type", "value", "macro"] {
                        for is_prefix in [false, true] {
                            let wanted = reference
                                .listed(summary, &module, name, namespace, is_prefix)
                                .unwrap();
                            assert_eq!(
                                preload
                                    .listed(summary, &module, name, namespace, is_prefix)
                                    .unwrap(),
                                wanted,
                                "listed {name} {namespace} prefix={is_prefix} in {module:?}"
                            );
                            listed += usize::from(wanted.is_some());
                        }
                        assert_eq!(
                            binding_rows(
                                &preload
                                    .alternatives(summary, &module, name, namespace)
                                    .unwrap()
                            ),
                            binding_rows(
                                &reference
                                    .alternatives(summary, &module, name, namespace)
                                    .unwrap()
                            ),
                            "alternatives of {name} {namespace} in {module:?}"
                        );
                        let wanted = binding_rows(
                            &reference.direct(summary, &module, name, namespace).unwrap(),
                        );
                        assert_eq!(
                            binding_rows(
                                &preload.direct(summary, &module, name, namespace).unwrap()
                            ),
                            wanted,
                            "direct bindings of {name} {namespace} in {module:?}"
                        );
                        assert_eq!(
                            preload
                                .direct(summary, &module, name, namespace)
                                .unwrap()
                                .len(),
                            reference
                                .direct(summary, &module, name, namespace)
                                .unwrap()
                                .len(),
                            "direct bindings of {name} {namespace} in {module:?} repeat a row"
                        );
                        direct += wanted.len();
                    }
                }
            }
        }
        // A preload that loaded nothing would agree with an empty reference.
        assert!(
            listed > 20 && direct > 5 && globs > 10,
            "{listed} {direct} {globs}"
        );
    }

    #[test]
    fn memoized_authorities_answer_like_the_sql_reference() {
        let conn = open_world();
        let units = world_units();
        let find_unit =
            |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(units.get(key).copied()) };
        let authorities = authorities(&conn, &find_unit);
        let sources = world_sources();
        let (mut open, mut closed, mut missing, mut found) = (0, 0, 0, 0);
        for unit in [1u8, 2] {
            for path in WORLD_MODULES {
                let requester = module_at(unit, path);
                for source in &sources {
                    let wanted = answer(&authorities[0], &requester, source);
                    for authority in &authorities[1..] {
                        assert_eq!(
                            answer(authority, &requester, source),
                            wanted,
                            "{}",
                            describe(&requester, source)
                        );
                    }
                    open += usize::from(wanted.1);
                    closed += usize::from(!wanted.1);
                    missing += usize::from(wanted.2);
                    found += usize::from(!wanted.0.is_empty());
                }
            }
        }
        // The world must exercise every effect that a memoized use replays.
        assert!(
            open > 0 && closed > 0 && missing > 0 && found > 0,
            "{open} {closed} {missing} {found}"
        );
    }

    /// The answers of the SQL reference to every demand of the world, after checking that both
    /// memoized authorities give the same endpoints and flags.
    fn demand_world(
        authorities: &[Authority<'_>; 3],
        sources: &[SourceRoute],
    ) -> Vec<(BTreeSet<Endpoint>, bool, bool)> {
        let mut answers = Vec::new();
        for unit in [1u8, 2] {
            for path in WORLD_MODULES {
                let requester = module_at(unit, path);
                for source in sources {
                    let wanted = answer(&authorities[0], &requester, source);
                    for authority in &authorities[1..] {
                        assert_eq!(
                            answer(authority, &requester, source),
                            wanted,
                            "{}",
                            describe(&requester, source)
                        );
                    }
                    answers.push(wanted);
                }
            }
        }
        answers
    }

    #[test]
    fn a_small_preload_budget_admits_what_fits_and_reads_each_summary_once() {
        let conn = open_world();
        let units = world_units();
        let find_unit =
            |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(units.get(key).copied()) };
        let sources = world_sources();
        let free = authorities(&conn, &find_unit);
        let wanted = demand_world(&free, &sources);
        // What each summary costs, read alone.
        let alone = |unit: u8| {
            let authority = preloading(&conn, &find_unit, live_token());
            let summary = units[&unit_key(unit)].summary;
            assert!(matches!(
                authority.preloaded(summary, unit_key(unit)).unwrap(),
                Preload::Facts(_)
            ));
            authority.retained_bytes().0
        };
        let (first, second) = (alone(1), alone(2));
        let (total, largest) = (first + second, first.max(second));
        assert!(0 < largest && largest < total);
        for budget in [0, largest, total] {
            let capped = authorities_within(&conn, &find_unit, budget, MEMO_BYTE_BUDGET);
            // Demanding twice alternates the two units again and again.
            for _ in 0..2 {
                assert_eq!(demand_world(&capped, &sources), wanted, "budget {budget}");
            }
            let Lookups::Preload(cache) = &capped[2].lookups else {
                unreachable!("the third authority preloads");
            };
            let state = cache.state.borrow();
            assert!(state.bytes <= budget, "budget {budget}: {}", state.bytes);
            // Whatever the budget, each summary is read at most once, and one that cannot
            // fit is not read at all.
            assert!(state.attempts <= 2, "budget {budget}");
            match budget {
                // Not even an empty summary fits: nothing is read and nothing is remembered.
                0 => assert!(
                    state.attempts == 0
                        && state.exhausted
                        && state.retained.is_empty()
                        && state.point_fallback.is_empty()
                ),
                // Room for the first summary reached, whichever it is, but never for the second.
                b if b == largest => {
                    assert_eq!(state.retained.len(), 1);
                    assert!(state.attempts >= 1);
                }
                // Both fit, and each is read once.
                _ => assert!(
                    state.attempts == 2
                        && state.retained.len() == 2
                        && state.point_fallback.is_empty()
                        && !state.exhausted
                ),
            }
        }
    }

    #[test]
    fn a_small_memo_budget_caps_every_memo_and_keeps_every_answer() {
        let conn = open_world();
        let units = world_units();
        let find_unit =
            |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(units.get(key).copied()) };
        let sources = world_sources();
        let free = authorities(&conn, &find_unit);
        let wanted = demand_world(&free, &sources);
        // The uncapped run fills every kind of memo, so the cap has something to bound.
        let memo = &free[2].memo;
        assert!(
            !memo.traversals.borrow().is_empty()
                && !memo.paths.borrow().is_empty()
                && !memo.externs.borrow().is_empty()
                && !memo.gaps.borrow().is_empty()
                && !memo.source_gaps.borrow().is_empty()
        );
        let point = &free[1].memo.point;
        assert!(
            !point.listed.borrow().is_empty()
                && !point.alternatives.borrow().is_empty()
                && !point.direct.borrow().is_empty()
                && !point.globs.borrow().is_empty()
                && !point.parents.borrow().is_empty()
                && !point.strong_type_names.borrow().is_empty()
                && !point.containers.borrow().is_empty()
        );
        let used = memo.meter.used.get();
        assert!(used > 0 && free[1].memo.meter.used.get() > 0);
        assert_eq!(
            free[0].memo.meter.used.get(),
            0,
            "the reference never memoizes"
        );
        for budget in [0, used / 8, used / 2] {
            let capped = authorities_within(&conn, &find_unit, PRELOAD_SUMMARY_BYTE_BUDGET, budget);
            assert_eq!(demand_world(&capped, &sources), wanted, "budget {budget}");
            for authority in &capped[1..] {
                let retained = authority.memo.meter.used.get();
                assert!(retained <= budget, "budget {budget}: {retained}");
                assert!(retained > 0 || budget == 0, "budget {budget}");
            }
            if budget == 0 {
                let memo = &capped[2].memo;
                assert!(
                    memo.traversals.borrow().is_empty()
                        && memo.paths.borrow().is_empty()
                        && memo.externs.borrow().is_empty()
                        && memo.gaps.borrow().is_empty()
                        && memo.source_gaps.borrow().is_empty()
                        && capped[1].memo.point.listed.borrow().is_empty()
                );
            }
        }
    }

    fn preloading<'a>(
        conn: &'a Connection,
        find_unit: &'a dyn Fn(&UnitKey) -> Result<Option<UnitContext>>,
        cancellation: &'a crate::CancellationToken,
    ) -> Authority<'a> {
        Authority {
            conn,
            cancellation,
            find_unit,
            lookups: Lookups::preload_within(PRELOAD_SUMMARY_BYTE_BUDGET),
            memo: Memo::default(),
            open_prefix: Cell::new(false),
            missing_authority: Cell::new(false),
        }
    }

    #[test]
    fn cancelling_stops_a_bulk_read_and_remembers_nothing_partial() {
        let conn = open_world();
        let units = world_units();
        let find_unit =
            |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(units.get(key).copied()) };
        let requester = module_at(1, "crate");
        let source = route(11, Some(7), false, &["a"], "absent", "callable");
        let nothing_kept = |authority: &Authority<'_>| {
            let Lookups::Preload(cache) = &authority.lookups else {
                unreachable!("the authority preloads");
            };
            let state = cache.state.borrow();
            // A cancelled read is neither a retained summary nor a summary that did not fit.
            state.retained.is_empty()
                && state.point_fallback.is_empty()
                && authority.memo.traversals.borrow().is_empty()
        };

        // Cancelled before the read: no preload statement runs.
        let token = crate::CancellationToken::new();
        token.cancel();
        let authority = preloading(&conn, &find_unit, &token);
        let statements = statements_during(&conn, || {
            assert!(authority.endpoints(&requester, &source).unwrap().is_empty());
            assert!(matches!(
                authority.preloaded(1, unit_key(1)).unwrap(),
                Preload::Cancelled
            ));
        });
        assert_eq!(preload_statement_count(&statements), 0, "{statements:?}");
        assert!(nothing_kept(&authority));

        // Cancelled by the first statement of the read: the other six never start.
        let token = crate::CancellationToken::new();
        let authority = preloading(&conn, &find_unit, &token);
        let cancelling = token.clone();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        let guard = attach_statement_listener(
            &conn,
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                    recorded.lock().unwrap().push(sql.to_owned());
                    cancelling.cancel();
                }
            }),
        );
        authority.endpoints(&requester, &source).unwrap();
        drop(guard);
        let statements = seen.lock().unwrap().clone();
        // Cancelling gave up at once: no fallback point statement followed the read.
        assert_eq!(statements.len(), 1, "{statements:?}");
        assert_eq!(preload_statement_count(&statements), 1, "{statements:?}");
        assert!(nothing_kept(&authority));

        // Nothing partial was kept anywhere, so a live authority still answers completely.
        let live = authorities(&conn, &find_unit);
        assert_eq!(
            answer(&live[2], &requester, &source),
            answer(&live[0], &requester, &source)
        );
    }

    #[test]
    fn a_refusing_retention_budget_falls_back_to_exact_sql() {
        let conn = open_world();
        let units = world_units();
        let find_unit =
            |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(units.get(key).copied()) };
        let sources = world_sources();
        let free = authorities(&conn, &find_unit);
        let wanted = demand_world(&free, &sources);
        // The owner retains nothing, so every lease and every summary charge is refused.
        let refusing = RetentionBudget::retain_nothing();
        let publisher = Authority {
            conn: &conn,
            cancellation: live_token(),
            find_unit: &find_unit,
            lookups: Lookups::preload(&refusing),
            memo: Memo::retained(&refusing),
            open_prefix: Cell::new(false),
            missing_authority: Cell::new(false),
        };
        let mut answers = Vec::new();
        let statements = statements_during(&conn, || {
            for unit in [1u8, 2] {
                for path in WORLD_MODULES {
                    let requester = module_at(unit, path);
                    for source in &sources {
                        answers.push(answer(&publisher, &requester, source));
                    }
                }
            }
        });
        assert_eq!(answers, wanted);
        // No bulk read ran: there was not room for even an empty summary.
        assert_eq!(preload_statement_count(&statements), 0);
        // Nothing was retained: no summary, no memo entry, and no charge.
        assert_eq!(publisher.retained_bytes(), (0, 0));
        assert_eq!(refusing.accounted_bytes(), 0);
        let Lookups::Preload(cache) = &publisher.lookups else {
            unreachable!("the publisher preloads");
        };
        let state = cache.state.borrow();
        assert!(state.retained.is_empty() && state.exhausted);
        assert!(state.point_fallback.is_empty());
        assert_eq!(state.attempts, 0);
    }

    #[test]
    fn cancelled_point_lookups_remember_nothing() {
        let conn = open_world();
        let units = world_units();
        let find_unit =
            |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(units.get(key).copied()) };
        let token = crate::CancellationToken::new();
        let authority = Authority {
            conn: &conn,
            cancellation: &token,
            find_unit: &find_unit,
            lookups: Lookups::point(),
            memo: Memo::default(),
            open_prefix: Cell::new(false),
            missing_authority: Cell::new(false),
        };
        let module = module_at(1, "crate");
        token.cancel();
        // A read that was cancelled gives up and keeps nothing of it.
        assert!(authority.globs(1, &module).unwrap().is_empty());
        assert!(
            authority
                .direct(1, &module, "x", "type")
                .unwrap()
                .is_empty()
        );
        assert!(
            authority
                .alternatives(1, &module, "x", "type")
                .unwrap()
                .is_empty()
        );
        assert!(authority.extern_roots(1, "dep").unwrap().roots.is_empty());
        assert_eq!(authority.retained_bytes(), (0, 0));
        assert!(authority.memo.point.globs.borrow().is_empty());
        assert!(authority.memo.externs.borrow().is_empty());
    }

    #[test]
    fn retained_bytes_are_charged_to_the_owner_and_returned_with_the_authority() {
        let conn = open_world();
        let units = world_units();
        let find_unit =
            |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(units.get(key).copied()) };
        let sources = world_sources();
        let owner = RetentionBudget::new(256 * 1024 * 1024);
        assert_eq!(owner.accounted_bytes(), 0);
        let (preloaded, memoized) = {
            let publisher = Authority {
                conn: &conn,
                cancellation: live_token(),
                find_unit: &find_unit,
                lookups: Lookups::preload(&owner),
                memo: Memo::retained(&owner),
                open_prefix: Cell::new(false),
                missing_authority: Cell::new(false),
            };
            for unit in [1u8, 2] {
                for path in WORLD_MODULES {
                    let requester = module_at(unit, path);
                    for source in &sources {
                        publisher.endpoints(&requester, source).unwrap();
                    }
                }
            }
            let (preloaded, memoized) = publisher.retained_bytes();
            assert!(preloaded > 0 && memoized > 0);
            // The owner holds at least what the authority estimates it retains.
            assert!(
                owner.accounted_bytes() >= u64::try_from(preloaded + memoized).unwrap(),
                "{} < {preloaded} + {memoized}",
                owner.accounted_bytes()
            );
            (preloaded, memoized)
        };
        owner.run_pending_tasks();
        assert_eq!(owner.accounted_bytes(), 0, "{preloaded} {memoized}");
    }

    /// Compares the SQL reference with the publisher's preload, at its real budget and at a
    /// budget so small that it falls back to point statements, over the file groups of a
    /// real store. Point `BIFROST_ROOT_ROUTES_DIFF_STORE` at a fresh copy of a cache
    /// database, and optionally `BIFROST_ROOT_ROUTES_DIFF_LIMIT` at the number of file groups
    /// to compare (default 200, 0 for all), and run with `--ignored --nocapture`.
    #[test]
    #[ignore = "operator tool: needs BIFROST_ROOT_ROUTES_DIFF_STORE, a copy of a cache store"]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn differential_root_routes_on_external_store_copy() {
        let path = std::path::PathBuf::from(
            std::env::var("BIFROST_ROOT_ROUTES_DIFF_STORE")
                .expect("set BIFROST_ROOT_ROUTES_DIFF_STORE to a copy of a cache database"),
        );
        let limit: usize = std::env::var("BIFROST_ROOT_ROUTES_DIFF_LIMIT")
            .map(|limit| {
                limit
                    .parse()
                    .expect("BIFROST_ROOT_ROUTES_DIFF_LIMIT is a count")
            })
            .unwrap_or(200);
        let store = super::super::AnalyzerStore::open_persistent(&path).expect("open store");
        let conn = store.read_conn().expect("reader connection");
        // The newest Rust revision whose units have all settled.
        let mut revisions = conn
            .prepare(
                "SELECT workspace_id,generation,revision FROM workspace_revisions
                 WHERE lang='rust' ORDER BY revision DESC LIMIT 20",
            )
            .unwrap();
        let candidates = revisions
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        drop(revisions);
        let token = crate::CancellationToken::new();
        let (snapshot, selected) = candidates
            .into_iter()
            .find_map(|(workspace, generation, revision)| {
                let snapshot = WorkspaceSnapshotId {
                    workspace_id: super::super::WorkspaceId(workspace),
                    lang: "rust".into(),
                    generation: super::super::GenerationId::from_persisted(generation),
                    revision,
                };
                let selected = selected_authority(&conn, &snapshot, &token).unwrap()?;
                Some((snapshot, selected))
            })
            .expect("no Rust revision of this store has a settled authority");
        eprintln!(
            "revision {} of {:?}: {} units",
            snapshot.revision,
            snapshot.workspace_id,
            selected.units.len()
        );
        let find_unit =
            |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(selected.units.get(key).copied()) };
        let retention = RetentionBudget::new(2 * 1024 * 1024 * 1024);
        // The reference, the real budget, and a budget that retains almost nothing.
        let modes = [
            ("reference", Lookups::Reference, Memo::default()),
            (
                "preload",
                Lookups::preload(&retention),
                Memo::retained(&retention),
            ),
            (
                "fallback",
                Lookups::preload_within(64 * 1024),
                Memo::within(16 * 1024),
            ),
        ];
        let authorities = modes.map(|(name, lookups, memo)| {
            (
                name,
                Authority {
                    conn: &conn,
                    cancellation: &token,
                    find_unit: &find_unit,
                    lookups,
                    memo,
                    open_prefix: Cell::new(false),
                    missing_authority: Cell::new(false),
                },
            )
        });
        let statements = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&statements);
        let _listener = attach_statement_listener(
            &conn,
            Arc::new(move |event| {
                if let ListenerEvent::Statement { .. } = event {
                    counted.fetch_add(1, Ordering::Relaxed);
                }
            }),
        );
        let mut spent = [0u64; 3];
        let (mut groups, mut placements, mut sources, mut endpoints) = (0usize, 0, 0, 0);
        let (mut open, mut missing, mut mismatches) = (0usize, 0, 0usize);
        'units: for (&unit, &UnitContext { summary, .. }) in &selected.units {
            let Some(files) = files(&conn, &snapshot, summary, &token).unwrap() else {
                eprintln!("unit {unit:?}: placements are not settled, skipped");
                continue;
            };
            for ((rel_path, blob), group) in files {
                if limit != 0 && groups == limit {
                    break 'units;
                }
                groups += 1;
                let active_scopes = group.placements.iter().map(|p| p.scope).collect();
                let Some(mut source_table) =
                    BlobSources::load(&conn, blob, &active_scopes, &token).unwrap()
                else {
                    continue;
                };
                for placement in &group.placements {
                    placements += 1;
                    let requester = Module {
                        unit,
                        path: placement.module.clone(),
                    };
                    let Some(found) = source_table
                        .in_scope(&conn, placement.scope, &token)
                        .unwrap()
                    else {
                        continue;
                    };
                    let found = found
                        .map(|source| (source.key, source))
                        .collect::<BTreeMap<_, _>>();
                    let legacy = legacy_sources_in_scope_for_differential(
                        &conn,
                        blob,
                        placement.scope,
                        &token,
                    )
                    .unwrap()
                    .expect("differential source read was not cancelled");
                    assert_eq!(
                        found.len(),
                        legacy.len(),
                        "source_count differs for {rel_path}/{}",
                        placement.scope
                    );
                    for (&key, source) in &found {
                        assert_eq!(
                            legacy.get(&key),
                            Some(*source),
                            "source route differs for {rel_path}/{} key {key}",
                            placement.scope
                        );
                    }
                    for source in found.into_values() {
                        sources += 1;
                        let mut wanted = None;
                        for (index, (name, authority)) in authorities.iter().enumerate() {
                            let before = statements.load(Ordering::Relaxed);
                            let got = answer(authority, &requester, source);
                            spent[index] += statements.load(Ordering::Relaxed) - before;
                            match &wanted {
                                None => {
                                    endpoints += got.0.len();
                                    open += usize::from(got.1);
                                    missing += usize::from(got.2);
                                    wanted = Some(got);
                                }
                                Some(wanted) if *wanted == got => {}
                                Some(wanted) => {
                                    mismatches += 1;
                                    eprintln!(
                                        "MISMATCH {name} on {rel_path}: {}\n  reference {wanted:?}\n  {name} {got:?}",
                                        describe(&requester, source)
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        for (name, authority) in &authorities {
            let (preloaded, memoized) = authority.retained_bytes();
            let fallback = match &authority.lookups {
                Lookups::Preload(cache) => cache.state.borrow().point_fallback.len(),
                _ => 0,
            };
            eprintln!(
                "{name}: statements {} preload_bytes {preloaded} memo_bytes {memoized} point_fallback_summaries {fallback}",
                spent[authorities
                    .iter()
                    .position(|(other, _)| other == name)
                    .unwrap()]
            );
        }
        eprintln!(
            "file groups {groups}, placements {placements}, sources {sources}, endpoints {endpoints}, open {open}, missing {missing}, mismatches {mismatches}"
        );
        assert_eq!(mismatches, 0);
    }

    #[test]
    fn gap_statement_keeps_json_affinity_and_runs_once() {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        conn.execute_batch(
            r#"INSERT INTO resolution_unit_summaries(
                summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
                derivation_identity,complete,output_digest,publication_state)
             VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete');
             INSERT INTO rust_resolution_unit_summary_gaps(summary_id,gap_kind,subject,detail)
             VALUES
              (1,'open_export_inventory','m::none',jsonb('{}')),
              (1,'open_export_inventory','m::int',
               jsonb('{"evidence":[{"reason":"UnsupportedMacroGeneratedModule","member_blob":12,"invocation_occurrence":5}]}')),
              (1,'open_export_inventory','m::text',
               jsonb('{"evidence":[{"reason":"UnsupportedMacroGeneratedModule","member_blob":"12","invocation_occurrence":5}]}')),
              (1,'open_export_inventory','m::mixed',
               jsonb('{"evidence":[{"reason":"UnsupportedMacroGeneratedModule","member_blob":12,"invocation_occurrence":5},{"reason":"Other"}]}')),
              (1,'unresolved_import','m::kind',
               jsonb('{"evidence":[{"reason":"UnsupportedMacroGeneratedModule","member_blob":12,"invocation_occurrence":5}]}'));"#,
        )
        .unwrap();
        let find_unit = |_: &UnitKey| -> Result<Option<UnitContext>> { Ok(None) };
        let [reference, _, preload] = authorities(&conn, &find_unit);
        // (name, blob, invocation, whether a source like that sees an open gap). The text "12" is
        // not the integer 12, so evidence that spells the blob as text never excuses a source.
        let cases: [(&str, i64, Option<i64>, bool); 15] = [
            ("none", 12, None, true),
            ("none", 12, Some(5), true),
            ("int", 12, None, true),
            ("int", 12, Some(5), false),
            ("int", 12, Some(6), true),
            ("int", 13, Some(5), true),
            ("int", 99, Some(5), true),
            ("text", 12, None, true),
            ("text", 12, Some(5), true),
            ("mixed", 12, Some(5), true),
            ("kind", 12, Some(5), true),
            ("kind", 12, None, true),
            ("absent", 12, None, false),
            ("absent", 12, Some(5), false),
            ("absent", 99, Some(5), false),
        ];
        for (name, blob, invocation, open) in cases {
            let source = route(blob, invocation, false, &[], name, "callable");
            assert_eq!(
                reference
                    .gap_sql(1, "m", name, Some(blob), invocation)
                    .unwrap(),
                open,
                "{name} {blob} {invocation:?}"
            );
            assert_eq!(
                preload.gap_open(1, "m", name, &source).unwrap(),
                open,
                "{name} {blob} {invocation:?}"
            );
        }
        // Asking again reaches no statement at all.
        let again = statements_during(&conn, || {
            for (name, blob, invocation, open) in cases {
                let source = route(blob, invocation, false, &[], name, "callable");
                assert_eq!(preload.gap_open(1, "m", name, &source).unwrap(), open);
            }
        });
        assert!(again.is_empty(), "{again:?}");
    }

    #[test]
    fn overlay_never_preloads_and_repeated_demands_issue_no_sql() {
        let conn = open_world();
        let units = world_units();
        let find_unit =
            |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(units.get(key).copied()) };
        let [_, point, preload] = authorities(&conn, &find_unit);
        let sources = world_sources();
        let demand = |authority: &Authority<'_>| {
            for unit in [1u8, 2] {
                for path in WORLD_MODULES {
                    let requester = module_at(unit, path);
                    for source in &sources {
                        authority.endpoints(&requester, source).unwrap();
                    }
                }
            }
        };
        let first = statements_during(&conn, || demand(&point));
        assert!(!first.is_empty());
        assert_eq!(preload_statement_count(&first), 0, "{first:?}");
        let repeated = statements_during(&conn, || demand(&point));
        assert!(repeated.is_empty(), "{repeated:?}");

        // The publisher reads each summary once, in seven statements, when a traversal first
        // reaches it, and answers every other demand from memory.
        let first = statements_during(&conn, || demand(&preload));
        assert_eq!(
            preload_statement_count(&first),
            7 * units.len(),
            "{first:?}"
        );
        let repeated = statements_during(&conn, || demand(&preload));
        assert!(repeated.is_empty(), "{repeated:?}");
    }

    fn ring_unit(n: i64) -> UnitKey {
        let mut key = [0u8; 32];
        key[24..].copy_from_slice(&n.to_be_bytes());
        key
    }

    /// `units` summaries whose root modules glob-reexport each other publicly in one ring.
    fn open_ring(units: i64) -> (Connection, BTreeMap<UnitKey, UnitContext>) {
        let mut conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
        let tx = conn.transaction().unwrap();
        let mut selected = BTreeMap::new();
        for n in 1..=units {
            let key = ring_unit(n);
            let mut digest = key;
            digest[0] = 0xff;
            tx.execute(
                "INSERT INTO resolution_unit_summaries(
                    summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
                    derivation_identity,complete,output_digest,publication_state)
                 VALUES(?1,'rust','rust_crate',?2,?3,'test',zeroblob(32),1,zeroblob(32),'complete')",
                params![n, key, digest],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO resolution_unit_summary_containers VALUES(?1,'',NULL)",
                [n],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO rust_resolution_unit_summary_container_attributes(
                    summary_id,container_path,kind) VALUES(?1,'','module')",
                [n],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO rust_resolution_unit_summary_binding_owners(
                    summary_id,owner_handle,module_path,kind,closed)
                 VALUES(?1,0,'crate','module',1)",
                [n],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO rust_resolution_unit_summary_glob_reexport_routes(
                    summary_id,module_path,target_unit_key,target_module_path,visibility)
                 VALUES(?1,'crate',?2,'crate','public')",
                params![n, ring_unit(n % units + 1)],
            )
            .unwrap();
            selected.insert(
                key,
                UnitContext {
                    summary: n,
                    edition_2015: false,
                },
            );
        }
        tx.commit().unwrap();
        (conn, selected)
    }

    unsafe extern "C" fn count_vm_step(counter: *mut std::ffi::c_void) -> i32 {
        // SAFETY: the registered pointer is the live counter of `ring_cost`.
        unsafe { &*counter.cast::<AtomicU64>() }.fetch_add(1, Ordering::Relaxed);
        0
    }

    /// The statements and VM steps that publishing `units` ring modules costs. Each of the
    /// first few modules is demanded three times for a name that no module binds, so every
    /// demand traverses the whole ring.
    fn ring_cost(units: i64, state: StatisticsState) -> (usize, u64) {
        let (conn, selected) = open_ring(units);
        state.install(&conn);
        let find_unit =
            |key: &UnitKey| -> Result<Option<UnitContext>> { Ok(selected.get(key).copied()) };
        let authority = Authority {
            conn: &conn,
            cancellation: live_token(),
            find_unit: &find_unit,
            lookups: Lookups::preload_within(PRELOAD_SUMMARY_BYTE_BUDGET),
            memo: Memo::default(),
            open_prefix: Cell::new(false),
            missing_authority: Cell::new(false),
        };
        let source = route(1, None, false, &[], "absent", "callable");
        let demand = || {
            for n in 1..=units.min(8) {
                let requester = Module {
                    unit: ring_unit(n),
                    path: "crate".into(),
                };
                for _ in 0..3 {
                    let endpoints = authority.endpoints(&requester, &source).unwrap();
                    assert_eq!(endpoints.len(), 1);
                }
            }
        };
        let steps = AtomicU64::new(0);
        // SAFETY: the callback is removed below, before `steps` is dropped.
        unsafe {
            rusqlite::ffi::sqlite3_progress_handler(
                conn.handle(),
                1,
                Some(count_vm_step),
                (&steps as *const AtomicU64).cast_mut().cast(),
            );
        }
        let statements = statements_during(&conn, demand);
        // SAFETY: unregisters the callback before its counter can be dropped.
        unsafe {
            rusqlite::ffi::sqlite3_progress_handler(conn.handle(), 0, None, std::ptr::null_mut());
        }
        assert_eq!(preload_statement_count(&statements), statements.len());
        let again = statements_during(&conn, demand);
        assert!(again.is_empty(), "{again:?}");
        (statements.len(), steps.load(Ordering::Relaxed))
    }

    #[test]
    fn preload_work_is_linear_in_the_summaries_in_both_statistics_states() {
        for state in StatisticsState::BOTH {
            let costs = [32, 128, 405].map(|units| (units, ring_cost(units, state)));
            for (units, (statements, _)) in costs {
                assert_eq!(statements, 7 * usize::try_from(units).unwrap(), "{state:?}");
            }
            // Quadratic work would cost about 160 times as much for 12.7 times the summaries.
            let steps = costs.map(|(_, (_, steps))| steps);
            assert!(
                steps[2] * 32 * 2 <= steps[0] * 405 * 3,
                "{state:?}: {costs:?}"
            );
            assert!(
                steps[1] * 32 * 2 <= steps[0] * 128 * 3,
                "{state:?}: {costs:?}"
            );
        }
    }
}
