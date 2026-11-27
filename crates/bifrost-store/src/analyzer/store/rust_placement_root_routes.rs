//! Root reference endpoints from settled Rust bindings and the selected file interior.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use rusqlite::{Connection, OptionalExtension, params};

use super::{Result, StoreError, WorkspaceSnapshotId, rust_feature_projections, sealed_families};

type UnitKey = [u8; 32];

#[derive(Clone, Copy)]
struct UnitContext {
    summary: i64,
    edition_2015: bool,
}

static RUST_SURFACE_LIST: LazyLock<[u8; 32]> =
    LazyLock::new(|| super::surface_relations::surface_list_digest("rust"));

const PLACEMENTS: &str = r#"
SELECT member.rel_path, attached.id, placement.member_ordinal,
       attributes.module_path, member.source_role, attributes.placement, attributes.source_kind,
       placement.scope_surface_ordinal, interior.interior_digest, scope.ordinal,
       container.parent_container_path, manifest.publication_state
FROM resolution_unit_summary_placements placement
LEFT JOIN rust_resolution_unit_summary_placement_attributes attributes
 USING(summary_id,container_path,member_ordinal)
JOIN resolution_unit_summary_members member USING(summary_id,member_ordinal)
JOIN resolution_unit_summary_containers container USING(summary_id,container_path)
LEFT JOIN main.workspace_file_versions file INDEXED BY idx_workspace_file_versions_snapshot_kind
 ON file.workspace_id=?2 AND file.lang='rust' AND file.generation=?3
 AND file.input_kind='source' AND file.rel_path=member.rel_path
 AND file.valid_from<=?4 AND (file.valid_until IS NULL OR ?4<file.valid_until)
LEFT JOIN main.blobs attached ON attached.blob_oid=file.blob_oid
 AND attached.lang=file.lang AND attached.generation=file.generation AND attached.parse_variant=x''
LEFT JOIN resolution_fragment_interiors interior
 ON interior.blob_id=attached.id AND interior.publication_state='complete'
 AND interior.producer_epoch=(SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust')
LEFT JOIN source_fact_manifests manifest ON manifest.blob_id=attached.id
LEFT JOIN surface_sets surface ON surface.blob_id=attached.id AND surface.list_digest=?5
LEFT JOIN surface_ids dense ON dense.set_id=surface.set_id AND dense.id_space=7
 AND dense.surface_ordinal=placement.scope_surface_ordinal
LEFT JOIN source_rust_module_scopes scope ON scope.blob_id=attached.id AND scope.ordinal=dense.dense_id
WHERE placement.summary_id=?1
 AND (attributes.placement IS NULL OR attributes.placement<>'enum_declaration')
ORDER BY member.rel_path,placement.member_ordinal,attributes.module_path
"#;

// The inner-scope exclusion matches rust_crate_root_sources.sql. Inactive
// module bodies are excluded from an enclosing module as well.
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

static EXPORTS_AND_IMPORTS: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{MODULE_IMPORT_SCOPES} {}",
        r#"
SELECT COALESCE(target_unit_key,?6),COALESCE(target_module_path,module_path),
       COALESCE(target_name,name),visibility,restricted_module_path
FROM rust_resolution_unit_summary_exports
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

static GLOBS: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{MODULE_IMPORT_SCOPES} {}",
        r#"
SELECT target_unit_key,target_module_path,visibility,restricted_module_path
FROM rust_resolution_unit_summary_glob_reexport_routes WHERE summary_id=?1 AND module_path=?2
UNION
SELECT target_unit_key,target_module_path,'private',NULL
FROM rust_resolution_unit_summary_glob_imports route
JOIN module_import_scopes scope ON scope.member_ordinal=route.member_ordinal
 AND scope.resolution_scope=route.binder_scope
WHERE route.summary_id=?1 AND route.module_path=?2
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
"#;

const REVOKE_BLOB_PUBLICATIONS: &str = "DELETE FROM rust_placement_root_route_publications
 WHERE workspace_id=?1 AND lang=?2 AND generation=?3 AND revision=?4";

/// Revoke coverage before a repair changes a mounted blob or withdraws
/// summaries derived from it. Discard that blob's placement products as well.
pub(super) fn revoke_blob(conn: &Connection, blob: i64) -> Result<()> {
    let _cascade = super::sealed_families::CascadeDelete::new(conn);
    let keys = conn
        .prepare_cached(BLOB_PUBLICATION_KEYS)?
        .query_map([blob], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut revoke = sealed_families::prepare_cached(conn, REVOKE_BLOB_PUBLICATIONS)?;
    for (workspace, lang, generation, revision) in keys {
        revoke.execute(params![workspace, lang, generation, revision])?;
    }
    sealed_families::prepare_cached(
        conn,
        "DELETE FROM rust_placement_root_route_seals WHERE blob_id=?1",
    )?
    .execute([blob])?;
    Ok(())
}

/// A newly opened or withdrawn selected summary only changes its revision
/// interval. Earlier pinned selections continue to own their old products.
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

static EXTERNS: LazyLock<String> = LazyLock::new(|| {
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
SELECT 1 FROM rust_resolution_unit_summary_exports
WHERE summary_id=?1 AND module_path=?2 AND name=?3 AND namespace='type' AND origin<>'glob_reexport'
"#;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Module {
    unit: UnitKey,
    path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Endpoint {
    module: Module,
    name: String,
}

#[derive(Debug)]
struct Binding {
    endpoint: Endpoint,
    visibility: String,
    restriction: Option<String>,
}

fn binding(row: &rusqlite::Row<'_>) -> rusqlite::Result<Binding> {
    Ok(Binding {
        endpoint: Endpoint {
            module: Module {
                unit: row.get(0)?,
                path: row.get(1)?,
            },
            name: row.get(2)?,
        },
        visibility: row.get(3)?,
        restriction: row.get(4)?,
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

struct Authority<'a> {
    conn: &'a Connection,
    cancellation: &'a crate::CancellationToken,
    find_unit: &'a dyn Fn(&UnitKey) -> Result<Option<UnitContext>>,
    open_prefix: Cell<bool>,
    missing_authority: Cell<bool>,
}

impl Authority<'_> {
    fn named(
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
            let Some(UnitContext { summary, .. }) = (self.find_unit)(&module.unit)? else {
                continue;
            };
            let listed: Option<bool> = self
                .conn
                .prepare_cached(
                    // Unindexed external bindings do not lead to selected workspace
                    // modules. A missing explanation or any workspace blocker stays open.
                    "SELECT name.complete OR (?5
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
                 AND name.name=?3 AND name.namespace=?4",
                )?
                .query_row(params![summary, module.path, name, namespace, prefix.is_some()], |row| {
                    row.get(0)
                })
                .optional()?;
            if let Some(complete) = listed {
                if !complete && prefix.is_some() {
                    self.open_prefix.set(true);
                }
                let mut query = self.conn.prepare_cached(ALTERNATIVES)?;
                for row in
                    query.query_map(params![summary, module.path, name, namespace], binding)?
                {
                    if self.cancellation.is_cancelled() {
                        return Ok(BTreeSet::new());
                    }
                    let row = row?;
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

            // An unlisted demand has no exact name row. Look for named
            // bindings before visiting globs; even an inaccessible named
            // binding masks same-name wildcard candidates.
            let direct = self
                .conn
                .prepare_cached(&EXPORTS_AND_IMPORTS)?
                .query_map(
                    params![
                        summary,
                        module.path,
                        *RUST_SURFACE_LIST,
                        name,
                        namespace,
                        module.unit
                    ],
                    binding,
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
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
            // An invocation's callee cannot depend on that invocation's own
            // expansion. Keep any other open inventory evidence in scope.
            if let Some(source) = prefix
                && self.conn.prepare_cached(
                    "SELECT 1 FROM rust_resolution_unit_summary_gaps gap
                     WHERE summary_id=?1 AND subject IN (?2,?2 || '::' || ?3)
                       AND gap_kind IN ('open_export_inventory','unknown_activation','unplaced_module',
                                        'duplicate_placement','unresolved_visibility','unresolved_import','unresolved_reexport')
                       AND (gap_kind<>'open_export_inventory' OR ?5 IS NULL
                         OR COALESCE(json_array_length(detail,'$.evidence'),0)=0
                         OR EXISTS(SELECT 1 FROM json_each(detail,'$.evidence') evidence
                           WHERE NOT (evidence.value->>'reason' IS 'UnsupportedMacroGeneratedModule'
                             AND evidence.value->>'member_blob' IS ?4
                             AND evidence.value->>'invocation_occurrence' IS ?5)))",
                )?.exists(params![summary,module.path,name,source.blob,source.invocation])?
            {
                self.open_prefix.set(true);
            }
            let mut query = self.conn.prepare_cached(&GLOBS)?;
            let mut rows = query.query(params![summary, module.path, *RUST_SURFACE_LIST])?;
            while let Some(row) = rows.next()? {
                if self.cancellation.is_cancelled() {
                    return Ok(BTreeSet::new());
                }
                let target = Module {
                    unit: row.get(0)?,
                    path: row.get(1)?,
                };
                let visibility: String = row.get(2)?;
                let restriction: Option<String> = row.get(3)?;
                if visible(&access, &module, &visibility, restriction.as_deref()) {
                    pending.push((target, module.clone()));
                }
            }
        }
        Ok(matches)
    }

    fn parent(&self, module: &Module) -> Result<Option<Module>> {
        let Some(UnitContext { summary, .. }) = (self.find_unit)(&module.unit)? else {
            return Ok(None);
        };
        let path = self.conn.prepare_cached(
            "SELECT CASE parent_container_path WHEN '' THEN 'crate' ELSE parent_container_path END
             FROM resolution_unit_summary_containers
             WHERE summary_id=?1 AND container_path=?2 AND parent_container_path IS NOT NULL",
        )?.query_row(params![summary,module.path], |row| row.get(0)).optional()?;
        Ok(path.map(|path| Module {
            unit: module.unit,
            path,
        }))
    }

    fn extern_roots(&self, summary: i64, name: &str) -> Result<BTreeSet<Module>> {
        let mut query = self.conn.prepare_cached(&EXTERNS)?;
        let mut roots = BTreeSet::new();
        for unit in query.query_map(params![summary, "crate", *RUST_SURFACE_LIST, name], |row| {
            row.get(0)
        })? {
            if self.cancellation.is_cancelled() {
                return Ok(BTreeSet::new());
            }
            let unit = unit?;
            if (self.find_unit)(&unit)?.is_none() {
                self.open_prefix.set(true);
                self.missing_authority.set(true);
                continue;
            }
            roots.insert(Module {
                unit,
                path: "crate".into(),
            });
        }
        Ok(roots)
    }

    fn endpoints(&self, requester: &Module, source: &SourceRoute) -> Result<BTreeSet<Endpoint>> {
        let UnitContext {
            summary,
            edition_2015,
        } = (self.find_unit)(&requester.unit)?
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
                reached = self.extern_roots(summary, head)?;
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
                        if position == 0
                            && !self.conn.prepare_cached(STRONG_TYPE_NAME)?.exists(params![
                                summary,
                                module.path,
                                name
                            ])?
                        {
                            next.extend(self.extern_roots(summary, name)?);
                            if self.cancellation.is_cancelled() {
                                return Ok(BTreeSet::new());
                            }
                        }
                        for target in self.named(&module, requester, name, "type", Some(source))? {
                            if self.cancellation.is_cancelled() {
                                return Ok(BTreeSet::new());
                            }
                            let Some(UnitContext {
                                summary: target_summary,
                                ..
                            }) = (self.find_unit)(&target.module.unit)?
                            else {
                                self.open_prefix.set(true);
                                self.missing_authority.set(true);
                                continue;
                            };
                            let path = if target.name == "self" {
                                target.module.path
                            } else {
                                format!("{}::{}", target.module.path, target.name)
                            };
                            if self.conn.prepare_cached(
                                "SELECT 1 FROM rust_resolution_unit_summary_container_attributes
                                 WHERE summary_id=?1 AND module_path=?2 AND kind IN ('module','enum')",
                            )?.exists(params![target_summary,path])? {
                                next.insert(Module { unit: target.module.unit, path });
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

/// Runs within final reconciliation's writer transaction, after features and
/// selected summary versions have settled. The caller commits coverage and
/// its immutable children together or rolls them back on cancellation.
pub(super) fn publish(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    expected_incarnation: Option<i64>,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    let _timing = crate::profiling::scope("rust_crates.reconcile.publish_placement_root_routes");
    let Some(incarnation) = expected_incarnation else {
        return Ok(());
    };
    if revision_incarnation(conn, snapshot)? != Some(incarnation) || cancellation.is_cancelled() {
        return Ok(());
    }
    let _owner =
        super::sealed_families::Scope::new(conn, super::sealed_families::Owner::UnitSummary);
    let revision = params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision
    ];
    sealed_families::prepare_cached(
        conn,
        "DELETE FROM rust_placement_root_route_publications
         WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3",
    )?
    .execute(revision)?;
    let Some(roster) = rust_feature_projections::selected_roster(conn, snapshot)? else {
        return Ok(());
    };
    let authority_timing =
        crate::profiling::scope("rust_crates.reconcile.publish_placement_root_routes.authority");
    let derivation = super::rust_unit_summaries::rust_unit_summary_derivation_identity();
    let mut hash = CanonicalHasher::new(b"rust-placement-root-route-authority:v1");
    hash.field("producer", &derivation);
    let mut units = BTreeMap::new();
    for unit in roster {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        hash.field("unit", &unit.unit_key);
        let Some(summary) = unit.summary_id else {
            // Discovery knows a unit for which no current authority settled.
            return Ok(());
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
        hash.field("summary", &digest);
        hash.field("edition", edition.as_bytes());
        hash.field("features", &feature);
        units.insert(
            unit.unit_key,
            UnitContext {
                summary,
                edition_2015: edition == "2015",
            },
        );
    }
    let mut unavailable = conn.prepare_cached(
        "SELECT target.unit_key,target.configuration_digest,target.reason
         FROM rust_package_route_versions version
         JOIN rust_package_unavailable_targets target USING(route_set_id)
         WHERE version.workspace_id=?1 AND version.generation=?2
          AND version.valid_from<=?3 AND (version.valid_until IS NULL OR ?3<version.valid_until)
         ORDER BY target.unit_key,target.configuration_digest,target.reason",
    )?;
    for row in unavailable.query_map(revision, |row| {
        Ok((
            row.get::<_, [u8; 32]>(0)?,
            row.get::<_, [u8; 32]>(1)?,
            row.get::<_, String>(2)?,
        ))
    })? {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let (key, config, reason) = row?;
        hash.field("unavailable", &key);
        hash.field("configuration", &config);
        hash.field("reason", reason.as_bytes());
    }
    drop(authority_timing);
    let digest = hash.finish();
    let authority = Authority {
        conn,
        cancellation,
        find_unit: &|key| Ok(units.get(key).copied()),
        open_prefix: Cell::new(false),
        missing_authority: Cell::new(false),
    };
    let mut expected_files = 0usize;
    for (&unit, &UnitContext { summary, .. }) in &units {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let source_inputs_timing = crate::profiling::scope(
            "rust_crates.reconcile.publish_placement_root_routes.source_inputs",
        );
        let Some(groups) = files(conn, snapshot, summary, cancellation)? else {
            return Ok(());
        };
        drop(source_inputs_timing);
        for ((rel_path, blob), group) in groups {
            if cancellation.is_cancelled() {
                return Ok(());
            }
            if !publish_file(
                &authority,
                unit,
                summary,
                &rel_path,
                blob,
                &derivation,
                &digest,
                group,
                cancellation,
            )? {
                return Ok(());
            }
            if cancellation.is_cancelled() {
                return Ok(());
            }
            expected_files += 1;
        }
    }
    if cancellation.is_cancelled() {
        return Ok(());
    }
    let coverage_timing =
        crate::profiling::scope("rust_crates.reconcile.publish_placement_root_routes.coverage");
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
        derivation,
        digest,
        super::usize_to_i64(expected_files)?
    ])?;
    drop(coverage_timing);
    Ok(())
}

fn files(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    summary: i64,
    cancellation: &crate::CancellationToken,
) -> Result<Option<BTreeMap<(String, i64), FileGroup>>> {
    let mut query = conn.prepare_cached(PLACEMENTS)?;
    let mut rows = query.query(params![
        summary,
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision,
        *RUST_SURFACE_LIST
    ])?;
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
fn sources_in_scope(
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

// Seek one replacement's sealed placements, then translate their stable
// scope ordinals through the replacement's matching surface.
const OVERLAY_PLACEMENTS: &str = r#"
SELECT current.blob_id, unit.unit_key, attributes.module_path, scope.ordinal
FROM temp.selected_resolution_overlay_masks mask
CROSS JOIN temp.selected_resolution_mounts current
 ON current.storage_language=mask.storage_language AND current.persisted_relative_path=mask.persisted_relative_path
CROSS JOIN main.blobs base
 ON base.blob_oid=mask.masked_blob_oid AND base.lang='rust' AND base.generation=current.generation
 AND base.parse_variant=x''
CROSS JOIN main.rust_placement_root_route_seals seal INDEXED BY rust_placement_root_route_seals_blob
 ON seal.blob_id=base.id AND seal.rel_path=mask.persisted_relative_path AND seal.authority_digest=?2
CROSS JOIN temp.selected_rust_unit_summaries unit ON unit.summary_id=seal.summary_id
CROSS JOIN main.resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_path
 ON member.rel_path=seal.rel_path AND member.summary_id=seal.summary_id
CROSS JOIN main.resolution_unit_summary_placements placed
 ON placed.summary_id=member.summary_id AND placed.member_ordinal=member.member_ordinal
CROSS JOIN main.rust_resolution_unit_summary_placement_attributes attributes
 ON attributes.summary_id=placed.summary_id AND attributes.member_ordinal=placed.member_ordinal
 AND attributes.container_path=placed.container_path
LEFT JOIN main.surface_sets surface ON surface.blob_id=current.blob_id AND surface.list_digest=?3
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
    let mut query = conn.prepare_cached(OVERLAY_PLACEMENTS)?;
    while let Some(row) = paths.next()? {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let path = row.get::<_, String>(0)?;
        let mut placements = query.query(params![path, authority_digest, *RUST_SURFACE_LIST])?;
        let mut placed = false;
        while let Some(row) = placements.next()? {
            placed = true;
            let (blob, unit, module, scope) = (
                row.get::<_, i64>(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get::<_, Option<i64>>(3)?,
            );
            let Some(scope) = scope else { return Ok(None) };
            let requester = Module { unit, path: module };
            let Some(sources) = sources_in_scope(conn, blob, scope, cancellation)? else {
                return Ok(None);
            };
            for source in sources.into_values() {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                authority.open_prefix.set(false);
                let endpoints = authority.endpoints(&requester, &source)?;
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
                        index.open_names.insert(source.name);
                    }
                }
            }
        }
        if !placed {
            return Ok(None);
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
    derivation: &[u8; 32],
    digest: &[u8; 32],
    group: FileGroup,
    cancellation: &crate::CancellationToken,
) -> Result<bool> {
    let conn = authority.conn;
    let mut hash = CanonicalHasher::new(b"rust-placement-root-route-placements:v1");
    for p in &group.placements {
        if cancellation.is_cancelled() {
            return Ok(false);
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
    let existing: Option<bool> = conn
        .prepare_cached(
            "SELECT derivation_identity=?5 AND interior_digest=?6
                 AND placement_digest=?7 AND placement_count=?8
         FROM rust_placement_root_route_seals
         WHERE summary_id=?1 AND rel_path=?2 AND blob_id=?3 AND authority_digest=?4",
        )?
        .query_row(
            params![
                summary,
                rel_path,
                blob,
                digest,
                derivation,
                group.interior,
                placement,
                count
            ],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(matches) = existing {
        if matches {
            return Ok(true);
        }
        return Err(StoreError::corrupt(format!(
            "conflicting Rust placement root route seal for {summary}/{rel_path}/{blob}"
        )));
    }

    let mut source_count = 0usize;
    let mut payload_bytes = 128 + rel_path.len();
    let mut routes = BTreeSet::new();
    for p in &group.placements {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let requester = Module {
            unit,
            path: p.module.clone(),
        };
        let source_inputs_timing = crate::profiling::scope(
            "rust_crates.reconcile.publish_placement_root_routes.source_inputs",
        );
        let Some(sources) = sources_in_scope(conn, blob, p.scope, cancellation)? else {
            return Ok(false);
        };
        drop(source_inputs_timing);
        source_count += sources.len();
        let resolve_timing =
            crate::profiling::scope("rust_crates.reconcile.publish_placement_root_routes.resolve");
        for source in sources.values() {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            let endpoints = authority.endpoints(&requester, source)?;
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            for endpoint in endpoints {
                if cancellation.is_cancelled() {
                    return Ok(false);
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
        return Ok(false);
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
        derivation,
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
            return Ok(false);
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
    drop(write_timing);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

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
            brokk_bifrost_core::cache_db::register_seal_validation(&conn).unwrap();
            super::super::rust_unit_summaries::register_digest_functions(&conn).unwrap();
            super::super::rust_feature_projections::tests::seed_summary(
                &conn, &snapshot, 1, unit_key, "lib",
            );
            super::super::rust_feature_projections::tests::seed_discovery(
                &conn,
                &snapshot,
                &[(unit_key, "src/lib.rs")],
            );
            conn.execute_batch(
                "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,'1111111111111111111111111111111111111111','rust');
                 INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,
                    range_count,signature_count,signature_metadata_count,supertype_count,child_count,
                    import_statement_count,type_identifier_count,is_complete,source_facts_version)
                 VALUES(1,'rust',0,'',0,0,0,0,0,0,0,0,1,1);
                 INSERT INTO source_fact_manifests(
                    blob_id,facts_version,source_bytes,occurrence_count,declaration_count,
                    declaration_unit_count,node_count,role_count,occurrence_role_count,
                    logical_rows,payload_bytes,publication_state)
                 VALUES(1,1,2,0,0,0,0,0,0,1,0,'building');
                 INSERT INTO resolution_fragment_interiors(
                    blob_id,lang,semantic_language,producer_epoch,interior_digest,
                    expected_semantic_site_count,expected_root_route_segment_count,
                    logical_rows,payload_bytes,publication_state)
                 VALUES(1,'rust','rust','roster-fixture',zeroblob(32),2,2,1,0,'building');
                 INSERT INTO source_rust_module_manifests
                 VALUES(0,1,1,0,0,2);
                 INSERT INTO source_rust_module_scopes
                 VALUES(1,0,NULL,NULL,'',1,NULL);
                 INSERT INTO source_rust_module_inventory
                 VALUES(1,0,0,NULL,'');
                 INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
                 VALUES(1,0,1,'src/lib.rs','declared');
                 INSERT INTO resolution_unit_summary_containers VALUES(1,'',NULL);
                 INSERT INTO resolution_unit_summary_placements VALUES(1,'',0,0);
                 INSERT INTO rust_resolution_unit_summary_placement_attributes(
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
                 ",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO surface_sets
                 VALUES(1,1,0,1,NULL,'test',1,?1,zeroblob(32))",
                [*RUST_SURFACE_LIST],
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
            publish(&tx, &snapshot, incarnation, &cancellation).unwrap();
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
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (sql, parameters, wanted) in [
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
                    PLACEMENTS,
                    vec![
                        Value::Integer(1),
                        revision[0].clone(),
                        Value::Integer(0),
                        Value::Integer(1),
                        Value::Blob(vec![0; 32]),
                    ],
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
             INSERT INTO rust_resolution_unit_summary_exports(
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
             INSERT INTO source_rust_module_manifests VALUES(0,1,1,0,0,0);
             INSERT INTO source_rust_module_scopes VALUES(1,0,NULL,NULL,'',0,7);
             INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role)
             VALUES(1,0,1,'src/lib.rs','declared');
             INSERT INTO resolution_unit_summary_placements VALUES(1,'',0,0);
             INSERT INTO rust_resolution_unit_summary_glob_imports
             VALUES(1,0,0,0,'crate',7,unhex(replace(hex(zeroblob(32)),'00','01')),NULL,'crate');",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO surface_sets VALUES(1,1,0,1,NULL,'test',1,?1,zeroblob(32))",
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
             INSERT INTO rust_resolution_unit_summary_placement_attributes(
                 summary_id,container_path,member_ordinal,placement,source_kind)
             VALUES(1,'',0,'root','declared');
             INSERT INTO rust_placement_root_route_seals
             VALUES(1,'src/a.rs',2,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,0);
             INSERT INTO rust_placement_root_route_publications
             VALUES(printf('%064x',1),'rust',0,2,0,zeroblob(32),zeroblob(32),1);
             CREATE TEMP VIEW selected_rust_root_route_coverage AS
             SELECT authority_digest,derivation_identity,expected_file_count
             FROM rust_placement_root_route_publications WHERE revision=2;
             CREATE TEMP VIEW selected_rust_unit_summaries AS
             SELECT summary_id FROM resolution_unit_summary_versions WHERE valid_from<=2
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
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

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
            open_prefix: Cell::new(false),
            missing_authority: Cell::new(false),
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
                    &[0; 32],
                    &[0; 32],
                    group(),
                    &token,
                )
                .unwrap()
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

        conn.flush_prepared_statement_cache();
        conn.authorizer(Some(|context: AuthContext<'_>| match context.action {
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
        }))
        .unwrap();
        assert!(
            publish_file(
                &authority,
                [0; 32],
                1,
                "src/unused.rs",
                2,
                &[0; 32],
                &[0; 32],
                group(),
                &token,
            )
            .unwrap()
        );
    }
}
