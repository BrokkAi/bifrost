//! Recorded Rust unit closure, selected declaration-kind, and unseeded root classification queries.
use super::super::{NonEmpty, RecordedContent, SelectedDependency};
use crate::analyzer::Language;
use brokk_bifrost_core::analyzer::rust_facts::{RustCfgCondition, RustCfgInstruction};
use brokk_bifrost_rust::selected_context::RustSelectedActivation;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{
    DerivationKindId, DerivationQuestion,
};
use rusqlite::{OptionalExtension, params};

// MATERIALIZED bounds placement work; CROSS JOIN fixes seek order; NOT INDEXED avoids transient indexes.
pub(crate) const RUST_IMPLICIT_PRELUDE_INPUTS_SQL: &str = r#"WITH RECURSIVE ancestry(route,ordinal,parent,rel_path,declaring_path,kind,activation,depth) AS (
  SELECT occurrence.placement_ordinal,occurrence.placement_ordinal,occurrence.parent_placement_ordinal,
         occurrence.rel_path,occurrence.declaring_path,occurrence.source_site_kind,occurrence.activation,0
  FROM main.rust_resolution_unit_summary_walk_occurrences occurrence
  JOIN main.rust_resolution_unit_summary_walk_rows row
    ON row.summary_id=occurrence.summary_id AND row.walk_ordinal=occurrence.walk_ordinal
  WHERE occurrence.summary_id=?1 AND row.module_path=?2 AND occurrence.rel_path=?3
    AND occurrence.activation<>0
  UNION ALL
  SELECT ancestry.route,parent.placement_ordinal,parent.parent_placement_ordinal,
         parent.rel_path,parent.declaring_path,parent.source_site_kind,parent.activation,ancestry.depth+1
  FROM ancestry CROSS JOIN main.rust_resolution_unit_summary_walk_occurrences parent
    ON parent.summary_id=?1 AND parent.placement_ordinal=ancestry.parent
  WHERE ancestry.depth<256
),
lookup_keys AS MATERIALIZED (
 SELECT DISTINCT declaring.blob_id AS blob_id, parent_row.module_path AS module_path
 FROM ancestry
 CROSS JOIN temp.selected_resolution_mounts declaring ON declaring.storage_language='rust' AND declaring.persisted_relative_path=ancestry.declaring_path
 CROSS JOIN main.rust_resolution_unit_summary_walk_occurrences occurrence ON occurrence.summary_id=?1 AND occurrence.placement_ordinal=ancestry.ordinal
 JOIN main.rust_resolution_unit_summary_walk_occurrences parent ON parent.summary_id=occurrence.summary_id AND parent.placement_ordinal=occurrence.parent_placement_ordinal
 JOIN main.rust_resolution_unit_summary_walk_rows parent_row ON parent_row.summary_id=parent.summary_id AND parent_row.walk_ordinal=parent.walk_ordinal
),
placements AS MATERIALIZED (
 SELECT p.* FROM lookup_keys k CROSS JOIN temp.selected_rust_container_placements p
 WHERE p.summary_id=?1 AND p.blob_id=k.blob_id AND p.container_path=k.module_path
)
SELECT ancestry.route, ancestry.ordinal, ancestry.rel_path,
       CASE WHEN ancestry.kind='root' THEN 0
            WHEN ancestry.kind='include_invocation' THEN 0
            ELSE declaration.implicit_prelude END,
       CASE WHEN ancestry.activation<>1 OR (ancestry.depth=256 AND ancestry.parent IS NOT NULL) THEN -1
            WHEN ancestry.kind='module_declaration' AND declaration.declaration_id IS NULL THEN -1
            WHEN ancestry.kind='module_declaration' THEN COALESCE(cr_cfg(property.cfg_condition,json(context.cfg_atoms)),-1)
            ELSE 1 END,
       CASE WHEN mount.blob_id IS NULL THEN 2
            WHEN EXISTS(SELECT 1 FROM source_rust_inner_attributes attribute
                 WHERE attribute.blob_id=mount.blob_id AND attribute.name='no_implicit_prelude') THEN 1
            WHEN EXISTS(SELECT 1 FROM source_rust_inner_attributes attribute,json_each(attribute.arguments) argument
                 WHERE attribute.blob_id=mount.blob_id AND attribute.name='cfg_attr'
                   AND argument.value IN ('no_implicit_prelude','cfg_attr')) THEN 2
            ELSE 0 END, ancestry.kind='root'
FROM ancestry
LEFT JOIN temp.selected_resolution_mounts mount
 ON mount.storage_language='rust' AND mount.persisted_relative_path=ancestry.rel_path
LEFT JOIN temp.selected_resolution_mounts declaring
 ON declaring.storage_language='rust' AND declaring.persisted_relative_path=ancestry.declaring_path
LEFT JOIN main.rust_resolution_unit_summary_walk_occurrences occurrence
 ON occurrence.summary_id=?1 AND occurrence.placement_ordinal=ancestry.ordinal
LEFT JOIN main.rust_resolution_unit_summary_walk_rows child_row
 ON child_row.summary_id=occurrence.summary_id AND child_row.walk_ordinal=occurrence.walk_ordinal
LEFT JOIN main.rust_resolution_unit_summary_walk_occurrences parent
 ON parent.summary_id=occurrence.summary_id AND parent.placement_ordinal=occurrence.parent_placement_ordinal
LEFT JOIN main.rust_resolution_unit_summary_walk_rows parent_row
 ON parent_row.summary_id=parent.summary_id AND parent_row.walk_ordinal=parent.walk_ordinal
LEFT JOIN placements placement NOT INDEXED
 ON placement.summary_id=occurrence.summary_id AND placement.blob_id=declaring.blob_id
 AND placement.container_path=parent_row.module_path
LEFT JOIN main.source_rust_module_inventory inventory
 ON inventory.blob_id=placement.blob_id AND inventory.parent_scope_ordinal=placement.scope_ordinal
 AND EXISTS (SELECT 1 FROM main.source_rust_module_declarations candidate
   WHERE candidate.blob_id=inventory.blob_id AND candidate.declaration_id=inventory.declaration_id
     AND child_row.module_path=parent_row.module_path||'::'||candidate.module_name)
LEFT JOIN main.source_rust_module_declarations declaration
 ON declaration.blob_id=inventory.blob_id AND declaration.declaration_id=inventory.declaration_id
LEFT JOIN main.source_rust_declaration_properties property
 ON property.blob_id=declaration.blob_id AND property.declaration_id=declaration.declaration_id
LEFT JOIN main.rust_resolution_unit_summary_contexts context
 ON context.summary_id=occurrence.summary_id
ORDER BY ancestry.route,ancestry.depth"#;

pub(crate) const RUST_GRAPH_UNIT_MACRO_HOSTS_SQL: &str = "WITH unit AS MATERIALIZED (
  SELECT DISTINCT summary_id, unit_key FROM temp.selected_rust_unit_closure WHERE root_unit_key=?1
), own AS MATERIALIZED (
  SELECT listed.summary_id, listed.member_ordinal, mount.blob_id
  FROM unit
  CROSS JOIN main.resolution_unit_summary_members AS listed ON listed.summary_id=unit.summary_id
  CROSS JOIN temp.selected_resolution_mounts AS mount
    ON mount.storage_language='rust' AND mount.persisted_relative_path=listed.rel_path
  WHERE unit.unit_key=?1
), dependency AS MATERIALIZED (
  SELECT summary_id FROM unit WHERE unit_key<>?1
), generated(present) AS MATERIALIZED (
  SELECT 1 FROM dependency
  CROSS JOIN main.rust_resolution_unit_summary_generated_names AS item
    ON item.summary_id=dependency.summary_id
  LIMIT 1
), names(name) AS MATERIALIZED (
  SELECT identity.spelling FROM generated CROSS JOIN own
  CROSS JOIN main.resolution_reference_lookup_identities AS reference
    ON reference.blob_id=own.blob_id
  CROSS JOIN main.resolution_identities AS identity ON identity.id=reference.identity_id
  WHERE identity.spelling IS NOT NULL
  UNION
  SELECT segment.terminal_spelling FROM generated CROSS JOIN own
  CROSS JOIN main.resolution_root_route_segments AS segment ON segment.blob_id=own.blob_id
  WHERE segment.terminal_spelling IS NOT NULL
), hosts(summary_id, member_ordinal) AS MATERIALIZED (
  SELECT item.summary_id, item.member_ordinal
  FROM dependency
  CROSS JOIN main.rust_resolution_unit_summary_generated_names AS item
    ON item.summary_id=dependency.summary_id
  WHERE item.name IN (SELECT name FROM names)
  UNION
  SELECT unit.summary_id, item.member_ordinal
  FROM unit
  CROSS JOIN main.rust_resolution_unit_summary_generated_names AS item
    ON item.summary_id=unit.summary_id
  WHERE unit.unit_key=?1
  UNION
  SELECT own.summary_id, own.member_ordinal
  FROM own
  WHERE NOT EXISTS (
    SELECT 1 FROM main.rust_resolution_unit_summary_generated_names AS listed
    WHERE listed.summary_id=own.summary_id AND listed.member_ordinal=own.member_ordinal
  ) AND EXISTS (
    SELECT 1 FROM main.source_rust_macro_inputs AS input
    CROSS JOIN main.source_rust_item_macro_expansions AS expansion
      ON expansion.blob_id=input.blob_id
     AND expansion.invocation_occurrence_id=input.invocation_occurrence_id
    CROSS JOIN main.source_rust_item_contexts AS host
      ON host.blob_id=expansion.blob_id AND host.occurrence_id=expansion.context_occurrence_id
    LEFT JOIN main.source_rust_item_contexts AS body_owner
      ON host.context_kind=6 AND body_owner.blob_id=host.blob_id
     AND body_owner.occurrence_id=host.parent_occurrence_id
    WHERE input.blob_id=own.blob_id AND input.native_gap_site IS NOT NULL
      AND (host.context_kind IN (2, 3) OR body_owner.context_kind IN (2, 3)
        OR EXISTS (
          SELECT 1 FROM main.source_rust_macro_input_tokens AS token
          WHERE token.blob_id=input.blob_id
            AND token.invocation_occurrence_id=input.invocation_occurrence_id
            AND token.syntax_kind='impl'))
  )
)
SELECT DISTINCT unit.unit_key, member.rel_path
 FROM unit
 LEFT JOIN hosts ON hosts.summary_id=unit.summary_id
 LEFT JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id=hosts.summary_id AND member.member_ordinal=hosts.member_ordinal
 ORDER BY 1, 2";

pub(crate) const UNIT_CLOSURE_SQL: &str = "SELECT DISTINCT unit_key FROM temp.selected_rust_unit_closure WHERE root_unit_key IN (SELECT unhex(value) FROM json_each(?1)) ORDER BY unit_key";

/// Whether a module declares or imports a name (`?1` summary, `?2` module
/// path, `?3` name, `?4` namespace, `?5` and `?6` the block scope and member
/// path of the import visible at the reference, or NULL).
pub(crate) const RUST_REFERENCE_DECLARES_LOCAL_NAME_SQL: &str = "SELECT EXISTS(
 SELECT 1
 FROM main.rust_resolution_unit_summary_exports_surface AS item
 WHERE item.summary_id = ?1
  AND item.module_path IN (?2, CASE ?2 WHEN 'crate' THEN '' ELSE ?2 END)
  AND item.namespace = ?4
  AND item.name = ?3
  AND item.origin = 'declaration'
) OR EXISTS(
 SELECT 1
 FROM main.rust_resolution_unit_summary_effective_bindings AS bound
 WHERE bound.summary_id = ?1
  AND bound.module_path IN (?2, CASE ?2 WHEN 'crate' THEN '' ELSE ?2 END)
  AND bound.name = ?3
  AND bound.namespace IN (?4, CASE ?4 WHEN 'type' THEN 'module' END)
) OR EXISTS(
 SELECT 1
 FROM main.rust_resolution_unit_summary_import_routes AS route
 WHERE route.summary_id = ?1
  AND route.module_path IN (?2, CASE ?2 WHEN 'crate' THEN '' ELSE ?2 END)
  AND route.bound_name = ?3
  AND route.namespace = ?4
  AND ((route.binder_scope = ?5 AND EXISTS (
   SELECT 1 FROM main.resolution_unit_summary_members AS visible
   WHERE visible.summary_id = route.summary_id
    AND visible.member_ordinal = route.member_ordinal
    AND visible.rel_path = ?6
  )) OR NOT EXISTS (
   SELECT 1
   FROM temp.rust_unit_summary_placements AS placement
   JOIN main.resolution_unit_summary_members AS member
    ON member.summary_id = placement.summary_id
    AND member.member_ordinal = placement.member_ordinal
   JOIN main.source_rust_module_scopes AS scope
    ON scope.blob_id = member.blob_id AND scope.ordinal = placement.scope_ordinal
   WHERE placement.summary_id = route.summary_id
    AND placement.module_path = route.module_path
    AND placement.member_ordinal = route.member_ordinal
    AND placement.scope_ordinal IS NOT NULL
    AND scope.resolution_scope IS NOT NULL
    AND route.binder_scope <> scope.resolution_scope
  ))
)";

/// Every glob import of a module and whether the classifier follows it (`?1`
/// summary, `?2` container path, `?3` owner unit key, `?4` mount ordinal, `?5`
/// reference semantic key, `?6` reference path, or NULL).
pub(crate) const RUST_REFERENCE_GLOB_SOURCES_SQL: &str = "WITH RECURSIVE ancestor(container_path) AS (
 SELECT attribute.container_path
 FROM main.rust_resolution_unit_summary_container_attributes AS attribute
 WHERE attribute.summary_id = ?1 AND attribute.module_path = ?2
 UNION
 SELECT container.parent_container_path
 FROM ancestor
 JOIN main.resolution_unit_summary_containers AS container
  ON container.summary_id = ?1 AND container.container_path = ancestor.container_path
 WHERE container.parent_container_path IS NOT NULL
),
ref_ctx AS (
 SELECT mount.blob_id, site.start_byte, site.end_byte,
        json(context.cfg_condition) AS cfg_condition
 FROM temp.selected_resolution_mounts AS mount
 JOIN main.resolution_semantic_sites AS semantic_site
  ON semantic_site.blob_id = mount.blob_id
  AND semantic_site.semantic_role = 'reference'
  AND semantic_site.semantic_key = ?5
 JOIN main.resolution_sites AS site
  ON site.blob_id = mount.blob_id AND site.site = semantic_site.source_site AND site.role = 0
 LEFT JOIN main.resolution_rust_reference_contexts AS context
  ON context.blob_id = mount.blob_id AND context.semantic_key = ?5
 WHERE mount.mount_ordinal = ?4
 LIMIT 1
),
globs AS (
 SELECT glob.target_module_path, glob.member_ordinal, glob.route_ordinal,
  member.blob_id, member.rel_path,
  glob.target_unit_key = ?3 AND EXISTS(
   SELECT 1
   FROM ancestor
   JOIN main.rust_resolution_unit_summary_container_attributes AS attribute
    ON attribute.summary_id = ?1 AND attribute.container_path = ancestor.container_path
   WHERE attribute.module_path = glob.target_module_path
  ) AS ancestral,
  EXISTS(
   SELECT 1
   FROM temp.rust_unit_summary_placements AS placement
   JOIN main.source_rust_module_scopes AS scope
    ON scope.blob_id = member.blob_id AND scope.ordinal = placement.scope_ordinal
   WHERE placement.summary_id = glob.summary_id
    AND placement.module_path = glob.module_path
    AND placement.member_ordinal = glob.member_ordinal
    AND placement.scope_ordinal IS NOT NULL
    AND scope.resolution_scope IS NOT NULL
    AND glob.binder_scope <> scope.resolution_scope
  ) AS block_scoped
 FROM main.rust_resolution_unit_summary_glob_imports AS glob
 JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id = glob.summary_id AND member.member_ordinal = glob.member_ordinal
 WHERE glob.summary_id = ?1 AND glob.module_path = ?2
)
-- scope: 0 module-level, 1 block holding the reference, 2 block with no
-- recorded extent (visibility unknown). A block that provably cannot hold the
-- reference (another file, or another span of the same file) is scope 3 and is
-- left out.
SELECT DISTINCT target_module_path, ancestral, scope,
 cfg_condition, cfg_atoms, reference_cfg, target_kind
FROM (
 SELECT globs.target_module_path, globs.ancestral,
  CASE WHEN NOT globs.block_scoped THEN 0
       WHEN (SELECT import.local_start FROM main.source_rust_import_targets AS import
             WHERE import.blob_id = globs.blob_id AND import.ordinal = globs.route_ordinal) IS NULL
       THEN 2
       WHEN globs.rel_path = ?6 AND globs.blob_id = ref_ctx.blob_id
        AND ref_ctx.start_byte >= (SELECT import.local_start FROM main.source_rust_import_targets AS import
                                   WHERE import.blob_id = globs.blob_id AND import.ordinal = globs.route_ordinal)
        AND ref_ctx.end_byte <= (SELECT import.local_end FROM main.source_rust_import_targets AS import
                                 WHERE import.blob_id = globs.blob_id AND import.ordinal = globs.route_ordinal)
       THEN 1
       ELSE 3 END AS scope,
  (SELECT import.cfg_condition FROM main.source_rust_import_targets AS import
   WHERE import.blob_id = globs.blob_id AND import.ordinal = globs.route_ordinal
  ) AS cfg_condition,
  json(ctx.cfg_atoms) AS cfg_atoms,
  ref_ctx.cfg_condition AS reference_cfg, ctx.target_kind
 FROM globs
 LEFT JOIN ref_ctx ON 1
 LEFT JOIN main.rust_resolution_unit_summary_contexts AS ctx ON ctx.summary_id = ?1
 WHERE NOT globs.block_scoped OR ref_ctx.blob_id IS NOT NULL
)
WHERE scope <> 3
ORDER BY 1, 2, 3";

pub(crate) const RUST_REFERENCE_IMPORT_ROOT_SQL: &str = "WITH RECURSIVE ref_ctx AS (
 SELECT mount.blob_id, site.start_byte, site.end_byte, context.module_declaration,
        json(context.cfg_condition) AS cfg_condition
 FROM temp.selected_resolution_mounts AS mount
 JOIN main.resolution_semantic_sites AS semantic_site
  ON semantic_site.blob_id = mount.blob_id
  AND semantic_site.semantic_role = 'reference'
  AND semantic_site.semantic_key = ?2
 JOIN main.resolution_sites AS site
  ON site.blob_id = mount.blob_id AND site.site = semantic_site.source_site AND site.role = 0
 LEFT JOIN main.resolution_rust_reference_contexts AS context
  ON context.blob_id = mount.blob_id AND context.semantic_key = ?2
 WHERE mount.mount_ordinal = ?1
 LIMIT 1
),
ref_module_chain(blob_id, parent_ordinal, owner_module) AS (
 SELECT ref_ctx.blob_id, ms.parent_ordinal, ms.module_name
 FROM ref_ctx
 JOIN main.source_rust_module_scopes AS ms
  ON ms.blob_id = ref_ctx.blob_id AND ms.declaration_id = ref_ctx.module_declaration
 WHERE ref_ctx.module_declaration IS NOT NULL
 UNION ALL
 SELECT c.blob_id, p.parent_ordinal,
        CASE WHEN p.ordinal = 0 OR p.module_name = '' THEN c.owner_module
             WHEN c.owner_module = '' THEN p.module_name
             ELSE p.module_name || '.' || c.owner_module END
 FROM ref_module_chain AS c
 JOIN main.source_rust_module_scopes AS p
  ON p.blob_id = c.blob_id AND p.ordinal = c.parent_ordinal
 WHERE c.parent_ordinal IS NOT NULL
),
ref_owner(owner_module) AS (
 SELECT CASE
  WHEN ref_ctx.module_declaration IS NULL THEN ''
  ELSE (SELECT owner_module FROM ref_module_chain WHERE parent_ordinal IS NULL LIMIT 1)
 END
 FROM ref_ctx
)
SELECT COALESCE((SELECT seg.segment FROM main.source_rust_import_module_segments AS seg
  WHERE seg.blob_id = import.blob_id
    AND seg.import_ordinal = import.ordinal AND seg.ordinal = 0), import.imported_name), import.local_start,
 COALESCE(import.local_end - import.local_start, 9223372036854775807),
 COALESCE(import.owner_end - import.owner_start, 9223372036854775807),
 import.ordinal, import.cfg_condition,
 json(ctx.cfg_atoms), ref_ctx.cfg_condition, ctx.target_kind,
 import.leading_absolute = 0 AND import.is_extern_crate = 0 AND ctx.edition <> '2015',
 CASE WHEN import.local_start IS NOT NULL THEN import.native_scope END
FROM ref_ctx
CROSS JOIN ref_owner
JOIN main.source_rust_import_targets AS import
 ON import.blob_id = ref_ctx.blob_id
 AND import.bound_name = ?3
 AND import.is_glob = 0
 AND ref_owner.owner_module IS NOT NULL
 AND COALESCE(import.owner_module, '') = ref_owner.owner_module
 AND (import.owner_start IS NULL OR (ref_ctx.start_byte >= import.owner_start AND ref_ctx.end_byte <= import.owner_end))
 AND (import.local_start IS NULL OR (ref_ctx.start_byte >= import.local_start AND ref_ctx.end_byte <= import.local_end))
LEFT JOIN main.rust_resolution_unit_summary_contexts AS ctx ON ctx.summary_id = ?4
-- A single-segment import (`use local as alias;`) has no module segment, so
-- its root is the imported name. A target row with neither names no root.
WHERE COALESCE((SELECT seg.segment FROM main.source_rust_import_module_segments AS seg
  WHERE seg.blob_id = import.blob_id
    AND seg.import_ordinal = import.ordinal AND seg.ordinal = 0), import.imported_name) IS NOT NULL";
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct UnitClosure {
    pub(crate) roots: Box<str>,
    pub(crate) path: Box<str>,
}
/// The closure is a function of the roots' membership for the path, including
/// an empty root list. Each closure unit's own summary is demanded by the
/// consumer through its derivation.
fn closure_dependencies(
    params: &UnitClosure,
    _answer: &[[u8; 32]],
) -> NonEmpty<SelectedDependency> {
    NonEmpty::one(SelectedDependency::Derivation {
        kind: DerivationKindId("derivation:rust_broad_file_units:v1"),
        question: Box::new(DerivationQuestion {
            language: Some(Language::Rust),
            subject: None,
            rel_path: Some(params.path.clone()),
            name: None,
        }),
    })
}

/// A selected file and its blob-local import ordinal.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct BoundaryBinderSpanKey {
    pub content: RecordedContent,
    pub ordinal: u32,
}

pub(crate) const RUST_BOUNDARY_BINDER_SPAN_SQL: &str =
    "SELECT statement.binder_start, statement.binder_end
 FROM main.source_rust_import_targets AS imported
 CROSS JOIN main.import_statements AS raw INDEXED BY import_statements_by_source_import
   ON raw.blob_id=imported.blob_id AND raw.source_import_id=imported.source_import_id
 CROSS JOIN main.source_import_statements AS statement
   ON statement.blob_id=raw.blob_id AND statement.ordinal=raw.ordinal
 WHERE imported.blob_id=?1 AND imported.ordinal=?2 LIMIT 2";

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SourceSemantic {
    pub content: RecordedContent,
    pub key: i64,
}
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct DeclarationKindKey {
    pub source: SourceSemantic,
    pub mount_ordinal: u32,
}
fn path_dependency(content: &RecordedContent) -> NonEmpty<SelectedDependency> {
    NonEmpty::one(SelectedDependency::Path {
        language: content.mount.language,
        rel_path: content.mount.path.clone(),
        selected: Some((content.mount.oid, content.mount.variant)),
    })
}
fn content_bytes(content: &RecordedContent) -> usize {
    std::mem::size_of::<RecordedContent>() + content.mount.path.len() + content.receipt_bytes
}

fn row_import_cfg(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<RustCfgCondition> {
    crate::analyzer::store::persisted_rust_cfg(&row.get::<_, String>(column)?, "cfg condition")
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                column,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })
}

/// Whether an import written under `condition` is in force at a reference.
/// `atoms_column`, `site_column` and `kind_column` index the summary context's
/// cfg atoms (JSON), the reference's own cfg and the target kind in `row`.
/// An import whose activation differs between the worlds in which the
/// reference exists is `Unknown`.
fn row_import_activation(
    row: &rusqlite::Row<'_>,
    condition: &RustCfgCondition,
    atoms_column: usize,
    site_column: usize,
    kind_column: usize,
) -> rusqlite::Result<RustSelectedActivation> {
    let condition = condition.clone();
    let site = row
        .get::<_, Option<String>>(site_column)?
        .map(|body| {
            crate::analyzer::store::resolution_prepare::rust_authority::decode_cfg(&body)
                .map_err(crate::analyzer::store::rusqlite_error_from_store)
        })
        .transpose()?
        .unwrap_or(RustCfgCondition::Always);
    let atoms = row
        .get::<_, Option<String>>(atoms_column)?
        .map(|atoms| {
            serde_json::from_str::<std::collections::BTreeSet<String>>(&atoms).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    atoms_column,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })
        })
        .transpose()?;
    // A detached target has no authoritative feature inventory, so its absent
    // atoms stay unknown even when it has a context row; see
    // `detached_activation`.
    let detached = atoms.is_none()
        || row.get::<_, Option<String>>(kind_column)?.as_deref() == Some("detached");
    let atoms = atoms.unwrap_or_default();
    let activation = if detached {
        brokk_bifrost_rust::cfg::detached_activation(&atoms, &condition)
    } else {
        brokk_bifrost_rust::cfg::crate_activation(&atoms, &condition)
    };
    if activation != RustSelectedActivation::Unknown {
        return Ok(activation);
    }
    let cannot_hold = |condition: &RustCfgCondition| {
        let activation = if detached {
            brokk_bifrost_rust::cfg::detached_site_cfg_activation(&atoms, condition).0
        } else {
            brokk_bifrost_rust::cfg::crate_site_cfg_activation(&atoms, condition).0
        };
        activation == RustSelectedActivation::Inactive
    };
    let mut negated = condition.instructions();
    negated.push(RustCfgInstruction::Not);
    let without_import = RustCfgCondition::conjunction([
        site.clone(),
        RustCfgCondition::Expression(negated.into_boxed_slice()),
    ]);
    let with_import = RustCfgCondition::conjunction([site, condition]);
    // One satisfying world is insufficient: activation must agree in every
    // world in which the reference exists.
    Ok(if cannot_hold(&without_import) {
        RustSelectedActivation::Active
    } else if cannot_hold(&with_import) {
        RustSelectedActivation::Inactive
    } else {
        RustSelectedActivation::Unknown
    })
}

/// Inputs to ordinary Rust prelude lookup for one selected module placement.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustImplicitPreludeKey {
    pub content: RecordedContent,
    pub summary_id: i64,
    pub module_path: Box<str>,
    pub rel_path: Box<str>,
}

#[derive(Clone, Debug)]
pub struct RustImplicitPreludeInput {
    pub route: i64,
    pub ordinal: i64,
    pub path: Option<Box<str>>,
    pub state: Option<i64>,
    pub activation: i64,
    pub root_state: i64,
    pub is_root: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustReferenceKey {
    pub content: RecordedContent,
    pub mount_ordinal: u32,
    pub semantic_key: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustReferencePlacementKey {
    pub content: RecordedContent,
    pub mount_ordinal: u32,
    pub module_declaration: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RustImportRoot {
    Absent,
    /// `module_relative` is set only when the root is known to resolve in
    /// the importing module's scope: a Rust 2018+ `use` without a leading
    /// `::` that is not `extern crate`.
    Active {
        root: Box<str>,
        module_relative: bool,
        block_scope: Option<i64>,
        unconditional: bool,
    },
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustReferenceImportRootKey {
    pub summary: Option<(i64, [u8; 32])>,
    pub content: RecordedContent,
    pub mount_ordinal: u32,
    pub semantic_key: u32,
    pub name: Box<str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustModuleNameKey {
    pub summary_id: i64,
    pub owner_unit_key: [u8; 32],
    pub container_path: Box<str>,
    pub name: Box<str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustLocalNameKey {
    pub summary_id: i64,
    pub owner_unit_key: [u8; 32],
    pub container_path: Box<str>,
    pub name: Box<str>,
    pub namespace: Box<str>,
    /// The block scope and member path of the import visible at the
    /// reference. Native scope ids are per file, so a block route is
    /// re-admitted only from that same member. Only the reference's own
    /// module carries one; a module reached through a glob import is read at
    /// module level (`None`).
    pub visible_block: Option<(i64, Box<str>)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustGlobSourceKey {
    pub summary_id: i64,
    pub owner_unit_key: [u8; 32],
    pub container_path: Box<str>,
    /// The reference being classified, for the reference's own module only.
    /// A glob written inside a block binds names only inside that block, so
    /// it is followed only when that block is the reference's own and any other
    /// block glob is left out. A module reached through a glob carries `None`
    /// and offers only its module-level globs.
    pub reference: Option<RustGlobReference>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustGlobReference {
    pub content: RecordedContent,
    pub mount_ordinal: u32,
    pub semantic_key: u32,
    pub rel_path: Box<str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustWorkspaceCrateKey {
    pub summary_id: i64,
    pub owner_unit_key: [u8; 32],
    pub container_path: Box<str>,
    pub name: Box<str>,
    pub derivation_identity: [u8; 32],
    pub implicit_extern_available: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustSummaryDependencyKey {
    pub summary_id: i64,
    pub owner_unit_key: [u8; 32],
    pub name: Box<str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustReferenceSiteShapeRow {
    /// `None` for a synthetic reference, which publishes no site kind.
    pub site_kind: Option<i64>,
    pub has_nonzero_root_route: bool,
    pub has_zero_root_route: bool,
    pub root_segment: Option<Box<str>>,
    pub site_spelling: Option<Box<str>>,
    pub has_root_segment_match: bool,
    pub module_declaration: Option<i64>,
    pub has_matching_import_target: bool,
    /// The site's own namespace (`type`, `value` or `macro`).
    pub namespace: Box<str>,
    /// The site's own route closes at position 0, so its root segment is the
    /// name the site demands rather than the head of a longer path (`use m;`).
    pub root_is_terminal: bool,
    pub absolute_import: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustReferencePlacementRow {
    pub summary_id: i64,
    pub unit_key: [u8; 32],
    pub container_path: Box<str>,
    pub target_kind: Option<Box<str>>,
    pub prelude: Option<Box<str>>,
    pub edition: Option<Box<str>>,
    pub inventory_complete: Option<bool>,
    pub local_inventory_complete: Option<bool>,
}

fn rust_file_units_dependency(content: &RecordedContent) -> SelectedDependency {
    SelectedDependency::Derivation {
        kind: DerivationKindId("derivation:rust_file_units:v1"),
        question: Box::new(DerivationQuestion {
            language: Some(Language::Rust),
            subject: None,
            rel_path: Some(content.mount.path.clone()),
            name: None,
        }),
    }
}

fn rust_selected_file_unit_set_dependency(content: &RecordedContent) -> SelectedDependency {
    SelectedDependency::Derivation {
        kind: DerivationKindId("derivation:rust_selected_file_unit_set:v1"),
        question: Box::new(DerivationQuestion {
            language: Some(Language::Rust),
            subject: None,
            rel_path: Some(content.mount.path.clone()),
            name: None,
        }),
    }
}

fn rust_unit_summary_dependency(unit_key: [u8; 32]) -> SelectedDependency {
    SelectedDependency::Derivation {
        kind: DerivationKindId("derivation:unit_summary:v1"),
        question: Box::new(DerivationQuestion {
            language: Some(Language::Rust),
            subject: Some(unit_key),
            rel_path: None,
            name: None,
        }),
    }
}

fn rust_placement_dependencies(
    content: &RecordedContent,
    rows: &[RustReferencePlacementRow],
) -> NonEmpty<SelectedDependency> {
    let mut rest = vec![rust_file_units_dependency(content)];
    let mut seen_units: Vec<[u8; 32]> = Vec::new();
    for row in rows {
        if !seen_units.contains(&row.unit_key) {
            seen_units.push(row.unit_key);
            rest.push(rust_unit_summary_dependency(row.unit_key));
        }
    }
    NonEmpty {
        first: SelectedDependency::Path {
            language: content.mount.language,
            rel_path: content.mount.path.clone(),
            selected: Some((content.mount.oid, content.mount.variant)),
        },
        rest,
    }
}

fn rust_summary_dependencies(
    owner_unit_key: [u8; 32],
    target_unit_key: Option<[u8; 32]>,
) -> NonEmpty<SelectedDependency> {
    let mut rest = Vec::new();
    if let Some(target_unit_key) = target_unit_key
        && target_unit_key != owner_unit_key
    {
        rest.push(rust_unit_summary_dependency(target_unit_key));
    }
    NonEmpty {
        first: rust_unit_summary_dependency(owner_unit_key),
        rest,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustTraitRivalKey {
    pub content: RecordedContent,
    pub mount_ordinal: u32,
    pub semantic_key: u32,
    pub summary: i64,
    pub module: String,
    pub blob: i64,
    pub start: i64,
    pub name: String,
    pub member: String,
    pub unit_key: Vec<u8>,
}

fn rival_dependencies(key: &RustTraitRivalKey) -> NonEmpty<SelectedDependency> {
    NonEmpty {
        first: path_dependency(&key.content).first,
        rest: vec![rust_file_units_dependency(&key.content)],
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TraitAliasKey {
    pub content: RecordedContent,
    pub spelling: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct BoundaryImportKey {
    pub content: RecordedContent,
    pub mount_ordinal: u32,
    pub semantic_key: u32,
    pub units: Vec<[u8; 32]>,
}

pub type BoundaryImportRow = (
    String,
    String,
    Option<usize>,
    Option<usize>,
    String,
    u32,
    Option<u32>,
    String,
    String,
);

/// The blocks that hold the globs one import token stands for. A named token
/// and a module-level glob have no rows.
pub(crate) const RUST_BOUNDARY_GLOB_BLOCK_SQL: &str =
    "SELECT DISTINCT imported.local_start, imported.local_end
 FROM main.resolution_semantic_catalog AS token
 CROSS JOIN main.source_rust_import_targets AS imported
   ON imported.blob_id=token.blob_id AND imported.is_glob=1 AND imported.local_start IS NOT NULL
 CROSS JOIN main.source_imports AS source
   ON source.blob_id=imported.blob_id AND source.import_id=imported.source_import_id
  AND source.declaration_start_byte=token.import_start_byte
 WHERE token.blob_id=?1 AND token.local_key=?2 AND token.import_route_kind='star'";

// The rival queries are one-shot and disable memoization; their zero byte
// callbacks are never used for retained-memory accounting.
selected_queries! {
    // Enumerate every unit compiling the file, including those with no matching
    // external gap, so negative boundary results retain all summary reads.
    selection BoundaryImportUnits {
        params: RecordedContent,
        answer: Vec<[u8; 32]>,
        sql: "SELECT DISTINCT owner.unit_key FROM temp.selected_rust_unit_summaries owner JOIN main.resolution_unit_summary_members member USING(summary_id) WHERE member.rel_path=?1 ORDER BY owner.unit_key",
        read: |statement: &mut rusqlite::Statement<'_>, content: &RecordedContent| {
            Ok(statement.query_map([content.mount.path.as_ref()], |row| row.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<[u8; 32]>| rows.capacity() * 32,
        params_bytes: |content: &RecordedContent| content_bytes(content),
        contract: |content: &RecordedContent, units: &Vec<[u8; 32]>| {
            let mut dependencies = path_dependency(content);
            dependencies.rest.push(rust_selected_file_unit_set_dependency(content));
            dependencies.rest.extend(units.iter().copied().map(rust_unit_summary_dependency));
            dependencies
        },
        selection_stable: true
    }
    selection BoundaryImportNames {
        params: BoundaryImportKey,
        answer: Vec<BoundaryImportRow>,
        sql: crate::analyzer::store::resolution_operation::rust_crate_context::BOUNDARY_IMPORT_NAMES,
        read: |statement: &mut rusqlite::Statement<'_>, key: &BoundaryImportKey| {
            Ok(statement.query_map(params![key.mount_ordinal, key.semantic_key], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?, row.get(8)?))
            })?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<BoundaryImportRow>| {
            rows.capacity() * std::mem::size_of::<BoundaryImportRow>() + rows.iter().map(|row| row.0.capacity() + row.1.capacity() + row.4.capacity() + row.7.capacity() + row.8.capacity()).sum::<usize>()
        },
        params_bytes: |key: &BoundaryImportKey| content_bytes(&key.content) + std::mem::size_of::<BoundaryImportKey>() + key.units.capacity() * 32,
        contract: |key: &BoundaryImportKey, _: &Vec<BoundaryImportRow>| {
            let mut dependencies = path_dependency(&key.content);
            dependencies.rest.push(rust_selected_file_unit_set_dependency(&key.content));
            dependencies.rest.extend(key.units.iter().copied().map(rust_unit_summary_dependency));
            dependencies
        },
        selection_stable: true
    }
    selection BoundaryGlobBlocks {
        params: SourceSemantic,
        answer: Vec<(usize, usize)>,
        sql: RUST_BOUNDARY_GLOB_BLOCK_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, token: &SourceSemantic| {
            Ok(statement.query_map(params![token.content.mount.blob_id, token.key], |row| Ok((row.get(0)?, row.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |answer: &Vec<(usize, usize)>| answer.capacity() * std::mem::size_of::<(usize, usize)>(),
        params_bytes: |token: &SourceSemantic| content_bytes(&token.content) + std::mem::size_of::<i64>(),
        contract: |token: &SourceSemantic, _: &Vec<(usize, usize)>| path_dependency(&token.content)
    }
    selection TraitAliasAdmission {
        params: RecordedContent, answer: (), sql: crate::analyzer::store::RUST_ALIAS_ADMISSION_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, content: &RecordedContent| {
            crate::analyzer::store::read_rust_alias_admission(statement, content.mount.blob_id)
        },
        bytes: |_: &()| 0, params_bytes: |content: &RecordedContent| content_bytes(content), contract: |content: &RecordedContent, _: &()| path_dependency(content)
    }
    selection TraitAliases {
        params: TraitAliasKey, answer: Vec<String>, sql: crate::analyzer::store::RUST_TRAIT_IMPORT_ALIASES_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &TraitAliasKey| {
            crate::analyzer::store::read_rust_trait_import_aliases(statement, key.content.mount.blob_id, &key.spelling)
        },
        bytes: |answer: &Vec<String>| answer.capacity() * std::mem::size_of::<String>() + answer.iter().map(String::capacity).sum::<usize>(),
        params_bytes: |key: &TraitAliasKey| content_bytes(&key.content) + key.spelling.capacity(), contract: |key: &TraitAliasKey, _: &Vec<String>| path_dependency(&key.content)
    }
    selection BoundaryBinderSpan {
        params: BoundaryBinderSpanKey,
        answer: Vec<(Option<usize>, Option<usize>)>,
        sql: RUST_BOUNDARY_BINDER_SPAN_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &BoundaryBinderSpanKey| {
            Ok(statement.query_map(params![key.content.mount.blob_id, key.ordinal], |row| Ok((row.get(0)?, row.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |answer: &Vec<(Option<usize>, Option<usize>)>| answer.capacity() * std::mem::size_of::<(Option<usize>, Option<usize>)>(),
        params_bytes: |key: &BoundaryBinderSpanKey| content_bytes(&key.content) + std::mem::size_of::<u32>(),
        contract: |key: &BoundaryBinderSpanKey, _: &Vec<(Option<usize>, Option<usize>)>| path_dependency(&key.content)
    }
    selection RivalReference {
        params: RustTraitRivalKey, answer: Option<(i64, Option<String>, Option<i64>)>, sql: crate::analyzer::store::resolution_operation::rust_crate_context::REFERENCE_SPELLING_AND_START,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.query_row(params![key.mount_ordinal,key.semantic_key],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?) },
        bytes: |_: &Option<(i64, Option<String>, Option<i64>)>| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &Option<(i64, Option<String>, Option<i64>)>| rival_dependencies(key),
        cache_in_memo: false
    }
    selection RivalLocal {
        params: RustTraitRivalKey, answer: bool, sql: crate::analyzer::store::resolution_operation::rust_crate_context::LOCAL_WORKSPACE_TRAIT_METHOD_IN_SCOPE,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.exists(params![key.blob,key.name,key.start])?) },
        bytes: |_: &bool| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &bool| rival_dependencies(key),
        cache_in_memo: false
    }
    selection RivalPlacements {
        params: RustTraitRivalKey, answer: Vec<(i64, String)>, sql: crate::analyzer::store::resolution_operation::rust_crate_rows::REFERENCE_MODULE_PLACEMENTS,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.query_map(params![key.mount_ordinal,key.semantic_key],|row|Ok((row.get(0)?,row.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?) },
        bytes: |_: &Vec<(i64, String)>| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &Vec<(i64, String)>| rival_dependencies(key),
        cache_in_memo: false
    }
    selection RivalModule {
        params: RustTraitRivalKey, answer: bool, sql: crate::analyzer::store::resolution_operation::rust_crate_context::MODULE_WORKSPACE_TRAIT_METHOD_IN_SCOPE,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.exists(params![key.summary,key.module,key.blob,key.start,key.name])?) },
        bytes: |_: &bool| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &bool| rival_dependencies(key),
        cache_in_memo: false
    }
    selection RivalAnonymousImports {
        params: RustTraitRivalKey, answer: Vec<(String,String,i64,i64)>, sql: crate::analyzer::store::resolution_operation::rust_crate_context::ACTIVE_ANONYMOUS_IMPORTS,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.query_map(params![key.summary,key.module,key.blob,key.start],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?) },
        bytes: |_: &Vec<(String,String,i64,i64)>| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &Vec<(String,String,i64,i64)>| rival_dependencies(key),
        cache_in_memo: false
    }
    selection RivalOpenGap {
        params: RustTraitRivalKey, answer: bool, sql: crate::analyzer::store::resolution_operation::rust_crate_context::MODULE_HAS_OPEN_INVENTORY_GAP,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.exists(params![key.summary,key.module])?) },
        bytes: |_: &bool| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &bool| rival_dependencies(key),
        cache_in_memo: false
    }
    selection RivalStepModule {
        params: RustTraitRivalKey, answer: Vec<(i64,String)>, sql: crate::analyzer::store::resolution_operation::rust_crate_context::STEP_MODULE_SEGMENT,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.query_map(params![key.summary,key.module,key.name],|row|Ok((row.get(0)?,row.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?) },
        bytes: |_: &Vec<(i64,String)>| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &Vec<(i64,String)>| rival_dependencies(key),
        cache_in_memo: false
    }
    selection RivalDependency {
        params: RustTraitRivalKey, answer: Option<Option<Vec<u8>>>, sql: crate::analyzer::store::resolution_operation::rust_crate_context::RIVAL_DEPENDENCY_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.query_row(params![key.summary,key.name],|row|row.get(0)).optional()?) },
        bytes: |_: &Option<Option<Vec<u8>>>| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &Option<Option<Vec<u8>>>| rival_dependencies(key),
        cache_in_memo: false
    }
    selection RivalSelectedSummary {
        params: RustTraitRivalKey, answer: Option<i64>, sql: crate::analyzer::store::resolution_operation::rust_crate_context::RIVAL_SELECTED_SUMMARY_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.query_row([&key.unit_key],|row|row.get(0)).optional()?) },
        bytes: |_: &Option<i64>| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &Option<i64>| rival_dependencies(key),
        cache_in_memo: false
    }
    selection RivalModuleAlias {
        params: RustTraitRivalKey, answer: Option<(i64,String,String)>, sql: crate::analyzer::store::resolution_operation::rust_crate_context::RIVAL_MODULE_ALIAS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.query_row(params![key.summary,key.module,key.name,key.blob,key.start],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).optional()?) },
        bytes: |_: &Option<(i64,String,String)>| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &Option<(i64,String,String)>| rival_dependencies(key),
        cache_in_memo: false
    }
    selection RivalCrateName {
        params: RustTraitRivalKey, answer: Option<String>, sql: crate::analyzer::store::resolution_operation::rust_crate_context::RIVAL_CRATE_NAME_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.query_row([key.summary],|row|row.get(0)).optional()?) },
        bytes: |_: &Option<String>| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &Option<String>| rival_dependencies(key),
        cache_in_memo: false
    }
    selection RivalTraitMethod {
        params: RustTraitRivalKey, answer: bool, sql: crate::analyzer::store::resolution_operation::rust_crate_context::EXPLICIT_EXPORT_HAS_TRAIT_METHOD,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustTraitRivalKey| { Ok(statement.exists(params![key.summary,key.module,key.member,key.name])?) },
        bytes: |_: &bool| 0,
        params_bytes: |_: &RustTraitRivalKey| 0,
        contract: |key: &RustTraitRivalKey, _: &bool| rival_dependencies(key),
        cache_in_memo: false
    }

    selection RustUnitClosure {
        params:UnitClosure, answer:Vec<[u8;32]>, sql:UNIT_CLOSURE_SQL,
        read:|statement:&mut rusqlite::Statement<'_>,params:&UnitClosure| Ok(statement.query_map([params.roots.as_ref()],|row|row.get::<_,[u8;32]>(0))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes:|answer:&Vec<[u8;32]>|answer.capacity()*32,
        params_bytes:|params:&UnitClosure|std::mem::size_of::<UnitClosure>()+params.roots.len()+params.path.len(),
        contract:closure_dependencies
    }

    selection RustImplicitPreludeInputs {
        params: RustImplicitPreludeKey,
        answer: Vec<RustImplicitPreludeInput>,
        sql: RUST_IMPLICIT_PRELUDE_INPUTS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustImplicitPreludeKey| {
            Ok(statement.query_map(params![params.summary_id, params.module_path.as_ref(), params.rel_path.as_ref()], |row| {
                Ok(RustImplicitPreludeInput {
                    route: row.get(0)?, ordinal: row.get(1)?,
                    path: row.get::<_, Option<String>>(2)?.map(String::into_boxed_str),
                    state: row.get(3)?, activation: row.get(4)?, root_state: row.get(5)?, is_root: row.get(6)?,
                })
            })?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<RustImplicitPreludeInput>| rows.iter().map(|r| std::mem::size_of::<RustImplicitPreludeInput>() + r.path.as_ref().map_or(0, |p|p.len())).sum(),
        params_bytes: |key: &RustImplicitPreludeKey| content_bytes(&key.content)+key.module_path.len()+key.rel_path.len(),
        contract: |key: &RustImplicitPreludeKey, _: &Vec<RustImplicitPreludeInput>| path_dependency(&key.content),
        selection_stable: true
    }

    selection DeclarationKind {
        params:DeclarationKindKey, answer:Option<brokk_bifrost_core::analyzer::rust_facts::RustDeclarationKind>,
        sql:crate::analyzer::store::resolution_operation::RUST_RECEIVER_KIND_SQL,
        read:|statement:&mut rusqlite::Statement<'_>,key:&DeclarationKindKey| {
            let kind=statement.query_row(params![key.mount_ordinal,key.source.key],|row|row.get::<_,Option<i64>>(0)).optional()?.flatten();
            kind.map(crate::analyzer::store::source_facts::decode_rust_declaration_kind).transpose()
        },
        bytes:|_:&Option<brokk_bifrost_core::analyzer::rust_facts::RustDeclarationKind>|std::mem::size_of::<Option<brokk_bifrost_core::analyzer::rust_facts::RustDeclarationKind>>(),
        params_bytes:|key:&DeclarationKindKey|content_bytes(&key.source.content)+std::mem::size_of::<i64>()+std::mem::size_of::<u32>(),
        contract:|key:&DeclarationKindKey,_:&Option<brokk_bifrost_core::analyzer::rust_facts::RustDeclarationKind>|path_dependency(&key.source.content)
    }

    selection RustReferenceSiteShape {
        params: RustReferenceKey,
        answer: Option<RustReferenceSiteShapeRow>,
        sql: "WITH base AS (
SELECT
 mount.blob_id,
 site.site AS source_site,
 site.site_kind,
 EXISTS(
  SELECT 1 FROM main.resolution_root_route_segments AS route
  WHERE route.blob_id = mount.blob_id
   AND route.reference_source_site = site.site
   AND route.position > 0
 ) AS has_nonzero_root_route,
 EXISTS(
  SELECT 1 FROM main.resolution_root_route_segments AS route
   INDEXED BY resolution_root_route_segments_reference
  CROSS JOIN main.resolution_root_route_segments AS seg1
   ON seg1.blob_id = route.blob_id
   AND seg1.path_key = route.path_key
   AND seg1.position = 1
  WHERE route.blob_id = mount.blob_id
   AND route.reference_source_site = site.site
   AND route.position = 0
 ) AS has_zero_root_route,
 (
  SELECT COALESCE(seg0.segment, seg0.terminal_spelling)
  FROM main.resolution_root_route_segments AS route
   INDEXED BY resolution_root_route_segments_reference
  CROSS JOIN main.resolution_root_route_segments AS seg0
   ON seg0.blob_id = route.blob_id AND seg0.path_key = route.path_key AND seg0.position = 0
  WHERE route.blob_id = mount.blob_id AND route.reference_source_site = site.site
  ORDER BY route.position, route.path_key LIMIT 1
 ) AS root_segment,
 (
  SELECT i.spelling
  FROM main.resolution_paths AS p
   INDEXED BY resolution_paths_forward
  CROSS JOIN main.resolution_identities AS i ON i.id = p.end_lead_identity
  WHERE p.blob_id = mount.blob_id AND p.start_node = site.site
  ORDER BY p.path LIMIT 1
 ) AS site_spelling,
 CASE WHEN site.site_kind = ?4
  AND NOT EXISTS(
   SELECT 1 FROM main.resolution_root_route_segments AS route
   WHERE route.blob_id = mount.blob_id
    AND route.reference_source_site = site.site
    AND route.position > 0
  )
 THEN (
  EXISTS(
   SELECT 1
   FROM main.resolution_binding_projections AS bp
   CROSS JOIN main.resolution_type_transfers AS tr
    ON tr.blob_id = mount.blob_id
    AND tr.source_slot = bp.output_slot
    AND tr.kind = ?3
   WHERE bp.blob_id = mount.blob_id
    AND bp.reference = ?2
  )
  OR EXISTS(
   SELECT 1
   FROM main.resolution_root_route_segments AS route
    INDEXED BY resolution_root_route_segments_reference
   CROSS JOIN main.resolution_root_route_segments AS seg0
    ON seg0.blob_id = route.blob_id
    AND seg0.path_key = route.path_key
    AND seg0.position = 0
   CROSS JOIN main.resolution_paths AS p
    INDEXED BY resolution_paths_forward
    ON p.blob_id = mount.blob_id
    AND p.start_node = site.site
   CROSS JOIN main.resolution_identities AS i
    ON i.id = p.end_lead_identity
    AND i.spelling = seg0.segment
   WHERE route.blob_id = mount.blob_id
    AND route.reference_source_site = (
     SELECT next_site.site
     FROM main.resolution_sites AS next_site
      INDEXED BY resolution_sites_reference_range
     WHERE next_site.blob_id = mount.blob_id
      AND next_site.start_byte >= site.end_byte
      AND next_site.role = 0
      AND next_site.site <> site.site
     ORDER BY next_site.start_byte, next_site.end_byte, next_site.role, next_site.site
     LIMIT 1
    )
    AND route.position = 1
  )
 )
 ELSE 0 END AS has_root_segment_match,
 context.module_declaration,
 semantic_site.namespace,
 EXISTS(
  SELECT 1 FROM main.resolution_root_route_segments AS route
   INDEXED BY resolution_root_route_segments_reference
  WHERE route.blob_id = mount.blob_id
   AND route.reference_source_site = site.site
   AND route.position = 0
 ) AS has_terminal_root_route
FROM temp.selected_resolution_mounts AS mount
JOIN main.resolution_semantic_sites AS semantic_site
 ON semantic_site.blob_id = mount.blob_id
 AND semantic_site.semantic_role = 'reference'
 AND semantic_site.semantic_key = ?2
JOIN main.resolution_sites AS site
 ON site.blob_id = mount.blob_id AND site.site = semantic_site.source_site AND site.role = 0
LEFT JOIN main.resolution_rust_reference_contexts AS context
 ON context.blob_id = mount.blob_id AND context.semantic_key = ?2
WHERE mount.mount_ordinal = ?1
LIMIT 1
)
SELECT
 base.site_kind,
 base.has_nonzero_root_route,
 base.has_zero_root_route,
 base.root_segment,
 base.site_spelling,
 base.has_root_segment_match,
 base.module_declaration,
 EXISTS(
  SELECT 1 FROM main.rust_import_targets AS target
  WHERE target.blob_id = base.blob_id
   AND target.bound_name = COALESCE(base.root_segment, base.site_spelling)
 ),
 base.namespace,
 base.has_terminal_root_route AND NOT base.has_nonzero_root_route,
 EXISTS(SELECT 1 FROM main.resolution_root_imports root_import
        WHERE root_import.blob_id=base.blob_id AND root_import.import_site=base.source_site AND root_import.anchor='absolute')
FROM base",
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustReferenceKey| {
            let receiver_transfer_kind = brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_TYPE_TRANSFER_KINDS
                .iter()
                .position(|kind| {
                    *kind
                        == brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeTransferKind::Receiver
                })
                .expect("ResolutionTypeTransferKind::Receiver is in ALL_RESOLUTION_TYPE_TRANSFER_KINDS")
                as i64;
            let type_ref_kind = crate::analyzer::store::resolution_prepare::resolution_rows::site_kind_code(
                brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::TypeReference,
            );
            Ok(statement
                .query_row(
                    params![
                        params.mount_ordinal,
                        params.semantic_key,
                        receiver_transfer_kind,
                        type_ref_kind,
                    ],
                    |row| {
                        Ok(RustReferenceSiteShapeRow {
                            site_kind: row.get(0)?,
                            has_nonzero_root_route: row.get(1)?,
                            has_zero_root_route: row.get(2)?,
                            root_segment: row.get::<_, Option<String>>(3)?.map(String::into_boxed_str),
                            site_spelling: row.get::<_, Option<String>>(4)?.map(String::into_boxed_str),
                            has_root_segment_match: row.get(5)?,
                            module_declaration: row.get(6)?,
                            has_matching_import_target: row.get(7)?,
                            namespace: row.get::<_, String>(8)?.into_boxed_str(),
                            root_is_terminal: row.get(9)?,
                            absolute_import: row.get(10)?,
                        })
                    },
                )
                .optional()?)
        },
        bytes: |answer: &Option<RustReferenceSiteShapeRow>| {
            answer.as_ref().map_or(0, |row| {
                std::mem::size_of::<RustReferenceSiteShapeRow>()
                    + row.root_segment.as_ref().map_or(0, |s| s.len())
                    + row.site_spelling.as_ref().map_or(0, |s| s.len())
                    + row.namespace.len()
            })
        },
        params_bytes: |params: &RustReferenceKey| {
            content_bytes(&params.content) + std::mem::size_of::<u32>() * 2
        },
        contract: |params: &RustReferenceKey, _: &Option<RustReferenceSiteShapeRow>| {
            path_dependency(&params.content)
        },
        selection_stable: true
    }

    selection RustReferenceImportRoot {
        params: RustReferenceImportRootKey,
        answer: RustImportRoot,
        sql: RUST_REFERENCE_IMPORT_ROOT_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustReferenceImportRootKey| {
            let candidates = statement.query_map(
                params![params.mount_ordinal, params.semantic_key, params.name.as_ref(), params.summary.map(|(id, _)| id)],
                |row| {
                    let condition = row_import_cfg(row, 5)?;
                    let unconditional = condition == RustCfgCondition::Always;
                    let activation = row_import_activation(row, &condition, 6, 7, 8)?;
                    let scope = (
                        row.get::<_, Option<i64>>(1)?.is_none(),
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    );
                    let module_relative = row.get::<_, Option<bool>>(9)? == Some(true);
                    Ok((scope, activation, row.get::<_, i64>(4)?, (row.get::<_, String>(0)?, module_relative, row.get::<_, Option<i64>>(10)?, unconditional)))
                },
            )?.collect::<rusqlite::Result<Vec<_>>>()?;
            let unconditional = candidates.iter().all(|(_, _, _, candidate)| candidate.3);
            // Only the winning lexical scope can shadow this reference. Within
            // that scope, an unknown import prevents choosing an active one.
            let candidate = candidates.into_iter()
                .filter(|(_, activation, _, _)| *activation != RustSelectedActivation::Inactive)
                .min_by_key(|(scope, activation, ordinal, _)| {
                    (*scope, *activation != RustSelectedActivation::Unknown, *ordinal)
                });
            Ok(match candidate {
                Some((_, RustSelectedActivation::Unknown, _, _)) => RustImportRoot::Unknown,
                Some((_, RustSelectedActivation::Active, _, (root, module_relative, block_scope, _))) => RustImportRoot::Active {
                    root: root.into_boxed_str(),
                    module_relative,
                    block_scope,
                    unconditional,
                },
                Some((_, RustSelectedActivation::Inactive, _, _)) => unreachable!("inactive imports do not compete"),
                None => RustImportRoot::Absent,
            })
        },
        bytes: |answer: &RustImportRoot| match answer {
            RustImportRoot::Active { root, .. } => root.len(),
            _ => 0,
        },
        params_bytes: |params: &RustReferenceImportRootKey| {
            content_bytes(&params.content) + std::mem::size_of::<RustReferenceImportRootKey>() + params.name.len()
        },
        contract: |params: &RustReferenceImportRootKey, _: &RustImportRoot| {
            let mut dependencies = path_dependency(&params.content);
            if let Some((_, owner_unit_key)) = params.summary {
                let summary = rust_summary_dependencies(owner_unit_key, None);
                dependencies.rest.push(summary.first);
                dependencies.rest.extend(summary.rest);
            }
            dependencies
        },
        selection_stable: true
    }

    selection RustReferencePlacementContext {
        params: RustReferencePlacementKey,
        answer: Vec<RustReferencePlacementRow>,
        sql: "SELECT DISTINCT
 unit.summary_id,
 unit.unit_key,
 placement.container_path,
 uc.target_kind,
 uc.prelude,
 uc.edition,
 uc.inventory_complete,
 (
  uc.broad_complete = 1
  AND NOT EXISTS(
   SELECT 1 FROM main.rust_resolution_unit_summary_gaps AS gap
   WHERE gap.summary_id = unit.summary_id
    AND gap.gap_kind IN (
     'unknown_activation',
     'unplaced_module',
     'duplicate_placement'
    )
  )
 )
FROM temp.selected_rust_container_placements AS placement
JOIN temp.selected_rust_unit_summaries AS unit
 ON unit.summary_id = placement.summary_id
LEFT JOIN main.rust_resolution_unit_summary_contexts AS uc
 ON uc.summary_id = unit.summary_id
WHERE placement.mount_ordinal = ?1
 AND placement.module_declaration IS ?2
ORDER BY unit.summary_id, placement.container_path",
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustReferencePlacementKey| {
            Ok(statement
                .query_map(params![params.mount_ordinal, params.module_declaration], |row| {
                    Ok(RustReferencePlacementRow {
                        summary_id: row.get(0)?,
                        unit_key: row.get(1)?,
                        container_path: row.get::<_, String>(2)?.into_boxed_str(),
                        target_kind: row.get::<_, Option<String>>(3)?.map(String::into_boxed_str),
                        prelude: row.get::<_, Option<String>>(4)?.map(String::into_boxed_str),
                        edition: row.get::<_, Option<String>>(5)?.map(String::into_boxed_str),
                        inventory_complete: row.get(6)?,
                        local_inventory_complete: row.get(7)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |answer: &Vec<RustReferencePlacementRow>| {
            answer
                .iter()
                .map(|row| {
                    std::mem::size_of::<RustReferencePlacementRow>()
                        + row.container_path.len()
                        + row.target_kind.as_ref().map_or(0, |s| s.len())
                        + row.prelude.as_ref().map_or(0, |s| s.len())
                        + row.edition.as_ref().map_or(0, |s| s.len())
                })
                .sum()
        },
        params_bytes: |params: &RustReferencePlacementKey| {
            content_bytes(&params.content)
                + std::mem::size_of::<u32>()
                + std::mem::size_of::<Option<i64>>()
        },
        contract: |params: &RustReferencePlacementKey, answer: &Vec<RustReferencePlacementRow>| {
            rust_placement_dependencies(&params.content, answer)
        },
        selection_stable: true
    }

    selection RustReferenceIsMacroModule {
        params: RustModuleNameKey,
        answer: bool,
        sql: "SELECT EXISTS(
 SELECT 1
 FROM main.rust_resolution_unit_summary_generated_names AS item
  INDEXED BY rust_resolution_unit_summary_generated_names_module
 WHERE item.summary_id = ?1
  AND item.module_path = ?2
  AND item.namespace = 'type'
  AND item.name = ?3
  AND item.module_item = 1
)",
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustModuleNameKey| {
            Ok(statement.query_row(
                params![params.summary_id, params.container_path.as_ref(), params.name.as_ref()],
                |row| row.get(0),
            )?)
        },
        bytes: |_: &bool| std::mem::size_of::<bool>(),
        params_bytes: |params: &RustModuleNameKey| {
            std::mem::size_of::<RustModuleNameKey>()
                + params.container_path.len()
                + params.name.len()
        },
        contract: |params: &RustModuleNameKey, _: &bool| {
            rust_summary_dependencies(params.owner_unit_key, None)
        },
        selection_stable: true
    }

    selection RustReferenceDeclaresLocalName {
        params: RustLocalNameKey,
        answer: bool,
        sql: RUST_REFERENCE_DECLARES_LOCAL_NAME_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustLocalNameKey| {
            Ok(statement.query_row(
                params![
                    params.summary_id,
                    params.container_path.as_ref(),
                    params.name.as_ref(),
                    params.namespace.as_ref(),
                    params.visible_block.as_ref().map(|(scope, _)| *scope),
                    params.visible_block.as_ref().map(|(_, path)| path.as_ref()),
                ],
                |row| row.get(0),
            )?)
        },
        bytes: |_: &bool| std::mem::size_of::<bool>(),
        params_bytes: |params: &RustLocalNameKey| {
            std::mem::size_of::<RustLocalNameKey>()
                + params.container_path.len()
                + params.name.len()
                + params.namespace.len()
                + params.visible_block.as_ref().map_or(0, |(_, path)| path.len())
        },
        contract: |params: &RustLocalNameKey, _: &bool| {
            rust_summary_dependencies(params.owner_unit_key, None)
        },
        selection_stable: true
    }

    // Every glob import of a module, and whether the classifier follows it:
    // a glob from an ancestor module of the same crate (`use super::*;`,
    // `use crate::*;`), whose private names are visible to its descendants.
    // Ancestry walks the summary's container parents. A glob from any other
    // module, or another crate, is reported unfollowed.
    //
    // A glob written inside a block (`fn f() { use super::*; }`) binds names
    // only inside that block. For the reference's own module it is followed
    // when the reference lies inside that block (same file, byte containment,
    // as `RustReferenceImportRoot` does for block imports) and the glob is
    // cfg-Active at the reference; a visible glob that is not cfg-Active, or
    // whose block extent is unrecorded, is reported unfollowed so the root
    // stays undecided. A block glob that cannot hold the reference (another
    // block, or another file of the module) binds nothing there and is left
    // out, as are the block globs of a module reached through a glob.
    selection RustReferenceGlobSources {
        params: RustGlobSourceKey,
        answer: Vec<(Box<str>, bool)>,
        sql: RUST_REFERENCE_GLOB_SOURCES_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustGlobSourceKey| {
            let reference = params.reference.as_ref();
            let rows = statement
                .query_map(
                    params![
                        params.summary_id,
                        params.container_path.as_ref(),
                        &params.owner_unit_key[..],
                        reference.map(|reference| reference.mount_ordinal),
                        reference.map(|reference| reference.semantic_key),
                        reference.map(|reference| reference.rel_path.as_ref()),
                    ],
                    |row| {
                        let followed = row.get::<_, bool>(1)?
                            && match row.get::<_, i64>(2)? {
                                0 => true,
                                1 => {
                                    let condition = row_import_cfg(row, 3)?;
                                    row_import_activation(row, &condition, 4, 5, 6)?
                                        == RustSelectedActivation::Active
                                }
                                _ => false,
                            };
                        Ok((row.get::<_, String>(0)?.into_boxed_str(), followed))
                    },
                )?
                .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()?;
            Ok(rows.into_iter().collect())
        },
        bytes: |answer: &Vec<(Box<str>, bool)>| {
            answer
                .iter()
                .map(|(path, _)| std::mem::size_of::<(Box<str>, bool)>() + path.len())
                .sum()
        },
        params_bytes: |params: &RustGlobSourceKey| {
            std::mem::size_of::<RustGlobSourceKey>()
                + params.container_path.len()
                + params.reference.as_ref().map_or(0, |reference| {
                    content_bytes(&reference.content) + reference.rel_path.len()
                })
        },
        contract: |params: &RustGlobSourceKey, _: &Vec<(Box<str>, bool)>| {
            let mut dependencies = rust_summary_dependencies(params.owner_unit_key, None);
            if let Some(reference) = &params.reference {
                let path = path_dependency(&reference.content);
                dependencies.rest.push(path.first);
                dependencies.rest.extend(path.rest);
            }
            dependencies
        },
        selection_stable: true
    }

    // Every other selected unit of the owner's package (the same manifest),
    // and whether its summary declares a dependency under `name`. The answer
    // depends on each sibling's summary, so each is demanded.
    selection RustPackageSiblingDependency {
        params: RustSummaryDependencyKey,
        answer: Vec<([u8; 32], bool)>,
        sql: "SELECT sibling.unit_key, EXISTS(
  SELECT 1 FROM main.rust_unit_summary_dependency_names AS name
  WHERE name.summary_id = sibling.summary_id AND name.extern_name = ?2
 )
FROM temp.selected_rust_unit_summaries AS owner
CROSS JOIN temp.selected_rust_unit_summaries AS sibling
 ON sibling.workspace_id = owner.workspace_id
 AND sibling.lang = owner.lang
 AND sibling.generation = owner.generation
 AND sibling.revision = owner.revision
 AND sibling.manifest_file_version_id = owner.manifest_file_version_id
 AND sibling.summary_id <> owner.summary_id
WHERE owner.summary_id = ?1
ORDER BY 1",
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustSummaryDependencyKey| {
            Ok(statement
                .query_map(params![params.summary_id, params.name.as_ref()], |row| {
                    Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, bool>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |answer: &Vec<([u8; 32], bool)>| {
            answer.capacity() * std::mem::size_of::<([u8; 32], bool)>()
        },
        params_bytes: |params: &RustSummaryDependencyKey| {
            std::mem::size_of::<RustSummaryDependencyKey>() + params.name.len()
        },
        contract: |params: &RustSummaryDependencyKey, answer: &Vec<([u8; 32], bool)>| {
            NonEmpty {
                first: rust_unit_summary_dependency(params.owner_unit_key),
                rest: answer
                    .iter()
                    .map(|(unit_key, _)| rust_unit_summary_dependency(*unit_key))
                    .collect(),
            }
        },
        selection_stable: true
    }

    // The crates that a selected crate can reach, itself included, in summary
    // order.
    selection RustCrateClosure {
        params: [u8; 32],
        answer: Vec<(i64, [u8; 32])>,
        sql: "SELECT summary_id, unit_key FROM temp.selected_rust_unit_closure
WHERE root_unit_key = ?1 ORDER BY summary_id",
        read: |statement: &mut rusqlite::Statement<'_>, root: &[u8; 32]| {
            let closure = statement
                .query_map([root], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if !closure.iter().any(|(_, unit_key)| unit_key == root) {
                return Err(crate::analyzer::store::StoreError::corrupt(
                    "a selected Rust crate is missing from its own dependency closure",
                ));
            }
            Ok(closure)
        },
        bytes: |answer: &Vec<(i64, [u8; 32])>| {
            answer.capacity() * std::mem::size_of::<(i64, [u8; 32])>()
        },
        params_bytes: |_: &[u8; 32]| std::mem::size_of::<[u8; 32]>(),
        contract: |root: &[u8; 32], answer: &Vec<(i64, [u8; 32])>| NonEmpty {
            first: rust_unit_summary_dependency(*root),
            rest: answer
                .iter()
                .filter(|(_, unit_key)| unit_key != root)
                .map(|(_, unit_key)| rust_unit_summary_dependency(*unit_key))
                .collect(),
        }
    }

    selection RustReferenceWorkspaceCrate {
        params: RustWorkspaceCrateKey,
        answer: Option<(Box<str>, [u8; 32])>,
        sql: concat!(
"WITH owner AS (
 SELECT unit.workspace_id, unit.lang, unit.generation, unit.revision,
        unit.summary_id, unit.unit_key, ?2 AS container_path
 FROM temp.selected_rust_unit_summaries AS unit
 WHERE unit.summary_id = ?1
),
target_keys(unit_key) AS (
 SELECT dependency.dependency_unit_key
 FROM owner
 CROSS JOIN main.resolution_unit_summary_dependencies AS dependency
  ON dependency.summary_id = owner.summary_id AND dependency.boundary = 'workspace' AND ?5=1
 CROSS JOIN main.rust_unit_summary_dependency_names AS name
  ON name.summary_id = dependency.summary_id
  AND name.dependency_ordinal = dependency.dependency_ordinal AND name.extern_name = ?3
 UNION
 SELECT dependency.dependency_unit_key
 FROM owner
 CROSS JOIN temp.rust_unit_summary_placements AS root
  ON root.summary_id = owner.summary_id AND root.module_path = 'crate'
 CROSS JOIN main.resolution_unit_summary_members AS root_member
  ON root_member.summary_id = root.summary_id AND root_member.member_ordinal = root.member_ordinal
 CROSS JOIN main.source_rust_import_targets AS import
  ON import.blob_id = (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment
                       WHERE attachment.summary_id = root_member.summary_id
                        AND attachment.member_ordinal = root_member.member_ordinal)
  AND import.is_extern_crate = 1
  AND import.bound_name = ?3 AND import.local_start IS NULL
  AND COALESCE(import.owner_module, '') = ''
 CROSS JOIN main.rust_unit_summary_dependency_names AS name
  ON name.summary_id = owner.summary_id AND name.extern_name = import.imported_name
 CROSS JOIN main.resolution_unit_summary_dependencies AS dependency
  ON dependency.summary_id = name.summary_id
  AND dependency.dependency_ordinal = name.dependency_ordinal AND dependency.boundary = 'workspace'
 UNION
 SELECT import.target_unit_key
 FROM owner
 CROSS JOIN temp.rust_unit_summary_placements AS source
  ON source.summary_id = owner.summary_id AND source.module_path = owner.container_path
 CROSS JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id = source.summary_id AND member.member_ordinal = source.member_ordinal
 CROSS JOIN main.resolution_unit_summary_placements AS shared_placement
  INDEXED BY resolution_unit_summary_placements_member
  ON shared_placement.summary_id = source.summary_id
  AND shared_placement.member_ordinal = source.member_ordinal
  AND shared_placement.container_path = CASE source.module_path WHEN 'crate' THEN '' ELSE source.module_path END
 CROSS JOIN main.source_rust_module_scopes AS scope
  ON scope.blob_id = member.blob_id
  AND scope.ordinal = (SELECT dense.dense_id FROM temp.surface_dense AS dense
                       WHERE dense.blob_id = scope.blob_id AND dense.id_space = 7
                        AND dense.surface_ordinal = shared_placement.scope_surface_ordinal)
 CROSS JOIN main.rust_resolution_unit_summary_import_routes AS import
  INDEXED BY rust_resolution_unit_summary_import_routes_binder
  ON import.summary_id = source.summary_id AND import.member_ordinal = source.member_ordinal
  AND import.module_path = source.module_path AND import.binder_scope = scope.resolution_scope
  AND import.namespace = 'type' AND import.bound_name = ?3
  AND import.target_module_path = 'crate' AND import.target_name = 'self'
  AND (import.target_unit_key = owner.unit_key OR EXISTS(
   SELECT 1 FROM main.source_import_segments AS local_root
   WHERE local_root.blob_id = member.blob_id AND local_root.import_id = import.import_id
    AND local_root.ordinal = 0 AND local_root.segment IN ('crate', 'self', 'super'))
  OR EXISTS(SELECT 1 FROM main.resolution_unit_summary_imports AS shared_import
   WHERE shared_import.summary_id = member.summary_id
    AND shared_import.member_ordinal = (SELECT min(shared_member.member_ordinal)
     FROM main.resolution_unit_summary_members AS shared_member
      INDEXED BY resolution_unit_summary_members_blob
     WHERE shared_member.summary_id = member.summary_id
      AND shared_member.blob_id = member.blob_id)
    AND shared_import.import_surface_ordinal = (SELECT import_surface.surface_ordinal
     FROM temp.surface_dense AS import_surface
     WHERE import_surface.blob_id = member.blob_id AND import_surface.id_space = 4
      AND import_surface.dense_id = import.import_id)))
)
SELECT DISTINCT target_context.crate_name, keys.unit_key
FROM owner
CROSS JOIN target_keys AS keys
CROSS JOIN main.resolution_unit_summary_versions AS target_version
 ON target_version.workspace_id = owner.workspace_id AND target_version.lang = owner.lang
 AND target_version.generation = owner.generation AND target_version.unit_key = keys.unit_key
 AND target_version.valid_from <= owner.revision
 AND (target_version.valid_until IS NULL OR owner.revision < target_version.valid_until)
CROSS JOIN main.resolution_unit_summaries AS target_summary
 ON target_summary.summary_id = target_version.summary_id
 AND target_summary.publication_state = 'complete' AND target_summary.derivation_identity = ?4
CROSS JOIN main.resolution_producer_epochs AS epoch
 ON epoch.lang = target_version.lang AND epoch.producer_epoch = target_summary.producer_epoch
CROSS JOIN main.rust_resolution_unit_summary_contexts AS target_context
 ON target_context.summary_id = target_summary.summary_id
CROSS JOIN main.rust_resolution_unit_summary_versions AS target
 ON target.workspace_id = target_version.workspace_id AND target.lang = target_version.lang
 AND target.generation = target_version.generation AND target.unit_key = target_version.unit_key
 AND target.valid_from = target_version.valid_from AND ",
crate::analyzer::store::rust_crates::derivation::selected_publication_rows_sql!(@integrity
    "target", "target_version", "target_summary", "keys.unit_key"
),
"
ORDER BY 1, 2 LIMIT 1"
        ),
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustWorkspaceCrateKey| {
            Ok(statement
                .query_row(
                    params![
                        params.summary_id,
                        params.container_path.as_ref(),
                        params.name.as_ref(),
                        &params.derivation_identity[..],
                        params.implicit_extern_available,
                    ],
                    |row| Ok((row.get::<_, String>(0)?.into_boxed_str(), row.get::<_, [u8; 32]>(1)?)),
                )
                .optional()?)
        },
        bytes: |answer: &Option<(Box<str>, [u8; 32])>| {
            answer.as_ref().map_or(0, |(name, _)| name.len() + 32)
        },
        params_bytes: |params: &RustWorkspaceCrateKey| {
            std::mem::size_of::<RustWorkspaceCrateKey>()
                + params.container_path.len()
                + params.name.len()
        },
        contract: |params: &RustWorkspaceCrateKey, answer: &Option<(Box<str>, [u8; 32])>| {
            rust_summary_dependencies(
                params.owner_unit_key,
                answer.as_ref().map(|(_, target_unit_key)| *target_unit_key),
            )
        },
        selection_stable: true
    }

    // The macro hosts a graph unit of crate `?1` stages whichever of the
    // crate's files the request names, with the crate that compiles each. Of
    // the crate's own files these are the ones whose capsules define something
    // another file can bind without spelling it: a crate-declared item, an
    // `impl` block anywhere in an invocation's tokens, or a member an
    // invocation adds to an `impl` or trait body. A dependency's file is a host
    // only when a file of the crate spells an item it generates, so spellings
    // are read only when a dependency generates one. The lookup starts from the
    // selected dependencies: the index on names holds every stored summary, so
    // a probe there would cost more as the store keeps more revisions. File
    // content comes from the selected mounts, which the capsules are read from
    // too.
    //
    // Reading the invocation's tokens is enough: only a macro that emits its
    // item arguments unchanged is expanded. An `impl` that a `macro_rules!`
    // body writes (`($t:ty) => { impl $t { .. } }`) is never lowered, so a
    // reference through it is withheld whichever files the request names.
    // `impl` in a type position also selects its file, which stages a capsule
    // nothing binds. A crate with no host answers one NULL path, so the answer
    // names the whole closure it read.
    //
    // The spelled names and the macro tokens are body content. An edit to them
    // can leave every unit summary, and so the declared dependencies, as they
    // were, so this answer must not outlive its one read.
    selection RustGraphUnitMacroHosts {
        params: [u8; 32],
        answer: Vec<([u8; 32], Option<Box<str>>)>,
        sql: RUST_GRAPH_UNIT_MACRO_HOSTS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, root: &[u8; 32]| {
            Ok(statement
                .query_map([root], |row| {
                    Ok((row.get(0)?, row.get::<_, Option<String>>(1)?.map(String::into_boxed_str)))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |answer: &Vec<([u8; 32], Option<Box<str>>)>| {
            answer.capacity() * std::mem::size_of::<([u8; 32], Option<Box<str>>)>()
                + answer
                    .iter()
                    .filter_map(|(_, path)| path.as_ref())
                    .map(|path| path.len())
                    .sum::<usize>()
        },
        params_bytes: |_: &[u8; 32]| std::mem::size_of::<[u8; 32]>(),
        contract: |root: &[u8; 32], answer: &Vec<([u8; 32], Option<Box<str>>)>| {
            let mut units = answer.iter().map(|(unit, _)| *unit).collect::<Vec<_>>();
            units.dedup();
            NonEmpty {
                first: rust_unit_summary_dependency(*root),
                rest: units
                    .into_iter()
                    .filter(|unit| unit != root)
                    .map(rust_unit_summary_dependency)
                    .collect(),
            }
        },
        cache_in_memo: false
    }

    selection RustSummaryDependencyBoundary {
        params: RustSummaryDependencyKey,
        answer: Option<Box<str>>,
        sql: "SELECT dependency.boundary
FROM main.rust_unit_summary_dependency_names AS name
JOIN main.resolution_unit_summary_dependencies AS dependency
 ON dependency.summary_id = name.summary_id
 AND dependency.dependency_ordinal = name.dependency_ordinal
WHERE name.summary_id = ?1 AND name.extern_name = ?2
UNION
SELECT dependency.boundary
FROM temp.rust_unit_summary_placements AS root
JOIN main.resolution_unit_summary_members AS root_member
 ON root_member.summary_id = root.summary_id AND root_member.member_ordinal = root.member_ordinal
JOIN main.source_rust_import_targets AS import
 ON import.blob_id = (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment
                      WHERE attachment.summary_id = root_member.summary_id
                       AND attachment.member_ordinal = root_member.member_ordinal)
 AND import.is_extern_crate = 1
 AND import.bound_name = ?2
 AND import.local_start IS NULL
 AND COALESCE(import.owner_module, '') = ''
JOIN main.rust_unit_summary_dependency_names AS name
 ON name.summary_id = root.summary_id AND name.extern_name = import.imported_name
JOIN main.resolution_unit_summary_dependencies AS dependency
 ON dependency.summary_id = name.summary_id
 AND dependency.dependency_ordinal = name.dependency_ordinal
WHERE root.summary_id = ?1 AND root.module_path = 'crate'
UNION
SELECT 'dropped_dev_cycle'
FROM main.rust_resolution_unit_summary_gaps AS gap
JOIN main.rust_resolution_unit_summary_contexts AS context
 ON context.summary_id = gap.summary_id
WHERE gap.summary_id = ?1
 AND gap.gap_kind = 'dev_dependency_cycle_edge_dropped'
 AND gap.subject = ?2
 AND EXISTS(SELECT 1 FROM json_each(context.cfg_atoms) AS atom WHERE atom.value = 'test')
LIMIT 1",
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustSummaryDependencyKey| {
            Ok(statement
                .query_row(params![params.summary_id, params.name.as_ref()], |row| {
                    row.get::<_, String>(0)
                })
                .optional()?
                .map(String::into_boxed_str))
        },
        bytes: |answer: &Option<Box<str>>| answer.as_ref().map_or(0, |s| s.len()),
        params_bytes: |params: &RustSummaryDependencyKey| {
            std::mem::size_of::<RustSummaryDependencyKey>() + params.name.len()
        },
        contract: |params: &RustSummaryDependencyKey, _: &Option<Box<str>>| {
            rust_summary_dependencies(params.owner_unit_key, None)
        },
        selection_stable: true
    }
    // The blocks around a function-local `use`, innermost first.
    selection RustLocalOwnerChain {
        params: RustLocalScopeKey,
        answer: Vec<(i64, u32)>,
        sql: crate::analyzer::store::resolution_operation::rust_crate_context::LOCAL_OWNER_CHAIN,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustLocalScopeKey| {
            Ok(statement.query_map(params![key.summary, key.module, key.blob, key.scope], |row| Ok((row.get(0)?, row.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<(i64, u32)>| rows.capacity() * std::mem::size_of::<(i64, u32)>(),
        params_bytes: |key: &RustLocalScopeKey| content_bytes(&key.content) + std::mem::size_of::<RustLocalScopeKey>() + key.module.capacity(),
        contract: |key: &RustLocalScopeKey, _: &Vec<(i64, u32)>| local_scope_dependencies(&key.content),
        selection_stable: true
    }
    selection RustLocalOwnerName {
        params: RustLocalOwnerNameKey,
        answer: RustLocalOwnerNameRow,
        sql: crate::analyzer::store::resolution_operation::rust_crate_context::LOCAL_OWNER_NAME,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustLocalOwnerNameKey| {
            Ok(statement.query_row(params![key.summary, key.owner, key.namespace, key.name], |row| {
                Ok(RustLocalOwnerNameRow { complete: row.get(0)?, bound: row.get(1)?, block_item: row.get(2)? })
            })?)
        },
        bytes: |_: &RustLocalOwnerNameRow| std::mem::size_of::<RustLocalOwnerNameRow>(),
        params_bytes: |key: &RustLocalOwnerNameKey| content_bytes(&key.content) + std::mem::size_of::<RustLocalOwnerNameKey>() + key.name.capacity(),
        contract: |key: &RustLocalOwnerNameKey, _: &RustLocalOwnerNameRow| local_scope_dependencies(&key.content),
        selection_stable: true
    }
    selection RustLocalUseRoutes {
        params: RustLocalUseRoutesKey,
        answer: Vec<RustLocalUseRouteRow>,
        sql: crate::analyzer::store::resolution_operation::rust_crate_context::LOCAL_USE_ROUTES,
        read: |statement: &mut rusqlite::Statement<'_>, key: &RustLocalUseRoutesKey| {
            Ok(statement.query_map(params![key.summary, key.owner, key.namespace, key.path], |row| {
                Ok(RustLocalUseRouteRow {
                    bound_name: row.get(0)?,
                    target: match row.get::<_, Option<Vec<u8>>>(1)? {
                        Some(unit_key) => Some((unit_key, row.get(2)?, row.get(3)?, row.get(4)?)),
                        None => None,
                    },
                })
            })?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<RustLocalUseRouteRow>| {
            rows.capacity() * std::mem::size_of::<RustLocalUseRouteRow>()
                + rows.iter().map(|row| {
                    row.bound_name.as_ref().map_or(0, String::capacity)
                        + row.target.as_ref().map_or(0, |(key, _, path, name)| key.capacity() + path.capacity() + name.capacity())
                }).sum::<usize>()
        },
        params_bytes: |key: &RustLocalUseRoutesKey| content_bytes(&key.content) + std::mem::size_of::<RustLocalUseRoutesKey>(),
        contract: |key: &RustLocalUseRoutesKey, _: &Vec<RustLocalUseRouteRow>| local_scope_dependencies(&key.content),
        selection_stable: true
    }
}

/// The block scope a function-local `use` stands in, in one crate placement.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RustLocalScopeKey {
    pub content: RecordedContent,
    pub summary: i64,
    pub module: String,
    pub blob: i64,
    pub scope: u32,
}
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RustLocalOwnerNameKey {
    pub content: RecordedContent,
    pub summary: i64,
    pub owner: i64,
    pub namespace: &'static str,
    pub name: String,
}
#[derive(Clone, Copy, Debug)]
pub struct RustLocalOwnerNameRow {
    /// The owner publishes every binding of the name.
    pub complete: bool,
    pub bound: bool,
    /// One binding leads to an item that a block declares.
    pub block_item: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RustLocalUseRoutesKey {
    pub content: RecordedContent,
    pub summary: i64,
    pub owner: i64,
    pub namespace: &'static str,
    /// The path of the reference to the import's target, as a key within its
    /// file.
    pub path: u32,
}
#[derive(Clone, Debug)]
pub struct RustLocalUseRouteRow {
    /// Absent for `as _`.
    pub bound_name: Option<String>,
    /// The published target: its unit key, the selected summary of that unit,
    /// its module path and its name.
    pub target: Option<(Vec<u8>, Option<i64>, String, String)>,
}

fn local_scope_dependencies(content: &RecordedContent) -> NonEmpty<SelectedDependency> {
    NonEmpty {
        first: path_dependency(content).first,
        rest: vec![rust_file_units_dependency(content)],
    }
}
