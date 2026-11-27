//! Recorded Rust unit closure, selected declaration-kind, and unseeded root classification queries.
use super::super::{NonEmpty, RecordedContent, SelectedDependency};
use crate::analyzer::Language;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{
    DerivationKindId, DerivationQuestion,
};
use rusqlite::{OptionalExtension, params};

pub(crate) const UNIT_CLOSURE_SQL: &str = "SELECT DISTINCT unit_key FROM temp.selected_rust_unit_closure WHERE root_unit_key IN (SELECT unhex(value) FROM json_each(?1)) ORDER BY unit_key";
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
pub struct RustReferenceImportRootKey {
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
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustGlobSourceKey {
    pub summary_id: i64,
    pub owner_unit_key: [u8; 32],
    pub container_path: Box<str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustWorkspaceCrateKey {
    pub summary_id: i64,
    pub owner_unit_key: [u8; 32],
    pub container_path: Box<str>,
    pub name: Box<str>,
    pub derivation_identity: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustSummaryDependencyKey {
    pub summary_id: i64,
    pub owner_unit_key: [u8; 32],
    pub name: Box<str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustReferenceSiteShapeRow {
    pub site_kind: i64,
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
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RustReferencePlacementRow {
    pub summary_id: i64,
    pub unit_key: [u8; 32],
    pub container_path: Box<str>,
    pub target_kind: Option<Box<str>>,
    pub prelude: Option<Box<str>>,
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

selected_queries! {
    selection RustUnitClosure {
        params:UnitClosure, answer:Vec<[u8;32]>, sql:UNIT_CLOSURE_SQL,
        read:|statement:&mut rusqlite::Statement<'_>,params:&UnitClosure| Ok(statement.query_map([params.roots.as_ref()],|row|row.get::<_,[u8;32]>(0))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes:|answer:&Vec<[u8;32]>|answer.capacity()*32,
        params_bytes:|params:&UnitClosure|std::mem::size_of::<UnitClosure>()+params.roots.len()+params.path.len(),
        contract:closure_dependencies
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
 base.has_terminal_root_route AND NOT base.has_nonzero_root_route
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
        answer: Option<Box<str>>,
        sql: "WITH RECURSIVE ref_ctx AS (
 SELECT mount.blob_id, site.start_byte, site.end_byte, context.module_declaration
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
SELECT seg.segment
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
JOIN main.source_rust_import_module_segments AS seg
 ON seg.blob_id = import.blob_id
 AND seg.import_ordinal = import.ordinal
 AND seg.ordinal = 0
ORDER BY
 CASE WHEN import.local_start IS NOT NULL THEN 0 ELSE 1 END,
 COALESCE(import.owner_end - import.owner_start, 2147483647),
 import.ordinal
LIMIT 1",
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustReferenceImportRootKey| {
            Ok(statement
                .query_row(
                    params![params.mount_ordinal, params.semantic_key, params.name.as_ref()],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .map(String::into_boxed_str))
        },
        bytes: |answer: &Option<Box<str>>| answer.as_ref().map_or(0, |s| s.len()),
        params_bytes: |params: &RustReferenceImportRootKey| {
            content_bytes(&params.content) + std::mem::size_of::<u32>() * 2 + params.name.len()
        },
        contract: |params: &RustReferenceImportRootKey, _: &Option<Box<str>>| {
            path_dependency(&params.content)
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
                        inventory_complete: row.get(5)?,
                        local_inventory_complete: row.get(6)?,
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
        sql: "SELECT EXISTS(
 SELECT 1
 FROM main.rust_resolution_unit_summary_exports AS item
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
)",
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustLocalNameKey| {
            Ok(statement.query_row(
                params![
                    params.summary_id,
                    params.container_path.as_ref(),
                    params.name.as_ref(),
                    params.namespace.as_ref(),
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
    // module, or another crate, is reported unfollowed. Block-scoped globs
    // are not told apart, as the local-name query does not tell block-scoped
    // named imports apart.
    selection RustReferenceGlobSources {
        params: RustGlobSourceKey,
        answer: Vec<(Box<str>, bool)>,
        sql: "WITH RECURSIVE ancestor(container_path) AS (
 SELECT attribute.container_path
 FROM main.rust_resolution_unit_summary_container_attributes AS attribute
 WHERE attribute.summary_id = ?1 AND attribute.module_path = ?2
 UNION
 SELECT container.parent_container_path
 FROM ancestor
 JOIN main.resolution_unit_summary_containers AS container
  ON container.summary_id = ?1 AND container.container_path = ancestor.container_path
 WHERE container.parent_container_path IS NOT NULL
)
SELECT DISTINCT glob.target_module_path,
 glob.target_unit_key = ?3 AND EXISTS(
  SELECT 1
  FROM ancestor
  JOIN main.rust_resolution_unit_summary_container_attributes AS attribute
   ON attribute.summary_id = ?1 AND attribute.container_path = ancestor.container_path
  WHERE attribute.module_path = glob.target_module_path
 )
FROM main.rust_resolution_unit_summary_glob_imports AS glob
WHERE glob.summary_id = ?1
 AND glob.module_path = ?2
ORDER BY 1, 2",
        read: |statement: &mut rusqlite::Statement<'_>, params: &RustGlobSourceKey| {
            Ok(statement
                .query_map(
                    params![
                        params.summary_id,
                        params.container_path.as_ref(),
                        &params.owner_unit_key[..],
                    ],
                    |row| Ok((row.get::<_, String>(0)?.into_boxed_str(), row.get::<_, bool>(1)?)),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |answer: &Vec<(Box<str>, bool)>| {
            answer
                .iter()
                .map(|(path, _)| std::mem::size_of::<(Box<str>, bool)>() + path.len())
                .sum()
        },
        params_bytes: |params: &RustGlobSourceKey| {
            std::mem::size_of::<RustGlobSourceKey>() + params.container_path.len()
        },
        contract: |params: &RustGlobSourceKey, _: &Vec<(Box<str>, bool)>| {
            rust_summary_dependencies(params.owner_unit_key, None)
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
  ON dependency.summary_id = owner.summary_id AND dependency.boundary = 'workspace'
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
}
