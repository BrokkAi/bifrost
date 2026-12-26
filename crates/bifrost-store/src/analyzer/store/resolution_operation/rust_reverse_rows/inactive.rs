//! Advisory discovery for deterministically excluded module inputs. Nothing here
//! admits a caller or changes the completeness of the active reverse inventory.
use super::*;
use brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition;
use brokk_bifrost_rust::selected_context::RustSelectedActivation;

// An overlay anywhere in a unit invalidates its persisted module walk.
const NON_OVERLAID: &str = r#"
NOT EXISTS (
 SELECT 1 FROM (
  SELECT persisted_relative_path FROM temp.selected_resolution_overlay_masks WHERE storage_language='rust'
  UNION SELECT persisted_relative_path FROM temp.selected_resolution_content_mounts WHERE storage_language='rust'
 ) overlay WHERE EXISTS (
  SELECT 1 FROM main.resolution_unit_summary_members m
  WHERE m.summary_id=u.summary_id AND m.rel_path=overlay.persisted_relative_path
 ) OR EXISTS (
  SELECT 1 FROM main.resolution_unit_summary_input_files f
  WHERE f.summary_id=u.summary_id AND f.rel_path=overlay.persisted_relative_path
 )
)
"#;

pub(crate) fn presence_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| format!("SELECT EXISTS(SELECT 1 FROM selected_rust_unit_summaries u JOIN main.rust_resolution_unit_summary_inactive_placements p ON p.summary_id=u.summary_id WHERE p.activation=0 AND {NON_OVERLAID})"))
}

/// Probe only requested input paths. In particular, gap reads stay inside the
/// selected summaries that reference one of those paths.
pub(crate) const INACTIVE_PATHS_SQL: &str = r#"
WITH candidate(rel_path) AS MATERIALIZED (
 SELECT DISTINCT value FROM json_each(?1)
), touched(rel_path,summary_id,input_ordinal) AS MATERIALIZED (
 SELECT DISTINCT candidate.rel_path,u.summary_id,input.input_ordinal
 FROM candidate
 CROSS JOIN main.resolution_unit_summary_input_files input INDEXED BY resolution_unit_summary_input_files_path
  ON input.rel_path=candidate.rel_path
 CROSS JOIN selected_rust_unit_summaries u ON u.summary_id=input.summary_id
 CROSS JOIN main.rust_resolution_unit_summary_contexts context
  ON context.summary_id=u.summary_id AND context.target_kind<>'detached'
), overlaid(summary_id) AS MATERIALIZED (
 SELECT DISTINCT touched.summary_id FROM touched
 WHERE EXISTS (
  SELECT 1 FROM (
   SELECT persisted_relative_path FROM temp.selected_resolution_overlay_masks WHERE storage_language='rust'
   UNION SELECT persisted_relative_path FROM temp.selected_resolution_content_mounts WHERE storage_language='rust'
  ) overlay WHERE EXISTS (
   SELECT 1 FROM main.resolution_unit_summary_members member
   WHERE member.summary_id=touched.summary_id AND member.rel_path=overlay.persisted_relative_path
  ) OR EXISTS (
   SELECT 1 FROM main.resolution_unit_summary_input_files input
   WHERE input.summary_id=touched.summary_id AND input.rel_path=overlay.persisted_relative_path
  )
 )
)
SELECT candidate.rel_path FROM candidate
WHERE EXISTS (
 SELECT 1 FROM touched
 JOIN main.rust_resolution_unit_summary_inactive_placements placement
  ON placement.summary_id=touched.summary_id AND placement.input_file_ordinal=touched.input_ordinal
 WHERE touched.rel_path=candidate.rel_path AND placement.activation=0
  AND touched.summary_id NOT IN (SELECT summary_id FROM overlaid)
)
AND NOT EXISTS(SELECT 1 FROM selected_rust_unit_members member
 JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=member.summary_id
 WHERE member.rel_path=candidate.rel_path AND context.target_kind<>'detached')
AND NOT EXISTS (
 SELECT 1 FROM touched
 JOIN main.rust_resolution_unit_summary_inactive_placements placement
  ON placement.summary_id=touched.summary_id AND placement.input_file_ordinal=touched.input_ordinal
 WHERE touched.rel_path=candidate.rel_path AND placement.activation<>0
)
AND NOT EXISTS (
 SELECT 1 FROM touched JOIN overlaid USING(summary_id) WHERE touched.rel_path=candidate.rel_path
)
AND NOT EXISTS (
 SELECT 1 FROM touched
 CROSS JOIN main.rust_resolution_unit_summary_gaps gap
  ON gap.summary_id=touched.summary_id
 WHERE touched.rel_path=candidate.rel_path
  AND gap.gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement')
  AND json_extract(gap.detail,'$.path')=candidate.rel_path
)
ORDER BY candidate.rel_path
"#;

pub(crate) fn candidates_sql() -> &'static str {
    static SQL: OnceLock<String> = OnceLock::new();
    SQL.get_or_init(|| format!(r#"
WITH RECURSIVE public_units(unit_key) AS (
 SELECT unit_key FROM selected_rust_unit_summaries WHERE hex(unit_key) IN (SELECT value FROM json_each(?2))
 UNION
 SELECT u.unit_key FROM selected_rust_unit_summaries u
 JOIN main.rust_resolution_unit_summary_dependencies d ON d.summary_id=u.summary_id
 JOIN public_units p ON p.unit_key=d.assigned_key
), scope(summary_id) AS (
 SELECT u.summary_id FROM selected_rust_unit_summaries u
 WHERE u.unit_key IN (SELECT unit_key FROM public_units)
 OR EXISTS(SELECT 1 FROM selected_rust_unit_members m WHERE m.summary_id=u.summary_id AND m.blob_id=?1)
)
SELECT DISTINCT u.summary_id, f.rel_path, mount.blob_id, f.input_value_kind,
       json(context.cfg_atoms)
FROM scope JOIN selected_rust_unit_summaries u USING(summary_id)
JOIN main.rust_resolution_unit_summary_inactive_placements p ON p.summary_id=u.summary_id AND p.activation=0
JOIN main.resolution_unit_summary_input_files f ON f.summary_id=p.summary_id AND f.input_ordinal=p.input_file_ordinal
JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=u.summary_id
LEFT JOIN temp.selected_resolution_mounts mount ON mount.storage_language='rust' AND mount.persisted_relative_path=f.rel_path
WHERE {NON_OVERLAID}
 AND f.input_value_kind<>'absent'
 AND NOT EXISTS(SELECT 1 FROM selected_rust_unit_members m WHERE m.summary_id=u.summary_id AND m.rel_path=f.rel_path)
 AND NOT EXISTS(
  SELECT 1 FROM main.resolution_unit_summary_input_files other
  JOIN main.rust_resolution_unit_summary_inactive_placements ip ON ip.summary_id=other.summary_id AND ip.input_file_ordinal=other.input_ordinal
  WHERE other.summary_id=u.summary_id AND other.rel_path=f.rel_path AND ip.activation<>0
 )
 AND NOT EXISTS(SELECT 1 FROM main.rust_resolution_unit_summary_gaps g WHERE g.summary_id=u.summary_id
  AND g.gap_kind IN ('unknown_activation','unplaced_module','duplicate_placement') AND json_extract(g.detail,'$.path')=f.rel_path)
 AND (f.input_value_kind='no_facts_oid' OR EXISTS(
  SELECT 1 FROM json_each(?3) name JOIN main.rust_identifier_occurrences ident
   ON ident.blob_id=mount.blob_id AND ident.identifier=name.value
  WHERE ident.lang='rust' AND (ident.context_mask & 9)<>0
 ))
ORDER BY u.summary_id, f.rel_path, mount.blob_id
"#))
}

/// Both ordinals below belong to walk occurrences. Inactive placements join
/// through input paths, never through their independently assigned ordinal.
pub(crate) const ANCESTORS_SQL: &str = r#"
WITH RECURSIVE ancestors(route,ordinal,parent,declaring_path,kind,surface,depth,visited) AS (
 SELECT placement_ordinal,placement_ordinal,parent_placement_ordinal,declaring_path,source_site_kind,source_site_surface_ordinal,0,
        ','||placement_ordinal||','
 FROM main.rust_resolution_unit_summary_walk_occurrences INDEXED BY rust_summary_walk_occurrences_by_path_role
 WHERE summary_id=?1 AND rel_path=?2 AND path_role IN ('declared','include') AND activation=0
 UNION ALL
 SELECT a.route,w.placement_ordinal,w.parent_placement_ordinal,w.declaring_path,w.source_site_kind,w.source_site_surface_ordinal,a.depth+1,
        a.visited||w.placement_ordinal||','
 FROM ancestors a JOIN main.rust_resolution_unit_summary_walk_occurrences w ON w.summary_id=?1 AND w.placement_ordinal=a.parent
 WHERE a.depth<256 AND instr(a.visited,','||w.placement_ordinal||',')=0
)
SELECT a.route,a.kind,p.cfg_condition,a.parent,a.depth
FROM ancestors a
LEFT JOIN temp.selected_resolution_mounts mount ON mount.storage_language='rust' AND mount.persisted_relative_path=a.declaring_path
LEFT JOIN main.surface_sets sets ON sets.blob_id=mount.blob_id AND sets.list_digest=?3
LEFT JOIN main.surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=2 AND ids.surface_ordinal=a.surface AND a.kind='module_declaration'
LEFT JOIN main.source_rust_declaration_properties p ON p.blob_id=mount.blob_id AND p.declaration_id=ids.dense_id
ORDER BY a.route,a.depth
"#;

pub(crate) const SITES_SQL: &str = r#"
WITH names(name) AS (
 SELECT value FROM json_each(?2)
 UNION SELECT bound_name FROM source_rust_import_targets
 WHERE blob_id=?1 AND imported_name IN (SELECT value FROM json_each(?2))
), nominated(site,name) AS (
 SELECT reference_source_site,terminal_spelling FROM resolution_root_route_segments JOIN names ON name=terminal_spelling WHERE blob_id=?1 AND reference_source_site IS NOT NULL
 UNION
 SELECT s.site,i.spelling FROM resolution_sites s
 JOIN resolution_reference_lookup_identities r ON r.blob_id=s.blob_id AND r.semantic_key=s.site
 JOIN resolution_identities i ON i.id=r.identity_id JOIN names n ON n.name=i.spelling
 WHERE s.blob_id=?1 AND s.role=0
 UNION
 SELECT p.start_node,i.spelling FROM resolution_paths p
 JOIN resolution_identities i ON i.id=p.end_lead_identity JOIN names n ON n.name=i.spelling
 WHERE p.blob_id=?1
 UNION
 SELECT q.reference,i.spelling FROM resolution_qualified_routes q
 JOIN resolution_identities i ON i.id=q.source_lookup JOIN names n ON n.name=i.spelling
 WHERE q.blob_id=?1
)
SELECT DISTINCT s.site,s.site_kind,s.namespace,s.start_byte,s.unqualified,n.name,json(c.cfg_condition)
FROM nominated n JOIN resolution_sites s ON s.blob_id=?1 AND s.site=n.site AND s.role=0 AND s.site_kind IS NOT NULL -- a synthetic reference publishes no site
LEFT JOIN resolution_rust_reference_contexts c ON c.blob_id=s.blob_id AND c.semantic_key=s.site
ORDER BY s.site,n.name
"#;

/// Bare qualified callers can retain their first Type prefix as a local
/// semantic rather than a shared recipe, so the materialized route projection
/// omits them. Recover that exact prefix through the persisted lookup bridge,
/// then read the remaining normalized path symbols. Unknown symbols retain an
/// undecided route instead of becoming a shorter, apparently exact path.
pub(crate) const QUALIFIED_ROUTE_SQL: &str = r#"
WITH segments(path_key,position,segment) AS (
 SELECT segment.path_key,segment.position,segment.segment
 FROM resolution_root_route_segments terminal
 JOIN resolution_root_route_segments segment ON segment.blob_id=terminal.blob_id
  AND segment.path_key=terminal.path_key AND segment.position<terminal.position
 WHERE terminal.blob_id=?1 AND terminal.reference_source_site=?2
 UNION
 SELECT path.path,symbol.key-1,
  CASE WHEN symbol.value->>1 IS NOT NULL THEN shared.spelling
       WHEN symbol.value->>0=reference.prefix THEN prefix.spelling END
 FROM resolution_paths path
 CROSS JOIN resolution_sites reference ON reference.blob_id=path.blob_id AND reference.site=?2 AND reference.role=0
 CROSS JOIN resolution_reference_lookup_identities bridge ON bridge.blob_id=reference.blob_id AND bridge.semantic_key=reference.site
 CROSS JOIN resolution_identities prefix ON prefix.id=bridge.identity_id AND prefix.namespace=?3
 CROSS JOIN json_each(path.end_fixed_key) symbol
 LEFT JOIN resolution_identities shared ON shared.id=symbol.value->>1
 WHERE path.blob_id=?1 AND path.start_node=?2 AND path.end_node=-1
  AND symbol.key>0 AND symbol.key<json_array_length(path.end_fixed_key)-2
  AND EXISTS(SELECT 1 FROM resolution_qualified_routes qualified
             WHERE qualified.blob_id=path.blob_id AND qualified.reference=?2
               AND path.root_terminal IN (qualified.source_lookup,qualified.lookup))
  AND NOT EXISTS(SELECT 1 FROM resolution_root_route_segments terminal
                 WHERE terminal.blob_id=?1 AND terminal.reference_source_site=?2)
)
SELECT path_key,segment FROM segments ORDER BY path_key,position
"#;
pub(crate) const ACTIVE_OWN_MODULE_SQL: &str = "SELECT EXISTS(SELECT 1 FROM temp.rust_unit_summary_placements WHERE summary_id=?1 AND module_path=?2) AND EXISTS(SELECT 1 FROM selected_rust_unit_members WHERE summary_id=?1 AND blob_id=?3)";

/// A named dependency is evidence only when its workspace unit is published
/// and no local import/module can replace the extern-prelude head.
pub(crate) const EXTERN_DEPENDENCY_SQL: &str = r#"
SELECT DISTINCT dep.summary_id,
 EXISTS(SELECT 1 FROM temp.rust_unit_summary_placements placement
        WHERE placement.summary_id=dep.summary_id AND placement.module_path=?4)
FROM main.rust_resolution_unit_summary_dependencies dependency
CROSS JOIN selected_rust_unit_summaries dep ON dep.unit_key=dependency.assigned_key
WHERE dependency.summary_id=?1 AND dependency.extern_name=?2 AND dependency.availability='published'
 AND NOT EXISTS(SELECT 1 FROM source_rust_import_targets WHERE blob_id=?3 AND bound_name=?2)
 AND NOT EXISTS(SELECT 1 FROM source_rust_module_declarations WHERE blob_id=?3 AND module_name=?2)
ORDER BY dep.summary_id
"#;

pub(crate) const MACRO_SITE_SQL: &str = "SELECT EXISTS(SELECT 1 FROM source_rust_macro_invocations WHERE blob_id=?1 AND start_byte<=?2 AND end_byte>=?2 AND macro_name=?3)";

pub(crate) const SHADOW_SQL: &str = r#"
WITH eligible AS (
 SELECT props.declaration_kind,props.nearest_declaration_boundary,d.lexical_kind,definition.namespace AS declaration_namespace
 FROM source_declarations d
 LEFT JOIN source_rust_declaration_properties props ON props.blob_id=d.blob_id AND props.declaration_id=d.declaration_id
 LEFT JOIN source_native_declaration_bridges bridge ON bridge.blob_id=d.blob_id AND bridge.declaration_id=d.declaration_id
 LEFT JOIN resolution_sites definition ON definition.blob_id=bridge.blob_id AND definition.site=bridge.source_site AND definition.role=1
 WHERE d.blob_id=?1
 AND (d.lexical_identifier=?2 OR EXISTS(
  SELECT 1 FROM source_declaration_units owner JOIN code_units unit ON unit.blob_id=owner.blob_id AND unit.unit_key=owner.unit_key
  WHERE owner.blob_id=d.blob_id AND owner.declaration_id=d.declaration_id AND unit.identifier=?2
 ))
 AND COALESCE(props.cfg_condition,'always')='always'
 AND NOT EXISTS(SELECT 1 FROM source_imports imp WHERE imp.blob_id=d.blob_id AND imp.declaration_occurrence_id=d.occurrence_id)
 AND NOT EXISTS(
  SELECT 1 FROM source_rust_item_contexts enclosing
  WHERE enclosing.blob_id=d.blob_id AND enclosing.owner_declaration_id IS NOT d.declaration_id
   AND enclosing.start_byte<=d.start_byte AND enclosing.end_byte>=d.end_byte
   AND NOT (enclosing.start_byte<=?3 AND enclosing.end_byte>=?3)
 )
)
SELECT EXISTS(SELECT 1 FROM eligible WHERE ?4 IN (?5,?6)
         AND ((declaration_kind IN (6,7) AND lexical_kind IS NOT 'block_local_item')
              OR lexical_kind IN ('parameter','receiver_parameter'))),
       EXISTS(SELECT 1 FROM eligible WHERE nearest_declaration_boundary=0
         AND lexical_kind IS NOT 'block_local_item'
         AND (declaration_namespace=?4 OR (declaration_namespace IN (?5,?6) AND ?4 IN (?5,?6))))
"#;

/// A local binding shadows only where the persisted lexical graph resolves it.
/// Source item contexts do not describe sibling expression-block lifetimes.
pub(crate) const LOCAL_SHADOW_SQL: &str = r#"
SELECT EXISTS(
 SELECT 1 FROM resolution_paths path
 JOIN resolution_sites definition ON definition.blob_id=path.blob_id AND definition.site=path.end_node AND definition.role=1
 JOIN source_native_declaration_bridges bridge ON bridge.blob_id=definition.blob_id AND bridge.source_site=definition.site
 JOIN source_declarations d ON d.blob_id=bridge.blob_id AND d.declaration_id=bridge.declaration_id
 LEFT JOIN source_rust_declaration_properties props ON props.blob_id=d.blob_id AND props.declaration_id=d.declaration_id
 WHERE path.blob_id=?1 AND path.start_node=?2 AND path.end_node>=0
 AND d.lexical_kind IN ('local_variable','pattern_variable','block_local_item')
 AND COALESCE(props.cfg_condition,'always')='always'
 AND NOT EXISTS(SELECT 1 FROM source_imports imp WHERE imp.blob_id=d.blob_id AND imp.declaration_occurrence_id=d.occurrence_id)
)
"#;

/// Canonical conjunctions keep route choice independent of walk order.
fn normalized_all(conditions: impl IntoIterator<Item = RustCfgCondition>) -> RustCfgCondition {
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgInstruction;
    let mut parts = std::collections::BTreeSet::new();
    for condition in conditions {
        let mut stack: Vec<Vec<RustCfgCondition>> = Vec::new();
        for instruction in condition.instructions() {
            match instruction {
                RustCfgInstruction::All(count) => {
                    assert!(stack.len() >= count);
                    let operands = stack.split_off(stack.len() - count);
                    stack.push(operands.into_iter().flatten().collect());
                }
                RustCfgInstruction::Any(count) => {
                    assert!(stack.len() >= count);
                    let operands = stack.split_off(stack.len() - count);
                    let mut instructions = Vec::new();
                    for operand in operands {
                        instructions.extend(RustCfgCondition::conjunction(operand).instructions());
                    }
                    instructions.push(RustCfgInstruction::Any(count));
                    stack.push(vec![RustCfgCondition::Expression(
                        instructions.into_boxed_slice(),
                    )]);
                }
                RustCfgInstruction::Not => {
                    let operand = stack.pop().expect("valid persisted cfg stack");
                    let mut instructions = RustCfgCondition::conjunction(operand).instructions();
                    instructions.push(RustCfgInstruction::Not);
                    stack.push(vec![RustCfgCondition::Expression(
                        instructions.into_boxed_slice(),
                    )]);
                }
                RustCfgInstruction::Atom(atom) => stack.push(vec![RustCfgCondition::Atom(atom)]),
                other => stack.push(vec![RustCfgCondition::Expression(
                    vec![other].into_boxed_slice(),
                )]),
            }
        }
        assert_eq!(stack.len(), 1, "valid persisted cfg expression");
        parts.extend(stack.pop().expect("one expression"));
    }
    RustCfgCondition::conjunction(parts)
}

/// The Boolean cfg solver deliberately treats atoms independently. Module
/// advisories also obey Rust's disjoint built-in Unix and Windows families.
fn impossible_module_site(condition: &RustCfgCondition) -> bool {
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgInstruction;
    let families = RustCfgCondition::Expression(
        vec![
            RustCfgInstruction::Atom("unix".to_owned()),
            RustCfgInstruction::Atom("windows".to_owned()),
            RustCfgInstruction::All(2),
            RustCfgInstruction::Not,
        ]
        .into_boxed_slice(),
    );
    brokk_bifrost_rust::cfg::is_unsatisfiable(&RustCfgCondition::conjunction([
        condition.clone(),
        families,
    ]))
}

fn module_conditions(
    conn: &rusqlite::Connection,
    summary: i64,
    path: &str,
    atoms: &str,
) -> Result<std::collections::BTreeSet<RustCfgCondition>> {
    let atoms = serde_json::from_str(atoms)
        .map_err(|e| StoreError::new(format!("inactive module cfg atoms: {e}")))?;
    let digest = super::super::super::surface_relations::surface_list_digest("rust");
    let mut routes = std::collections::BTreeMap::<i64, (Vec<RustCfgCondition>, bool, bool)>::new();
    for row in conn.prepare_cached(ANCESTORS_SQL)?.query_map(
        params![summary, path, digest.as_slice()],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<i64>>(3)?,
            ))
        },
    )? {
        let (route, kind, cfg, parent) = row?;
        let state = routes.entry(route).or_default();
        if parent.is_none() {
            state.2 = true;
        }
        if kind == "module_declaration" {
            if let Some(cfg) = cfg {
                state.0.push(
                    brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition(&cfg)
                        .expect("persisted declaration cfg"),
                );
            } else {
                state.1 = true;
            }
        }
    }
    let conditions = routes
        .into_values()
        .filter(|(_, missing, root)| !missing && *root)
        .map(|(mut cfg, _, _)| {
            cfg.sort();
            cfg.dedup();
            normalized_all(cfg)
        })
        .filter(|cfg| {
            !impossible_module_site(cfg)
                && brokk_bifrost_rust::cfg::crate_activation(&atoms, cfg)
                    == RustSelectedActivation::Inactive
        })
        .collect::<std::collections::BTreeSet<_>>();
    Ok(conditions)
}

fn target_condition(conn: &rusqlite::Connection, blob: i64, site: i64) -> Result<RustCfgCondition> {
    let conditions = conn
        .prepare_cached(BASE_TARGET_ACTIVATION_SQL)?
        .query_map(params![blob, site], |row| row.get::<_, String>(0))?
        .map(|row| {
            row.map(|encoded| {
                brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition(&encoded)
                    .expect("persisted target cfg")
            })
        })
        .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()?;
    if conditions.is_empty() || conditions.contains(&RustCfgCondition::Always) {
        return Ok(RustCfgCondition::Always);
    }
    if conditions.len() == 1 {
        return Ok(conditions.into_iter().next().expect("one target condition"));
    }
    let mut instructions = conditions
        .iter()
        .flat_map(RustCfgCondition::instructions)
        .collect::<Vec<_>>();
    instructions
        .push(brokk_bifrost_core::analyzer::rust_facts::RustCfgInstruction::Any(conditions.len()));
    Ok(RustCfgCondition::Expression(
        instructions.into_boxed_slice(),
    ))
}

pub(crate) fn missing_facts_advisory(
    conn: &rusqlite::Connection,
    summary: i64,
    path: &str,
    atoms: &str,
    target_cfg: &RustCfgCondition,
) -> Result<Option<crate::analyzer::resolution::reference_vocabulary::InactiveCfgSite>> {
    Ok(module_conditions(conn, summary, path, atoms)?
        .into_iter()
        .find(|module| {
            !impossible_module_site(&normalized_all([target_cfg.clone(), module.clone()]))
        })
        .map(
            |condition| crate::analyzer::resolution::reference_vocabulary::InactiveCfgSite {
                file: path.to_owned(),
                line: None,
                cfg_predicate: condition.to_string(),
            },
        ))
}

impl RustReverseQueries<'_, '_, '_> {
    #[expect(
        clippy::disallowed_methods,
        reason = "#15167: persisted inactive-module advisory reads"
    )]
    pub(super) fn inactive_module_sites(
        &self,
        target: &CodeUnit,
        definition: SemanticId,
        candidates: &RustReverseCandidateSet,
        request: RustReverseRequest,
        sources: &mut HashMap<ProjectFile, Option<(String, Vec<usize>)>>,
    ) -> Result<Option<Vec<crate::analyzer::resolution::reference_vocabulary::InactiveCfgSite>>>
    {
        if self.cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(inputs) = self
            .selected
            .inactive_module_files(target, definition, candidates)?
        else {
            return Ok(Some(Vec::new()));
        };
        let InactiveFiles {
            paths: files,
            names,
            blob: target_blob,
            site,
        } = inputs;
        let blob = target_blob;
        let conn = self.selected.ready.inventory.connection();
        let connection = conn;
        let target_cfg = target_condition(conn, target_blob, site)?;
        let formal_arities = if request == RustReverseRequest::CallSites {
            let arities = connection
                .prepare_cached(CALL_ARITY_SQL)?
                .query_map(
                    params![
                        definition.ordinal().map(i64::from),
                        definition.local_key().map(i64::from)
                    ],
                    |row| Ok((row.get::<_, Option<usize>>(0)?, row.get::<_, bool>(1)?)),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if arities.is_empty() || arities.iter().any(|(arity, _)| arity.is_none()) {
                None
            } else {
                Some(
                    serde_json::to_string(
                        &arities
                            .iter()
                            .map(|(arity, receiver)| {
                                (
                                    arity.expect("known formal inventory"),
                                    usize::from(*receiver),
                                )
                            })
                            .collect::<Vec<_>>(),
                    )
                    .expect("arity pairs serialize as JSON"),
                )
            }
        } else {
            None
        };

        let member_target = conn
            .prepare_cached(MEMBER_OWNER_SITE_SQL)?
            .query_map(params![blob, site], |row| row.get::<_, Option<i64>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .any(|site| site.is_some());
        let mut result = Vec::new();
        for (summary, path, blob, kind, atoms) in files {
            if self.cancellation.is_cancelled() {
                return Ok(None);
            }
            let file = ProjectFile::new(self.selected.ready.project.root(), &path);
            if self
                .advisory_admitted
                .is_some_and(|admitted| !admitted.contains(&file))
            {
                continue;
            }
            if kind == "no_facts_oid" {
                if let Some(site) =
                    missing_facts_advisory(conn, summary, &path, &atoms, &target_cfg)?
                {
                    result.push(site);
                }
                continue;
            }
            let conditions = module_conditions(conn, summary, &path, &atoms)?;
            if conditions.is_empty() {
                continue;
            }
            let Some(blob) = blob else {
                continue;
            };
            let sites = conn
                .prepare_cached(SITES_SQL)?
                .query_map(params![blob, names], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, bool>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Option<String>>(6)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (site, kind, namespace, start, unqualified, name, cfg) in sites {
                if target.is_callable()
                    && !member_target
                    && kind == Some(site_kind_code(ResolutionSiteKind::MemberReference))
                {
                    continue;
                }

                let mut routes = std::collections::BTreeMap::<i64, Vec<Option<String>>>::new();
                for route in conn.prepare_cached(QUALIFIED_ROUTE_SQL)?.query_map(
                    params![blob, site, namespace_code(ResolutionNamespace::Type)],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?)),
                )? {
                    let (route, segment) = route?;
                    routes.entry(route).or_default().push(segment);
                }
                let mut all_wrong = !routes.is_empty();
                for segments in routes.into_values() {
                    let Some(segments) = segments.into_iter().collect::<Option<Vec<_>>>() else {
                        all_wrong = false;
                        continue;
                    };
                    if segments == ["self"]
                        && conn.prepare_cached(SHADOW_SQL)?.query_row(
                            params![
                                blob,
                                name,
                                start,
                                namespace,
                                namespace_code(ResolutionNamespace::Value),
                                namespace_code(ResolutionNamespace::Callable)
                            ],
                            |row| row.get::<_, bool>(1),
                        )?
                    {
                        continue;
                    }
                    let module = segments.join("::");
                    let wrong = if segments.first().is_some_and(|head| head == "crate") {
                        conn.prepare_cached(ACTIVE_OWN_MODULE_SQL)?
                            .query_row(params![summary, module, target_blob], |row| {
                                row.get::<_, bool>(0)
                            })?
                            && !candidates.names.iter().any(|(unit, path, spelling)| {
                                *unit == summary && *path == module && *spelling == name
                            })
                    } else if let Some(head) = segments.first() {
                        let dep_module = if segments.len() == 1 {
                            "crate".to_owned()
                        } else {
                            format!("crate::{}", segments[1..].join("::"))
                        };
                        let deps = conn
                            .prepare_cached(EXTERN_DEPENDENCY_SQL)?
                            .query_map(params![summary, head, blob, dep_module], |row| {
                                Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?))
                            })?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        !deps.is_empty()
                            && deps.into_iter().all(|(unit, active)| {
                                active
                                    && !candidates.names.iter().any(
                                        |(candidate, path, spelling)| {
                                            *candidate == unit
                                                && *path == dep_module
                                                && *spelling == name
                                        },
                                    )
                            })
                    } else {
                        false
                    };
                    all_wrong &= wrong;
                }
                if all_wrong {
                    continue;
                }

                if target.is_macro()
                    && !conn
                        .prepare_cached(MACRO_SITE_SQL)?
                        .query_row(params![blob, start, name], |row| row.get::<_, bool>(0))?
                {
                    continue;
                }

                if request == RustReverseRequest::CallSites
                    && target.is_callable()
                    && kind != Some(site_kind_code(ResolutionSiteKind::CallableReference))
                    && !(member_target
                        && kind == Some(site_kind_code(ResolutionSiteKind::MemberReference)))
                {
                    continue;
                }
                if request==RustReverseRequest::CallSites && target.is_callable() && conn.prepare_cached(CALL_SHAPE_SQL)?.query_row(params![
                        path, site, formal_arities,
                        site_kind_code(ResolutionSiteKind::CallableReference),
                        site_kind_code(ResolutionSiteKind::MemberReference),
                        namespace_code(ResolutionNamespace::Callable),
                        super::super::super::resolution_prepare::resolution_rows::code(
                            brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_ENGINE_RULE_KINDS,
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionEngineRuleKind::ArgumentCoercionFilter,
                        ),
                        super::super::super::source_facts::provenance_code(
                            brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance::PrimaryNode,
                        ),
                        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::QualifiedReference),
                        gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                            ResolutionGapKind::UnsupportedCallApplicability,
                        )),
                        site_kind_code(ResolutionSiteKind::ValueReference),
                        site_kind_code(ResolutionSiteKind::UnsupportedExpression),
                        site_kind_code(ResolutionSiteKind::UnsupportedRoute),
                        site_kind_code(ResolutionSiteKind::SyntheticReference),
                    ], |row| row.get::<_, bool>(0)).optional()? == Some(false) { continue; }
                if unqualified
                    && conn
                        .prepare_cached(LOCAL_SHADOW_SQL)?
                        .query_row(params![blob, site], |row| row.get::<_, bool>(0))?
                {
                    continue;
                }
                if unqualified
                    && conn.prepare_cached(SHADOW_SQL)?.query_row(
                        params![
                            blob,
                            name,
                            start,
                            namespace,
                            namespace_code(ResolutionNamespace::Value),
                            namespace_code(ResolutionNamespace::Callable)
                        ],
                        |r| r.get::<_, bool>(0),
                    )?
                {
                    continue;
                }
                let site_cfg = cfg
                    .map(|cfg| {
                        super::super::super::resolution_prepare::rust_authority::decode_cfg(&cfg)
                    })
                    .transpose()?
                    .unwrap_or(RustCfgCondition::Always);
                if let Some(condition) = conditions
                    .iter()
                    .map(|module| normalized_all([module.clone(), site_cfg.clone()]))
                    .find(|cfg| {
                        !impossible_module_site(&normalized_all([target_cfg.clone(), cfg.clone()]))
                    })
                {
                    result.push(
                        crate::analyzer::resolution::reference_vocabulary::InactiveCfgSite {
                            file: path.clone(),
                            line: self
                                .selected
                                .resolve_site_line(sources, &file, blob, site)?,
                            cfg_predicate: condition.to_string(),
                        },
                    );
                }
            }
        }
        result.sort();
        result.dedup();
        Ok(Some(result))
    }
}

pub(super) struct InactiveFiles {
    pub(super) paths: Vec<(i64, String, Option<i64>, String, String)>,
    names: String,
    blob: i64,
    site: i64,
}
impl SelectedResolutionOperation<'_, '_> {
    #[expect(
        clippy::disallowed_methods,
        reason = "#15167: path-scoped inactive input activity"
    )]
    pub(super) fn inactive_rust_paths<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a str>,
    ) -> Result<HashSet<String>> {
        if !self.has_inactive_rust_placements()? {
            return Ok(HashSet::default());
        }
        let paths = paths.into_iter().collect::<std::collections::BTreeSet<_>>();
        if paths.is_empty() {
            return Ok(HashSet::default());
        }
        Ok(self
            .ready
            .inventory
            .connection()
            .prepare_cached(INACTIVE_PATHS_SQL)?
            .query_map(
                [serde_json::to_string(&paths).expect("candidate paths JSON")],
                |row| row.get::<_, String>(0),
            )?
            .collect::<rusqlite::Result<HashSet<_>>>()?)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#15167: one inactive-placement probe per operation"
    )]
    pub(super) fn has_inactive_rust_placements(&self) -> Result<bool> {
        let conn = self.ready.inventory.connection();
        let present = match self.has_inactive_rust_placements.get() {
            Some(value) => *value,
            None => {
                let value = conn
                    .prepare_cached(presence_sql())?
                    .query_row([], |row| row.get::<_, bool>(0))?;
                self.has_inactive_rust_placements
                    .set(value)
                    .expect("operation memo initialized once");
                value
            }
        };
        Ok(present)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#15167: indexed inactive-module inputs"
    )]
    pub(super) fn inactive_module_files(
        &self,
        target: &CodeUnit,
        definition: SemanticId,
        candidates: &RustReverseCandidateSet,
    ) -> Result<Option<InactiveFiles>> {
        let conn = self.ready.inventory.connection();
        if !self.has_inactive_rust_placements()? {
            return Ok(None);
        }
        let Some((blob, site)) = conn
            .prepare_cached(DEFINITION_SITE_SQL)?
            .query_row(
                params![
                    definition.ordinal().map(i64::from),
                    definition.local_key().map(i64::from)
                ],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?
        else {
            return Ok(None);
        };
        let owner_sites = conn
            .prepare_cached(MEMBER_OWNER_SITE_SQL)?
            .query_map(params![blob, site], |row| row.get::<_, Option<i64>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        let source_path = crate::path_utils::rel_path_string(target.source());
        let mut exporters = Vec::new();
        let mut export_stmt = conn.prepare_cached(EXPORTS_SQL)?;
        for exposed_site in std::iter::once(site).chain(owner_sites) {
            exporters.extend(
                export_stmt
                    .query_map(params![blob, exposed_site, &source_path], |r| {
                        Ok((r.get::<_, Vec<u8>>(1)?, r.get::<_, String>(5)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
            );
        }
        if target.kind() == brokk_bifrost_core::analyzer::model::CodeUnitType::Class {
            exporters.extend(
                conn.prepare_cached(SAME_BLOB_TYPE_EXPORTS_SQL)?
                    .query_map(
                        params![blob, target.identifier(), site, &source_path],
                        |r| Ok((r.get::<_, Vec<u8>>(1)?, r.get::<_, String>(5)?)),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
            );
        }
        let mut keys = exporters
            .into_iter()
            .filter(|(_, visibility)| visibility == "public")
            .map(|(key, _)| key.iter().map(|b| format!("{b:02X}")).collect::<String>())
            .collect::<Vec<_>>();
        keys.sort();
        keys.dedup();
        let mut names = candidates
            .names
            .iter()
            .map(|(_, _, name)| name.clone())
            .collect::<Vec<_>>();
        names.push(target.identifier().to_owned());
        names.sort();
        names.dedup();
        let names = serde_json::to_string(&names).expect("candidate names JSON");
        let files = conn
            .prepare_cached(candidates_sql())?
            .query_map(
                params![
                    blob,
                    serde_json::to_string(&keys).expect("export keys JSON"),
                    names
                ],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(InactiveFiles {
            paths: files,
            names,
            blob,
            site,
        }))
    }
}
