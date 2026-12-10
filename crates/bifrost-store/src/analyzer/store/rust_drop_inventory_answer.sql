-- One selected owning crate. Every arm is restricted by the selected unit key.
-- The reader folds rows in this order and never retains a crate-sized index.
-- Topology positions 3 and 6 stay NULL: the fold hashes no header column, and
-- its lifecycle check reads the selected summary. Closure of the expected
-- member set is the caller's Current verdict, not a row of this statement.
WITH selected AS NOT MATERIALIZED (
  SELECT u.summary_id, u.unit_key,
         u.workspace_id, u.lang, u.generation, u.revision,
         s.summary_digest,
         s.complete AS summary_complete, s.publication_state AS summary_state,
         COALESCE(c.inventory_complete, 0) AS context_complete
  FROM selected_rust_unit_summaries AS u
  JOIN resolution_unit_summaries AS s ON s.summary_id = u.summary_id
  LEFT JOIN rust_resolution_unit_summary_contexts AS c ON c.summary_id = u.summary_id
  WHERE u.unit_key = ?1
), members AS NOT MATERIALIZED (
  SELECT m.summary_id, m.member_ordinal, m.rel_path, blob.id AS blob_id,
         blob.blob_oid, f.publication_state AS source_state,
         (blob.id IS NULL OR live.file_version_id IS NULL OR live.blob_oid <> blob.blob_oid) AS live_mismatch,
         i.facts_version,
         census.census_version, census.impl_count, census.boundary_count,
         (SELECT count(*) FROM source_rust_impl_items AS impl
          WHERE impl.blob_id = blob.id) AS actual_impl_count,
         (SELECT count(*) FROM source_rust_impl_census_boundaries AS boundary
          WHERE boundary.blob_id = blob.id) AS actual_boundary_count
  FROM selected AS s
  CROSS JOIN resolution_unit_summary_members AS m ON m.summary_id = s.summary_id
  LEFT JOIN blobs AS blob ON blob.id = (
      SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment
      WHERE attachment.summary_id=m.summary_id AND attachment.member_ordinal=m.member_ordinal
    )
  LEFT JOIN workspace_file_versions AS live
    ON live.workspace_id = s.workspace_id AND live.lang = s.lang
   AND live.generation = s.generation AND live.rel_path = m.rel_path
   AND live.input_kind = 'source' AND live.valid_from <= s.revision
   AND (live.valid_until IS NULL OR s.revision < live.valid_until)
  LEFT JOIN source_fact_manifests AS f ON f.blob_id = blob.id
  LEFT JOIN source_rust_item_manifests AS i ON i.blob_id = blob.id
  LEFT JOIN source_rust_impl_census_files AS census ON census.blob_id = blob.id
), pairs AS NOT MATERIALIZED (
  SELECT subject.summary_id, subject.member_ordinal,
         subject.owner_module_path, subject.relation_surface_ordinal,
         subject.impl_declaration_surface_ordinal,
         (SELECT dense_id FROM temp.surface_dense WHERE blob_id=(SELECT blob_id FROM temp.selected_rust_unit_members WHERE summary_id=subject.summary_id AND member_ordinal=subject.member_ordinal) AND id_space=2 AND surface_ordinal=subject.impl_declaration_surface_ordinal) AS impl_declaration_id, subject.endpoint_state AS subject_state,
         subject.unresolved_spelling AS subject_spelling,
         subject.unresolved_reason AS subject_reason,
         subject.target_unit_key AS subject_unit,
         subject.target_module_path AS subject_module,
         subject_identity.identity_digest AS subject_identity,
         subject_kind.declaration_kind AS subject_kind,
         trait.endpoint_state AS trait_state,
         trait_identity.identity_digest AS trait_identity,
         trait.target_unit_key AS trait_unit, trait.target_module_path AS trait_module
  FROM selected AS s
  CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface AS subject
    INDEXED BY rust_resolution_unit_summary_trait_endpoints_surface_impl
    ON subject.summary_id = s.summary_id
  LEFT JOIN rust_resolution_unit_summary_trait_endpoints_surface AS trait
    ON trait.summary_id = subject.summary_id
   AND trait.member_ordinal = subject.member_ordinal
   AND trait.owner_module_path = subject.owner_module_path
   AND trait.relation_surface_ordinal = subject.relation_surface_ordinal
   AND trait.endpoint_role = 'trait'
  LEFT JOIN resolution_identities AS subject_identity
    ON subject_identity.id = subject.target_identity_id
  LEFT JOIN resolution_identities AS trait_identity
    ON trait_identity.id = trait.target_identity_id
  LEFT JOIN selected_rust_unit_summaries AS target_unit
    ON target_unit.unit_key = subject.target_unit_key
  LEFT JOIN rust_resolution_unit_summary_exports_surface AS target_export
    ON target_export.summary_id = target_unit.summary_id
   AND target_export.identity_id = subject.target_identity_id
   AND target_export.origin = 'declaration'
  LEFT JOIN main.resolution_unit_summary_members AS target_member
    ON target_member.summary_id = target_unit.summary_id
   AND target_member.member_ordinal = target_export.declaration_member_ordinal
  LEFT JOIN resolution_rust_declaration_authorities AS target_authority
    INDEXED BY resolution_rust_declaration_authorities_source_site
    ON target_authority.blob_id = (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=target_member.summary_id AND attachment.member_ordinal=target_member.member_ordinal)
   AND target_authority.source_site = (SELECT dense_id FROM temp.surface_dense WHERE blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=target_member.summary_id AND attachment.member_ordinal=target_member.member_ordinal) AND id_space=0 AND surface_ordinal=target_export.declaration_site_surface_ordinal)
  LEFT JOIN source_rust_declaration_properties AS subject_kind
    ON subject_kind.blob_id = (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=target_member.summary_id AND attachment.member_ordinal=target_member.member_ordinal)
   AND subject_kind.declaration_id = target_authority.declaration
  WHERE subject.endpoint_role = 'subject'
), macro_names AS NOT MATERIALIZED (
  -- Names a member crate defines with macro_rules!/macro; a certified standard
  -- macro name must not be one of them (#13259).
  SELECT CASE WHEN unit.identifier LIKE 'r#%' THEN substr(unit.identifier, 3) ELSE unit.identifier END AS name
  FROM members AS m
  JOIN source_rust_macro_definitions AS definition ON definition.blob_id = m.blob_id
  JOIN source_declaration_units AS mapping
    ON mapping.blob_id = definition.blob_id AND mapping.declaration_id = definition.declaration_id
  JOIN code_units AS unit ON unit.blob_id = mapping.blob_id AND unit.unit_key = mapping.unit_key
), macro_environment AS NOT MATERIALIZED (
  -- 1 when something other than the invocation's own path could rebind a
  -- standard macro name in this crate: a prelude other than std, an inner
  -- attribute that changes the prelude or the item set, an extern crate or
  -- #[macro_use] route, a module named like a standard crate, or a macro definition with no named code unit.
  SELECT (
    NOT EXISTS (SELECT 1 FROM selected AS s
                JOIN rust_resolution_unit_summary_contexts AS c ON c.summary_id = s.summary_id
                WHERE c.prelude = 'std')
    OR EXISTS (SELECT 1 FROM members AS m
               JOIN source_rust_inner_attributes AS a ON a.blob_id = m.blob_id
               WHERE a.name IN ('no_implicit_prelude', 'no_core', 'no_std', 'cfg_attr'))
    OR EXISTS (SELECT 1 FROM members AS m
               JOIN rust_import_targets AS t ON t.blob_id = m.blob_id
               WHERE t.is_extern_crate <> 0 OR t.is_macro_use <> 0)
    OR EXISTS (SELECT 1 FROM members AS m
               JOIN source_rust_module_declarations AS d ON d.blob_id = m.blob_id
               WHERE d.macro_use <> 0
                  OR d.module_name IN ('std', 'core', 'alloc'))
    OR EXISTS (SELECT 1 FROM members AS m
               JOIN source_rust_macro_definitions AS definition ON definition.blob_id = m.blob_id
               WHERE NOT EXISTS (SELECT 1 FROM source_declaration_units AS mapping
                                 JOIN code_units AS unit
                                   ON unit.blob_id = mapping.blob_id AND unit.unit_key = mapping.unit_key
                                 WHERE mapping.blob_id = definition.blob_id
                                   AND mapping.declaration_id = definition.declaration_id))
  ) AS open
)
SELECT 0 AS row_kind,
       s.unit_key, s.summary_digest, NULL,
       s.summary_complete, s.summary_state, NULL,
       s.summary_state, s.context_complete,
       (SELECT json_group_array(json_array(target.module_path, hex(identity.identity_digest)))
        FROM rust_resolution_unit_summary_exports_surface AS target
        JOIN resolution_identities AS identity ON identity.id = target.identity_id
        WHERE target.summary_id = s.summary_id
          AND target.origin = 'declaration' AND target.namespace = 'type'),
       NULL, NULL, NULL, NULL
FROM selected AS s
UNION ALL
SELECT 1, m.rel_path, hex(m.blob_oid), m.source_state,
       m.facts_version, m.census_version, m.impl_count,
       m.actual_impl_count, m.boundary_count,
       (SELECT count(*) FROM rust_resolution_unit_summary_binding_completeness AS b
        WHERE b.summary_id = m.summary_id AND b.member_ordinal = m.member_ordinal
          AND b.complete = 0), m.actual_boundary_count, m.live_mismatch, NULL, NULL
FROM members AS m
UNION ALL
SELECT 2, m.rel_path, hex(m.blob_oid), b.ordinal, b.kind, b.start_byte,
       b.macro_absolute, b.macro_shadow_possible, json(b.macro_path),
       CASE WHEN b.kind = 0 THEN
         (SELECT open FROM macro_environment)
         -- The uncorrelated RHS builds one indexed name set for the crate.
         OR COALESCE(json_extract(b.macro_path, '$[#-1]') IN (SELECT name FROM macro_names), 0)
         -- A Cargo dependency can own a standard-looking extern-prelude root
         -- without any source import, including a renamed path dependency.
         -- Bare macros use the injected std prelude. If no_std is ever closed,
         -- one-segment routes must also check core for no_std crates (#16415).
         OR EXISTS (SELECT 1 FROM selected AS s
                    CROSS JOIN resolution_unit_summary_dependency_names AS name
                      ON name.summary_id = s.summary_id
                     AND name.name = CASE WHEN json_array_length(b.macro_path) = 1
                                          THEN 'std' ELSE json_extract(b.macro_path, '$[0]') END
                    LEFT JOIN resolution_unit_summary_dependencies AS dependency
                      ON dependency.summary_id = s.summary_id
                     AND dependency.dependency_ordinal = name.dependency_ordinal
                    WHERE json_array_length(b.macro_path) IN (1, 2)
                      AND dependency.boundary IS NOT 'standard') END,
       NULL, NULL, NULL, NULL
FROM members AS m
JOIN source_rust_impl_census_boundaries AS b ON b.blob_id = m.blob_id
UNION ALL
SELECT 3, m.rel_path, hex(m.blob_oid), impl.declaration_id,
       impl.trait_type_occurrence_id IS NOT NULL,
       (SELECT count(*) FROM pairs AS p
        WHERE p.summary_id = m.summary_id AND p.member_ordinal = m.member_ordinal
          AND p.impl_declaration_surface_ordinal = (
            SELECT surface_ordinal FROM temp.surface_dense
            WHERE blob_id = m.blob_id AND id_space = 2 AND dense_id = impl.declaration_id)),
       NULL, NULL,
       impl.negation_occurrence_id IS NOT NULL, NULL, NULL, NULL, NULL, NULL
FROM members AS m
JOIN source_rust_impl_items AS impl ON impl.blob_id = m.blob_id
UNION ALL
SELECT 4, m.rel_path, p.trait_unit, p.trait_module,
       p.owner_module_path,
       ((NOT EXISTS(SELECT 1 FROM selected_rust_unit_summaries local
          WHERE local.unit_key = p.trait_unit) OR p.trait_state <> 'resolved')
       AND NOT EXISTS(SELECT 1 FROM source_rust_impl_items negative
          WHERE negative.blob_id=m.blob_id
            AND negative.declaration_id=p.impl_declaration_id
            AND negative.negation_occurrence_id IS NOT NULL))
       * CASE WHEN EXISTS(
          SELECT 1 FROM source_rust_item_body_children child
          LEFT JOIN source_declaration_units du
            ON du.blob_id=child.blob_id AND du.declaration_id=child.declaration_id
          LEFT JOIN code_units cu ON cu.blob_id=du.blob_id AND cu.unit_key=du.unit_key
          WHERE child.blob_id=m.blob_id AND child.owner_declaration_id=p.impl_declaration_id
            AND cu.unit_key IS NULL
       ) THEN 2 ELSE EXISTS(SELECT 1 FROM source_rust_item_body_children child
          CROSS JOIN source_rust_declaration_properties method
            ON method.blob_id=child.blob_id AND method.declaration_id=child.declaration_id
           AND method.declaration_kind IN (6, 7)
          CROSS JOIN source_declaration_units du ON du.blob_id=child.blob_id AND du.declaration_id=child.declaration_id
          CROSS JOIN code_units cu ON cu.blob_id=du.blob_id AND cu.unit_key=du.unit_key
          WHERE child.blob_id=m.blob_id AND child.owner_declaration_id=p.impl_declaration_id AND cu.identifier='drop') END,
       p.subject_state,
       p.subject_unit, p.subject_module, p.subject_identity,
       p.subject_kind, p.trait_state, p.trait_identity,
       (SELECT count(*) FROM source_rust_impl_items AS impl
        WHERE impl.blob_id = m.blob_id AND impl.declaration_id = p.impl_declaration_id)
FROM members AS m
JOIN pairs AS p ON p.summary_id = m.summary_id
 AND p.member_ordinal = m.member_ordinal
UNION ALL
SELECT 5, g.gap_kind, g.subject, NULL, NULL, NULL, NULL,
       NULL, NULL, NULL, NULL, NULL, NULL, NULL
FROM selected AS s
-- The two tables of rust_resolution_unit_summary_all_gaps, each sought by its
-- (summary_id, gap_kind, subject) key. The outer ORDER BY otherwise lets the
-- planner walk the (gap_kind, subject, summary_id) index over every unit.
CROSS JOIN rust_resolution_unit_summary_gaps AS g INDEXED BY sqlite_autoindex_rust_resolution_unit_summary_gaps_1
  ON g.summary_id = s.summary_id
 AND g.gap_kind <> 'conditional_binding'
UNION ALL
SELECT 5, g.gap_kind, g.subject, NULL, NULL, NULL, NULL,
       NULL, NULL, NULL, NULL, NULL, NULL, NULL
FROM selected AS s
CROSS JOIN rust_resolution_unit_summary_public_surface_gaps AS g
  ON g.summary_id = s.summary_id
 AND g.gap_kind <> 'conditional_binding'
UNION ALL
SELECT 8, e.owner_module_path, e.relation_surface_ordinal,
       (SELECT dense_id FROM temp.surface_dense WHERE blob_id=(SELECT blob_id FROM temp.selected_rust_unit_members WHERE summary_id=e.summary_id AND member_ordinal=e.member_ordinal) AND id_space=2 AND surface_ordinal=e.impl_declaration_surface_ordinal), e.endpoint_role, NULL, NULL,
       NULL, NULL, NULL, NULL, NULL, NULL, NULL
FROM selected AS s
CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface AS e
  ON e.summary_id = s.summary_id AND e.endpoint_role = 'trait'
WHERE NOT EXISTS (
  SELECT 1 FROM rust_resolution_unit_summary_trait_endpoints_surface AS subject
  WHERE subject.summary_id = e.summary_id
    AND subject.member_ordinal = e.member_ordinal
    AND subject.owner_module_path = e.owner_module_path
    AND subject.relation_surface_ordinal = e.relation_surface_ordinal
    AND subject.endpoint_role = 'subject')
UNION ALL
SELECT 10, m.rel_path, e.module_path, NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL
FROM members m JOIN rust_resolution_unit_summary_exports_surface e
 ON e.summary_id=m.summary_id AND e.declaration_member_ordinal=m.member_ordinal
GROUP BY m.rel_path,e.module_path
UNION ALL
SELECT 11, c.target_kind, c.crate_name, c.edition, c.prelude,
       json(c.cfg_atoms), c.development_capable, NULL,NULL,NULL,NULL,NULL,NULL,NULL
FROM selected s JOIN rust_resolution_unit_summary_contexts c ON c.summary_id=s.summary_id
ORDER BY 2, row_kind, 3, 4, 5, 6;
