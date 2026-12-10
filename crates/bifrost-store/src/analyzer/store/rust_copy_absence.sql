-- One selected owning crate. Every arm is restricted by the selected unit key.
-- The reader folds rows in this order and never retains a crate-sized index.
-- The configuration digest is the summary's one context-publication read,
-- which the writer records with the crate topology digest as its value; any
-- other count leaves it NULL so the recorded question cannot match. The
-- inventory and lifecycle positions read the summary context and header.
WITH selected AS NOT MATERIALIZED (
  SELECT u.summary_id, u.unit_key,
         u.workspace_id, u.lang, u.generation, u.revision,
         s.summary_digest,
         s.complete AS summary_complete, s.publication_state AS summary_state,
         CASE WHEN (SELECT count(*) FROM resolution_unit_summary_reads AS r
                    WHERE r.summary_id = u.summary_id AND r.kind = 'context_publication') = 1
              THEN (SELECT r.digest FROM resolution_unit_summary_reads AS r
                    WHERE r.summary_id = u.summary_id AND r.kind = 'context_publication')
         END AS configuration_digest,
         c.inventory_complete AS context_inventory,
         COALESCE(c.inventory_complete, 0) AS context_complete
  FROM selected_rust_unit_summaries AS u
  JOIN resolution_unit_summaries AS s ON s.summary_id = u.summary_id
  LEFT JOIN rust_resolution_unit_summary_contexts AS c ON c.summary_id = u.summary_id
  WHERE u.unit_key = ?1
), members AS NOT MATERIALIZED (
  SELECT m.summary_id, m.member_ordinal, m.rel_path,
         blob.id AS blob_id,
         blob.blob_oid, f.publication_state AS source_state,
         (blob.id IS NULL OR live.file_version_id IS NULL OR live.blob_oid <> blob.blob_oid) AS live_mismatch,
         i.facts_version,
         census.census_version, census.impl_count, census.boundary_count,
         /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
         (SELECT count(*) FROM source_rust_impl_items AS impl
          WHERE impl.blob_id = blob.id) AS actual_impl_count,
         /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
         (SELECT count(*) FROM source_rust_impl_census_boundaries AS boundary
          WHERE boundary.blob_id = blob.id) AS actual_boundary_count
  FROM selected AS s
  CROSS JOIN resolution_unit_summary_members AS m ON m.summary_id = s.summary_id
  LEFT JOIN workspace_file_versions AS live
    ON live.workspace_id = s.workspace_id AND live.lang = s.lang
   AND live.generation = s.generation AND live.rel_path = m.rel_path
   AND live.input_kind = 'source' AND live.valid_from <= s.revision
   AND (live.valid_until IS NULL OR s.revision < live.valid_until)
  LEFT JOIN blobs AS blob
    ON blob.id = (
      SELECT attachment.blob_id
      FROM temp.selected_unit_member_blobs AS attachment
      WHERE attachment.summary_id = m.summary_id
        AND attachment.member_ordinal = m.member_ordinal
    )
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
         trait_identity.identity_digest AS trait_identity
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
    /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
    ON target_authority.blob_id = (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=target_member.summary_id AND attachment.member_ordinal=target_member.member_ordinal)
   AND target_authority.source_site = (SELECT dense_id FROM temp.surface_dense WHERE blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=target_member.summary_id AND attachment.member_ordinal=target_member.member_ordinal) AND id_space=0 AND surface_ordinal=target_export.declaration_site_surface_ordinal)
  LEFT JOIN source_rust_declaration_properties AS subject_kind
    ON subject_kind.blob_id = target_authority.blob_id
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
       s.unit_key, s.summary_digest, s.configuration_digest,
       s.summary_complete, s.summary_state, s.context_inventory,
       s.summary_state, s.context_complete,
       EXISTS(SELECT 1 FROM rust_resolution_unit_summary_exports_surface AS target
              JOIN resolution_identities AS identity ON identity.id = target.identity_id
              WHERE target.summary_id = s.summary_id
                AND target.origin = 'declaration' AND target.namespace = 'type'
                AND target.module_path = ?3 AND identity.identity_digest = ?4
                AND s.unit_key = ?2), NULL, NULL, NULL, NULL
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
/* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
JOIN source_rust_impl_census_boundaries AS b ON b.blob_id = m.blob_id
UNION ALL
SELECT 3, m.rel_path, hex(m.blob_oid), impl.declaration_id,
       impl.trait_type_occurrence_id IS NOT NULL,
       /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
       (SELECT count(*) FROM pairs AS p
        WHERE p.summary_id = m.summary_id AND p.member_ordinal = m.member_ordinal
          AND p.impl_declaration_surface_ordinal = (
            SELECT surface_ordinal FROM temp.surface_dense
            WHERE blob_id = m.blob_id AND id_space = 2 AND dense_id = impl.declaration_id)),
       (SELECT count(*) FROM rust_resolution_unit_summary_inherent_impls_surface AS h
        WHERE h.summary_id = m.summary_id AND h.impl_member_ordinal = m.member_ordinal
          AND h.impl_declaration_surface_ordinal = (SELECT surface_ordinal FROM temp.surface_dense WHERE blob_id=m.blob_id AND id_space=2 AND dense_id=impl.declaration_id)),
       (SELECT count(*) FROM rust_resolution_unit_summary_unresolved_inherent_impls_surface AS h
        WHERE h.summary_id = m.summary_id AND h.impl_member_ordinal = m.member_ordinal
          AND h.impl_declaration_surface_ordinal = (SELECT surface_ordinal FROM temp.surface_dense WHERE blob_id=m.blob_id AND id_space=2 AND dense_id=impl.declaration_id)),
       NULL, NULL, NULL, NULL, NULL, NULL
FROM members AS m
/* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
JOIN source_rust_impl_items AS impl ON impl.blob_id = m.blob_id
UNION ALL
SELECT 4, m.rel_path, hex(m.blob_oid), p.impl_declaration_id,
       p.owner_module_path, p.relation_surface_ordinal, p.subject_state,
       p.subject_unit, p.subject_module, p.subject_identity,
       p.subject_kind, p.trait_state, p.trait_identity,
       /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
       (SELECT count(*) FROM source_rust_impl_items AS impl
        WHERE impl.blob_id = m.blob_id
          AND impl.declaration_id = p.impl_declaration_id)
FROM members AS m
/* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
JOIN pairs AS p ON p.summary_id = m.summary_id
 AND p.member_ordinal = m.member_ordinal
UNION ALL
SELECT 9, m.rel_path, hex(m.blob_oid), (SELECT dense_id FROM temp.surface_dense WHERE blob_id=m.blob_id AND id_space=2 AND surface_ordinal=h.impl_declaration_surface_ordinal),
       COALESCE((SELECT dense_id FROM temp.surface_dense WHERE blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=local_member.summary_id AND attachment.member_ordinal=local_member.member_ordinal) AND id_space=0 AND surface_ordinal=h.subject_site_surface_ordinal), (SELECT dense_id FROM temp.surface_dense WHERE blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=target_member.summary_id AND attachment.member_ordinal=target_member.member_ordinal) AND id_space=0 AND surface_ordinal=target_export.declaration_site_surface_ordinal)), property.declaration_kind,
       COALESCE(local_member.rel_path, target_member.rel_path),
       (SELECT count(*) FROM resolution_rust_declaration_authorities AS bridge
        WHERE bridge.blob_id = COALESCE((SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=local_member.summary_id AND attachment.member_ordinal=local_member.member_ordinal), (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=target_member.summary_id AND attachment.member_ordinal=target_member.member_ordinal))
          AND bridge.source_site = COALESCE((SELECT dense_id FROM temp.surface_dense WHERE blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=local_member.summary_id AND attachment.member_ordinal=local_member.member_ordinal) AND id_space=0 AND surface_ordinal=h.subject_site_surface_ordinal), (SELECT dense_id FROM temp.surface_dense WHERE blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=target_member.summary_id AND attachment.member_ordinal=target_member.member_ordinal) AND id_space=0 AND surface_ordinal=target_export.declaration_site_surface_ordinal))),
       NULL, NULL, NULL, NULL, NULL, NULL
FROM members AS m
CROSS JOIN rust_resolution_unit_summary_inherent_impls_surface AS h
  ON h.summary_id = m.summary_id AND h.impl_member_ordinal = m.member_ordinal
-- A subject in this unit is a member and a site. A subject in another unit is a
-- name form, and it names one declaration only when exactly one export carries it.
LEFT JOIN main.resolution_unit_summary_members AS local_member
  ON local_member.summary_id = h.summary_id AND local_member.member_ordinal = h.subject_member_ordinal
LEFT JOIN selected_rust_unit_summaries AS target_unit
  ON h.subject_form = 'foreign' AND target_unit.unit_key = h.subject_unit_key
LEFT JOIN rust_resolution_unit_summary_exports_surface AS target_export
  INDEXED BY rust_summary_decl_export_surface_endpoint
  ON target_export.summary_id = target_unit.summary_id
 AND target_export.module_path = h.subject_module_path
 AND target_export.namespace = h.subject_namespace AND target_export.name = h.subject_name
 AND target_export.origin = 'declaration'
 AND (SELECT COALESCE(sum(same_name.occurrences),0) FROM rust_resolution_unit_summary_exports_surface AS same_name
      INDEXED BY rust_summary_decl_export_surface_endpoint
      WHERE same_name.summary_id = target_unit.summary_id
        AND same_name.module_path = h.subject_module_path
        AND same_name.namespace = h.subject_namespace AND same_name.name = h.subject_name
        AND same_name.origin = 'declaration') = 1
LEFT JOIN main.resolution_unit_summary_members AS target_member
  ON target_member.summary_id = target_export.summary_id
 AND target_member.member_ordinal = target_export.declaration_member_ordinal
LEFT JOIN resolution_rust_declaration_authorities AS authority
  ON authority.blob_id = COALESCE((SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=local_member.summary_id AND attachment.member_ordinal=local_member.member_ordinal), (SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=target_member.summary_id AND attachment.member_ordinal=target_member.member_ordinal))
 AND authority.source_site = COALESCE((SELECT dense_id FROM temp.surface_dense WHERE blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=local_member.summary_id AND attachment.member_ordinal=local_member.member_ordinal) AND id_space=0 AND surface_ordinal=h.subject_site_surface_ordinal), (SELECT dense_id FROM temp.surface_dense WHERE blob_id=(SELECT attachment.blob_id FROM temp.selected_unit_member_blobs AS attachment WHERE attachment.summary_id=target_member.summary_id AND attachment.member_ordinal=target_member.member_ordinal) AND id_space=0 AND surface_ordinal=target_export.declaration_site_surface_ordinal))
LEFT JOIN source_rust_declaration_properties AS property
  ON property.blob_id = authority.blob_id AND property.declaration_id = authority.declaration
UNION ALL
SELECT 5, g.gap_kind, g.subject, NULL, NULL, NULL, NULL,
       NULL, NULL, NULL, NULL, NULL, NULL, NULL
FROM selected AS s
-- Seek both constituent gap tables for the selected summary, matching the
-- Drop reader. Joining their UNION view can materialize every unit's gaps.
CROSS JOIN rust_resolution_unit_summary_gaps AS g INDEXED BY sqlite_autoindex_rust_resolution_unit_summary_gaps_1
  ON g.summary_id = s.summary_id AND g.gap_kind <> 'conditional_binding'
UNION ALL
SELECT 5, g.gap_kind, g.subject, NULL, NULL, NULL, NULL,
       NULL, NULL, NULL, NULL, NULL, NULL, NULL
FROM selected AS s
CROSS JOIN rust_resolution_unit_summary_public_surface_gaps AS g
  ON g.summary_id = s.summary_id AND g.gap_kind <> 'conditional_binding'
UNION ALL
SELECT 8, e.owner_module_path, e.relation_surface_ordinal,
       (SELECT dense_id FROM temp.surface_dense WHERE blob_id=(SELECT blob_id FROM temp.selected_rust_unit_members WHERE summary_id=e.summary_id AND member_ordinal=e.member_ordinal) AND id_space=2 AND surface_ordinal=e.impl_declaration_surface_ordinal), e.endpoint_role, NULL, NULL,
       NULL, NULL, NULL, NULL, NULL, NULL, NULL
FROM selected AS s
/* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
CROSS JOIN rust_resolution_unit_summary_trait_endpoints_surface AS e
  ON e.summary_id = s.summary_id AND e.endpoint_role = 'trait'
WHERE NOT EXISTS (
  /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
  SELECT 1 FROM rust_resolution_unit_summary_trait_endpoints_surface AS subject
  WHERE subject.summary_id = e.summary_id
    AND subject.member_ordinal = e.member_ordinal
    AND subject.owner_module_path = e.owner_module_path
    AND subject.relation_surface_ordinal = e.relation_surface_ordinal
    AND subject.endpoint_role = 'subject')
ORDER BY row_kind, 2, 3, 4, 5, 6;
