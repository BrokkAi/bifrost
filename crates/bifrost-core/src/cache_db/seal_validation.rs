//! Writer-boundary seal checks moved from sampled SQLite triggers (#15587).
use crate::analyzer::store_error::StoreError;
use rusqlite::{Connection, OptionalExtension};
type Result<T> = std::result::Result<T, StoreError>;

fn check(conn: &Connection, blob_id: i64, sql: &str, message: &str) -> Result<()> {
    let invalid: bool = conn
        .prepare_cached(sql)?
        .query_row([blob_id], |row| row.get(0))?;
    if invalid {
        return Err(StoreError::corrupt(format!("{message} (blob {blob_id})")));
    }
    Ok(())
}

/// Predicate from `resolution_catalog_authority_seal`.
const RESOLUTION_CATALOG_AUTHORITY_SEAL: &str = r#"SELECT coalesce((((
  manifest.expected_rust_reference_context_count <> (SELECT COUNT(*) FROM resolution_rust_reference_contexts WHERE blob_id=manifest.blob_id)
  OR manifest.expected_rust_declaration_authority_count <> (SELECT COUNT(*) FROM resolution_rust_declaration_authorities WHERE blob_id=manifest.blob_id)
  OR
  manifest.expected_semantic_catalog_count <> (SELECT COUNT(*) FROM resolution_semantic_catalog WHERE blob_id=manifest.blob_id)
  OR manifest.expected_node_catalog_count <> (SELECT COUNT(*) FROM resolution_node_catalog WHERE blob_id=manifest.blob_id)
  OR manifest.expected_contract_reference_count <> (SELECT COUNT(*) FROM resolution_contract_references WHERE blob_id=manifest.blob_id)
))), 0) FROM resolution_fragment_interiors AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `resolution_fragment_interiors_validate_callable_parameter_owners`.
const RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_CALLABLE_PARAMETER_OWNERS: &str = r#"SELECT coalesce((((
   (SELECT count(*) FROM resolution_callable_parameter_owners WHERE blob_id=manifest.blob_id)
     <> manifest.expected_callable_parameter_owner_count
   OR manifest.expected_callable_parameter_owner_count <>
     (SELECT coalesce(sum(json_array_length(body, '$[1]')), 0)
      FROM resolution_callable_signatures WHERE blob_id=manifest.blob_id)
   OR EXISTS (
     SELECT 1 FROM resolution_callable_signatures AS signature,
       json_each(signature.body, '$[1]') AS parameter
     WHERE signature.blob_id=manifest.blob_id
       AND NOT EXISTS (
         SELECT 1 FROM resolution_callable_parameter_owners AS owner
         WHERE owner.blob_id=signature.blob_id
           AND owner.parameter_definition=json_extract(parameter.value, '$[0]')
           AND owner.signature_definition=signature.definition
       )
   )
 ))), 0) FROM resolution_fragment_interiors AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `resolution_fragment_interiors_validate_common_resolution_families`.
const RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_COMMON_RESOLUTION_FAMILIES: &str = r#"SELECT coalesce((((
   EXISTS (
     SELECT 1
     FROM resolution_additional_definition_namespaces AS extra
     WHERE extra.blob_id = manifest.blob_id
       AND NOT EXISTS (
         SELECT 1 FROM resolution_semantic_sites AS definition
         WHERE definition.blob_id = extra.blob_id
           AND definition.semantic_key = extra.definition_semantic_key
           AND definition.semantic_role = 'definition'
       )
   )
   OR EXISTS (
     SELECT 1
     FROM resolution_definition_unit_crosswalks AS crosswalk
     WHERE crosswalk.blob_id = manifest.blob_id
       AND (
         NOT EXISTS (
           SELECT 1 FROM resolution_semantic_sites AS definition
           WHERE definition.blob_id = crosswalk.blob_id
             AND definition.semantic_key = crosswalk.definition_semantic_key
             AND definition.semantic_role = 'definition'
         )
         OR NOT EXISTS (
           SELECT 1 FROM code_units AS unit
           WHERE unit.blob_id = crosswalk.blob_id
             AND unit.lang = manifest.lang
             AND unit.unit_key = crosswalk.unit_key
         )
       )
   )
 ))), 0) FROM resolution_fragment_interiors AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `resolution_fragment_interiors_validate_node_payloads`.
const RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_NODE_PAYLOADS: &str = r#"SELECT coalesce(((EXISTS (
   SELECT 1 FROM resolution_node_catalog AS node WHERE node.blob_id=manifest.blob_id
     AND (
       (node.semantic_local_key IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM resolution_semantic_catalog AS semantic
         WHERE semantic.blob_id=node.blob_id AND semantic.local_key=node.semantic_local_key
           AND semantic.shared_identity IS NULL
       ))
       OR (node.semantic_shared_identity IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM resolution_semantic_catalog AS semantic
         WHERE semantic.blob_id=node.blob_id AND semantic.shared_identity=node.semantic_shared_identity
       ))
       OR (node.target_local_key IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM resolution_node_catalog AS target
         WHERE target.blob_id=node.blob_id AND target.local_key=node.target_local_key
       ))
       OR (node.kind IN (8,9) AND NOT EXISTS (
         SELECT 1 FROM resolution_sites AS site
         JOIN resolution_semantic_catalog AS semantic
           ON semantic.blob_id=site.blob_id AND semantic.local_key=site.site
         WHERE site.blob_id=node.blob_id AND site.site=node.local_key
           AND site.role=CASE node.kind WHEN 8 THEN 0 ELSE 1 END
           AND ((node.semantic_local_key=semantic.local_key AND semantic.shared_identity IS NULL)
             OR node.semantic_shared_identity=semantic.shared_identity)
       ))
     )
 ))), 0) FROM resolution_fragment_interiors AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `resolution_fragment_interiors_validate_root_prefix_keys`.
pub const VALIDATE_ROOT_PREFIX_KEYS_SQL: &str = r#"SELECT EXISTS (
   SELECT 1 FROM resolution_paths AS path INDEXED BY resolution_paths_reverse_root_prefix
   WHERE path.blob_id = ?1 AND path.end_node = -1
     AND (EXISTS (
       SELECT 1 FROM json_each(path.end_fixed_key) AS cell
       WHERE CASE WHEN cell.type <> 'array' THEN 1
         WHEN json_array_length(cell.value) <> 3 THEN 1
         ELSE (
           ((json_type(cell.value, '$[0]') = 'integer'
             AND cell.value ->> 0 >= 0 AND json_type(cell.value, '$[1]') = 'null')
            OR (json_type(cell.value, '$[0]') = 'null'
             AND json_type(cell.value, '$[1]') = 'integer' AND cell.value ->> 1 > 0)) IS NOT TRUE
           OR (json_type(cell.value, '$[2]') = 'integer' AND cell.value ->> 2 IN (0, 1)) IS NOT TRUE
         ) END
     ) OR path.end_fixed_key <> (
       SELECT json_group_array(json(canonical_cell)) FROM (
         SELECT json_array(
           CASE WHEN signed >= 0 THEN signed ELSE NULL END,
           CASE WHEN signed < 0 THEN -signed ELSE NULL END,
           scoped) AS canonical_cell
         FROM (
           SELECT symbol.key AS ordinal,
             CASE WHEN symbol.type = 'integer' THEN symbol.value
               WHEN symbol.type = 'array' THEN
                 CASE WHEN json_type(symbol.value, '$[0]') = 'integer'
                   THEN symbol.value ->> 0 ELSE NULL END
               ELSE NULL END AS signed,
             symbol.type = 'array' AS scoped
           FROM json_each(path.body, '$[4]') AS symbol
         ) ORDER BY ordinal
       )
     ))
 )"#;

/// Predicate from `resolution_fragment_interiors_validate_rust_reverse_gap_candidates`.
const RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_RUST_REVERSE_GAP_CANDIDATES: &str = r#"SELECT coalesce((((
   (SELECT COUNT(*) FROM resolution_rust_reverse_gap_candidates
    WHERE blob_id = manifest.blob_id) <> manifest.expected_rust_reverse_gap_candidate_count
   OR EXISTS (
     SELECT 1 FROM resolution_rust_reverse_gap_candidates AS candidate
     WHERE candidate.blob_id = manifest.blob_id
       AND NOT EXISTS (
         SELECT 1 FROM resolution_gap_reasons AS reason
         WHERE reason.blob_id = candidate.blob_id AND reason.site = candidate.site
       )
   )
 ))), 0) FROM resolution_fragment_interiors AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `resolution_fragment_interiors_validate_shared_language_facts`.
const RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_SHARED_LANGUAGE_FACTS: &str = r#"SELECT coalesce((((
   EXISTS (
     SELECT 1 FROM resolution_jvm_aliases AS alias
     JOIN resolution_sites AS declaration
       ON declaration.blob_id = alias.blob_id
      AND declaration.site = alias.declaration_site
     WHERE alias.blob_id = manifest.blob_id AND declaration.role <> 1
   )
   OR EXISTS (
     SELECT 1 FROM resolution_jvm_aliases AS alias
     LEFT JOIN resolution_jvm_alias_owner_segments AS segment
       ON segment.blob_id = alias.blob_id AND segment.alias = alias.alias
     WHERE alias.blob_id = manifest.blob_id
     GROUP BY alias.alias
     HAVING count(segment.ordinal) = 0
        OR min(segment.ordinal) <> 0
        OR max(segment.ordinal) <> count(segment.ordinal) - 1
   )
   OR EXISTS (
     SELECT 1 FROM resolution_callable_parameter_semantics AS parameter
     JOIN resolution_sites AS callable
       ON callable.blob_id = parameter.blob_id AND callable.site = parameter.callable_site
     JOIN resolution_sites AS declaration
       ON declaration.blob_id = parameter.blob_id AND declaration.site = parameter.parameter_site
     WHERE parameter.blob_id = manifest.blob_id
       AND (callable.role <> 1 OR declaration.role <> 1)
   )
   OR EXISTS (
     SELECT 1 FROM resolution_call_argument_lists AS list
     WHERE list.blob_id = manifest.blob_id
     GROUP BY list.call_site
     HAVING min(list.list_ordinal) <> 0
        OR max(list.list_ordinal) <> count(*) - 1
   )
   OR EXISTS (
     SELECT 1 FROM resolution_callable_parameter_lists AS list
     WHERE list.blob_id = manifest.blob_id
     GROUP BY list.callable_site
     HAVING min(list.list_ordinal) <> 0
        OR max(list.list_ordinal) <> count(*) - 1
   )
   OR EXISTS (
     SELECT 1 FROM resolution_package_route_segments AS segment
     JOIN resolution_package_routes AS route
       ON route.blob_id = segment.blob_id
      AND route.package_scope_node_key = segment.package_scope_node_key
     WHERE segment.blob_id = manifest.blob_id
     GROUP BY segment.package_scope_node_key
     HAVING route.declaration_site IS NULL
        OR min(segment.ordinal) <> 0
        OR max(segment.ordinal) <> count(*) - 1
   )
   OR EXISTS (
     SELECT 1 FROM resolution_package_routes AS route
     JOIN resolution_sites AS declaration
       ON declaration.blob_id = route.blob_id
      AND declaration.site = route.declaration_site
     WHERE route.blob_id = manifest.blob_id AND declaration.role <> 1
   )
   OR EXISTS (
     SELECT 1 FROM resolution_package_object_exports AS export
     JOIN resolution_sites AS package_object
       ON package_object.blob_id = export.blob_id
      AND package_object.site = export.package_object_site
     JOIN resolution_sites AS member
       ON member.blob_id = export.blob_id
      AND member.site = export.member_site
     WHERE export.blob_id = manifest.blob_id
       AND (package_object.role <> 1 OR member.role <> 1)
   )
   OR EXISTS (
     SELECT 1 FROM resolution_extension_receivers AS receiver
     JOIN resolution_sites AS callable
       ON callable.blob_id = receiver.blob_id AND callable.site = receiver.callable_site
     WHERE receiver.blob_id = manifest.blob_id AND callable.role <> 1
   )
   OR EXISTS (
     SELECT 1 FROM resolution_singleton_relations AS relation
     JOIN resolution_sites AS declaration
       ON declaration.blob_id = relation.blob_id AND declaration.site = relation.declaration_site
     WHERE relation.blob_id = manifest.blob_id AND declaration.role <> 1
   )
 ))), 0) FROM resolution_fragment_interiors AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `resolution_fragment_interiors_validate_source_native_declaration_bridges`.
const RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_SOURCE_NATIVE_DECLARATION_BRIDGES: &str = r#"SELECT coalesce(((EXISTS (
   SELECT 1
   FROM source_native_declaration_bridges AS bridge
   LEFT JOIN resolution_semantic_sites AS site
     ON site.blob_id = bridge.blob_id AND site.source_site = bridge.source_site
   WHERE bridge.blob_id = manifest.blob_id
     AND (site.source_site IS NULL OR site.semantic_role <> 'definition')
 ))), 0) FROM resolution_fragment_interiors AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `resolution_rust_impl_declarations_seal`.
const RESOLUTION_RUST_IMPL_DECLARATIONS_SEAL: &str = r#"SELECT coalesce(((manifest.expected_rust_impl_declaration_count <>
     (SELECT COUNT(*) FROM resolution_rust_impl_declarations WHERE blob_id=manifest.blob_id))), 0) FROM resolution_fragment_interiors AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `source_fact_manifests_require_java_type_constructor_shapes`.
const SOURCE_FACT_MANIFESTS_REQUIRE_JAVA_TYPE_CONSTRUCTOR_SHAPES: &str = r#"SELECT coalesce(((EXISTS (SELECT 1 FROM blob_meta
             WHERE blob_id = manifest.blob_id AND java_type_constructor_version IS NOT NULL)) AND (EXISTS (
    SELECT 1 FROM code_units AS units
    WHERE units.blob_id = manifest.blob_id AND units.kind = 0 AND units.synthetic = 0
      AND (
        NOT EXISTS (SELECT 1 FROM unit_signature_metadata AS metadata
                    WHERE metadata.blob_id = units.blob_id
                      AND metadata.unit_key = units.unit_key)
        OR EXISTS (SELECT 1 FROM unit_signature_metadata AS metadata
                   WHERE metadata.blob_id = units.blob_id
                     AND metadata.unit_key = units.unit_key
                     AND metadata.java_constructor_shape IS NULL)
      )
  ))), 0) FROM source_fact_manifests AS manifest WHERE manifest.blob_id=?1"#;

const SOURCE_METADATA_COVERAGE_SQL: &str = r#"SELECT EXISTS (SELECT 1 FROM blob_meta WHERE blob_id=?1 AND metadata_bridges_required=1) AND (EXISTS (
    SELECT 1 FROM unit_signature_metadata AS metadata
    JOIN code_units AS units ON units.blob_id = metadata.blob_id AND units.unit_key = metadata.unit_key
    WHERE metadata.blob_id = ?1
      AND (units.synthetic = 0 OR EXISTS (
        SELECT 1 FROM source_declaration_units AS source_unit
        WHERE source_unit.blob_id = metadata.blob_id AND source_unit.unit_key = metadata.unit_key
      ))
      AND NOT EXISTS (
        SELECT 1 FROM source_declaration_metadata_bridges AS bridge
        WHERE bridge.blob_id = metadata.blob_id AND bridge.unit_key = metadata.unit_key
          AND bridge.metadata_ordinal = metadata.ordinal
      )
  ))"#;

/// Predicate from `source_fact_manifests_require_signature_parameters`.
const SOURCE_FACT_MANIFESTS_REQUIRE_SIGNATURE_PARAMETERS: &str = r#"SELECT coalesce(((EXISTS (SELECT 1 FROM unit_signature_metadata AS metadata
    WHERE metadata.blob_id = manifest.blob_id AND metadata.parameter_count IS NOT NULL
      AND metadata.parameter_count <> (SELECT COUNT(*) FROM unit_signature_parameters AS parameter
        WHERE parameter.blob_id = metadata.blob_id AND parameter.unit_key = metadata.unit_key
          AND parameter.metadata_ordinal = metadata.ordinal)))), 0) FROM source_fact_manifests AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `source_fact_manifests_validate_import_occurrences`.
pub const VALIDATE_IMPORT_OCCURRENCES_SQL: &str = r#"SELECT (
  SELECT (
  EXISTS (SELECT 1 FROM import_statements AS import
          WHERE import.blob_id = ?1
            AND import.source_import_id IS NULL
            AND (import.declaration_occurrence_id IS NULL
                 OR (import.declaration_occurrence_id < 0 OR import.declaration_occurrence_id >= ?2)
                 OR (import.binder_occurrence_id IS NOT NULL AND (import.binder_occurrence_id < 0 OR import.binder_occurrence_id >= ?2))))
 OR EXISTS (SELECT 1
             FROM import_statements AS import
             WHERE import.blob_id = ?1 AND import.source_import_id IS NULL
               AND (import.occurrence_binder_start_byte < import.occurrence_declaration_start_byte
                    OR import.occurrence_binder_end_byte > import.occurrence_declaration_end_byte))
 OR EXISTS (SELECT 1 FROM import_statements AS import
             WHERE import.blob_id = ?1
             GROUP BY import.blob_id
             HAVING MIN(import.ordinal) <> 0 OR MAX(import.ordinal) <> COUNT(*) - 1)
 )
)"#;

/// Predicate from `source_fact_manifests_validate_import_path_availability`.
const SOURCE_FACT_MANIFESTS_VALIDATE_IMPORT_PATH_AVAILABILITY: &str = r#"SELECT coalesce((((
   EXISTS (
     SELECT 1
     FROM source_imports AS import
     WHERE import.blob_id = manifest.blob_id
       AND import.has_structured_path = 0
       AND import.path_kind IS NOT NULL
   )
   OR EXISTS (
     SELECT 1
     FROM source_import_segments AS segment
     JOIN source_imports AS import
       ON import.blob_id = segment.blob_id
      AND import.import_id = segment.import_id
     WHERE segment.blob_id = manifest.blob_id
       AND import.has_structured_path = 0
   )
   OR EXISTS (
     SELECT 1
     FROM source_import_scopes AS scope
     JOIN source_imports AS import
       ON import.blob_id = scope.blob_id
      AND import.import_id = scope.import_id
     WHERE scope.blob_id = manifest.blob_id
       AND import.has_structured_path = 0
   )
   OR EXISTS (
     SELECT 1
     FROM source_import_prefixes AS prefix
     JOIN source_imports AS import
       ON import.blob_id = prefix.blob_id
      AND import.import_id = prefix.import_id
     WHERE prefix.blob_id = manifest.blob_id
       AND import.has_structured_path = 0
   )
 ))), 0) FROM source_fact_manifests AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `source_fact_manifests_validate_metadata_bridges`.
const SOURCE_FACT_MANIFESTS_VALIDATE_METADATA_BRIDGES: &str = r#"SELECT coalesce(((manifest.metadata_bridge_count IS NOT NULL
 AND manifest.metadata_bridge_count <> (
   SELECT COUNT(*) FROM source_declaration_metadata_bridges WHERE blob_id = manifest.blob_id
 ))), 0) FROM source_fact_manifests AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `source_fact_manifests_validate_native_bridges`.
const SOURCE_FACT_MANIFESTS_VALIDATE_NATIVE_BRIDGES: &str = r#"SELECT coalesce(((manifest.native_bridge_count IS NOT NULL
 AND manifest.native_bridge_count <> (
   SELECT COUNT(*) FROM source_native_declaration_bridges WHERE blob_id = manifest.blob_id
 ))), 0) FROM source_fact_manifests AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `source_fact_manifests_validate_shared_imports`.
const SOURCE_FACT_MANIFESTS_VALIDATE_SHARED_IMPORTS: &str = r#"SELECT coalesce((((
  EXISTS (SELECT 1 FROM import_statements AS import
             WHERE import.blob_id = manifest.blob_id AND import.source_import_id IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM source_imports AS source
                               WHERE source.blob_id = import.blob_id AND source.import_id = import.source_import_id))
  OR EXISTS (SELECT 1 FROM rust_import_targets AS target
             WHERE target.blob_id = manifest.blob_id AND target.source_import_id IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM source_imports AS source
                               WHERE source.blob_id = target.blob_id AND source.import_id = target.source_import_id))
  OR EXISTS (SELECT 1 FROM rust_exports AS export
             WHERE export.blob_id = manifest.blob_id AND export.source_import_id IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM source_imports AS source
                               WHERE source.blob_id = export.blob_id AND source.import_id = export.source_import_id))
  OR EXISTS (SELECT 1 FROM import_statements AS import
             WHERE import.blob_id = manifest.blob_id AND import.source_import_id IS NOT NULL
               AND (import.statement IS NOT NULL OR import.is_wildcard IS NOT NULL
                    OR import.is_global IS NOT NULL OR import.identifier IS NOT NULL
                    OR import.alias IS NOT NULL OR import.path_kind IS NOT NULL
                    OR import.declaration_occurrence_id IS NOT NULL
                    OR import.binder_occurrence_id IS NOT NULL
 ))
  OR EXISTS (SELECT 1 FROM rust_import_targets AS target
             WHERE target.blob_id = manifest.blob_id AND target.source_import_id IS NOT NULL
               AND (target.imported_name IS NOT NULL OR target.is_glob IS NOT NULL
                    OR target.leading_absolute IS NOT NULL OR target.is_extern_crate IS NOT NULL OR target.is_macro_use IS NOT NULL
                    OR target.declaration_occurrence_id IS NOT NULL
                    OR target.target_occurrence_id IS NOT NULL OR target.alias_occurrence_id IS NOT NULL
 ))
  OR EXISTS (SELECT 1 FROM rust_import_targets AS target
             JOIN source_imports AS source
               ON source.blob_id = target.blob_id
              AND source.import_id = target.source_import_id
             WHERE target.blob_id = manifest.blob_id
               AND ((source.is_wildcard = 1 AND
                     (source.identifier IS NOT NULL OR source.alias IS NOT NULL
                      OR source.target_occurrence_id IS NOT NULL OR source.alias_occurrence_id IS NOT NULL))
                    OR (source.is_wildcard = 0 AND
                        (source.target_occurrence_id IS NULL OR source.identifier IS NULL
                         OR source.identifier IS NOT (SELECT segment FROM source_import_segments
                                                      WHERE blob_id = source.blob_id AND import_id = source.import_id
                                                      ORDER BY ordinal DESC LIMIT 1)))
                    OR (source.alias IS NULL) <> (source.alias_occurrence_id IS NULL)))
  OR EXISTS (SELECT 1 FROM rust_import_targets AS target
             JOIN source_imports AS source
               ON source.blob_id = target.blob_id
              AND source.import_id = target.source_import_id
             WHERE target.blob_id = manifest.blob_id
               AND ((target.module_path IS NOT COALESCE((SELECT group_concat(segment, '::' ORDER BY ordinal)
                                                         FROM source_import_segments
                                                         WHERE blob_id = source.blob_id AND import_id = source.import_id
                                                           AND (source.is_wildcard = 1 OR ordinal <
                                                                (SELECT MAX(ordinal) FROM source_import_segments
                                                                 WHERE blob_id = source.blob_id AND import_id = source.import_id))), '')
                    AND NOT (source.is_wildcard = 0
                             AND target.module_path IS (SELECT group_concat(segment, '::' ORDER BY ordinal)
                                                        FROM source_import_segments
                                                        WHERE blob_id = source.blob_id
                                                          AND import_id = source.import_id)))
                    OR target.bound_name IS NOT CASE WHEN source.alias = '_' THEN NULL ELSE COALESCE(source.alias, source.identifier) END))
  OR EXISTS (SELECT 1 FROM rust_exports AS export
             JOIN source_imports AS source
               ON source.blob_id = export.blob_id
              AND source.import_id = export.source_import_id
             WHERE export.blob_id = manifest.blob_id
               AND export.exported_name IS NOT CASE WHEN source.is_wildcard = 1 THEN NULL
                                                     ELSE CASE WHEN source.alias = '_' THEN NULL ELSE COALESCE(source.alias, source.identifier) END END)
 ))), 0) FROM source_fact_manifests AS manifest WHERE manifest.blob_id=?1"#;

/// Predicate from `source_fact_manifests_validate_rust_annotations`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_ANNOTATIONS: &str = r#"SELECT coalesce(((EXISTS (SELECT 1 FROM source_rust_item_manifests WHERE blob_id = ?1)) AND (
EXISTS (
      SELECT 1 FROM source_rust_value_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_syntax AS syntax
        ON syntax.blob_id = item.blob_id
       AND syntax.occurrence_id = declaration.occurrence_id
      LEFT JOIN source_rust_declaration_properties AS property
        ON property.blob_id = item.blob_id
       AND property.declaration_id = item.declaration_id
      WHERE item.blob_id = ?1
        AND (syntax.occurrence_id IS NULL
             OR (property.declaration_id IS NOT NULL
                 AND property.declaration_kind NOT IN (8, 9, 10, 11)))
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_value_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      JOIN source_rust_item_contexts AS context
        ON context.blob_id = item.blob_id
       AND context.occurrence_id = item.context_occurrence_id
      WHERE item.blob_id = ?1
        AND (declaration.start_byte < context.start_byte
             OR declaration.end_byte > context.end_byte)
    )
    OR EXISTS (
      SELECT 1 FROM (
        SELECT blob_id, declaration_id, return_type_occurrence_id AS type_id
        FROM source_rust_callable_items WHERE blob_id = ?1
        UNION ALL
        SELECT blob_id, declaration_id, declared_type_occurrence_id AS type_id
        FROM source_rust_value_items WHERE blob_id = ?1
      ) AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      JOIN source_rust_types AS annotation
        ON annotation.blob_id = item.blob_id
       AND annotation.occurrence_id = item.type_id
      WHERE annotation.start_byte < declaration.start_byte
         OR annotation.end_byte > declaration.end_byte
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_type_generic_arguments AS argument
      LEFT JOIN source_rust_types AS type
        ON type.blob_id = argument.blob_id
       AND type.occurrence_id = argument.occurrence_id
      WHERE argument.blob_id = ?1 AND type.occurrence_id IS NULL
    )
)), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_classification`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_CLASSIFICATION: &str = r#"SELECT coalesce(((
   EXISTS (
     SELECT 1 FROM source_rust_declaration_properties
     WHERE blob_id = ?1
       AND (declaration_kind IS NULL OR macro_exported IS NULL OR trait_impl_member IS NULL
            OR (macro_exported = 1 AND declaration_kind <> 12)
            OR (constructor_non_exhaustive IS NOT NULL AND declaration_kind <> 0))
   )
   OR EXISTS (
     SELECT 1 FROM source_rust_item_macros AS macro
     LEFT JOIN source_rust_declaration_properties AS property
       ON property.blob_id = macro.blob_id
      AND property.declaration_id = macro.declaration_id
     WHERE macro.blob_id = ?1
       AND (property.declaration_kind IS NULL OR property.declaration_kind <> 12)
   )
 )), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_declaration_boundaries`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_DECLARATION_BOUNDARIES: &str = r#"SELECT coalesce((EXISTS (
   SELECT 1 FROM source_rust_declaration_properties
   WHERE blob_id = ?1
     AND (has_impl_or_trait_ancestor IS NULL OR nearest_declaration_boundary IS NULL
          OR ((nearest_declaration_boundary IN (2, 3) OR trait_impl_member = 1)
              AND has_impl_or_trait_ancestor <> 1))
 )), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_declaration_properties`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_DECLARATION_PROPERTIES: &str = r#"SELECT coalesce(((
  EXISTS (
    SELECT 1 FROM source_rust_declaration_properties AS property
    LEFT JOIN source_declarations AS declaration
      ON declaration.blob_id = property.blob_id
     AND declaration.declaration_id = property.declaration_id
    WHERE property.blob_id = ?1
      AND declaration.name_occurrence_id IS NULL
  )
  OR EXISTS (
    SELECT 1 FROM source_rust_constructor_fields AS field
    LEFT JOIN source_rust_declaration_properties AS property
      ON property.blob_id = field.blob_id
     AND property.declaration_id = field.declaration_id
    WHERE field.blob_id = ?1
      AND property.constructor_non_exhaustive IS NULL
  )
  OR EXISTS (
    SELECT 1 FROM source_rust_constructor_fields
    WHERE blob_id = ?1
    GROUP BY declaration_id
    HAVING MIN(ordinal) <> 0 OR MAX(ordinal) <> COUNT(*) - 1
  )
  OR (
    EXISTS (SELECT 1 FROM blobs WHERE id = ?1 AND lang = 'rust')
    AND EXISTS (
      SELECT 1 FROM source_declaration_units AS link
      WHERE link.blob_id = ?1
        AND NOT EXISTS (
          SELECT 1 FROM source_rust_declaration_properties AS property
          WHERE property.blob_id = link.blob_id
            AND property.declaration_id = link.declaration_id
        )
    )
  )
 )), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_import_contexts`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_IMPORT_CONTEXTS: &str = r#"SELECT coalesce(((
  SELECT (
  EXISTS (
   SELECT 1
   FROM source_rust_import_contexts AS context
   LEFT JOIN source_imports AS source
     ON source.blob_id = context.blob_id
    AND source.declaration_occurrence_id = context.declaration_occurrence_id
   WHERE context.blob_id = ?1
     AND (source.import_id IS NULL
          OR source.declaration_occurrence_id <> context.declaration_occurrence_id)
  )
  OR EXISTS (
   SELECT 1
   FROM source_rust_import_contexts AS context
   WHERE context.blob_id = ?1
     AND (context.declaration_start_byte < context.owner_scope_start_byte
          OR context.declaration_end_byte > context.owner_scope_end_byte)
  )
  OR EXISTS (
   SELECT 1
   FROM source_rust_import_contexts AS context
   WHERE context.blob_id = ?1
     AND (context.declaration_start_byte < context.local_scope_start_byte
          OR context.declaration_end_byte > context.local_scope_end_byte)
  )
  OR EXISTS (
   SELECT 1
   FROM source_rust_import_contexts AS context
   WHERE context.blob_id = ?1
     AND NOT (
       (context.local_scope_start_byte <= context.owner_scope_start_byte
        AND context.local_scope_end_byte >= context.owner_scope_end_byte)
       OR (context.owner_scope_start_byte <= context.local_scope_start_byte
           AND context.owner_scope_end_byte >= context.local_scope_end_byte)
     )
  )
  OR EXISTS (
   SELECT 1
   FROM rust_import_targets AS target
   LEFT JOIN source_imports AS source
     ON source.blob_id = target.blob_id
    AND source.import_id = target.source_import_id
   LEFT JOIN source_rust_import_contexts AS context
     ON context.blob_id = target.blob_id
    AND context.declaration_occurrence_id = target.source_context_occurrence_id
   WHERE target.blob_id = ?1
     AND target.source_context_occurrence_id IS NOT NULL
     AND (source.import_id IS NULL OR context.declaration_occurrence_id IS NULL
          OR source.declaration_occurrence_id <> context.declaration_occurrence_id)
  )
 )
)), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_import_module_segments`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_IMPORT_MODULE_SEGMENTS: &str = r#"SELECT coalesce((EXISTS (
   SELECT 1 FROM rust_import_targets AS import
   WHERE import.blob_id = ?1 AND import.source_import_id IS NULL
 )), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_item_macro_links`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_ITEM_MACRO_LINKS: &str = r#"SELECT coalesce(((EXISTS (SELECT 1 FROM source_rust_item_manifests
             WHERE blob_id = ?1 AND macro_contexts_version = 1)) AND (
EXISTS (
    SELECT 1
    FROM source_rust_item_macros AS macro
    LEFT JOIN source_declarations AS declaration
      ON declaration.blob_id = macro.blob_id
     AND declaration.declaration_id = macro.declaration_id
    LEFT JOIN source_rust_macro_definitions AS definition
      ON definition.blob_id = macro.blob_id
     AND definition.declaration_id = macro.declaration_id
    LEFT JOIN source_rust_item_contexts AS context
      ON context.blob_id = definition.blob_id
     AND context.occurrence_id = definition.context_occurrence_id
    WHERE macro.blob_id = ?1
      AND (macro.declaration_id IS NULL
           OR declaration.occurrence_id IS NULL
           OR definition.declaration_id IS NULL
           OR definition.context_occurrence_id IS NULL
           OR context.occurrence_id IS NULL)
  )
)), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_item_shapes`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_ITEM_SHAPES: &str = r#"SELECT coalesce(((EXISTS (SELECT 1 FROM source_rust_item_manifests WHERE blob_id = ?1)) AND (
(
    (SELECT COUNT(*) FROM source_rust_item_contexts WHERE blob_id = ?1)
      <> COALESCE((SELECT MAX(ordinal) + 1 FROM source_rust_item_contexts
                   WHERE blob_id = ?1), 0)
    OR (SELECT COUNT(*) FROM source_rust_item_contexts
        WHERE blob_id = ?1 AND parent_occurrence_id IS NULL) <> 1
    OR NOT EXISTS (
      SELECT 1 FROM source_rust_item_contexts AS root
      JOIN source_rust_module_manifests AS module
        ON module.blob_id = root.blob_id
       AND module.root_occurrence_id = root.occurrence_id
      WHERE root.blob_id = ?1
        AND root.ordinal = 0
        AND root.parent_occurrence_id IS NULL
        AND root.owner_declaration_id IS NULL
        AND root.context_kind = 0
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_item_contexts AS child
      JOIN source_rust_item_contexts AS parent
        ON parent.blob_id = child.blob_id
       AND parent.occurrence_id = child.parent_occurrence_id
      WHERE child.blob_id = ?1
        AND parent.ordinal >= child.ordinal
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_item_contexts AS child
      LEFT JOIN source_rust_item_contexts AS parent_occurrence
        ON parent_occurrence.blob_id = child.blob_id
       AND parent_occurrence.occurrence_id = child.parent_occurrence_id
      WHERE child.blob_id = ?1
        AND child.parent_occurrence_id IS NOT NULL
        AND (parent_occurrence.occurrence_id IS NULL
             OR child.start_byte < parent_occurrence.start_byte
             OR child.end_byte > parent_occurrence.end_byte)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_item_contexts AS root
      WHERE root.blob_id = ?1
        AND root.context_kind = 0
        AND ((root.ordinal = 0 AND root.provenance <> 0)
             OR (root.ordinal <> 0
                 AND (root.parent_occurrence_id IS NULL
                      OR root.provenance <> 2)))
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_item_contexts AS context
      LEFT JOIN source_declarations AS declaration
        ON declaration.blob_id = context.blob_id
       AND declaration.declaration_id = context.owner_declaration_id
      WHERE context.blob_id = ?1
        AND context.owner_declaration_id IS NOT NULL
        AND (declaration.occurrence_id IS NULL
             OR declaration.occurrence_id <> context.occurrence_id)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_item_contexts AS root
      WHERE root.blob_id = ?1
        AND root.context_kind = 0
        AND root.parent_occurrence_id IS NOT NULL
        AND NOT EXISTS (
          SELECT 1 FROM source_rust_item_macro_expansions AS macro
          WHERE macro.blob_id = root.blob_id
            AND macro.expansion_kind = 0
            AND macro.root_occurrence_id = root.occurrence_id
            AND macro.context_occurrence_id = root.parent_occurrence_id
        )
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_item_macro_expansions AS macro
      LEFT JOIN source_rust_item_contexts AS root
        ON root.blob_id = macro.blob_id
       AND root.occurrence_id = macro.root_occurrence_id
      WHERE macro.blob_id = ?1
        AND macro.expansion_kind = 0
        AND (root.context_kind IS NULL
             OR root.context_kind <> 0
             OR root.parent_occurrence_id IS NOT macro.context_occurrence_id)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_item_macro_expansions AS macro
      JOIN source_rust_item_contexts AS root
        ON root.blob_id = macro.blob_id
       AND root.occurrence_id = macro.root_occurrence_id
      WHERE macro.blob_id = ?1
        AND macro.expansion_kind = 0
        AND (root.start_byte < macro.invocation_start_byte
             OR root.end_byte > macro.invocation_end_byte)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_impl_items AS item
      LEFT JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_syntax AS syntax
        ON syntax.blob_id = item.blob_id
       AND syntax.occurrence_id = declaration.occurrence_id
      WHERE item.blob_id = ?1 AND syntax.occurrence_id IS NULL
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_trait_items AS item
      LEFT JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_syntax AS syntax
        ON syntax.blob_id = item.blob_id
       AND syntax.occurrence_id = declaration.occurrence_id
      WHERE item.blob_id = ?1 AND syntax.occurrence_id IS NULL
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_alias_items AS item
      LEFT JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_syntax AS syntax
        ON syntax.blob_id = item.blob_id
       AND syntax.occurrence_id = declaration.occurrence_id
      WHERE item.blob_id = ?1 AND syntax.occurrence_id IS NULL
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_callable_items AS item
      LEFT JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_syntax AS syntax
        ON syntax.blob_id = item.blob_id
       AND syntax.occurrence_id = declaration.occurrence_id
      WHERE item.blob_id = ?1 AND syntax.occurrence_id IS NULL
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_impl_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_contexts AS own_context
        ON own_context.blob_id = item.blob_id
       AND own_context.occurrence_id = declaration.occurrence_id
      WHERE item.blob_id = ?1
        AND (own_context.context_kind IS NULL
             OR own_context.context_kind <> 3
             OR own_context.owner_declaration_id IS NOT item.declaration_id
             OR own_context.parent_occurrence_id IS NOT item.context_occurrence_id)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_trait_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_contexts AS own_context
        ON own_context.blob_id = item.blob_id
       AND own_context.occurrence_id = declaration.occurrence_id
      WHERE item.blob_id = ?1
        AND (own_context.context_kind IS NULL
             OR own_context.context_kind <> 2
             OR own_context.owner_declaration_id IS NOT item.declaration_id
             OR own_context.parent_occurrence_id IS NOT item.context_occurrence_id)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_callable_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_contexts AS own_context
        ON own_context.blob_id = item.blob_id
       AND own_context.occurrence_id = declaration.occurrence_id
      WHERE item.blob_id = ?1
        AND (own_context.context_kind IS NULL
             OR own_context.context_kind <> 4
             OR own_context.owner_declaration_id IS NOT item.declaration_id
             OR own_context.parent_occurrence_id IS NOT item.context_occurrence_id)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_alias_items AS item
      JOIN source_rust_declaration_properties AS property
        ON property.blob_id = item.blob_id
       AND property.declaration_id = item.declaration_id
      WHERE item.blob_id = ?1
        AND property.declaration_kind NOT IN (13, 14)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_trait_items AS item
      JOIN source_rust_declaration_properties AS property
        ON property.blob_id = item.blob_id
       AND property.declaration_id = item.declaration_id
      WHERE item.blob_id = ?1
        AND property.declaration_kind <> 3
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_callable_items AS item
      JOIN source_rust_declaration_properties AS property
        ON property.blob_id = item.blob_id
       AND property.declaration_id = item.declaration_id
      WHERE item.blob_id = ?1
        AND property.declaration_kind NOT IN (6, 7)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_impl_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_contexts AS context_occurrence
        ON context_occurrence.blob_id = item.blob_id
       AND context_occurrence.occurrence_id = item.context_occurrence_id
      WHERE item.blob_id = ?1
        AND (context_occurrence.occurrence_id IS NULL
             OR declaration.start_byte < context_occurrence.start_byte
             OR declaration.end_byte > context_occurrence.end_byte)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_trait_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_contexts AS context_occurrence
        ON context_occurrence.blob_id = item.blob_id
       AND context_occurrence.occurrence_id = item.context_occurrence_id
      WHERE item.blob_id = ?1
        AND (context_occurrence.occurrence_id IS NULL
             OR declaration.start_byte < context_occurrence.start_byte
             OR declaration.end_byte > context_occurrence.end_byte)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_alias_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_contexts AS context_occurrence
        ON context_occurrence.blob_id = item.blob_id
       AND context_occurrence.occurrence_id = item.context_occurrence_id
      WHERE item.blob_id = ?1
        AND (context_occurrence.occurrence_id IS NULL
             OR declaration.start_byte < context_occurrence.start_byte
             OR declaration.end_byte > context_occurrence.end_byte)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_callable_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_item_contexts AS context_occurrence
        ON context_occurrence.blob_id = item.blob_id
       AND context_occurrence.occurrence_id = item.context_occurrence_id
      WHERE item.blob_id = ?1
        AND (context_occurrence.occurrence_id IS NULL
             OR declaration.start_byte < context_occurrence.start_byte
             OR declaration.end_byte > context_occurrence.end_byte)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_item_body_children AS child
      LEFT JOIN source_rust_item_syntax AS syntax
        ON syntax.blob_id = child.blob_id
       AND syntax.occurrence_id = child.occurrence_id
      WHERE child.blob_id = ?1 AND syntax.occurrence_id IS NULL
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_impl_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_types AS trait_occurrence
        ON trait_occurrence.blob_id = item.blob_id
       AND trait_occurrence.occurrence_id = item.trait_type_occurrence_id
      LEFT JOIN source_rust_types AS target_occurrence
        ON target_occurrence.blob_id = item.blob_id
       AND target_occurrence.occurrence_id = item.target_type_occurrence_id
      WHERE item.blob_id = ?1
        AND ((item.trait_type_occurrence_id IS NOT NULL
                 AND (trait_occurrence.occurrence_id IS NULL
                      OR trait_occurrence.start_byte < declaration.start_byte
                      OR trait_occurrence.end_byte > declaration.end_byte))
             OR (item.negation_occurrence_id IS NOT NULL
                 AND (item.negation_start_byte < declaration.start_byte
                      OR item.negation_end_byte > declaration.end_byte))
             OR (item.target_type_occurrence_id IS NOT NULL
                 AND (target_occurrence.occurrence_id IS NULL
                      OR target_occurrence.start_byte < declaration.start_byte
                      OR target_occurrence.end_byte > declaration.end_byte))
             OR (item.body_occurrence_id IS NOT NULL
                 AND (item.body_start_byte < declaration.start_byte
                      OR item.body_end_byte > declaration.end_byte)))
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_trait_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      WHERE item.blob_id = ?1
        AND ((item.body_occurrence_id IS NOT NULL
                 AND (item.body_start_byte < declaration.start_byte
                      OR item.body_end_byte > declaration.end_byte)))
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_alias_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      LEFT JOIN source_rust_types AS target_occurrence
        ON target_occurrence.blob_id = item.blob_id
       AND target_occurrence.occurrence_id = item.target_type_occurrence_id
      WHERE item.blob_id = ?1
        AND ((item.target_type_occurrence_id IS NOT NULL
                 AND (target_occurrence.occurrence_id IS NULL
                      OR target_occurrence.start_byte < declaration.start_byte
                      OR target_occurrence.end_byte > declaration.end_byte)))
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_callable_items AS item
      JOIN source_declarations AS declaration
        ON declaration.blob_id = item.blob_id
       AND declaration.declaration_id = item.declaration_id
      WHERE item.blob_id = ?1
        AND ((item.parameters_occurrence_id IS NOT NULL
                 AND (item.parameters_start_byte < declaration.start_byte
                      OR item.parameters_end_byte > declaration.end_byte)))
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_item_body_children AS child
      LEFT JOIN source_rust_impl_items AS impl
        ON impl.blob_id = child.blob_id
       AND impl.declaration_id = child.owner_declaration_id
      LEFT JOIN source_rust_trait_items AS trait
        ON trait.blob_id = child.blob_id
       AND trait.declaration_id = child.owner_declaration_id
      WHERE child.blob_id = ?1
        AND ((impl.body_occurrence_id IS NOT NULL
              AND (child.start_byte < impl.body_start_byte
                   OR child.end_byte > impl.body_end_byte))
             OR (trait.body_occurrence_id IS NOT NULL
                 AND (child.start_byte < trait.body_start_byte
                      OR child.end_byte > trait.body_end_byte)))
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_item_generic_parameters AS parameter
      LEFT JOIN source_rust_item_contexts AS owner
        ON owner.blob_id = parameter.blob_id
       AND owner.owner_declaration_id = parameter.declaration_id
       AND owner.context_kind IN (2, 3, 4, 7)
      WHERE parameter.blob_id = ?1
        AND owner.occurrence_id IS NULL
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_item_body_children AS child
      LEFT JOIN source_rust_impl_items AS impl
        ON impl.blob_id = child.blob_id
       AND impl.declaration_id = child.owner_declaration_id
      LEFT JOIN source_rust_trait_items AS trait
        ON trait.blob_id = child.blob_id
       AND trait.declaration_id = child.owner_declaration_id
      WHERE child.blob_id = ?1
        AND impl.declaration_id IS NULL AND trait.declaration_id IS NULL
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_item_body_children AS child
      LEFT JOIN source_rust_impl_items AS impl
        ON impl.blob_id = child.blob_id
       AND impl.declaration_id = child.owner_declaration_id
      LEFT JOIN source_rust_trait_items AS trait
        ON trait.blob_id = child.blob_id
       AND trait.declaration_id = child.owner_declaration_id
      WHERE child.blob_id = ?1
        AND ((impl.declaration_id IS NOT NULL AND impl.body_occurrence_id IS NULL)
             OR (trait.declaration_id IS NOT NULL AND trait.body_occurrence_id IS NULL))
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_callable_parameters AS parameter
      LEFT JOIN source_rust_callable_items AS callable
        ON callable.blob_id = parameter.blob_id
       AND callable.declaration_id = parameter.declaration_id
      WHERE parameter.blob_id = ?1 AND callable.declaration_id IS NULL
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_callable_parameters AS parameter
      JOIN source_rust_callable_items AS callable
        ON callable.blob_id = parameter.blob_id
       AND callable.declaration_id = parameter.declaration_id
      WHERE parameter.blob_id = ?1
        AND callable.parameters_occurrence_id IS NULL
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_item_generic_parameters
      WHERE blob_id = ?1
      GROUP BY blob_id, declaration_id
      HAVING MIN(ordinal) <> 0 OR MAX(ordinal) + 1 <> COUNT(*)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_item_body_children
      WHERE blob_id = ?1
      GROUP BY blob_id, owner_declaration_id
      HAVING MIN(ordinal) <> 0 OR MAX(ordinal) + 1 <> COUNT(*)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_callable_parameters
      WHERE blob_id = ?1
      GROUP BY blob_id, declaration_id
      HAVING MIN(ordinal) <> 0 OR MAX(ordinal) + 1 <> COUNT(*)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_item_body_children AS child
      LEFT JOIN source_declarations AS declaration
        ON declaration.blob_id = child.blob_id
       AND declaration.declaration_id = child.declaration_id
      WHERE child.blob_id = ?1
        AND child.declaration_id IS NOT NULL
        AND (declaration.occurrence_id IS NULL
             OR declaration.occurrence_id <> child.occurrence_id)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_item_generic_parameters AS parameter
      JOIN source_declarations AS declaration
        ON declaration.blob_id = parameter.blob_id
       AND declaration.declaration_id = parameter.declaration_id
      WHERE parameter.blob_id = ?1
        AND (parameter.start_byte < declaration.start_byte
             OR parameter.end_byte > declaration.end_byte
             OR (parameter.name_occurrence_id IS NOT NULL
                 AND (parameter.name_start_byte < parameter.start_byte
                      OR parameter.name_end_byte > parameter.end_byte)))
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_callable_parameters AS parameter
      JOIN source_rust_callable_items AS callable
        ON callable.blob_id = parameter.blob_id
       AND callable.declaration_id = parameter.declaration_id
      WHERE parameter.blob_id = ?1
        AND (callable.parameters_occurrence_id IS NULL
             OR parameter.start_byte < callable.parameters_start_byte
             OR parameter.end_byte > callable.parameters_end_byte
             OR (parameter.label_occurrence_id IS NOT NULL
                 AND (parameter.label_start_byte < parameter.start_byte
                      OR parameter.label_end_byte > parameter.end_byte)))
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_type_segments AS segment
      JOIN source_rust_types AS type
        ON type.blob_id = segment.blob_id
       AND type.occurrence_id = segment.type_occurrence_id
      WHERE segment.blob_id = ?1
        AND (type.path_kind <> 0
             OR segment.start_byte < type.start_byte
             OR segment.end_byte > type.end_byte
             OR segment.provenance IS NOT type.provenance)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_type_segments AS first
      JOIN source_rust_type_segments AS next
        ON next.blob_id = first.blob_id
       AND next.type_occurrence_id = first.type_occurrence_id
       AND next.ordinal = first.ordinal + 1
      WHERE first.blob_id = ?1
        AND (next.start_byte < first.end_byte
             OR next.start_byte < first.start_byte)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_types AS type
      WHERE type.blob_id = ?1
        AND type.path_kind = 1
        AND (type.unsupported_start_byte < type.start_byte
             OR type.unsupported_end_byte > type.end_byte
             OR type.unsupported_provenance IS NOT type.provenance)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_type_generic_lists AS list
      JOIN source_rust_types AS type
        ON type.blob_id = list.blob_id
       AND type.occurrence_id = list.type_occurrence_id
      JOIN source_rust_type_segments AS segment
        ON segment.blob_id = list.blob_id
       AND segment.type_occurrence_id = list.type_occurrence_id
       AND segment.ordinal = list.segment_ordinal
      WHERE list.blob_id = ?1
        AND (type.path_kind <> 0
             OR list.start_byte < type.start_byte
             OR list.end_byte > type.end_byte
             OR list.occurrence_id = segment.occurrence_id
             OR list.provenance IS NOT type.provenance
             OR list.provenance IS NOT segment.provenance)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_type_generic_arguments AS argument
      JOIN source_rust_type_generic_lists AS list
        ON list.blob_id = argument.blob_id
       AND list.type_occurrence_id = argument.type_occurrence_id
       AND list.segment_ordinal = argument.segment_ordinal
      JOIN source_rust_types AS type
        ON type.blob_id = argument.blob_id
       AND type.occurrence_id = argument.type_occurrence_id
      JOIN source_rust_types AS argument_occurrence
        ON argument_occurrence.blob_id = argument.blob_id
       AND argument_occurrence.occurrence_id = argument.occurrence_id
      WHERE argument.blob_id = ?1
        AND (argument_occurrence.start_byte < list.start_byte
             OR argument_occurrence.end_byte > list.end_byte
             OR argument_occurrence.provenance IS NOT list.provenance
             OR argument_occurrence.provenance IS NOT type.provenance)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_type_generic_arguments
      WHERE blob_id = ?1
      GROUP BY blob_id, type_occurrence_id, segment_ordinal
      HAVING MIN(ordinal) <> 0 OR MAX(ordinal) + 1 <> COUNT(*)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_type_wrappers AS wrapper
      JOIN source_rust_types AS type
        ON type.blob_id = wrapper.blob_id
       AND type.occurrence_id = wrapper.type_occurrence_id
      LEFT JOIN source_rust_type_wrappers AS previous
        ON previous.blob_id = wrapper.blob_id
       AND previous.type_occurrence_id = wrapper.type_occurrence_id
       AND previous.ordinal = wrapper.ordinal - 1
      WHERE wrapper.blob_id = ?1
        AND (wrapper.ordinal = 0 AND wrapper.occurrence_id <> wrapper.type_occurrence_id
             OR wrapper.start_byte < type.start_byte
             OR wrapper.end_byte > type.end_byte
             OR wrapper.provenance IS NOT type.provenance
             OR (wrapper.ordinal > 0 AND (
                   previous.ordinal IS NULL
                   OR previous.occurrence_id IS NULL
                   OR wrapper.start_byte < previous.start_byte
                   OR wrapper.end_byte > previous.end_byte
                   OR previous.provenance IS NOT type.provenance)))
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_type_wrappers
      WHERE blob_id = ?1
      GROUP BY blob_id, type_occurrence_id
      HAVING MIN(ordinal) <> 0 OR MAX(ordinal) + 1 <> COUNT(*)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_type_segments
      WHERE blob_id = ?1
      GROUP BY blob_id, type_occurrence_id
      HAVING MIN(ordinal) <> 0 OR MAX(ordinal) + 1 <> COUNT(*)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_type_generic_lists AS list
      JOIN source_rust_type_segments AS segment
        ON segment.blob_id = list.blob_id
       AND segment.type_occurrence_id = list.type_occurrence_id
       AND segment.ordinal = list.segment_ordinal
      WHERE list.blob_id = ?1
        AND (list.start_byte < segment.end_byte
             OR list.end_byte <= segment.end_byte)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_types AS type
      WHERE type.blob_id = ?1
        AND ((type.path_kind = 0 AND NOT EXISTS (
                SELECT 1 FROM source_rust_type_segments AS segment
                WHERE segment.blob_id = type.blob_id
                  AND segment.type_occurrence_id = type.occurrence_id
              ))
             OR (type.path_kind = 1 AND EXISTS (
                SELECT 1 FROM source_rust_type_segments AS segment
                WHERE segment.blob_id = type.blob_id
                  AND segment.type_occurrence_id = type.occurrence_id
              )))
    )
  )
)), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_macro_contexts`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_MACRO_CONTEXTS: &str = r#"SELECT coalesce(((EXISTS (SELECT 1 FROM source_rust_item_manifests
             WHERE blob_id = ?1 AND macro_contexts_version = 1)) AND (
EXISTS (
    SELECT 1
    FROM source_rust_macro_definitions AS definition
    JOIN source_declarations AS declaration
      ON declaration.blob_id = definition.blob_id
     AND declaration.declaration_id = definition.declaration_id
    LEFT JOIN source_rust_item_contexts AS context
      ON context.blob_id = definition.blob_id
     AND context.occurrence_id = definition.context_occurrence_id
    WHERE definition.blob_id = ?1
      AND (context.occurrence_id IS NULL
           OR context.occurrence_id = declaration.occurrence_id
           OR context.provenance IS NOT declaration.provenance
           OR context.start_byte > declaration.start_byte
           OR context.end_byte < declaration.end_byte)
  )
)), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_macro_definitions`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_MACRO_DEFINITIONS: &str = r#"SELECT coalesce(((EXISTS (SELECT 1 FROM source_rust_item_manifests
             WHERE blob_id = ?1 AND macro_facts_version = 1)) AND (
(SELECT COUNT(*) FROM source_rust_macro_definitions WHERE blob_id = ?1)
       <> COALESCE((SELECT MAX(ordinal) + 1 FROM source_rust_macro_definitions WHERE blob_id = ?1), 0)
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_definitions AS definition
      WHERE definition.blob_id = ?1
        AND (SELECT COUNT(*) FROM source_rust_macro_arms AS arm
             WHERE arm.blob_id = definition.blob_id
               AND arm.declaration_id = definition.declaration_id)
            <> COALESCE((SELECT MAX(arm.ordinal) + 1
                         FROM source_rust_macro_arms AS arm
                         WHERE arm.blob_id = definition.blob_id
                           AND arm.declaration_id = definition.declaration_id), 0)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_arms AS arm
      WHERE arm.blob_id = ?1
        AND (SELECT COUNT(*) FROM source_rust_macro_pattern_nodes AS node
             WHERE node.blob_id = arm.blob_id
               AND node.declaration_id = arm.declaration_id
               AND node.arm_ordinal = arm.ordinal)
            <> COALESCE((SELECT MAX(node.ordinal) + 1
                         FROM source_rust_macro_pattern_nodes AS node
                         WHERE node.blob_id = arm.blob_id
                           AND node.declaration_id = arm.declaration_id
                           AND node.arm_ordinal = arm.ordinal), 0)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_arms AS arm
      WHERE arm.blob_id = ?1
        AND (SELECT COUNT(*) FROM source_rust_macro_ident_roles AS role
             WHERE role.blob_id = arm.blob_id
               AND role.declaration_id = arm.declaration_id
               AND role.arm_ordinal = arm.ordinal)
            <> COALESCE((SELECT MAX(role.ordinal) + 1
                         FROM source_rust_macro_ident_roles AS role
                         WHERE role.blob_id = arm.blob_id
                           AND role.declaration_id = arm.declaration_id
                           AND role.arm_ordinal = arm.ordinal), 0)
    )
    OR EXISTS (
      SELECT 1
      FROM source_rust_macro_arms AS arm
      JOIN source_rust_macro_definitions AS definition
        ON definition.blob_id = arm.blob_id
       AND definition.declaration_id = arm.declaration_id
      JOIN source_declarations AS definition_occurrence
        ON definition_occurrence.blob_id = definition.blob_id
       AND definition_occurrence.declaration_id = definition.declaration_id
      WHERE arm.blob_id = ?1
        AND (arm.start_byte < definition_occurrence.start_byte
             OR arm.end_byte > definition_occurrence.end_byte
             OR arm.provenance <> definition_occurrence.provenance)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_pattern_nodes AS node
      JOIN source_rust_macro_arms AS arm
        ON arm.blob_id = node.blob_id
       AND arm.declaration_id = node.declaration_id
       AND arm.ordinal = node.arm_ordinal
      WHERE node.blob_id = ?1
        AND (node.start_byte < arm.start_byte
             OR node.end_byte > arm.end_byte
             OR node.provenance <> arm.provenance)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_arms AS arm
      JOIN source_rust_macro_definitions AS definition
        ON definition.blob_id = arm.blob_id
       AND definition.declaration_id = arm.declaration_id
      JOIN source_declarations AS declaration
        ON declaration.blob_id = definition.blob_id
       AND declaration.declaration_id = definition.declaration_id
      WHERE arm.blob_id = ?1
        AND arm.occurrence_id = declaration.occurrence_id
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_pattern_nodes AS node
      JOIN source_rust_macro_arms AS arm
        ON arm.blob_id = node.blob_id
       AND arm.declaration_id = node.declaration_id
       AND arm.ordinal = node.arm_ordinal
      WHERE node.blob_id = ?1
        AND node.occurrence_id = arm.occurrence_id
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_pattern_nodes AS node
      JOIN source_rust_macro_definitions AS definition
        ON definition.blob_id = node.blob_id
       AND definition.declaration_id = node.declaration_id
      JOIN source_declarations AS declaration
        ON declaration.blob_id = definition.blob_id
       AND declaration.declaration_id = definition.declaration_id
      WHERE node.blob_id = ?1
        AND node.occurrence_id = declaration.occurrence_id
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_arms AS arm
      JOIN source_rust_macro_pattern_nodes AS root
        ON root.blob_id = arm.blob_id
       AND root.declaration_id = arm.declaration_id
       AND root.arm_ordinal = arm.ordinal
       AND root.occurrence_id = arm.pattern_occurrence_id
      WHERE arm.blob_id = ?1
        AND (root.node_kind <> 2 OR root.ordinal <> 0
             OR root.parent_occurrence_id IS NOT NULL
             OR (SELECT COUNT(*) FROM source_rust_macro_pattern_nodes AS candidate
                 WHERE candidate.blob_id = arm.blob_id
                   AND candidate.declaration_id = arm.declaration_id
                   AND candidate.arm_ordinal = arm.ordinal
                   AND candidate.parent_occurrence_id IS NULL) <> 1)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_arms AS arm
      WHERE arm.blob_id = ?1
        AND ((arm.pattern_occurrence_id IS NULL AND EXISTS (
                SELECT 1 FROM source_rust_macro_pattern_nodes AS node
                WHERE node.blob_id = arm.blob_id
                  AND node.declaration_id = arm.declaration_id
                  AND node.arm_ordinal = arm.ordinal
              ))
             OR (arm.pattern_occurrence_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM source_rust_macro_pattern_nodes AS node
                WHERE node.blob_id = arm.blob_id
                  AND node.declaration_id = arm.declaration_id
                  AND node.arm_ordinal = arm.ordinal
                  AND node.occurrence_id = arm.pattern_occurrence_id
              )))
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_pattern_nodes AS node
      JOIN source_rust_macro_pattern_nodes AS parent
        ON parent.blob_id = node.blob_id
       AND parent.declaration_id = node.declaration_id
       AND parent.arm_ordinal = node.arm_ordinal
       AND parent.occurrence_id = node.parent_occurrence_id
      WHERE node.blob_id = ?1
        AND parent.ordinal >= node.ordinal
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_pattern_nodes AS node
      JOIN source_rust_macro_pattern_nodes AS parent
        ON parent.blob_id = node.blob_id
       AND parent.declaration_id = node.declaration_id
       AND parent.arm_ordinal = node.arm_ordinal
       AND parent.occurrence_id = node.parent_occurrence_id
      WHERE node.blob_id = ?1
        AND parent.node_kind NOT IN (2, 3)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_pattern_nodes AS node
      WHERE node.blob_id = ?1
        AND node.node_kind = 2
        AND node.parent_occurrence_id IS NOT NULL
        AND node.delimiter IS NULL
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_pattern_nodes AS node
      JOIN source_rust_macro_pattern_nodes AS parent
        ON parent.blob_id = node.blob_id
       AND parent.declaration_id = node.declaration_id
       AND parent.arm_ordinal = node.arm_ordinal
       AND parent.occurrence_id = node.parent_occurrence_id
      WHERE node.blob_id = ?1
        AND (node.start_byte < parent.start_byte
             OR node.end_byte > parent.end_byte
             OR node.provenance <> parent.provenance)
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_arms AS arm
      JOIN source_rust_macro_pattern_nodes AS root
        ON root.blob_id = arm.blob_id
       AND root.declaration_id = arm.declaration_id
       AND root.arm_ordinal = arm.ordinal
       AND root.occurrence_id = arm.pattern_occurrence_id
      WHERE arm.blob_id = ?1
        AND root.parent_occurrence_id IS NOT NULL
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_pattern_nodes AS node
      WHERE node.blob_id = ?1
        AND node.parent_occurrence_id IS NOT NULL
        AND node.parent_occurrence_id = node.occurrence_id
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_ident_roles AS role
      WHERE role.blob_id = ?1
        AND NOT EXISTS (
          SELECT 1 FROM source_rust_macro_pattern_nodes AS node
          WHERE node.blob_id = role.blob_id
            AND node.declaration_id = role.declaration_id
            AND node.arm_ordinal = role.arm_ordinal
            AND node.node_kind = 1
            AND node.fragment_kind = 0
            AND node.binding_name = role.name
        )
    )
    OR EXISTS (
      SELECT 1 FROM source_rust_macro_pattern_nodes AS node
      JOIN source_rust_macro_arms AS arm
        ON arm.blob_id = node.blob_id
       AND arm.declaration_id = node.declaration_id
       AND arm.ordinal = node.arm_ordinal
      WHERE node.blob_id = ?1
        AND node.node_kind = 1
        AND node.fragment_kind = 0
        AND NOT EXISTS (
          SELECT 1 FROM source_rust_macro_ident_roles AS role
          WHERE role.blob_id = node.blob_id
            AND role.declaration_id = node.declaration_id
            AND role.arm_ordinal = node.arm_ordinal
            AND role.name = node.binding_name
        )
    )
)), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_macro_position`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_MACRO_POSITION: &str = r#"SELECT coalesce((EXISTS (
   SELECT 1 FROM source_rust_item_macro_expansions
   WHERE blob_id = ?1
     AND (source_position IS NULL OR (source_position = 0 AND expansion_kind = 4))
 )), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_module_placement`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_MODULE_PLACEMENT: &str = r#"SELECT coalesce(((EXISTS (SELECT 1 FROM source_rust_module_manifests WHERE blob_id = ?1)) AND (
EXISTS (
    SELECT 1 FROM source_rust_macro_invocations AS invocation
    JOIN source_rust_module_manifests AS manifest ON manifest.blob_id = invocation.blob_id
    WHERE invocation.blob_id = ?1
      AND (invocation.provenance NOT IN (0, 2)
           OR invocation.start_byte < manifest.root_start_byte OR invocation.end_byte > manifest.root_end_byte)
  ) OR EXISTS (
    WITH placements AS (
      SELECT parent_ordinal AS parent, declaration_id
      FROM source_rust_module_scopes WHERE blob_id = ?1 AND ordinal > 0
      UNION ALL
      SELECT scope_ordinal, declaration_id
      FROM source_rust_module_routes WHERE blob_id = ?1
      UNION ALL
      SELECT parent_scope_ordinal, declaration_id
      FROM source_rust_module_inventory WHERE blob_id = ?1 AND ordinal > 0
    )
    SELECT 1 FROM placements AS placement
    JOIN source_declarations AS declaration
      ON declaration.blob_id = ?1 AND declaration.declaration_id = placement.declaration_id
    JOIN source_rust_module_scopes AS parent
      ON parent.blob_id = ?1 AND parent.ordinal = placement.parent
    LEFT JOIN source_rust_module_declarations AS parent_declaration
      ON parent_declaration.blob_id = parent.blob_id AND parent_declaration.declaration_id = parent.declaration_id
    JOIN source_rust_module_manifests AS manifest ON manifest.blob_id = ?1

    WHERE declaration.start_byte < (CASE WHEN parent.ordinal = 0 THEN manifest.root_start_byte ELSE parent_declaration.body_start_byte END) OR declaration.end_byte > (CASE WHEN parent.ordinal = 0 THEN manifest.root_end_byte ELSE parent_declaration.body_end_byte END)
  ) OR EXISTS (
    SELECT 1 FROM source_rust_module_route_gates AS gate
    JOIN source_rust_macro_invocations AS invocation
      ON invocation.blob_id = gate.blob_id AND invocation.occurrence_id = gate.invocation_occurrence_id
    JOIN source_rust_module_routes AS route
      ON route.blob_id = gate.blob_id AND route.ordinal = gate.route_ordinal
    JOIN source_declarations AS declaration
      ON declaration.blob_id = route.blob_id AND declaration.declaration_id = route.declaration_id
    LEFT JOIN source_rust_module_route_gates AS previous
      ON previous.blob_id = gate.blob_id AND previous.route_ordinal = gate.route_ordinal
     AND previous.gate_ordinal = gate.gate_ordinal - 1
    LEFT JOIN source_rust_macro_invocations AS outer_invocation
      ON outer_invocation.blob_id = previous.blob_id AND outer_invocation.occurrence_id = previous.invocation_occurrence_id
    WHERE gate.blob_id = ?1
      AND (declaration.start_byte < invocation.start_byte OR declaration.end_byte > invocation.end_byte
           OR invocation.start_byte < outer_invocation.start_byte OR invocation.end_byte > outer_invocation.end_byte)
  )
)), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_modules`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_MODULES: &str = r#"SELECT coalesce(((EXISTS (SELECT 1 FROM source_rust_module_manifests
             WHERE blob_id = ?1)) AND (
(
   NOT EXISTS (SELECT 1 FROM source_fact_manifests
              WHERE blob_id = ?1)
   OR NOT EXISTS (SELECT 1 FROM blobs
                  WHERE id = ?1 AND lang = 'rust')
   OR NOT EXISTS (SELECT 1 FROM source_rust_module_manifests AS root
                  WHERE root.blob_id = ?1 AND root.root_provenance = 0)
   OR EXISTS (SELECT 1 FROM source_rust_module_manifests AS root
              JOIN source_fact_manifests AS source ON source.blob_id=root.blob_id
              WHERE root.blob_id=?1 AND root.root_end_byte>source.source_bytes)
   OR NOT EXISTS (SELECT 1 FROM source_rust_module_scopes
                  WHERE blob_id = ?1 AND ordinal = 0
                    AND parent_ordinal IS NULL AND declaration_id IS NULL
                    AND module_name = '' AND imports_macros = 1)
   OR NOT EXISTS (SELECT 1 FROM source_rust_module_inventory
                  WHERE blob_id = ?1 AND ordinal = 0
                    AND parent_scope_ordinal = 0 AND declaration_id IS NULL
                    AND module_name = '')
   OR EXISTS (SELECT 1 FROM source_rust_declaration_properties AS property
              WHERE property.blob_id = ?1
                AND property.declaration_kind IN (4, 5)
                AND NOT EXISTS (
                  SELECT 1 FROM source_rust_module_declarations AS declaration
                  WHERE declaration.blob_id = property.blob_id
                    AND declaration.declaration_id = property.declaration_id
                ))
   OR (SELECT COUNT(*) FROM source_rust_module_scopes WHERE blob_id = ?1)
      <> COALESCE((SELECT MAX(ordinal) + 1 FROM source_rust_module_scopes
                   WHERE blob_id = ?1), 0)
   OR (SELECT COUNT(*) FROM source_rust_module_inventory WHERE blob_id = ?1)
      <> COALESCE((SELECT MAX(ordinal) + 1 FROM source_rust_module_inventory
                   WHERE blob_id = ?1), 0)
   OR (SELECT COUNT(*) FROM source_rust_module_routes WHERE blob_id = ?1)
      <> COALESCE((SELECT MAX(ordinal) + 1 FROM source_rust_module_routes
                   WHERE blob_id = ?1), 0)
   OR EXISTS (SELECT 1 FROM source_rust_module_scopes AS scope
              WHERE scope.blob_id = ?1
                AND scope.ordinal > 0
                AND (scope.parent_ordinal IS NULL
                     OR scope.parent_ordinal >= scope.ordinal
                     OR scope.declaration_id IS NULL
                     OR scope.module_name = ''))
   OR EXISTS (SELECT 1 FROM source_rust_module_inventory AS item
              WHERE item.blob_id = ?1
                AND item.ordinal > 0
                AND (item.declaration_id IS NULL OR item.module_name = ''))
   OR EXISTS (SELECT 1 FROM source_rust_module_declarations AS declaration
              LEFT JOIN source_declarations AS source
                ON source.blob_id = declaration.blob_id
               AND source.declaration_id = declaration.declaration_id
              LEFT JOIN source_rust_declaration_properties AS property
                ON property.blob_id = declaration.blob_id
               AND property.declaration_id = declaration.declaration_id
              WHERE declaration.blob_id = ?1
                AND (source.name_occurrence_id IS NULL
                     OR property.declaration_kind IS NULL
                     OR property.declaration_kind NOT IN (4, 5)
                     OR (property.declaration_kind = 4 AND declaration.body_occurrence_id IS NULL)
                     OR (property.declaration_kind = 5 AND declaration.body_occurrence_id IS NOT NULL)
                     OR source.start_byte < (SELECT root_start_byte FROM source_rust_module_manifests WHERE blob_id = ?1)
                     OR source.end_byte > (SELECT root_end_byte FROM source_rust_module_manifests WHERE blob_id = ?1)
                     OR (declaration.body_start_byte < source.start_byte
                         OR declaration.body_end_byte > source.end_byte
                         OR declaration.body_provenance <> source.provenance)
                     OR (declaration.body_start_byte < (SELECT root_start_byte FROM source_rust_module_manifests WHERE blob_id = ?1)
                         OR declaration.body_end_byte > (SELECT root_end_byte FROM source_rust_module_manifests WHERE blob_id = ?1))))
   OR EXISTS (SELECT 1 FROM source_rust_module_scopes AS scope
              JOIN source_rust_module_scopes AS parent
                ON parent.blob_id = scope.blob_id
               AND parent.ordinal = scope.parent_ordinal
              JOIN source_rust_module_declarations AS declaration
                ON declaration.blob_id = scope.blob_id
               AND declaration.declaration_id = scope.declaration_id
              JOIN source_rust_declaration_properties AS property
                ON property.blob_id = declaration.blob_id
               AND property.declaration_id = declaration.declaration_id
              WHERE scope.blob_id = ?1
                AND scope.ordinal > 0
                AND (property.declaration_kind IS NULL
                     OR property.declaration_kind <> 4
                     OR scope.module_name <> CASE WHEN parent.module_name = ''
                          THEN declaration.module_name
                          ELSE parent.module_name || '.' || declaration.module_name END
                     OR scope.imports_macros <> (parent.imports_macros AND declaration.macro_use)))
   OR EXISTS (SELECT 1 FROM source_rust_module_inventory AS item
              JOIN source_rust_module_scopes AS parent
                ON parent.blob_id = item.blob_id
               AND parent.ordinal = item.parent_scope_ordinal
              JOIN source_rust_module_declarations AS declaration
                ON declaration.blob_id = item.blob_id
               AND declaration.declaration_id = item.declaration_id
              JOIN source_rust_declaration_properties AS property
                ON property.blob_id = declaration.blob_id
               AND property.declaration_id = declaration.declaration_id
              WHERE item.blob_id = ?1
                AND item.ordinal > 0
                AND (property.declaration_kind IS NULL
                     OR item.module_name <> CASE WHEN parent.module_name = ''
                          THEN declaration.module_name
                          ELSE parent.module_name || '.' || declaration.module_name END
                     OR property.declaration_kind NOT IN (4, 5)))
   OR EXISTS (SELECT 1 FROM source_rust_module_routes AS route
              JOIN source_rust_module_scopes AS scope
                ON scope.blob_id = route.blob_id
               AND scope.ordinal = route.scope_ordinal
              JOIN source_rust_module_declarations AS declaration
                ON declaration.blob_id = route.blob_id
               AND declaration.declaration_id = route.declaration_id
              JOIN source_rust_declaration_properties AS property
                ON property.blob_id = declaration.blob_id
               AND property.declaration_id = declaration.declaration_id
              WHERE route.blob_id = ?1
                AND (property.declaration_kind IS NULL
                     OR property.declaration_kind <> 5
                     OR declaration.body_occurrence_id IS NOT NULL
                     OR route.imports_macros <> (scope.imports_macros AND declaration.macro_use)))
   OR EXISTS (SELECT 1 FROM source_rust_module_route_gates AS gate
              WHERE gate.blob_id = ?1
              GROUP BY gate.blob_id, gate.route_ordinal
              HAVING MIN(gate.gate_ordinal) <> 0
                  OR MAX(gate.gate_ordinal) <> COUNT(*) - 1)
   OR EXISTS (SELECT 1
              FROM source_rust_module_routes AS route
              JOIN source_rust_module_scopes AS scope
                ON scope.blob_id = route.blob_id
               AND scope.ordinal = route.scope_ordinal
              JOIN source_rust_module_declarations AS scope_declaration
                ON scope_declaration.blob_id = scope.blob_id
               AND scope_declaration.declaration_id = scope.declaration_id
              JOIN source_declarations AS route_source
                ON route_source.blob_id = route.blob_id
               AND route_source.declaration_id = route.declaration_id
              JOIN source_rust_module_manifests AS manifest
                ON manifest.blob_id = route.blob_id
              WHERE route.blob_id = ?1
                AND (route_source.start_byte < COALESCE(scope_declaration.body_start_byte, manifest.root_start_byte)
                     OR route_source.end_byte > COALESCE(scope_declaration.body_end_byte, manifest.root_end_byte)))
   OR EXISTS (SELECT 1
              FROM source_rust_module_routes AS route
              JOIN source_declarations AS route_source
                ON route_source.blob_id = route.blob_id
               AND route_source.declaration_id = route.declaration_id
              JOIN source_rust_module_route_gates AS gate
                ON gate.blob_id = route.blob_id
               AND gate.route_ordinal = route.ordinal
              JOIN source_rust_macro_invocations AS invocation
                ON invocation.blob_id = gate.blob_id
               AND invocation.occurrence_id = gate.invocation_occurrence_id
              JOIN source_rust_module_manifests AS manifest
                ON manifest.blob_id = route.blob_id
              WHERE route.blob_id = ?1
                AND (invocation.start_byte < manifest.root_start_byte
                     OR invocation.end_byte > manifest.root_end_byte
                     OR invocation.start_byte > route_source.start_byte
                     OR invocation.end_byte < route_source.end_byte))
   OR EXISTS (SELECT 1
              FROM source_rust_module_route_gates AS outer_gate
              JOIN source_rust_module_route_gates AS inner_gate
                ON inner_gate.blob_id = outer_gate.blob_id
               AND inner_gate.route_ordinal = outer_gate.route_ordinal
               AND inner_gate.gate_ordinal = outer_gate.gate_ordinal + 1
              JOIN source_rust_macro_invocations AS outer_invocation
                ON outer_invocation.blob_id = outer_gate.blob_id
               AND outer_invocation.occurrence_id = outer_gate.invocation_occurrence_id
              JOIN source_rust_macro_invocations AS inner_invocation
                ON inner_invocation.blob_id = inner_gate.blob_id
               AND inner_invocation.occurrence_id = inner_gate.invocation_occurrence_id
              WHERE outer_gate.blob_id = ?1
                AND (inner_invocation.start_byte < outer_invocation.start_byte
                     OR inner_invocation.end_byte > outer_invocation.end_byte))
 )
)), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_type_contexts`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_TYPE_CONTEXTS: &str = r#"SELECT coalesce((EXISTS (
   SELECT 1 FROM source_rust_item_contexts AS context
   JOIN source_rust_declaration_properties AS property
     ON property.blob_id = context.blob_id
    AND property.declaration_id = context.owner_declaration_id
   WHERE context.blob_id = ?1 AND context.context_kind = 7
     AND property.declaration_kind NOT IN (0, 1, 2, 13, 14)
 )), 0)"#;

/// Predicate from `source_fact_manifests_validate_rust_type_forms`.
const SOURCE_FACT_MANIFESTS_VALIDATE_RUST_TYPE_FORMS: &str = r#"SELECT coalesce(((1) AND (
EXISTS (
    SELECT 1 FROM source_rust_types AS type
    JOIN source_rust_item_manifests AS item ON item.blob_id = type.blob_id
    WHERE type.blob_id = ?1 AND type.path_kind BETWEEN 2 AND 5
      AND (item.type_forms_version IS NOT 1
        OR (SELECT COUNT(*) FROM source_rust_type_children AS child
            WHERE child.blob_id = type.blob_id AND child.type_occurrence_id = type.occurrence_id) = 0
        OR (type.path_kind IN (2, 3, 5)
            AND (SELECT COUNT(*) FROM source_rust_type_children AS child
                 WHERE child.blob_id = type.blob_id AND child.type_occurrence_id = type.occurrence_id) <> 1)
        OR (SELECT COUNT(*) FROM source_rust_type_children AS child
            WHERE child.blob_id = type.blob_id AND child.type_occurrence_id = type.occurrence_id)
           <> (SELECT MAX(ordinal) + 1 FROM source_rust_type_children AS child
               WHERE child.blob_id = type.blob_id AND child.type_occurrence_id = type.occurrence_id))
  ) OR EXISTS (
    SELECT 1 FROM source_rust_types AS type
    WHERE type.blob_id = ?1 AND type.path_kind BETWEEN 2 AND 5
      AND (type.compound_start_byte < type.start_byte OR type.compound_end_byte > type.end_byte
        OR type.compound_provenance IS NOT type.provenance
        OR (type.type_parameters_occurrence_id IS NOT NULL
            AND (type.type_parameters_start_byte < type.compound_start_byte OR type.type_parameters_end_byte > type.compound_end_byte
              OR type.type_parameters_provenance IS NOT type.compound_provenance))
        OR EXISTS (
          SELECT 1 FROM source_rust_type_wrappers AS wrapper
          WHERE wrapper.blob_id = type.blob_id AND wrapper.type_occurrence_id = type.occurrence_id
            AND (type.compound_start_byte < wrapper.start_byte OR type.compound_end_byte > wrapper.end_byte)))
  ) OR EXISTS (
    SELECT 1 FROM source_rust_type_children AS child
    JOIN source_rust_types AS type
      ON type.blob_id = child.blob_id AND type.occurrence_id = child.type_occurrence_id
    CROSS JOIN source_rust_types AS occurrence
      ON occurrence.blob_id = child.blob_id AND occurrence.occurrence_id = child.occurrence_id
    WHERE child.blob_id = ?1
      AND (type.path_kind NOT BETWEEN 2 AND 5
        OR occurrence.start_byte < type.compound_start_byte OR occurrence.end_byte > type.compound_end_byte
        OR occurrence.end_byte - occurrence.start_byte >= type.compound_end_byte - type.compound_start_byte
        OR occurrence.provenance IS NOT type.compound_provenance)
  ) OR EXISTS (
    SELECT 1 FROM source_rust_type_children AS child
    JOIN source_rust_type_children AS next
      ON next.blob_id = child.blob_id AND next.type_occurrence_id = child.type_occurrence_id
     AND next.ordinal = child.ordinal + 1
    CROSS JOIN source_rust_types AS first
      ON first.blob_id = child.blob_id AND first.occurrence_id = child.occurrence_id
    CROSS JOIN source_rust_types AS second
      ON second.blob_id = next.blob_id AND second.occurrence_id = next.occurrence_id
    WHERE child.blob_id = ?1 AND second.start_byte < first.end_byte
  )
)), 0)"#;

/// Predicate from `source_rust_item_manifests_validate_accounting`.
const SOURCE_RUST_ITEM_MANIFESTS_VALIDATE_ACCOUNTING: &str = r#"SELECT coalesce((EXISTS (
   SELECT 1 FROM source_rust_item_manifests AS item
   WHERE item.blob_id = ?1
     AND (item.logical_rows <> 1
           + CASE WHEN item.facts_version = 2 THEN 1 + (SELECT COUNT(*) FROM source_rust_impl_census_boundaries WHERE blob_id = ?1) ELSE 0 END
           + (SELECT COUNT(*) FROM source_rust_item_syntax WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_item_contexts WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_impl_items WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_trait_items WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_alias_items WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_callable_items WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_value_items WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_item_generic_parameters WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_item_body_children WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_callable_parameters WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_item_macro_expansions WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_item_import_contexts WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_types WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_type_children WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_type_wrappers WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_type_segments WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_type_generic_lists WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_type_generic_arguments WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_macro_definitions WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_macro_arms WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_macro_pattern_nodes WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_macro_ident_roles WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_macro_inputs WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_macro_input_tokens WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_macro_attributes WHERE blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_macro_attribute_paths p JOIN source_rust_macro_attributes a ON a.id=p.attribute_id WHERE a.blob_id = ?1)
           + (SELECT COUNT(*) FROM source_rust_macro_argument_keys k JOIN source_rust_macro_attributes a ON a.id=k.attribute_id WHERE a.blob_id = ?1)
       OR item.payload_bytes <> COALESCE((SELECT SUM(COALESCE(length(CAST(syntax_kind AS BLOB)), 0) + COALESCE(length(CAST(name AS BLOB)), 0)) FROM source_rust_item_generic_parameters WHERE blob_id = ?1), 0)
           + COALESCE((SELECT SUM(COALESCE(length(CAST(syntax_kind AS BLOB)), 0)) FROM source_rust_item_body_children WHERE blob_id = ?1), 0)
           + COALESCE((SELECT SUM(COALESCE(length(CAST(syntax_kind AS BLOB)), 0) + COALESCE(length(CAST(label AS BLOB)), 0)) FROM source_rust_callable_parameters WHERE blob_id = ?1), 0)
           + COALESCE((SELECT SUM(COALESCE(length(CAST(unsupported_syntax_kind AS BLOB)), 0)) FROM source_rust_types WHERE blob_id = ?1), 0)
           + COALESCE((SELECT SUM(COALESCE(length(CAST(name AS BLOB)), 0)) FROM source_rust_type_segments WHERE blob_id = ?1), 0)
           + COALESCE((SELECT SUM(COALESCE(length(CAST(literal_kind AS BLOB)), 0)
                              + COALESCE(length(CAST(literal_text AS BLOB)), 0)
                              + COALESCE(length(CAST(binding_name AS BLOB)), 0)
                              + COALESCE(length(CAST(separator AS BLOB)), 0))
                      FROM source_rust_macro_pattern_nodes WHERE blob_id = ?1), 0)
           + COALESCE((SELECT SUM(length(CAST(name AS BLOB)))
                       FROM source_rust_macro_ident_roles WHERE blob_id = ?1), 0)
           + COALESCE((SELECT SUM(length(CAST(transcriber_identifiers AS BLOB)))
                       FROM source_rust_macro_arms WHERE blob_id = ?1), 0)
           + COALESCE((SELECT SUM(length(CAST(source AS BLOB))) FROM source_rust_macro_inputs WHERE blob_id = ?1), 0)
           + COALESCE((SELECT SUM(length(CAST(syntax_kind AS BLOB))) FROM source_rust_macro_input_tokens WHERE blob_id = ?1), 0)
           + COALESCE((SELECT SUM(length(CAST(p.segment AS BLOB))) FROM source_rust_macro_attribute_paths p JOIN source_rust_macro_attributes a ON a.id=p.attribute_id WHERE a.blob_id = ?1), 0)
           + COALESCE((SELECT SUM(length(CAST(k.name AS BLOB))) FROM source_rust_macro_argument_keys k JOIN source_rust_macro_attributes a ON a.id=k.attribute_id WHERE a.blob_id = ?1), 0))
 )), 0)"#;

/// Predicate from `source_rust_macro_inputs_validate_seal`.
const SOURCE_RUST_MACRO_INPUTS_VALIDATE_SEAL: &str = r#"SELECT coalesce(((EXISTS (
   SELECT 1 FROM source_rust_macro_inputs AS input
   WHERE input.blob_id = ?1 AND NOT EXISTS (
     SELECT 1 FROM source_rust_macro_input_tokens AS root
     WHERE root.blob_id = input.blob_id
       AND root.invocation_occurrence_id = input.invocation_occurrence_id
       AND root.ordinal = 0 AND root.parent_ordinal IS NULL
       AND root.syntax_kind = 'token_tree'
       AND root.start_byte = input.start_byte
       AND root.end_byte = input.start_byte + length(CAST(input.source AS BLOB))))
 OR EXISTS (
   SELECT 1 FROM source_rust_macro_input_tokens AS token
   LEFT JOIN source_rust_macro_input_tokens AS parent
     ON parent.blob_id = token.blob_id
    AND parent.invocation_occurrence_id = token.invocation_occurrence_id
    AND parent.ordinal = token.parent_ordinal
   WHERE token.blob_id = ?1 AND token.ordinal > 0
     AND (parent.ordinal IS NULL OR token.start_byte < parent.start_byte
       OR token.end_byte > parent.end_byte))
 OR EXISTS (
   SELECT 1 FROM source_rust_macro_input_tokens
   WHERE blob_id = ?1 GROUP BY invocation_occurrence_id
   HAVING MIN(ordinal) <> 0 OR MAX(ordinal) + 1 <> COUNT(*)))), 0)"#;

/// Validate a building publication before sealing it.
pub fn validate_resolution_fragment_seal(conn: &Connection, blob_id: i64) -> Result<()> {
    validate_resolution_fragment_seal_with_sampling(conn, blob_id, super::seal_validates(blob_id))
}

#[doc(hidden)]
pub fn validate_resolution_fragment_seal_with_sampling(
    conn: &Connection,
    blob_id: i64,
    run_sampled: bool,
) -> Result<()> {
    let valid: Option<bool> = conn
        .prepare_cached("SELECT publication_state='building' AND expected_rust_reference_context_count>=0 AND expected_rust_declaration_authority_count>=0 AND expected_semantic_catalog_count>=0 AND expected_node_catalog_count>=0 AND expected_contract_reference_count>=0 AND expected_callable_parameter_owner_count>=0 AND expected_rust_reverse_gap_candidate_count>=0 AND expected_rust_impl_declaration_count>=0 FROM resolution_fragment_interiors WHERE blob_id=?1")?
        .query_row([blob_id], |row| row.get(0))
        .optional()?;
    if valid != Some(true) {
        return Err(StoreError::corrupt(format!(
            "resolution_fragment_interiors missing or invalid building manifest (blob {blob_id})"
        )));
    }
    if !run_sampled {
        return Ok(());
    }
    check(
        conn,
        blob_id,
        RESOLUTION_CATALOG_AUTHORITY_SEAL,
        "resolution catalog authority is incomplete",
    )?;
    check(
        conn,
        blob_id,
        RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_CALLABLE_PARAMETER_OWNERS,
        "resolution callable parameter ownership is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_COMMON_RESOLUTION_FAMILIES,
        "resolution common family is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_NODE_PAYLOADS,
        "resolution node payload is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        VALIDATE_ROOT_PREFIX_KEYS_SQL,
        "resolution root prefix key is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_RUST_REVERSE_GAP_CANDIDATES,
        "Rust reverse-gap candidate rows are inconsistent",
    )?;
    check(
        conn,
        blob_id,
        RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_SHARED_LANGUAGE_FACTS,
        "resolution shared language fact rows are inconsistent",
    )?;
    check(
        conn,
        blob_id,
        RESOLUTION_FRAGMENT_INTERIORS_VALIDATE_SOURCE_NATIVE_DECLARATION_BRIDGES,
        "source native declaration bridge does not name a definition site",
    )?;
    check(
        conn,
        blob_id,
        RESOLUTION_RUST_IMPL_DECLARATIONS_SEAL,
        "Rust impl declaration count mismatch",
    )?;
    Ok(())
}

/// Validate a building publication before sealing it.
pub fn validate_source_fact_seal(conn: &Connection, blob_id: i64) -> Result<()> {
    validate_source_fact_seal_with_sampling(conn, blob_id, super::seal_validates(blob_id))
}

#[doc(hidden)]
pub fn validate_source_fact_seal_with_sampling(
    conn: &Connection,
    blob_id: i64,
    run_sampled: bool,
) -> Result<()> {
    let manifest: Option<(bool, i64, Option<i64>, Option<i64>)> = conn
        .prepare_cached("SELECT publication_state='building', occurrence_count, metadata_bridge_count, native_bridge_count FROM source_fact_manifests WHERE blob_id=?1")?
        .query_row([blob_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
        .optional()?;
    let Some((true, occurrence_count, metadata_count, native_count)) = manifest else {
        return Err(StoreError::corrupt(format!(
            "source_fact_manifests missing or invalid building manifest (blob {blob_id})"
        )));
    };
    let required: Option<(bool, bool)> = conn.prepare_cached("SELECT metadata_bridges_required=1, native_bridges_required=1 FROM blob_meta WHERE blob_id=?1")?.query_row([blob_id], |row| Ok((row.get(0)?, row.get(1)?))).optional()?;
    if let Some((metadata, native)) = required {
        if metadata && metadata_count.is_none() {
            return Err(StoreError::corrupt(format!(
                "source metadata bridge requirement is missing (blob {blob_id})"
            )));
        }
        if native && native_count.is_none() {
            return Err(StoreError::corrupt(format!(
                "source native declaration bridge requirement is missing (blob {blob_id})"
            )));
        }
    }
    if !run_sampled {
        return Ok(());
    }
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_ANNOTATIONS,
        "canonical Rust declaration annotations are inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_CLASSIFICATION,
        "canonical Rust declaration classification is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_DECLARATION_BOUNDARIES,
        "canonical Rust declaration boundaries are inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_DECLARATION_PROPERTIES,
        "canonical Rust declaration properties are inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_IMPORT_CONTEXTS,
        "Rust import contexts are inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_IMPORT_MODULE_SEGMENTS,
        "canonical Rust import target is missing its source import",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_ITEM_MACRO_LINKS,
        "canonical Rust macro route links are inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_ITEM_SHAPES,
        "canonical Rust item or type facts are inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_MACRO_CONTEXTS,
        "canonical Rust macro definition contexts are inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_MACRO_DEFINITIONS,
        "canonical Rust macro definitions are inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_MACRO_POSITION,
        "canonical Rust macro position is incomplete",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_MODULE_PLACEMENT,
        "canonical Rust module placement is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_MODULES,
        "canonical Rust module facts are inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_TYPE_CONTEXTS,
        "canonical Rust type context has an invalid owner",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_RUST_TYPE_FORMS,
        "canonical Rust compound type shape is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_RUST_ITEM_MANIFESTS_VALIDATE_ACCOUNTING,
        "canonical Rust item accounting is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_RUST_MACRO_INPUTS_VALIDATE_SEAL,
        "canonical Rust macro input tree is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_METADATA_COVERAGE_SQL,
        "source metadata bridge coverage is incomplete",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_REQUIRE_JAVA_TYPE_CONSTRUCTOR_SHAPES,
        "canonical Java type constructor shape is unavailable",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_REQUIRE_SIGNATURE_PARAMETERS,
        "canonical signature parameter publication is incomplete",
    )?;
    if conn
        .prepare_cached(VALIDATE_IMPORT_OCCURRENCES_SQL)?
        .query_row(rusqlite::params![blob_id, occurrence_count], |row| {
            row.get::<_, bool>(0)
        })?
    {
        return Err(StoreError::corrupt(format!(
            "canonical generic import occurrences are inconsistent (blob {blob_id})"
        )));
    }
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_IMPORT_PATH_AVAILABILITY,
        "canonical import path availability is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_METADATA_BRIDGES,
        "source metadata bridge count is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_NATIVE_BRIDGES,
        "source native declaration bridge count is inconsistent",
    )?;
    check(
        conn,
        blob_id,
        SOURCE_FACT_MANIFESTS_VALIDATE_SHARED_IMPORTS,
        "shared canonical import projections are inconsistent",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store_error::StoreErrorKind;
    use brokk_bifrost_test_macros::hardwon;

    fn fixture() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(super::super::CURRENT_FRESH_SCHEMA_SQL)
            .unwrap();
        // Corruption fixtures bypass independent mutation guards so these
        // tests exercise the final seal, rather than failing during setup.
        conn.execute_batch(
            "DROP TRIGGER common_source_requirements_are_immutable;
            DROP TRIGGER java_type_constructor_requirement_no_update_after_seal;
            DROP TRIGGER source_fact_metadata_bridge_count_is_immutable;
            DROP TRIGGER source_fact_native_bridge_count_is_immutable;
            DROP TRIGGER source_native_declaration_bridges_require_expected;",
        )
        .unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        super::super::mint_publication_nonce(&tx).unwrap();
        tx.commit().unwrap();
        conn.execute_batch("INSERT INTO blobs(id,blob_oid,lang) VALUES(1,'1111111111111111111111111111111111111111','rust');
            INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(1,'rust',0,'',0,0,0,0,0,0,0,0,1);
            INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(1,23,0,0,0,0,0,0,0,1,0,'building');
            INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(1,'rust','rust','test',zeroblob(32),0,1,0,'building');").unwrap();
        conn
    }

    #[test]
    #[hardwon("#15587: required bridge headers cannot bypass release sampling")]
    fn required_bridge_headers_are_unconditional() {
        for (column, message) in [
            (
                "metadata_bridges_required",
                "source metadata bridge requirement is missing",
            ),
            (
                "native_bridges_required",
                "source native declaration bridge requirement is missing",
            ),
        ] {
            let conn = fixture();
            conn.execute(
                &format!("UPDATE blob_meta SET {column}=1 WHERE blob_id=1"),
                [],
            )
            .unwrap();
            let error = validate_source_fact_seal_with_sampling(&conn, 1, false).unwrap_err();
            assert_eq!(error.kind(), StoreErrorKind::Corrupt);
            assert!(error.to_string().contains(message), "{error}");
        }
    }

    #[test]
    #[hardwon("#15587: absent and already sealed manifests fail before sampled scans")]
    fn manifest_state_is_unconditional() {
        let conn = fixture();
        for sampled in [false, true] {
            assert_eq!(
                validate_source_fact_seal_with_sampling(&conn, 99, sampled)
                    .unwrap_err()
                    .kind(),
                StoreErrorKind::Corrupt
            );
            assert_eq!(
                validate_resolution_fragment_seal_with_sampling(&conn, 99, sampled)
                    .unwrap_err()
                    .kind(),
                StoreErrorKind::Corrupt
            );
        }
        conn.execute_batch("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=1; UPDATE resolution_fragment_interiors SET publication_state='complete' WHERE blob_id=1;").unwrap();
        assert_eq!(
            validate_source_fact_seal_with_sampling(&conn, 1, false)
                .unwrap_err()
                .kind(),
            StoreErrorKind::Corrupt
        );
        assert_eq!(
            validate_resolution_fragment_seal_with_sampling(&conn, 1, false)
                .unwrap_err()
                .kind(),
            StoreErrorKind::Corrupt
        );
    }

    #[test]
    #[hardwon(
        "#15587: every moved sampled invariant must fail closed with its original diagnostic"
    )]
    fn sampled_child_corruption_is_typed() {
        for (source, damage, message) in [
            (
                false,
                "INSERT INTO resolution_additional_definition_namespaces VALUES(1,0,'value','none');",
                "resolution common family is inconsistent",
            ),
            (
                false,
                "INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,semantic_local_key) VALUES(1,0,zeroblob(32),99); UPDATE resolution_fragment_interiors SET expected_node_catalog_count=1 WHERE blob_id=1;",
                "resolution node payload is inconsistent",
            ),
            (
                false,
                "INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,body,end_fixed_key,end_open_tail) VALUES(1,0,-1,0,-1,0,jsonb('[[],null,[],null,[1],null,[],null,[],[],[]]'),'[]',0);",
                "resolution root prefix key is inconsistent",
            ),
            (
                false,
                "INSERT INTO resolution_call_argument_lists VALUES(1,0,1);",
                "resolution shared language fact rows are inconsistent",
            ),
            (
                false,
                "INSERT INTO source_native_declaration_bridges VALUES(1,0,0);",
                "source native declaration bridge does not name a definition site",
            ),
            (
                true,
                "INSERT INTO code_units(blob_id,lang,unit_key,kind,short_name,identifier,content_qualifier,synthetic,is_type_alias,in_declarations,in_definition_lookup) VALUES(1,'rust',0,0,'X','X','',0,0,0,0); UPDATE blob_meta SET java_type_constructor_version=1 WHERE blob_id=1;",
                "canonical Java type constructor shape is unavailable",
            ),
            (
                true,
                "INSERT INTO code_units(blob_id,lang,unit_key,kind,short_name,identifier,content_qualifier,synthetic,is_type_alias,in_declarations,in_definition_lookup) VALUES(1,'rust',0,0,'X','X','',0,0,0,0); INSERT INTO unit_signature_metadata(blob_id,lang,unit_key,ordinal,label) VALUES(1,'rust',0,0,'X'); UPDATE blob_meta SET metadata_bridges_required=1 WHERE blob_id=1; UPDATE source_fact_manifests SET metadata_bridge_count=0 WHERE blob_id=1;",
                "source metadata bridge coverage is incomplete",
            ),
            (
                true,
                "INSERT INTO unit_signature_metadata(blob_id,lang,unit_key,ordinal,label,parameter_count) VALUES(1,'rust',0,0,'X',1); UPDATE unit_signature_metadata SET parameter_count=1 WHERE blob_id=1;",
                "canonical signature parameter publication is incomplete",
            ),
            (
                true,
                "INSERT INTO import_statements(blob_id,lang,ordinal) VALUES(1,'rust',0);",
                "canonical generic import occurrences are inconsistent",
            ),
            (
                true,
                "INSERT INTO source_imports(blob_id,import_id,statement,is_wildcard,is_global,declaration_occurrence_id,declaration_start_byte,declaration_end_byte,has_structured_path,path_kind) VALUES(1,0,'x',0,0,0,0,1,0,'x');",
                "canonical import path availability is inconsistent",
            ),
            (
                true,
                "UPDATE source_fact_manifests SET metadata_bridge_count=1 WHERE blob_id=1;",
                "source metadata bridge count is inconsistent",
            ),
            (
                true,
                "UPDATE source_fact_manifests SET native_bridge_count=1 WHERE blob_id=1;",
                "source native declaration bridge count is inconsistent",
            ),
            (
                true,
                "INSERT INTO import_statements(blob_id,lang,ordinal,source_import_id) VALUES(1,'rust',0,99);",
                "shared canonical import projections are inconsistent",
            ),
        ] {
            let conn = fixture();
            // Deliberately create states which normal child CHECK/FK constraints
            // prevent, as an independent check of the final publication seal.
            conn.execute_batch("PRAGMA foreign_keys=OFF; PRAGMA ignore_check_constraints=ON;")
                .unwrap();
            conn.execute_batch(damage).unwrap();
            let validate: fn(&Connection, i64, bool) -> Result<()> = if source {
                validate_source_fact_seal_with_sampling
            } else {
                validate_resolution_fragment_seal_with_sampling
            };
            validate(&conn, 1, false).unwrap();
            let error = validate(&conn, 1, true).unwrap_err();
            assert_eq!(error.kind(), StoreErrorKind::Corrupt, "{damage}: {error}");
            assert!(error.to_string().contains(message), "{damage}: {error}");
        }
    }
}
