//! Query-local Go reverse candidates from selected package rows and shared
//! reference lookup identities. Every row is provisional until the selected
//! Go forward operation confirms it.

use super::reverse_candidates::{
    ReverseCandidateKey, ReverseContextWitness, read_reverse_candidates,
    reverse_mount_inventory_completions,
};
use super::*;
use crate::analyzer::resolution::seam_profile::GoReverseFallbackCause;
use crate::analyzer::resolution::{
    LoweredSemanticRole, MAX_REFERENCE_SEEDS_PER_BATCH, ResolutionLookupSemanticRecipe,
    SelectedSemanticLocator, SharedNameInterner,
};
use crate::analyzer::store::resolution_operation::ConcreteFactOperationBlueprintConstruction;
use crate::analyzer::store::resolution_operation::native_units;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ALL_RESOLUTION_NAMESPACES, ResolutionNamespace, ResolutionSiteKind,
};
use brokk_bifrost_go::declarations::go_identifier_is_exported;
use rusqlite::{OptionalExtension, params};

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static LAST_GO_REVERSE_CONFIRMATION_WORK: std::cell::Cell<(usize, usize, usize)> = const {
        std::cell::Cell::new((0, 0, 0))
    };
    static LAST_GO_REVERSE_CANDIDATE_PLAN: std::cell::RefCell<Vec<String>> = const {
        std::cell::RefCell::new(Vec::new())
    };
    static LAST_GO_REVERSE_CANDIDATE_PATHS: std::cell::RefCell<Vec<String>> = const {
        std::cell::RefCell::new(Vec::new())
    };
    static LAST_GO_REVERSE_DEFINITION_PLAN: std::cell::RefCell<Vec<String>> = const {
        std::cell::RefCell::new(Vec::new())
    };
    static LAST_GO_REVERSE_ALIAS_FALLBACKS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
    static LAST_GO_REVERSE_CONFLICTING_NAMES_FALLBACKS: std::cell::Cell<usize> = const {
        std::cell::Cell::new(0)
    };
    static LAST_GO_REVERSE_QUALIFIED_IMPORTS: std::cell::RefCell<Vec<(u32, u32, Option<i64>)>> = const {
        std::cell::RefCell::new(Vec::new())
    };
}

fn record_go_reverse_fallback(cause: GoReverseFallbackCause) {
    crate::analyzer::resolution::seam_profile::record_go_reverse_fallback(cause);
    #[cfg(any(test, feature = "test-support"))]
    if matches!(cause, GoReverseFallbackCause::AliasUnresolved) {
        LAST_GO_REVERSE_ALIAS_FALLBACKS.with(|count| count.set(count.get() + 1));
    }
    #[cfg(any(test, feature = "test-support"))]
    if matches!(cause, GoReverseFallbackCause::ConflictingNames) {
        LAST_GO_REVERSE_CONFLICTING_NAMES_FALLBACKS.with(|count| count.set(count.get() + 1));
    }
}

// Admit source members before confirming candidates or their completeness.
// A go member stays in scope even when mounted in an augmented test variant.
pub(crate) static GO_REVERSE_CANDIDATE_SITES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"
WITH RECURSIVE target_package(package_id, tool_import_path, package_name) AS (
  SELECT package.package_id, package.tool_import_path, package.package_name
  FROM ({}) AS members
  JOIN main.go_package_instances AS package
    ON package.package_id=members.package_id
  WHERE members.context_id=?1 AND package.context_id=?1 AND members.file_version_id=?2 AND members.source_role<>'ignored'
  UNION
  SELECT package.package_id,package.tool_import_path,package.package_name
  FROM main.go_package_instances AS package JOIN json_each(?6) AS family ON family.value=package.package_id
  WHERE package.context_id=?1
), visible_packages(package_id) AS (
  SELECT package_id FROM target_package
  UNION
  SELECT test_package.package_id
  FROM main.go_package_instances AS test_package
  JOIN target_package AS target ON test_package.for_test=target.tool_import_path
  WHERE test_package.context_id=?1 AND test_package.for_test<>''
    AND (?4=1 OR test_package.package_name=target.package_name)
  UNION
  SELECT imports.importer_package_id
  FROM main.go_package_imports AS imports INDEXED BY idx_go_package_imports_target
  JOIN visible_packages AS visible ON visible.package_id=imports.target_package_id
  WHERE imports.context_id=?1 AND ?4=1
), candidate_mounts(mount_ordinal, source_role, package_id, transient, summary_role) AS (
  SELECT mounted.mount_ordinal, members.source_role, package.package_id, 0,
         CASE WHEN package.for_test<>'' AND members.source_role='go'
              THEN CASE WHEN package.package_name=(
                   SELECT base.package_name FROM main.go_package_instances AS base
                   WHERE base.context_id=package.context_id
                     AND base.tool_import_path=package.for_test AND base.for_test=''
                   LIMIT 1) THEN 'test' ELSE 'xtest' END
              ELSE members.source_role END
  FROM visible_packages AS visible
  CROSS JOIN main.go_package_instances AS package
    ON package.context_id=?1 AND package.package_id=visible.package_id
  CROSS JOIN temp.selected_go_context_source_files AS members
    ON members.package_id=package.package_id
  JOIN temp.selected_resolution_mounts AS mounted
    ON mounted.file_version_id=members.file_version_id
  WHERE mounted.storage_language='go' AND members.source_role<>'ignored'
    AND (package.provider_module_path IS NULL OR EXISTS(
      SELECT 1 FROM main.go_context_domain_modules AS owner
      WHERE owner.context_id=?1 AND owner.module_path=package.provider_module_path))
    AND (?5=1 OR members.source_role NOT IN ('test','xtest'))
  UNION
  SELECT placed.mount_ordinal, members.source_role, package.package_id, 1,
         CASE WHEN package.for_test<>'' AND members.source_role='go'
              THEN CASE WHEN package.package_name=(
                   SELECT base.package_name FROM main.go_package_instances AS base
                   WHERE base.context_id=package.context_id
                     AND base.tool_import_path=package.for_test AND base.for_test=''
                   LIMIT 1) THEN 'test' ELSE 'xtest' END
              ELSE members.source_role END
  FROM visible_packages AS visible
  CROSS JOIN main.go_package_instances AS package
    ON package.context_id=?1 AND package.package_id=visible.package_id
  CROSS JOIN temp.selected_go_context_source_files AS members
    ON members.package_id=package.package_id
  JOIN temp.selected_go_transient_placements AS placed
    ON placed.file_version_id=members.file_version_id
  JOIN temp.selected_resolution_mounts AS mounted
    ON mounted.mount_ordinal=placed.mount_ordinal
  WHERE mounted.storage_language='go' AND members.source_role<>'ignored'
    AND (package.provider_module_path IS NULL OR EXISTS(
      SELECT 1 FROM main.go_context_domain_modules AS owner
      WHERE owner.context_id=?1 AND owner.module_path=package.provider_module_path))
    AND (?5=1 OR members.source_role NOT IN ('test','xtest'))
)
SELECT mounted.mount_ordinal, mounted.persisted_relative_path,
       candidate.source_role, mounted.blob_id, candidate.package_id,
       candidate.transient, package.tool_import_path, package.for_test,
       candidate.summary_role,
       EXISTS(
         SELECT 1 FROM temp.selected_resolution_overlay_masks AS mask
         WHERE mask.storage_language='go'
           AND mask.persisted_relative_path=mounted.persisted_relative_path
       ) AS overlay_masked,
       EXISTS(
         SELECT 1 FROM main.resolution_qualified_routes AS qualified
           INDEXED BY resolution_qualified_routes_source_lookup
         WHERE qualified.blob_id=mounted.blob_id AND qualified.source_lookup=?3
       ) AS has_qualified_route,
       EXISTS(
         SELECT 1 FROM main.resolution_paths AS root
           INDEXED BY resolution_paths_root_terminal
         WHERE root.blob_id=mounted.blob_id AND root.root_terminal=?3
           AND root.end_node=-1
       ) AS has_root_demand
FROM candidate_mounts AS candidate
JOIN temp.selected_resolution_mounts AS mounted
  ON mounted.mount_ordinal=candidate.mount_ordinal
JOIN main.go_package_instances AS package
  ON package.context_id=?1 AND package.package_id=candidate.package_id
WHERE mounted.storage_language='go'
  AND (
    EXISTS(
      SELECT 1 FROM main.resolution_reference_lookup_identities AS names
        INDEXED BY resolution_reference_lookup_identities_identity
      WHERE names.blob_id=mounted.blob_id AND names.identity_id=?3
    )
    OR EXISTS(
      SELECT 1 FROM main.resolution_qualified_routes AS qualified
        INDEXED BY resolution_qualified_routes_source_lookup
      WHERE qualified.blob_id=mounted.blob_id AND qualified.source_lookup=?3
    )
    OR EXISTS(
      SELECT 1 FROM main.resolution_paths AS root
        INDEXED BY resolution_paths_root_terminal
      WHERE root.blob_id=mounted.blob_id AND root.root_terminal=?3
        AND root.end_node=-1
    )
  )
"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

const GO_REVERSE_DEFINITION_LEXICAL_LOCATION_SQL: &str = r#"
SELECT mounted.persisted_relative_path,
       declaration.name_start_byte, declaration.name_end_byte,
       declaration.name_start_line, declaration.name_end_line
FROM temp.selected_resolution_mounts AS mounted
JOIN main.resolution_semantic_sites AS semantic
  ON semantic.blob_id=mounted.blob_id AND semantic.semantic_role='definition'
 AND semantic.semantic_key=?2
JOIN main.source_fact_manifests AS source
  ON source.blob_id=mounted.blob_id AND source.publication_state='complete'
JOIN main.source_native_declaration_bridges AS bridge
  ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
JOIN main.source_declarations AS declaration
  ON declaration.blob_id=bridge.blob_id
 AND declaration.declaration_id=bridge.declaration_id
WHERE mounted.mount_ordinal=?1 AND mounted.storage_language='go'
  AND declaration.name_occurrence_id IS NOT NULL
"#;

pub(super) const GO_TARGET_SELECTED_VIEW_JOINS: &str = r#"FROM temp.selected_resolution_mounts AS mount
JOIN main.resolution_fragment_interiors AS interior
  ON interior.blob_id=mount.blob_id AND interior.lang=mount.storage_language
 AND interior.semantic_language=mount.semantic_language
 AND interior.producer_epoch=mount.producer_epoch
 AND interior.interior_digest=mount.interior_digest
 AND interior.publication_state='complete'
JOIN main.source_fact_manifests AS source
  ON source.blob_id=interior.blob_id AND source.publication_state='complete'
JOIN main.blobs AS keys ON keys.id=mount.blob_id
JOIN main.blob_meta AS meta ON meta.blob_id=mount.blob_id"#;

pub(crate) static GO_TARGET_DEFINITION_SEMANTICS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| go_target_definition_semantics_sql("", "", ""));

pub(super) fn go_target_definition_semantics_sql(
    prefix: &str,
    nominated_join: &str,
    semantic_filter: &str,
) -> String {
    format!(
        r#"{prefix}
SELECT semantic.semantic_key,semantic.namespace,semantic.source_site,
       direct.unit_key,bridge.declaration_id,link.unit_key,
       declaration.name_occurrence_id,
       CASE WHEN anonymous_type.kind IN (12,13) THEN 1 ELSE 0 END,
       direct_unit.unit_key,
       EXISTS(SELECT 1 FROM main.resolution_root_imports AS root_import
              WHERE root_import.blob_id=semantic.blob_id
                AND root_import.import_site=semantic.source_site)
{selected_view}
{nominated_join}
CROSS JOIN main.resolution_semantic_sites AS semantic
  ON semantic.blob_id=interior.blob_id AND semantic.semantic_role='definition' {semantic_filter}
LEFT JOIN main.resolution_definition_unit_crosswalks AS direct
  ON direct.blob_id=semantic.blob_id AND direct.definition_semantic_key=semantic.semantic_key
LEFT JOIN main.code_units AS direct_unit
  ON direct_unit.blob_id=direct.blob_id AND direct_unit.unit_key=direct.unit_key
LEFT JOIN main.source_native_declaration_bridges AS bridge
  ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
LEFT JOIN main.source_declarations AS declaration
  ON declaration.blob_id=bridge.blob_id AND declaration.declaration_id=bridge.declaration_id
LEFT JOIN main.source_declaration_units AS link
  ON link.blob_id=bridge.blob_id AND link.declaration_id=bridge.declaration_id
LEFT JOIN main.source_go_types AS anonymous_type
  ON anonymous_type.blob_id=declaration.blob_id
 AND anonymous_type.occurrence_id=declaration.occurrence_id
WHERE mount.mount_ordinal=?1
  AND {complete}
ORDER BY semantic.semantic_key,semantic.namespace,link.unit_key
"#,
        complete = super::super::PARSED_BLOB_COMPLETE_CONDITION,
        selected_view = GO_TARGET_SELECTED_VIEW_JOINS,
    )
}

/// The validity of a Go child summary joined through its version row: complete,
/// the active producer epoch and derivation version, the selected profile read,
/// and every member's recorded input equal to its selected blob's current input.
/// Every hand-written reverse statement uses this one text; the arguments are the
/// SQL parameters `[workspace, generation, revision, epoch, derivation, profile]`.
fn go_live_child_sql(summary: &str, versions: &str, params: [&str; 6]) -> String {
    let [workspace, generation, revision, epoch, derivation, profile] = params;
    format!(
        "{summary}.publication_state='complete'
 AND {summary}.producer_epoch={epoch} AND {summary}.derivation_identity={derivation}
 AND EXISTS(
   SELECT 1 FROM main.resolution_unit_summary_reads AS profile
   WHERE profile.summary_id={summary}.summary_id
     AND profile.key_digest=bifrost_go_profile_read_key({versions}.unit_key)
     AND profile.digest={profile})
 AND {}",
        super::super::surface_relations::members_current_sql(
            "go",
            &format!("{summary}.summary_id"),
            workspace,
            generation,
            revision
        )
    )
}

// Keep translation views in correlated scalar lookups: outer joins can materialize
// every stored surface set before filtering to the demanded summary coordinates.
pub(crate) fn go_reverse_summary_export_rows_sql() -> String {
    format!(
        r#"
WITH demanded(identity_id,namespace) AS (
  SELECT CAST(value->>0 AS INTEGER),value->>1 FROM json_each(?2)
)
SELECT demanded.identity_id,demanded.namespace,
       export.visibility,export.origin,export.alias_dependency_ordinal,
       export.alias_identity_id,(SELECT member.blob_id FROM temp.selected_unit_member_blobs AS member
        WHERE member.summary_id=export.summary_id
          AND member.member_ordinal=export.declaration_member_ordinal),(SELECT translated.dense_id FROM temp.surface_dense AS translated
        WHERE translated.blob_id=(SELECT member.blob_id FROM temp.selected_unit_member_blobs AS member
        WHERE member.summary_id=export.summary_id
          AND member.member_ordinal=export.declaration_member_ordinal) AND translated.id_space=0
          AND translated.surface_ordinal=export.site_surface_ordinal),
       EXISTS(
         SELECT 1 FROM main.resolution_unit_summary_gaps AS gap
         WHERE gap.summary_id=?1 AND gap.gap_kind='incomplete_provider'
       AND (json_type(gap.detail)<>'array'
         OR json_array_length(gap.detail)=0
         OR EXISTS(
           SELECT 1 FROM json_each(gap.detail) AS package_gap
           WHERE COALESCE(json_extract(package_gap.value,'$.code'),'') NOT IN (
             'source_file_build_selection_unavailable',
             'source_build_constraint_facts_unavailable')))),
       EXISTS(
         SELECT 1 FROM main.resolution_unit_summary_gaps AS gap
         WHERE gap.summary_id=?1 AND gap.gap_kind='conflicting_names'
           AND gap.subject=demanded.namespace||':'||lower(hex((SELECT identity.identity_digest FROM main.resolution_identities AS identity WHERE identity.id=demanded.identity_id)))),
       (?4=1 AND EXISTS(
         SELECT 1 FROM main.resolution_unit_summary_members AS member
         JOIN temp.selected_resolution_overlay_masks AS mask
           ON mask.storage_language='go'
          AND mask.persisted_relative_path=member.rel_path
         WHERE member.summary_id=?1 AND NOT (
           ?12=1 AND EXISTS(
             SELECT 1 FROM temp.selected_go_transient_placements AS placed
             JOIN temp.selected_resolution_mounts AS mounted
               ON mounted.mount_ordinal=placed.mount_ordinal
             WHERE mounted.persisted_relative_path=member.rel_path)))),
       CASE WHEN export.origin IN ('alias','reexport')
            THEN CASE WHEN export.alias_dependency_ordinal IS NULL
                      THEN ?1 ELSE child.summary_id END END,
       (export.origin IN ('alias','reexport')
        AND export.alias_dependency_ordinal IS NOT NULL
        AND child.summary_id IS NULL),
       EXISTS(
         SELECT 1 FROM json_each(?11) AS target
         JOIN temp.selected_resolution_mounts AS target_mount
           ON target_mount.mount_ordinal=CAST(target.value->>0 AS INTEGER)
          AND target_mount.blob_id=(SELECT member.blob_id FROM temp.selected_unit_member_blobs AS member
        WHERE member.summary_id=export.summary_id
          AND member.member_ordinal=export.declaration_member_ordinal)
         WHERE CAST(target.value->>1 AS INTEGER)=(SELECT translated.dense_id FROM temp.surface_dense AS translated
        WHERE translated.blob_id=(SELECT member.blob_id FROM temp.selected_unit_member_blobs AS member
        WHERE member.summary_id=export.summary_id
          AND member.member_ordinal=export.declaration_member_ordinal) AND translated.id_space=0
          AND translated.surface_ordinal=export.site_surface_ordinal))
FROM demanded
LEFT JOIN main.resolution_unit_summary_exports AS export
  ON export.summary_id=?1 AND export.identity_id=demanded.identity_id
 AND export.namespace=demanded.namespace
 AND (?3=0 OR export.visibility='exported') AND export.target_kind='own'
 AND NOT EXISTS(
       SELECT 1 FROM main.resolution_unit_summary_members AS masked_member
       JOIN temp.selected_resolution_overlay_masks AS mask
         ON mask.storage_language='go'
        AND mask.persisted_relative_path=masked_member.rel_path
       WHERE masked_member.summary_id=export.summary_id
         AND masked_member.member_ordinal=export.declaration_member_ordinal)

LEFT JOIN main.resolution_unit_summary_dependencies AS dependency
  ON dependency.summary_id=export.summary_id
 AND dependency.dependency_ordinal=export.alias_dependency_ordinal
LEFT JOIN main.resolution_unit_summary_versions AS versions
  ON export.alias_dependency_ordinal IS NOT NULL
 AND versions.workspace_id=?5 AND versions.lang='go' AND versions.generation=?6
 AND versions.profile_digest=?10
 AND versions.unit_key=dependency.dependency_unit_key AND versions.valid_from<=?7
 AND (versions.valid_until IS NULL OR ?7<versions.valid_until)
LEFT JOIN main.resolution_unit_summaries AS child
  ON child.summary_id=versions.summary_id
 AND {child_live}
"#,
        child_live = go_live_child_sql("child", "versions", ["?5", "?6", "?7", "?8", "?9", "?10"])
    )
}

/// A selected overlay's own export replaces the saved member it masks. The
/// target's site coordinate is joined only within that transient blob.
pub(crate) const GO_REVERSE_TRANSIENT_TARGET_EXPORTS_SQL: &str = r#"
WITH targets(mount_ordinal,source_site) AS (
  SELECT CAST(value->>0 AS INTEGER),CAST(value->>1 AS INTEGER)
  FROM json_each(?2)
), demanded(identity_id,namespace) AS (
  SELECT CAST(value->>0 AS INTEGER),value->>1
  FROM json_each(?3)
)
SELECT catalog.shared_identity,members.namespace,identities.spelling,
       members.blob_id,members.source_site
FROM targets AS target
CROSS JOIN temp.selected_go_transient_placements AS placed
  ON placed.mount_ordinal=target.mount_ordinal
CROSS JOIN temp.selected_resolution_mounts AS mounted
  ON mounted.mount_ordinal=placed.mount_ordinal
CROSS JOIN main.resolution_unit_summary_members AS unit_member
  ON unit_member.summary_id=?1
 AND unit_member.rel_path=mounted.persisted_relative_path
CROSS JOIN main.resolution_package_members AS members
  ON members.blob_id=mounted.blob_id AND members.source_site=target.source_site
CROSS JOIN main.resolution_semantic_catalog AS catalog
  ON catalog.blob_id=members.blob_id AND catalog.local_key=members.lookup_key
CROSS JOIN main.resolution_identities AS identities
  ON identities.id=catalog.shared_identity
CROSS JOIN demanded
  ON demanded.identity_id=catalog.shared_identity
 AND demanded.namespace=members.namespace
WHERE NOT EXISTS(
  SELECT 1 FROM main.source_go_aliases AS alias
  WHERE alias.blob_id=members.blob_id AND alias.name=identities.spelling)
"#;

/// Rebuild alias export rows for overlaid members from their transient Go facts.
pub(crate) const GO_REVERSE_TRANSIENT_ALIAS_EXPORTS_SQL: &str = r#"
WITH demanded(identity_id,namespace) AS (
  SELECT CAST(value->>0 AS INTEGER),value->>1 FROM json_each(?2)
), target_declarations(mount_ordinal,source_site) AS (
  SELECT CAST(value->>0 AS INTEGER),CAST(value->>1 AS INTEGER)
  FROM json_each(?12)
), transient_members AS (
  SELECT mounted.mount_ordinal,mounted.blob_id
  FROM main.resolution_unit_summary_members AS member
  JOIN temp.selected_resolution_overlay_masks AS mask
    ON mask.storage_language='go' AND mask.persisted_relative_path=member.rel_path
  JOIN temp.selected_resolution_mounts AS mounted
    ON mounted.persisted_relative_path=member.rel_path
  JOIN temp.selected_go_transient_placements AS placed
    ON placed.mount_ordinal=mounted.mount_ordinal
  WHERE member.summary_id=?1
)
SELECT alias_identity.id,alias_identity.spelling,
       target_identity.id,
       CASE WHEN qualifier.name IS NULL
              OR target_package.package_id IS NULL
              OR NOT ((source_import.alias IS NOT NULL
                       AND source_import.alias NOT IN ('.','_')
                       AND source_import.alias=qualifier.name)
                    OR (source_import.alias IS NULL
                        AND target_package.package_name=qualifier.name))
            THEN NULL
            ELSE bifrost_go_unit_key(
              target_package.tool_import_path,target_package.for_test,
              CASE WHEN target_package.for_test='' THEN 'go'
                   WHEN EXISTS(
                     SELECT 1 FROM temp.selected_go_context_source_files AS tests
                     WHERE tests.package_id=target_package.package_id
                       AND tests.source_role='xtest') THEN 'xtest'
                   ELSE 'test' END)
       END,
       (qualifier.name IS NOT NULL),
       EXISTS(
         SELECT 1 FROM target_declarations AS target
         WHERE target.mount_ordinal=transient.mount_ordinal
           AND target.source_site=member.source_site)
FROM transient_members AS transient
JOIN main.source_go_aliases AS alias
  ON alias.blob_id=transient.blob_id
JOIN main.resolution_package_members AS member
  ON member.blob_id=alias.blob_id AND member.namespace='type'
JOIN main.resolution_semantic_catalog AS catalog
  ON catalog.blob_id=member.blob_id AND catalog.local_key=member.lookup_key
JOIN main.resolution_identities AS alias_identity
  ON alias_identity.id=catalog.shared_identity
 AND alias_identity.spelling=alias.name
JOIN demanded
  ON demanded.identity_id=alias_identity.id AND demanded.namespace='type'
LEFT JOIN main.source_go_types AS target_type
  ON target_type.blob_id=alias.blob_id
 AND target_type.type_id=alias.target_type_id AND target_type.kind=0
LEFT JOIN main.source_occurrence_arenas AS target_arena
  ON target_arena.blob_id=alias.blob_id
LEFT JOIN json_each(target_arena.spans) AS target_occurrence
  ON target_occurrence.key=CAST(target_type.occurrence_id AS TEXT)
LEFT JOIN main.source_go_type_names AS qualifier
  ON qualifier.blob_id=target_type.blob_id
 AND qualifier.type_id=target_type.type_id AND qualifier.ordinal=0
LEFT JOIN main.source_go_type_names AS terminal_name
  ON terminal_name.blob_id=target_type.blob_id
 AND terminal_name.type_id=target_type.type_id AND terminal_name.ordinal=1
LEFT JOIN main.resolution_sites AS target_site
  ON target_site.blob_id=alias.blob_id AND target_site.role=0
 AND target_site.start_byte>=CAST(json_extract(
       CASE WHEN target_occurrence.type='array' THEN target_occurrence.value ELSE '[]' END,
       '$[0]') AS INTEGER)
 AND target_site.end_byte<=CAST(json_extract(
       CASE WHEN target_occurrence.type='array' THEN target_occurrence.value ELSE '[]' END,
       '$[1]') AS INTEGER)
LEFT JOIN main.resolution_paths AS target_path
  ON target_path.blob_id=target_site.blob_id
 AND target_path.start_node=target_site.site
LEFT JOIN main.resolution_identities AS target_identity
  ON target_identity.id=CASE WHEN target_path.end_node=-1
                             THEN target_path.root_terminal
                             ELSE target_path.end_lead_identity END
 AND target_identity.spelling=COALESCE(terminal_name.name,qualifier.name)
LEFT JOIN main.resolution_go_package_imports AS binder
  ON binder.blob_id=alias.blob_id AND binder.kind='named'
LEFT JOIN main.source_imports AS source_import
  ON source_import.blob_id=binder.blob_id
 AND source_import.declaration_start_byte=binder.start_byte
 AND source_import.declaration_end_byte=binder.end_byte
LEFT JOIN main.go_package_imports AS selected_import
  ON selected_import.context_id=?5
 AND selected_import.importer_package_id=?3
 AND selected_import.import_role=?4
 AND selected_import.source_spelling=(
       SELECT group_concat(segment,'/') FROM (
         SELECT segment FROM main.source_import_segments
         WHERE blob_id=source_import.blob_id
           AND import_id=source_import.import_id
         ORDER BY ordinal))
LEFT JOIN main.go_package_instances AS target_package
  ON target_package.context_id=selected_import.context_id
 AND target_package.package_id=selected_import.target_package_id
"#;

// Resolved source packages contribute their selected package clause name. An
// unresolved import still has a parser-owned default binder spelling in
// source_imports.identifier; reading it lets the summary answer unresolved
// without rebuilding the old forward import context.
pub(crate) const GO_REVERSE_QUALIFIED_IMPORT_SQL: &str = r#"
WITH scope_spellings(scope_key,spelling) AS (
  SELECT DISTINCT CAST(value->>0 AS INTEGER),value->>1
  FROM json_each(?4)
)
SELECT DISTINCT source_import.import_id,
       COALESCE(imports.kind,binder.kind),
       COALESCE(imports.state,
         CASE WHEN ?7=1
              THEN CASE WHEN overlay_target.package_id IS NULL
                        THEN 'unresolved' ELSE 'resolved' END
         END),
       COALESCE(dependency.dependency_unit_key,
         CASE WHEN ?7=1 AND overlay_target.package_id IS NOT NULL
              THEN overlay_target.unit_key
         END),
       COALESCE(dependency.boundary,
         CASE WHEN ?7=1 THEN CASE overlay_target.provider_kind
           WHEN 'module' THEN 'external' ELSE overlay_target.provider_kind END END),
       EXISTS(
         SELECT 1 FROM temp.selected_go_context_source_files AS files
           WHERE files.package_id=COALESCE(target_package.package_id,overlay_target.package_id) AND files.source_role<>'ignored')
FROM scope_spellings AS scope
CROSS JOIN main.resolution_go_package_imports AS binder
  INDEXED BY resolution_go_package_imports_scope
  ON binder.blob_id=?3 AND binder.file_scope_key=scope.scope_key
CROSS JOIN main.source_imports AS source_import
  ON source_import.blob_id=binder.blob_id
 AND source_import.declaration_start_byte=binder.start_byte
 AND source_import.declaration_end_byte=binder.end_byte

LEFT JOIN main.resolution_unit_summary_imports AS imports
  ON imports.summary_id=?1 AND imports.member_ordinal=(SELECT member.member_ordinal FROM temp.selected_unit_member_blobs AS member
       WHERE member.summary_id=?1 AND member.blob_id=source_import.blob_id)
 AND imports.import_surface_ordinal=(SELECT translated.surface_ordinal FROM temp.surface_dense AS translated
       WHERE translated.blob_id=source_import.blob_id AND translated.id_space=5
         AND translated.dense_id=source_import.import_id)
LEFT JOIN main.resolution_unit_summary_dependencies AS dependency
  ON dependency.summary_id=imports.summary_id
 AND dependency.dependency_ordinal=imports.dependency_ordinal
LEFT JOIN main.go_package_instances AS target_package
  ON target_package.context_id=?2
 AND target_package.unit_key=dependency.dependency_unit_key
LEFT JOIN main.go_package_imports AS overlay_import
  ON ?7=1 AND overlay_import.context_id=?2
 AND overlay_import.importer_package_id=?5
 AND overlay_import.import_role=?6
 AND overlay_import.source_spelling=(
       SELECT group_concat(segment,'/') FROM (
         SELECT segment FROM main.source_import_segments
         WHERE blob_id=source_import.blob_id
           AND import_id=source_import.import_id
         ORDER BY ordinal))
LEFT JOIN main.go_package_instances AS overlay_target
  ON overlay_target.context_id=overlay_import.context_id
 AND overlay_target.package_id=overlay_import.target_package_id
WHERE binder.kind='named'
  AND (source_import.alias=scope.spelling
       OR (source_import.alias IS NULL
           AND (target_package.package_name=scope.spelling
                OR (COALESCE(imports.state,
                     CASE WHEN ?7=1 AND overlay_target.package_id IS NULL
                          THEN 'unresolved' END)='unresolved'
                    AND source_import.identifier=scope.spelling))))
"#;

pub(crate) fn go_reverse_dot_export_rows_sql() -> String {
    format!(
        r#"
WITH dot_imports AS (
  SELECT COALESCE(imports.state,
           CASE WHEN ?14=1
                THEN CASE WHEN overlay_target.package_id IS NULL
                          THEN 'unresolved' ELSE 'resolved' END END) AS state,
         COALESCE(dependency.dependency_unit_key,
           CASE WHEN ?14=1 AND overlay_target.package_id IS NOT NULL
                THEN overlay_target.unit_key END) AS dependency_unit_key,
         COALESCE(dependency.boundary,
           CASE WHEN ?14=1 THEN CASE overlay_target.provider_kind
             WHEN 'module' THEN 'external' ELSE overlay_target.provider_kind END END) AS boundary,
         EXISTS(
           SELECT 1 FROM temp.selected_go_context_source_files AS files
           WHERE files.package_id=COALESCE(target_package.package_id,overlay_target.package_id) AND files.source_role<>'ignored') AS has_selected_sources
  FROM main.source_imports AS source_import

LEFT JOIN main.resolution_unit_summary_imports AS imports
    ON imports.summary_id=?1 AND imports.member_ordinal=(SELECT member.member_ordinal FROM temp.selected_unit_member_blobs AS member
       WHERE member.summary_id=?1 AND member.blob_id=source_import.blob_id)
   AND imports.import_surface_ordinal=(SELECT translated.surface_ordinal FROM temp.surface_dense AS translated
       WHERE translated.blob_id=source_import.blob_id AND translated.id_space=5
         AND translated.dense_id=source_import.import_id)
  LEFT JOIN main.resolution_unit_summary_dependencies AS dependency
    ON dependency.summary_id=imports.summary_id
   AND dependency.dependency_ordinal=imports.dependency_ordinal
  LEFT JOIN main.go_package_imports AS overlay_import
    ON ?14=1 AND overlay_import.context_id=?11
   AND overlay_import.importer_package_id=?12
   AND overlay_import.import_role=?13
   AND overlay_import.source_spelling=(
         SELECT group_concat(segment,'/') FROM (
           SELECT segment FROM main.source_import_segments
           WHERE blob_id=source_import.blob_id
             AND import_id=source_import.import_id
           ORDER BY ordinal))
  LEFT JOIN main.go_package_instances AS overlay_target
    ON overlay_target.context_id=overlay_import.context_id
   AND overlay_target.package_id=overlay_import.target_package_id
  LEFT JOIN main.go_package_instances AS target_package
    ON target_package.context_id=?11
   AND target_package.unit_key=dependency.dependency_unit_key
  WHERE source_import.blob_id=?2 AND source_import.alias='.'
), live_children AS (
  SELECT dot.state,dot.dependency_unit_key AS unit_key,summary.summary_id,
         dot.boundary,dot.has_selected_sources
  FROM dot_imports AS dot
  LEFT JOIN main.resolution_unit_summary_versions AS versions
    ON versions.workspace_id=?4 AND versions.lang='go' AND versions.generation=?5
   AND versions.profile_digest=?9
   AND versions.unit_key=dot.dependency_unit_key AND versions.valid_from<=?6
   AND (versions.valid_until IS NULL OR ?6<versions.valid_until)
  LEFT JOIN main.resolution_unit_summaries AS summary
    ON summary.summary_id=versions.summary_id
   AND {live_child}
)
SELECT child.state,child.unit_key,child.summary_id,
       demanded.identity_id,demanded.namespace,
       export.visibility,export.origin,export.alias_dependency_ordinal,
       export.alias_identity_id,(SELECT member.blob_id FROM temp.selected_unit_member_blobs AS member
        WHERE member.summary_id=export.summary_id
          AND member.member_ordinal=export.declaration_member_ordinal),(SELECT translated.dense_id FROM temp.surface_dense AS translated
        WHERE translated.blob_id=(SELECT member.blob_id FROM temp.selected_unit_member_blobs AS member
        WHERE member.summary_id=export.summary_id
          AND member.member_ordinal=export.declaration_member_ordinal) AND translated.id_space=0
          AND translated.surface_ordinal=export.site_surface_ordinal),
       EXISTS(
         SELECT 1 FROM main.resolution_unit_summary_gaps AS gap
         WHERE gap.summary_id=child.summary_id AND gap.gap_kind='incomplete_provider'
       AND (json_type(gap.detail)<>'array'
         OR json_array_length(gap.detail)=0
         OR EXISTS(
           SELECT 1 FROM json_each(gap.detail) AS package_gap
           WHERE COALESCE(json_extract(package_gap.value,'$.code'),'') NOT IN (
             'source_file_build_selection_unavailable',
             'source_build_constraint_facts_unavailable')))),
       EXISTS(
         SELECT 1 FROM main.resolution_unit_summary_gaps AS gap
         WHERE gap.summary_id=child.summary_id AND gap.gap_kind='conflicting_names'
           AND gap.subject=demanded.namespace||':'||lower(hex((SELECT identity.identity_digest FROM main.resolution_identities AS identity WHERE identity.id=demanded.identity_id)))),
       EXISTS(
         SELECT 1 FROM main.resolution_unit_summary_members AS member
         JOIN temp.selected_resolution_overlay_masks AS mask
           ON mask.storage_language='go'
          AND mask.persisted_relative_path=member.rel_path
         WHERE member.summary_id=child.summary_id),
       dependency.dependency_unit_key,
       CASE WHEN export.origin IN ('alias','reexport')
            THEN CASE WHEN export.alias_dependency_ordinal IS NULL
                      THEN child.summary_id ELSE alias_child.summary_id END END,
       (export.origin IN ('alias','reexport')
        AND export.alias_dependency_ordinal IS NOT NULL
        AND alias_child.summary_id IS NULL),
       EXISTS(
         SELECT 1 FROM json_each(?10) AS target
         JOIN temp.selected_resolution_mounts AS target_mount
           ON target_mount.mount_ordinal=CAST(target.value->>0 AS INTEGER)
          AND target_mount.blob_id=(SELECT member.blob_id FROM temp.selected_unit_member_blobs AS member
        WHERE member.summary_id=export.summary_id
          AND member.member_ordinal=export.declaration_member_ordinal)
         WHERE CAST(target.value->>1 AS INTEGER)=(SELECT translated.dense_id FROM temp.surface_dense AS translated
        WHERE translated.blob_id=(SELECT member.blob_id FROM temp.selected_unit_member_blobs AS member
        WHERE member.summary_id=export.summary_id
          AND member.member_ordinal=export.declaration_member_ordinal) AND translated.id_space=0
          AND translated.surface_ordinal=export.site_surface_ordinal)),
       child.boundary,child.has_selected_sources
FROM live_children AS child
CROSS JOIN (SELECT CAST(value->>0 AS INTEGER) AS identity_id,
                   value->>1 AS namespace FROM json_each(?3)) AS demanded
LEFT JOIN main.resolution_unit_summary_exports AS export
  ON export.summary_id=child.summary_id
 AND export.identity_id=demanded.identity_id
 AND export.namespace=demanded.namespace
 AND export.visibility='exported' AND export.target_kind='own'

LEFT JOIN main.resolution_unit_summary_dependencies AS dependency
  ON dependency.summary_id=export.summary_id
 AND dependency.dependency_ordinal=export.alias_dependency_ordinal
LEFT JOIN main.resolution_unit_summary_versions AS alias_versions
  ON export.alias_dependency_ordinal IS NOT NULL
 AND alias_versions.workspace_id=?4 AND alias_versions.lang='go'
 AND alias_versions.generation=?5 AND alias_versions.profile_digest=?9
 AND alias_versions.unit_key=dependency.dependency_unit_key
 AND alias_versions.valid_from<=?6
 AND (alias_versions.valid_until IS NULL OR ?6<alias_versions.valid_until)
LEFT JOIN main.resolution_unit_summaries AS alias_child
  ON alias_child.summary_id=alias_versions.summary_id
 AND {alias_live}
"#,
        live_child = go_live_child_sql("summary", "versions", ["?4", "?5", "?6", "?7", "?8", "?9"]),
        alias_live = go_live_child_sql(
            "alias_child",
            "alias_versions",
            ["?4", "?5", "?6", "?7", "?8", "?9"]
        )
    )
}

#[doc(hidden)]
pub fn go_reverse_inventory_complete_sql() -> String {
    format!(
        r#"
WITH target_packages(package_id,tool_import_path,package_name,for_test,source_role) AS (
  SELECT package.package_id,package.tool_import_path,package.package_name,
         package.for_test,members.source_role
  FROM ({}) AS members
  JOIN main.go_package_instances AS package ON package.package_id=members.package_id
  WHERE members.context_id=?1 AND package.context_id=?1 AND members.file_version_id=?2 AND members.source_role<>'ignored'
    AND ((members.source_role='go' AND package.for_test='')
      OR (members.source_role IN ('test','xtest') AND package.for_test<>'')
      OR (members.source_role IN ('test','xtest')
          AND package.provider_provenance='source_inventory'))
  UNION ALL
  SELECT package.package_id,package.tool_import_path,package.package_name,package.for_test,role.value
  FROM json_each(?12) AS family
  CROSS JOIN main.go_package_instances AS package ON package.package_id=family.value
  CROSS JOIN json_each('["go","test","xtest"]') AS role
  WHERE package.context_id=?1 AND (?4=1 OR role.value='go')
    AND EXISTS(SELECT 1 FROM temp.selected_go_context_source_files AS members
               WHERE members.package_id=package.package_id AND members.source_role=role.value)
), target_units(unit_key,tool_import_path,package_name) AS (
  SELECT bifrost_go_unit_key(tool_import_path,for_test,source_role),
         tool_import_path,package_name
  FROM target_packages
), test_units(unit_key) AS (
  SELECT bifrost_go_unit_key(test_package.tool_import_path,
                             test_package.for_test,members.source_role)
  FROM target_units AS target
  CROSS JOIN main.go_package_instances AS test_package
    ON test_package.context_id=?1 AND test_package.for_test=target.tool_import_path
  CROSS JOIN temp.selected_go_context_source_files AS members ON members.package_id=test_package.package_id
  WHERE ?4=1 AND test_package.for_test<>''
    AND members.source_role IN ('test','xtest')
    AND (?3=1 OR test_package.package_name=target.package_name)
), target_keys(unit_key) AS (
  SELECT unit_key FROM target_units
  UNION ALL SELECT unit_key FROM test_units
), dependent_units(unit_key,summary_id) AS (
  SELECT versions.unit_key,versions.summary_id
  FROM target_keys AS target
  CROSS JOIN main.resolution_unit_summary_dependencies AS dependency
    ON dependency.dependency_unit_key=target.unit_key
  CROSS JOIN main.resolution_unit_summary_versions AS versions
    ON versions.summary_id=dependency.summary_id
  WHERE versions.workspace_id=?6 AND versions.lang='go' AND versions.generation=?7
    AND versions.profile_digest=?10
    AND EXISTS(
      SELECT 1 FROM main.resolution_unit_summary_members AS member
      JOIN ({}) AS source
        ON source.context_id=?1 AND source.rel_path=member.rel_path
       AND source.source_role<>'ignored'
      JOIN main.go_package_instances AS package ON package.package_id=source.package_id
      WHERE member.summary_id=versions.summary_id
        AND (package.provider_module_path IS NULL OR EXISTS(
          SELECT 1 FROM main.go_context_domain_modules AS owner
          WHERE owner.context_id=?1 AND owner.module_path=package.provider_module_path)))
    AND versions.valid_from<=?8
    AND (versions.valid_until IS NULL OR ?8<versions.valid_until)
    AND (?4=1 OR NOT EXISTS(
      SELECT 1 FROM main.resolution_unit_summary_members AS member
      WHERE member.summary_id=versions.summary_id
        AND member.source_role IN ('test','xtest')))
), visible_units(unit_key,summary_id) AS (
  SELECT target.unit_key,versions.summary_id
  FROM target_keys AS target
  LEFT JOIN main.resolution_unit_summary_versions AS versions
    ON versions.workspace_id=?6 AND versions.lang='go' AND versions.generation=?7
    AND versions.profile_digest=?10
   AND versions.unit_key=target.unit_key AND versions.valid_from<=?8
   AND (versions.valid_until IS NULL OR ?8<versions.valid_until)
  UNION ALL
  SELECT unit_key,summary_id FROM dependent_units
), live_summaries(unit_key,summary_id) AS (
  SELECT visible.unit_key,summary.summary_id
  FROM visible_units AS visible
  JOIN main.resolution_unit_summary_versions AS versions
    ON versions.workspace_id=?6 AND versions.lang='go' AND versions.generation=?7
    AND versions.profile_digest=?10
   AND versions.unit_key=visible.unit_key AND versions.valid_from<=?8
   AND (versions.valid_until IS NULL OR ?8<versions.valid_until)
  JOIN main.resolution_unit_summaries AS summary
    ON summary.summary_id=versions.summary_id
  WHERE {}
)
SELECT NOT EXISTS(
         SELECT 1 FROM visible_units AS visible
         WHERE visible.summary_id IS NULL
            OR NOT EXISTS(SELECT 1 FROM live_summaries AS live
                          WHERE live.unit_key=visible.unit_key))
   AND EXISTS(
         SELECT 1 FROM main.go_context_publications AS publication
         WHERE publication.context_id=?1
           AND (publication.complete
             OR NOT EXISTS(
               SELECT 1 FROM json_each(publication.gaps) AS gap
               WHERE COALESCE(json_extract(gap.value,'$.code'),'') NOT IN (
                 'build_selection_unavailable',
                 'source_cgo_build_selection_unavailable',
                 'conflicting_source_package_names',
                 'source_import_provider_unavailable'))))
   AND NOT EXISTS(
         SELECT 1 FROM live_summaries AS live
         WHERE EXISTS(
           SELECT 1 FROM main.resolution_unit_summary_gaps AS gap
           WHERE gap.summary_id=live.summary_id
             AND gap.gap_kind='incomplete_provider'
             AND (json_type(gap.detail)<>'array'
               OR json_array_length(gap.detail)=0
               OR EXISTS(
                 SELECT 1 FROM json_each(gap.detail) AS package_gap
                 WHERE COALESCE(json_extract(package_gap.value,'$.code'),'') NOT IN (
                   'source_file_build_selection_unavailable',
                   'source_build_constraint_facts_unavailable'))))
            OR EXISTS(
           SELECT 1 FROM main.resolution_unit_summary_gaps AS gap
           JOIN json_each(?5) AS demanded
           WHERE gap.summary_id=live.summary_id
             AND gap.gap_kind='conflicting_names'
             AND gap.subject=(demanded.value->>1)||':'||lower(hex((SELECT identity.identity_digest FROM main.resolution_identities AS identity WHERE identity.id=CAST(demanded.value->>0 AS INTEGER))))))
   AND NOT EXISTS(
         SELECT 1 FROM live_summaries AS live
         JOIN main.resolution_unit_summary_gaps AS gap
           ON gap.summary_id=live.summary_id AND gap.gap_kind='unresolved_import'
         JOIN main.resolution_unit_summary_imports AS imported
           ON imported.summary_id=live.summary_id AND imported.kind='dot'
          AND imported.state='unresolved'
         -- Retained headers change cardinality estimates. Bound summary imports
         -- must drive the keyed source-import lookup, never a table-wide scan.
         CROSS JOIN temp.selected_unit_member_blobs AS selected
           ON selected.summary_id=imported.summary_id
          AND selected.member_ordinal=imported.member_ordinal
         CROSS JOIN temp.surface_dense AS import_surface
           ON import_surface.blob_id=selected.blob_id AND import_surface.id_space=5
          AND import_surface.surface_ordinal=imported.import_surface_ordinal
         CROSS JOIN main.source_imports AS source_import
           ON source_import.blob_id=selected.blob_id
          AND source_import.import_id=import_surface.dense_id AND source_import.alias='.'
         JOIN target_units AS target ON target.tool_import_path=gap.subject
          AND gap.subject=(
            SELECT group_concat(segment,'/') FROM (
              SELECT segment FROM main.source_import_segments
              WHERE blob_id=source_import.blob_id AND import_id=source_import.import_id
              ORDER BY ordinal)))
"#,
        super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str(),
        super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str(),
        go_live_child_sql(
            "summary",
            "versions",
            ["?6", "?7", "?8", "?9", "?11", "?10"]
        )
    )
}

pub use brokk_bifrost_resolution::operation::go::GoReverseCandidate;

pub use brokk_bifrost_resolution::operation::go::GoReverseTargetSurface;

pub use brokk_bifrost_resolution::operation::go::GoReverseSummaryContext;

pub use brokk_bifrost_resolution::operation::go::GoReverseCandidateSet;

/// Physical confirmation results for one independent usage batch. Never retained
/// by an analyzer: inventory, content, generation and publication identities are
/// part of the scope, and every entry is dropped when the batch returns.
#[derive(Default)]
#[doc(hidden)]
pub struct GoReverseConfirmationMemo {
    scopes: HashMap<GoReverseMemoScope, GoReversePhysicalMemo>,
    confirmation_hits: usize,
}

impl GoReverseConfirmationMemo {
    /// Number of cached receiver-anchor or forward-group confirmations reused.
    #[doc(hidden)]
    pub fn confirmation_hits(&self) -> usize {
        self.confirmation_hits
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct GoReverseMemoScope {
    inventory: [u8; 32],
    generation: u64,
    context_id: i64,
    base_profile: Option<[u8; 32]>,
    source_scope: [u8; 32],
    stage_epochs: (u64, u64),
    summary: GoReverseSummaryContext,
    publications: Vec<super::super::GoContextIdentity>,
}

#[derive(Default)]
struct GoReversePhysicalMemo {
    lexical: HashMap<SemanticId, crate::analyzer::resolution::batch::ReferenceLocalPathEvidence>,
    caller_summaries: HashMap<[u8; 32], Option<i64>>,
    /// Summary export rows are target-fixed for one caller summary. The
    /// unqualified confirmation path asks the same question for every site in
    /// a caller unit, so retain the answer for the rest of this request.
    summary_exports: HashMap<GoReverseSummaryExportKey, std::rc::Rc<Vec<GoReverseSummaryExport>>>,
    named_imports: HashMap<i64, bool>,
    qualified_imports:
        HashMap<(GoReverseCandidate, Option<i64>, String), Option<GoReverseImportBinding>>,
    members: HashMap<
        GoReverseMemberMemoKey,
        GoReverseMemoValue<std::rc::Rc<BoundedResolution<GoReverseMemberConfirmation>>>,
    >,
    forward: HashMap<GoReverseForwardMemoKey, GoReverseMemoValue<GoReverseForwardAnswers>>,
}

type GoReverseSummaryExportKey = (i64, bool, bool, String, String);

type GoReverseMemberMemoKey = (
    GoReverseCandidate,
    FactReferenceSiteMetadata,
    Vec<super::super::GoContextIdentity>,
);
type GoReverseForwardMemoKey = (
    Vec<GoReverseCandidate>,
    GoReverseForwardMode,
    Vec<super::super::GoContextIdentity>,
);
type GoReverseForwardAnswers = (
    Vec<(GoReverseCandidate, FactResolutionAnswer)>,
    ResolutionCompletion,
);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum GoReverseForwardMode {
    FollowDemandedMounts,
    CallerContextOnly,
}

struct GoReverseMemoValue<T> {
    value: T,
    publications: Vec<super::super::GoContextIdentity>,
}

fn go_reverse_publications(
    operation: &SelectedResolutionOperation<'_, '_>,
) -> Vec<super::super::GoContextIdentity> {
    let mut publications = operation.bound_go_context_publications();
    publications.sort_by_key(|publication| publication.context_id);
    publications
}

impl<T> GoReverseMemoValue<T> {
    fn rebind(&self, operation: &SelectedResolutionOperation<'_, '_>) {
        // The key includes every publication already bound before computation.
        // Replay additional dependencies so finish/projection still validates
        // exactly the publications the singleton computation consulted.
        for publication in &self.publications {
            operation.bind_go_context_publication(publication.clone());
        }
    }
}

pub use brokk_bifrost_resolution::operation::go::GoReverseMemberConfirmation;

pub use brokk_bifrost_resolution::operation::go::GoReverseRenameContext;

#[derive(Clone, Debug)]
struct GoReverseSummaryExport {
    identity_id: i64,
    namespace: String,
    origin: Option<String>,
    alias_dependency_ordinal: Option<i64>,
    alias_identity_id: Option<i64>,
    incomplete_provider: bool,
    conflicting_names: bool,
    overlay_masked: bool,
    next_summary_id: Option<i64>,
    alias_child_missing: bool,
    target_declaration: bool,
}

#[derive(Debug)]
struct GoReverseDotExport {
    state: String,
    unit_key: Option<Vec<u8>>,
    summary_id: Option<i64>,
    provider: GoReverseImportProvider,
    export: GoReverseSummaryExport,
}

#[derive(Clone, Debug)]
struct GoReverseImportBinding {
    import_id: Option<i64>,
    kind: Option<String>,
    state: Option<String>,
    dependency_unit_key: Option<Vec<u8>>,
    provider: GoReverseImportProvider,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GoReverseImportProvider {
    boundary: Option<String>,
    has_selected_sources: bool,
}

fn go_reverse_standard_import_cannot_name_target(
    provider: &GoReverseImportProvider,
    candidate_set: &GoReverseCandidateSet,
) -> bool {
    // Go standard-library packages import only standard-library packages, so
    // their declarations and aliases cannot name a non-standard target.
    provider.boundary.as_deref() == Some("standard")
        && !provider.has_selected_sources
        && !candidate_set.target_in_standard_package
}

#[derive(Debug)]
enum GoReverseSummaryResult {
    Hit,
    Miss,
    Fallback(GoReverseFallbackCause),
}

fn go_reverse_demand_json(surfaces: &[GoReverseTargetSurface]) -> String {
    serde_json::to_string(
        &surfaces
            .iter()
            .map(|surface| (surface.identity_id, surface.namespace.as_str()))
            .collect::<Vec<_>>(),
    )
    .expect("Go reverse summary demands serialize")
}

fn go_reverse_target_declarations_json(declarations: &[(u32, i64)]) -> String {
    serde_json::to_string(declarations).expect("Go reverse target declarations serialize")
}

fn go_reverse_scope_spellings_json(scope_spellings: &[(u32, String)]) -> String {
    serde_json::to_string(scope_spellings).expect("Go qualifier scope spellings serialize")
}

fn read_go_live_reverse_summary(
    connection: &rusqlite::Connection,
    context: &GoReverseSummaryContext,
    unit_key: &[u8; 32],
) -> Result<Option<i64>> {
    Ok(connection
        .prepare_cached(&super::super::go_unit_summaries::go_live_summary_sql())?
        .query_row(
            params![
                context.workspace_id,
                "go",
                context.generation,
                unit_key.as_slice(),
                context.revision,
                context.producer_epoch,
                super::super::go_unit_summaries::go_unit_summary_derivation_identity(),
                super::super::go_unit_summaries::go_profile_read_key(unit_key).as_slice(),
                context.profile.as_slice(),
            ],
            |row| row.get(0),
        )
        .optional()?)
}

pub(crate) static GO_RENAME_TARGET_UNITS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"
SELECT DISTINCT package.tool_import_path,package.for_test,members.source_role,
       CASE WHEN package.for_test<>'' AND members.source_role='go'
            THEN CASE WHEN package.package_name=(
                 SELECT base.package_name FROM main.go_package_instances AS base
                 WHERE base.context_id=package.context_id
                   AND base.tool_import_path=package.for_test AND base.for_test=''
                 LIMIT 1) THEN 'test' ELSE 'xtest' END
            ELSE members.source_role END
FROM temp.selected_resolution_mounts AS mounted
JOIN ({}) AS members
  ON members.file_version_id=mounted.file_version_id
JOIN main.go_package_instances AS package
  ON package.package_id=members.package_id AND package.context_id=?1
WHERE mounted.storage_language='go' AND mounted.persisted_relative_path=?2 AND members.source_role<>'ignored'
"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

pub(crate) const GO_RENAME_LOCAL_NAME_CONFLICT_SQL: &str = r#"
WITH scopes(blob_id,site,scope_key) AS (
  SELECT CAST(value->>0 AS INTEGER),CAST(value->>1 AS INTEGER),
         CAST(value->>2 AS INTEGER)
  FROM json_each(?1)
), names(identity_id) AS (
  SELECT CAST(value AS INTEGER) FROM json_each(?2)
), matches(blob_id,site,scope_key,definition_key,identity_id) AS (
  SELECT scopes.blob_id,scopes.site,scopes.scope_key,binding.end_node,
         binding.start_lead_identity
  FROM scopes
  CROSS JOIN names
  CROSS JOIN main.resolution_paths AS binding INDEXED BY resolution_paths_forward
    ON binding.blob_id=scopes.blob_id AND binding.start_node=scopes.scope_key
   AND binding.start_lead_identity=names.identity_id
  WHERE binding.end_node>=0 AND binding.root_terminal IS NULL
  UNION
  SELECT scopes.blob_id,scopes.site,scopes.scope_key,binding.end_node,
         names.identity_id
  FROM scopes
  CROSS JOIN names
  CROSS JOIN main.resolution_semantic_catalog AS semantic
    ON semantic.blob_id=scopes.blob_id
   AND semantic.shared_identity=names.identity_id
  CROSS JOIN main.resolution_paths AS binding INDEXED BY resolution_paths_forward
    ON binding.blob_id=scopes.blob_id AND binding.start_node=scopes.scope_key
   AND binding.start_lead_local=semantic.local_key
  WHERE binding.end_node>=0 AND binding.root_terminal IS NULL
)
SELECT DISTINCT mounted.persisted_relative_path,declaration.name_start_byte,
       declaration.name_end_byte,identity.spelling,semantic.source_site
FROM matches
CROSS JOIN temp.selected_resolution_mounts AS mounted
  ON mounted.blob_id=matches.blob_id
JOIN main.resolution_node_catalog AS endpoint
  ON endpoint.blob_id=matches.blob_id AND endpoint.local_key=matches.definition_key
 AND endpoint.semantic_local_key IS NOT NULL
JOIN main.resolution_semantic_sites AS semantic
  ON semantic.blob_id=endpoint.blob_id AND semantic.semantic_role='definition'
 AND semantic.semantic_key=endpoint.semantic_local_key
JOIN main.source_native_declaration_bridges AS bridge
  ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
JOIN main.source_declarations AS declaration
  ON declaration.blob_id=bridge.blob_id
 AND declaration.declaration_id=bridge.declaration_id
JOIN main.resolution_identities AS identity
  ON identity.id=matches.identity_id
WHERE matches.identity_id IN (SELECT identity_id FROM names)
  AND declaration.name_start_byte IS NOT NULL
  AND declaration.name_end_byte IS NOT NULL
"#;

pub(crate) const GO_RENAME_EDIT_SITE_SCOPE_KEYS_SQL: &str = r#"
WITH rename_sites(blob_id,site) AS (
  SELECT CAST(value->>0 AS INTEGER),CAST(value->>1 AS INTEGER)
  FROM json_each(?1)
), stored_scopes(blob_id,site,scope_key) AS (
  SELECT path.blob_id,path.start_node,CAST(scope.value AS INTEGER)
  FROM rename_sites
  CROSS JOIN main.resolution_paths AS path INDEXED BY resolution_paths_forward
    ON path.blob_id=rename_sites.blob_id AND path.start_node=rename_sites.site
  CROSS JOIN json_each(path.body,'$[2]') AS scope
  UNION
  SELECT path.blob_id,path.start_node,CAST(symbol_scope.value AS INTEGER)
  FROM rename_sites
  CROSS JOIN main.resolution_paths AS path INDEXED BY resolution_paths_forward
    ON path.blob_id=rename_sites.blob_id AND path.start_node=rename_sites.site
  CROSS JOIN json_each(path.body,'$[0]') AS symbol
  CROSS JOIN json_each(
    CASE WHEN json_type(symbol.value)='array'
         THEN json_extract(symbol.value,'$[1]') ELSE '[]' END
  ) AS symbol_scope
  UNION
  SELECT path.blob_id,path.start_node,CAST(witness.value AS INTEGER)
  FROM rename_sites
  CROSS JOIN main.resolution_paths AS path INDEXED BY resolution_paths_forward
    ON path.blob_id=rename_sites.blob_id AND path.start_node=rename_sites.site
  CROSS JOIN json_each(path.body,'$[9]') AS witness
  WHERE json_type(witness.value)='integer'
)
SELECT DISTINCT stored_scopes.blob_id,stored_scopes.site,stored_scopes.scope_key
FROM stored_scopes
JOIN main.resolution_node_catalog AS scope
  ON scope.blob_id=stored_scopes.blob_id
 AND scope.local_key=stored_scopes.scope_key AND scope.kind=1
"#;

pub(crate) const GO_RENAME_IMPORT_NAME_CONFLICT_SQL: &str = r#"
WITH rename_sites(blob_id,site) AS (
  SELECT CAST(value->>0 AS INTEGER),CAST(value->>1 AS INTEGER)
  FROM json_each(?1)
), names(identity_id) AS (
  SELECT CAST(value AS INTEGER) FROM json_each(?2)
)
SELECT DISTINCT mounted.persisted_relative_path,source_import.import_id,
       source_import.declaration_start_byte,source_import.declaration_end_byte
FROM rename_sites
CROSS JOIN temp.selected_resolution_mounts AS mounted
  ON mounted.blob_id=rename_sites.blob_id
CROSS JOIN names
CROSS JOIN main.resolution_semantic_catalog AS semantic
  ON semantic.blob_id=rename_sites.blob_id
 AND semantic.shared_identity=names.identity_id
CROSS JOIN main.resolution_go_package_imports AS binder
  INDEXED BY resolution_go_package_imports_choice
  ON binder.blob_id=rename_sites.blob_id
 AND binder.spelling_choice_key=semantic.local_key
CROSS JOIN main.source_imports AS source_import
  ON source_import.blob_id=binder.blob_id
 AND source_import.declaration_start_byte=binder.start_byte
 AND source_import.declaration_end_byte=binder.end_byte
WHERE binder.kind='named'
"#;

pub(crate) const GO_RENAME_PACKAGE_NAME_CONFLICT_SQL: &str = r#"
WITH summaries(summary_id) AS (
  SELECT CAST(value AS INTEGER) FROM json_each(?1)
), demanded(identity_id) AS (
  SELECT CAST(value AS INTEGER) FROM json_each(?2)
)
SELECT DISTINCT member.rel_path,export.namespace,site.dense_id
FROM summaries
CROSS JOIN main.resolution_unit_summary_members AS member
  ON member.summary_id=summaries.summary_id
CROSS JOIN temp.selected_unit_member_blobs AS selected
  ON selected.summary_id=member.summary_id
 AND selected.member_ordinal=member.member_ordinal
CROSS JOIN demanded
CROSS JOIN main.resolution_unit_summary_exports AS export
  ON export.summary_id=member.summary_id
 AND export.declaration_member_ordinal=member.member_ordinal
 AND export.identity_id=demanded.identity_id
 AND export.target_kind='own'
CROSS JOIN temp.surface_dense AS site
  ON site.blob_id=selected.blob_id AND site.id_space=0
 AND site.surface_ordinal=export.site_surface_ordinal
"#;

pub(crate) static GO_RENAME_REBOUND_ROOT_REFERENCES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"
WITH summaries(summary_id) AS (
  SELECT CAST(value AS INTEGER) FROM json_each(?1)
), names(identity_id) AS (
  SELECT CAST(value AS INTEGER) FROM json_each(?2)
), renamed_sites(blob_id,site) AS (
  SELECT CAST(value->>0 AS INTEGER),CAST(value->>1 AS INTEGER)
  FROM json_each(?3)
), target_declarations(mount_ordinal,source_site) AS (
  SELECT CAST(value->>0 AS INTEGER),CAST(value->>1 AS INTEGER)
  FROM json_each(?4)
), target_semantics(blob_id,semantic_key) AS MATERIALIZED (
  SELECT DISTINCT mounted.blob_id,semantic.semantic_key
  FROM target_declarations AS target
  CROSS JOIN temp.selected_resolution_mounts AS mounted
    ON mounted.mount_ordinal=target.mount_ordinal
  CROSS JOIN main.resolution_semantic_sites AS semantic
    ON semantic.blob_id=mounted.blob_id
   AND semantic.source_site=target.source_site
   AND semantic.semantic_role='definition'
), target_scopes(blob_id,scope_key,is_package_scope) AS MATERIALIZED (
  SELECT DISTINCT member.blob_id,member.root_scope_key,1
  FROM target_semantics AS target
  CROSS JOIN main.resolution_package_members AS member
    ON member.blob_id=target.blob_id
   AND member.definition_key=target.semantic_key
  UNION
  SELECT DISTINCT node.blob_id,node.source_scope,0
  FROM target_semantics AS target
  CROSS JOIN main.resolution_node_catalog AS node
    ON node.blob_id=target.blob_id
   AND node.semantic_local_key=target.semantic_key
  WHERE node.source_scope IS NOT NULL
    AND NOT EXISTS(
      SELECT 1 FROM main.resolution_package_members AS member
      WHERE member.blob_id=target.blob_id
        AND member.definition_key=target.semantic_key)
)
, candidates(blob_id,rel_path,start_byte,end_byte,site,path_body) AS (
  SELECT selected.blob_id,member.rel_path,site.start_byte,site.end_byte,site.site,path.body
  FROM summaries
  CROSS JOIN main.resolution_unit_summary_members AS member
    ON member.summary_id=summaries.summary_id
  CROSS JOIN temp.selected_unit_member_blobs AS selected
    ON selected.summary_id=member.summary_id
   AND selected.member_ordinal=member.member_ordinal
  CROSS JOIN names
  CROSS JOIN main.resolution_paths AS path INDEXED BY resolution_paths_root_terminal
    ON path.blob_id=selected.blob_id AND path.root_terminal=names.identity_id
   AND path.end_node=-1
  JOIN main.resolution_sites AS site
    ON site.blob_id=path.blob_id AND site.site=path.start_node
   AND site.role=0 AND site.unqualified=1
  UNION
  SELECT selected.blob_id,member.rel_path,site.start_byte,site.end_byte,site.site,path.body
  FROM summaries
  CROSS JOIN main.resolution_unit_summary_members AS member
    ON member.summary_id=summaries.summary_id
  CROSS JOIN temp.selected_unit_member_blobs AS selected
    ON selected.summary_id=member.summary_id
   AND selected.member_ordinal=member.member_ordinal
  CROSS JOIN main.resolution_identities AS identity
    ON identity.spelling=?5
  CROSS JOIN main.resolution_paths AS path INDEXED BY resolution_paths_end_lookup_identity
    ON path.blob_id=selected.blob_id AND path.end_lead_identity=identity.id
  JOIN main.resolution_node_catalog AS endpoint
    ON endpoint.blob_id=path.blob_id AND endpoint.local_key=path.end_node
   AND endpoint.kind=1
  JOIN main.resolution_sites AS site
    ON site.blob_id=path.blob_id AND site.site=path.start_node
   AND site.role=0 AND site.unqualified=1
   AND site.go_spelling_namespace IS NOT NULL
  WHERE path.root_terminal IS NULL AND path.end_node>=0
)
SELECT DISTINCT candidate.rel_path,candidate.start_byte,candidate.end_byte,candidate.site
FROM candidates AS candidate
JOIN main.resolution_sites AS site
  ON site.blob_id=candidate.blob_id AND site.site=candidate.site
WHERE EXISTS(
  SELECT 1 FROM ({}) AS source
  JOIN main.go_package_instances AS package ON package.package_id=source.package_id
  WHERE source.context_id=?6 AND source.rel_path=candidate.rel_path
    AND source.source_role<>'ignored'
    AND (package.provider_module_path IS NULL OR EXISTS(
      SELECT 1 FROM main.go_context_domain_modules AS owner
      WHERE owner.context_id=?6 AND owner.module_path=package.provider_module_path)))
AND NOT EXISTS(
  SELECT 1 FROM renamed_sites AS renamed
  WHERE renamed.blob_id=candidate.blob_id AND renamed.site=candidate.site
)
AND EXISTS(
  SELECT 1 FROM target_scopes AS target
  WHERE target.is_package_scope
     OR (target.blob_id=candidate.blob_id AND NOT target.is_package_scope
         AND EXISTS(
           SELECT 1 FROM json_each(candidate.path_body,'$[2]') AS enclosing_scope
           WHERE CAST(enclosing_scope.value AS INTEGER)=target.scope_key))
     OR (target.blob_id=candidate.blob_id AND NOT target.is_package_scope
         AND EXISTS(
           SELECT 1 FROM json_each(candidate.path_body,'$[9]') AS witness
           WHERE json_type(witness.value)='integer'
             AND CAST(witness.value AS INTEGER)=target.scope_key))
     OR (target.blob_id=candidate.blob_id AND NOT target.is_package_scope
         AND EXISTS(
           SELECT 1 FROM json_each(candidate.path_body,'$[0]') AS symbol
           CROSS JOIN json_each(
             CASE WHEN json_type(symbol.value)='array'
                  THEN json_extract(symbol.value,'$[1]') ELSE '[]' END
           ) AS enclosing_scope
           WHERE CAST(enclosing_scope.value AS INTEGER)=target.scope_key))
)
"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

#[allow(clippy::too_many_arguments)]
fn read_go_reverse_summary_exports(
    connection: &rusqlite::Connection,
    context: &GoReverseSummaryContext,
    summary_id: i64,
    demands_json: &str,
    require_exported: bool,
    check_overlay: bool,
    target_declarations_json: &str,
    transient_caller: Option<&GoReverseCandidate>,
) -> Result<Vec<GoReverseSummaryExport>> {
    let allow_transient_overlay =
        transient_caller.is_some_and(|candidate| candidate.overlay_masked && candidate.transient);
    let mut statement = connection.prepare_cached(&go_reverse_summary_export_rows_sql())?;
    let mut rows = statement.query(params![
        summary_id,
        demands_json,
        require_exported,
        check_overlay,
        context.workspace_id,
        context.generation,
        context.revision,
        context.producer_epoch,
        super::super::go_unit_summaries::go_unit_summary_derivation_identity(),
        context.profile.as_slice(),
        target_declarations_json,
        allow_transient_overlay,
    ])?;
    let mut exports = Vec::new();
    while let Some(row) = rows.next()? {
        exports.push(GoReverseSummaryExport {
            identity_id: row.get(0)?,
            namespace: row.get(1)?,
            origin: row.get(3)?,
            alias_dependency_ordinal: row.get(4)?,
            alias_identity_id: row.get(5)?,
            incomplete_provider: row.get(8)?,
            conflicting_names: row.get(9)?,
            overlay_masked: row.get(10)?,
            next_summary_id: row.get(11)?,
            alias_child_missing: row.get(12)?,
            target_declaration: row.get(13)?,
        });
    }
    if let Some(candidate) =
        transient_caller.filter(|candidate| candidate.overlay_masked && candidate.transient)
    {
        let mut statement = connection.prepare_cached(GO_REVERSE_TRANSIENT_TARGET_EXPORTS_SQL)?;
        let mut rows =
            statement.query(params![summary_id, target_declarations_json, demands_json,])?;
        while let Some(row) = rows.next()? {
            let identity_id: i64 = row.get(0)?;
            let namespace: String = row.get(1)?;
            let spelling: String = row.get(2)?;
            if require_exported && !go_identifier_is_exported(&spelling) {
                continue;
            }
            exports.push(GoReverseSummaryExport {
                identity_id,
                namespace,
                origin: Some("declaration".to_owned()),
                alias_dependency_ordinal: None,
                alias_identity_id: None,
                incomplete_provider: false,
                conflicting_names: false,
                overlay_masked: false,
                next_summary_id: Some(summary_id),
                alias_child_missing: false,
                target_declaration: true,
            });
        }

        let mut statement = connection.prepare_cached(GO_REVERSE_TRANSIENT_ALIAS_EXPORTS_SQL)?;
        let mut rows = statement.query(params![
            summary_id,
            demands_json,
            candidate.package_id,
            candidate.summary_role,
            context.context_id,
            context.workspace_id,
            context.generation,
            context.revision,
            context.producer_epoch,
            super::super::go_unit_summaries::go_unit_summary_derivation_identity(),
            context.profile.as_slice(),
            target_declarations_json,
        ])?;
        while let Some(row) = rows.next()? {
            let identity_id: i64 = row.get(0)?;
            let spelling: String = row.get(1)?;
            if require_exported && !go_identifier_is_exported(&spelling) {
                continue;
            }
            let alias_identity_id: Option<i64> = row.get(2)?;
            let dependency_key: Option<Vec<u8>> = row.get(3)?;
            let external = row.get::<_, bool>(4)?;
            let next_summary_id = if external {
                if let Some(key) = dependency_key.as_deref() {
                    let key: [u8; 32] = key
                        .try_into()
                        .expect("Go summary dependency keys have 32 bytes");
                    read_go_live_reverse_summary(connection, context, &key)?
                } else {
                    None
                }
            } else {
                Some(summary_id)
            };
            exports.push(GoReverseSummaryExport {
                identity_id,
                namespace: "type".to_owned(),
                origin: Some("alias".to_owned()),
                alias_dependency_ordinal: external.then_some(0),
                alias_identity_id,
                incomplete_provider: false,
                conflicting_names: false,
                overlay_masked: false,
                next_summary_id,
                alias_child_missing: external && next_summary_id.is_none(),
                target_declaration: row.get(5)?,
            });
        }
    }
    Ok(exports)
}

/// The same export rows for a summary are exact for every site in a caller
/// unit: the query depends on the summary id, the target demands and
/// declarations, and whether a transient overlay may contribute. Reuse one
/// answer across the request instead of re-reading it per candidate site.
#[allow(clippy::too_many_arguments)]
fn read_go_reverse_summary_exports_cached(
    memo: &mut HashMap<GoReverseSummaryExportKey, std::rc::Rc<Vec<GoReverseSummaryExport>>>,
    connection: &rusqlite::Connection,
    context: &GoReverseSummaryContext,
    summary_id: i64,
    demands_json: &str,
    require_exported: bool,
    check_overlay: bool,
    target_declarations_json: &str,
    transient_caller: Option<&GoReverseCandidate>,
) -> Result<std::rc::Rc<Vec<GoReverseSummaryExport>>> {
    let allow_transient_overlay =
        transient_caller.is_some_and(|candidate| candidate.overlay_masked && candidate.transient);
    // Transient overlay exports also depend on the candidate's package and
    // summary role, so only a candidate-free answer is safe to reuse.
    if allow_transient_overlay {
        return read_go_reverse_summary_exports(
            connection,
            context,
            summary_id,
            demands_json,
            require_exported,
            check_overlay,
            target_declarations_json,
            transient_caller,
        )
        .map(std::rc::Rc::new);
    }
    let key = (
        summary_id,
        require_exported,
        check_overlay,
        demands_json.to_owned(),
        target_declarations_json.to_owned(),
    );
    if let Some(exports) = memo.get(&key) {
        return Ok(std::rc::Rc::clone(exports));
    }
    let exports = std::rc::Rc::new(read_go_reverse_summary_exports(
        connection,
        context,
        summary_id,
        demands_json,
        require_exported,
        check_overlay,
        target_declarations_json,
        None,
    )?);
    memo.insert(key, std::rc::Rc::clone(&exports));
    Ok(exports)
}

fn read_go_live_reverse_summary_cached(
    memo: &mut HashMap<[u8; 32], Option<i64>>,
    connection: &rusqlite::Connection,
    context: &GoReverseSummaryContext,
    unit_key: &[u8; 32],
) -> Result<Option<i64>> {
    if let Some(summary_id) = memo.get(unit_key) {
        return Ok(*summary_id);
    }
    let summary_id = read_go_live_reverse_summary(connection, context, unit_key)?;
    memo.insert(*unit_key, summary_id);
    Ok(summary_id)
}

fn go_reverse_summary_status_fallback(
    exports: &[GoReverseSummaryExport],
) -> Option<GoReverseFallbackCause> {
    // A live summary can have an unavailable dependency unrelated to this
    // site's route. Named imports, dot imports, and alias hops check the
    // specific child summary they cross before accepting its exports.
    if exports.iter().any(|export| export.overlay_masked) {
        Some(GoReverseFallbackCause::Overlay)
    } else if exports.iter().any(|export| export.incomplete_provider) {
        Some(GoReverseFallbackCause::IncompleteProvider)
    } else if exports.iter().any(|export| export.conflicting_names) {
        Some(GoReverseFallbackCause::ConflictingNames)
    } else {
        None
    }
}

fn read_go_reverse_qualified_import(
    connection: &rusqlite::Connection,
    context_id: i64,
    caller_summary_id: Option<i64>,
    candidate: &GoReverseCandidate,
    scope_spellings_json: &str,
) -> Result<Option<GoReverseImportBinding>> {
    let mut statement = connection.prepare_cached(GO_REVERSE_QUALIFIED_IMPORT_SQL)?;
    let mut rows = statement.query(params![
        caller_summary_id,
        context_id,
        candidate.blob_id,
        scope_spellings_json,
        candidate.package_id,
        candidate.summary_role,
        candidate.transient,
    ])?;
    let mut binding: Option<GoReverseImportBinding> = None;
    let mut observed_imports = Vec::new();
    while let Some(row) = rows.next()? {
        let next = GoReverseImportBinding {
            import_id: row.get(0)?,
            kind: row.get(1)?,
            state: row.get(2)?,
            dependency_unit_key: row.get(3)?,
            provider: GoReverseImportProvider {
                boundary: row.get(4)?,
                has_selected_sources: row.get(5)?,
            },
        };
        observed_imports.push((
            candidate.mount_ordinal,
            candidate
                .locator
                .source_site()
                .expect("Go reverse candidate has a source-site locator")
                .get(),
            next.import_id,
        ));
        if let Some(previous) = &binding {
            if previous.import_id != next.import_id
                || previous.kind != next.kind
                || previous.state != next.state
                || previous.dependency_unit_key != next.dependency_unit_key
                || previous.provider != next.provider
            {
                return Ok(Some(GoReverseImportBinding {
                    import_id: None,
                    kind: Some("ambiguous".to_owned()),
                    state: Some("ambiguous".to_owned()),
                    dependency_unit_key: None,
                    provider: GoReverseImportProvider {
                        boundary: None,
                        has_selected_sources: false,
                    },
                }));
            }
        } else {
            binding = Some(next);
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    LAST_GO_REVERSE_QUALIFIED_IMPORTS.with(|seen| {
        seen.borrow_mut().extend(observed_imports);
    });
    Ok(binding)
}

fn read_go_reverse_dot_exports(
    connection: &rusqlite::Connection,
    context: &GoReverseSummaryContext,
    caller_summary_id: i64,
    candidate: &GoReverseCandidate,
    demands_json: &str,
    target_declarations_json: &str,
) -> Result<Vec<GoReverseDotExport>> {
    let mut statement = connection.prepare_cached(&go_reverse_dot_export_rows_sql())?;
    let mut rows = statement.query(params![
        caller_summary_id,
        candidate.blob_id,
        demands_json,
        context.workspace_id,
        context.generation,
        context.revision,
        context.producer_epoch,
        super::super::go_unit_summaries::go_unit_summary_derivation_identity(),
        context.profile.as_slice(),
        target_declarations_json,
        context.context_id,
        candidate.package_id,
        candidate.summary_role,
        candidate.transient,
    ])?;
    let mut exports = Vec::new();
    while let Some(row) = rows.next()? {
        exports.push(GoReverseDotExport {
            state: row.get(0)?,
            unit_key: row.get(1)?,
            summary_id: row.get(2)?,
            provider: GoReverseImportProvider {
                boundary: row.get(18)?,
                has_selected_sources: row.get(19)?,
            },
            export: GoReverseSummaryExport {
                identity_id: row.get(3)?,
                namespace: row.get(4)?,
                origin: row.get(6)?,
                alias_dependency_ordinal: row.get(7)?,
                alias_identity_id: row.get(8)?,
                incomplete_provider: row.get(11)?,
                conflicting_names: row.get(12)?,
                overlay_masked: row.get(13)?,
                next_summary_id: row.get(15)?,
                alias_child_missing: row.get(16)?,
                target_declaration: row.get(17)?,
            },
        });
    }
    Ok(exports)
}

#[allow(clippy::too_many_arguments)]
fn confirm_go_reverse_summary_site(
    unit_summaries: &mut HashMap<[u8; 32], Option<i64>>,
    summary_exports: &mut HashMap<
        GoReverseSummaryExportKey,
        std::rc::Rc<Vec<GoReverseSummaryExport>>,
    >,
    connection: &rusqlite::Connection,
    context: &GoReverseSummaryContext,
    candidate_set: &GoReverseCandidateSet,
    candidate: &GoReverseCandidate,
    caller_summary_id: Option<i64>,
    demands_json: &str,
    declarations_json: &str,
    qualified_import: Option<GoReverseImportBinding>,
    metadata: crate::analyzer::resolution::FactReferenceSiteMetadata,
) -> Result<GoReverseSummaryResult> {
    let Some(caller_summary_id) = caller_summary_id else {
        return Ok(GoReverseSummaryResult::Fallback(
            GoReverseFallbackCause::UnitSummaryUnavailable,
        ));
    };
    if candidate_set.target_surfaces.is_empty() {
        return Ok(GoReverseSummaryResult::Miss);
    }

    if !metadata.unqualified() {
        let Some(binding) = qualified_import else {
            return Ok(GoReverseSummaryResult::Fallback(
                GoReverseFallbackCause::QualifiedImportMissing,
            ));
        };
        if binding.kind.as_deref() != Some("named") || binding.state.is_none() {
            return Ok(GoReverseSummaryResult::Fallback(
                GoReverseFallbackCause::QualifiedImportMissing,
            ));
        }
        if binding.state.as_deref() == Some("unresolved") {
            return Ok(GoReverseSummaryResult::Miss);
        }
        if binding.state.as_deref() != Some("resolved") {
            return Ok(GoReverseSummaryResult::Fallback(
                GoReverseFallbackCause::QualifiedImportMissing,
            ));
        }
        let Some(dependency_unit_key) = binding.dependency_unit_key else {
            return Ok(GoReverseSummaryResult::Fallback(
                GoReverseFallbackCause::CrossedSummaryUnavailable,
            ));
        };
        let dependency_unit_key: [u8; 32] = dependency_unit_key
            .as_slice()
            .try_into()
            .expect("Go summary dependency keys have 32 bytes");
        let Some(child_summary_id) = read_go_live_reverse_summary_cached(
            unit_summaries,
            connection,
            context,
            &dependency_unit_key,
        )?
        else {
            if go_reverse_standard_import_cannot_name_target(&binding.provider, candidate_set) {
                return Ok(GoReverseSummaryResult::Miss);
            }
            return Ok(GoReverseSummaryResult::Fallback(
                GoReverseFallbackCause::CrossedSummaryUnavailable,
            ));
        };
        let exports = read_go_reverse_summary_exports_cached(
            summary_exports,
            connection,
            context,
            child_summary_id,
            demands_json,
            true,
            true,
            declarations_json,
            None,
        )?;
        return follow_go_reverse_aliases(
            connection,
            context,
            (*exports).clone(),
            true,
            declarations_json,
            None,
        );
    }

    let caller_exports = read_go_reverse_summary_exports_cached(
        summary_exports,
        connection,
        context,
        caller_summary_id,
        demands_json,
        false,
        true,
        declarations_json,
        (candidate.overlay_masked && candidate.transient).then_some(candidate),
    )?;
    if let Some(cause) = go_reverse_summary_status_fallback(&caller_exports) {
        return Ok(GoReverseSummaryResult::Fallback(cause));
    }
    if caller_exports.iter().any(|export| export.origin.is_some()) {
        let outcome = follow_go_reverse_aliases(
            connection,
            context,
            (*caller_exports).clone(),
            false,
            declarations_json,
            (candidate.overlay_masked && candidate.transient).then_some(candidate),
        )?;
        return Ok(outcome);
    }

    let dot_exports = read_go_reverse_dot_exports(
        connection,
        context,
        caller_summary_id,
        candidate,
        demands_json,
        declarations_json,
    )?;
    let mut hit = false;
    let mut fallback = None;
    for child in dot_exports {
        if child.state == "unresolved" {
            continue;
        }
        if child.state == "resolved"
            && (child.unit_key.is_none() || child.summary_id.is_none())
            && go_reverse_standard_import_cannot_name_target(&child.provider, candidate_set)
        {
            continue;
        }
        if child.state != "resolved" || child.unit_key.is_none() {
            fallback = Some(GoReverseFallbackCause::CrossedSummaryUnavailable);
            continue;
        }
        if child.summary_id.is_none() {
            fallback = Some(GoReverseFallbackCause::CrossedSummaryUnavailable);
            continue;
        }
        let result = follow_go_reverse_aliases(
            connection,
            context,
            vec![child.export],
            true,
            declarations_json,
            None,
        )?;
        match result {
            GoReverseSummaryResult::Hit => hit = true,
            GoReverseSummaryResult::Miss => {}
            GoReverseSummaryResult::Fallback(cause) => fallback = Some(cause),
        }
    }
    if let Some(cause) = fallback {
        Ok(GoReverseSummaryResult::Fallback(cause))
    } else if hit {
        Ok(GoReverseSummaryResult::Hit)
    } else {
        Ok(GoReverseSummaryResult::Miss)
    }
}

fn follow_go_reverse_aliases(
    connection: &rusqlite::Connection,
    context: &GoReverseSummaryContext,
    initial: Vec<GoReverseSummaryExport>,
    check_overlay: bool,
    target_declarations_json: &str,
    transient_caller: Option<&GoReverseCandidate>,
) -> Result<GoReverseSummaryResult> {
    let mut found_target = false;
    let mut frontier = vec![(initial, 0usize, false, check_overlay, transient_caller)];
    while let Some((exports, depth, alias_hop, check_overlay, transient_caller)) = frontier.pop() {
        if let Some(cause) = go_reverse_summary_status_fallback(&exports) {
            return Ok(GoReverseSummaryResult::Fallback(cause));
        }
        let mut found_export = false;
        for export in exports {
            let Some(origin) = export.origin.as_deref() else {
                if alias_hop {
                    return Ok(GoReverseSummaryResult::Fallback(
                        GoReverseFallbackCause::AliasUnresolved,
                    ));
                }
                continue;
            };
            found_export = true;
            if matches!(origin, "alias" | "reexport") {
                if depth >= 8 || export.alias_child_missing {
                    return Ok(GoReverseSummaryResult::Fallback(
                        GoReverseFallbackCause::AliasUnresolved,
                    ));
                }
                let Some(alias_identity) = export.alias_identity_id else {
                    return Ok(GoReverseSummaryResult::Fallback(
                        GoReverseFallbackCause::AliasUnresolved,
                    ));
                };
                let Some(next_summary_id) = export.next_summary_id else {
                    return Ok(GoReverseSummaryResult::Fallback(
                        GoReverseFallbackCause::AliasUnresolved,
                    ));
                };
                let next_demands =
                    serde_json::to_string(&[(alias_identity, export.namespace.as_str())])
                        .expect("one Go alias target serializes");
                let next_transient_caller = if export.alias_dependency_ordinal.is_none() {
                    transient_caller
                } else {
                    None
                };
                let next_exports = read_go_reverse_summary_exports(
                    connection,
                    context,
                    next_summary_id,
                    &next_demands,
                    export.alias_dependency_ordinal.is_some(),
                    export.alias_dependency_ordinal.is_some() || check_overlay,
                    target_declarations_json,
                    next_transient_caller,
                )?;
                frontier.push((
                    next_exports,
                    depth + 1,
                    true,
                    export.alias_dependency_ordinal.is_some() || check_overlay,
                    next_transient_caller,
                ));
            } else if export.target_declaration {
                found_target = true;
            }
        }
        if alias_hop && !found_export {
            return Ok(GoReverseSummaryResult::Fallback(
                GoReverseFallbackCause::AliasUnresolved,
            ));
        }
    }
    Ok(if found_target {
        GoReverseSummaryResult::Hit
    } else {
        GoReverseSummaryResult::Miss
    })
}

pub use brokk_bifrost_resolution::operation::go::GoReverseCandidateOutcome;

pub use brokk_bifrost_resolution::operation::go::GoReverseConfirmedReference;

pub use brokk_bifrost_resolution::operation::go::GoReverseBindingTarget;

pub use brokk_bifrost_resolution::operation::go::GoReverseConfirmed;

pub(crate) enum GoReverseConfirmationOutcome {
    Ready(GoReverseConfirmed),
    Unavailable(String),
    Stale(String),
    Cancelled,
}

impl SelectedResolutionOperation<'_, '_> {
    fn require_go_summary_readiness(&self) -> Result<()> {
        let ready = self.captured_input.go_summaries_ready();
        #[cfg(any(test, feature = "test-support"))]
        assert!(
            ready,
            "runtime Go summary read without established readiness"
        );
        if !ready {
            return Err(StoreError::stale_resolution(
                "Go summaries are not prepared",
            ));
        }
        Ok(())
    }
    /// Refuse a rename when saved Go bundles show a binding that the new
    /// package name would capture or rebind. All reads are keyed by selected
    /// sites, scope endpoints, summary ids, and lookup identities.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_rename_conflict(
        &self,
        rename_context: &GoReverseRenameContext,
        target: &CodeUnit,
        edited_sites: &[(u32, u32)],
        new_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>> {
        self.require_go_summary_readiness()?;
        assert!(
            !rename_context.target_declarations.is_empty(),
            "a selected Go rename target has declaration sites"
        );
        let summary_context = &rename_context.summary_context;
        let context_id = summary_context.context_id;
        if cancellation.is_cancelled() {
            return Err(StoreError::new("Go rename conflict read was cancelled"));
        }

        let mut identity_ids = ALL_RESOLUTION_NAMESPACES
            .iter()
            .filter(|namespace| **namespace != ResolutionNamespace::TypeOrValue)
            .filter_map(|namespace| {
                ResolutionLookupSemanticRecipe::new(Language::Go, *namespace, new_name)
                    .semantic(&self.ready.shared_names())
                    .shared_name_id()
                    .map(|identity| i64::from(identity.get()))
            })
            .collect::<Vec<_>>();
        for namespace in [
            ResolutionNamespace::Type,
            ResolutionNamespace::Value,
            ResolutionNamespace::Callable,
        ] {
            let Some(digest) =
                crate::analyzer::resolution::go_universe_identity_digest(namespace, new_name)
            else {
                continue;
            };
            let identity = self.ready.shared_names().intern(digest);
            identity_ids.push(i64::from(identity.get()));
        }
        identity_ids.sort_unstable();
        identity_ids.dedup();
        let identity_ids_json =
            serde_json::to_string(&identity_ids).expect("Go rename lookup identities serialize");

        let target_path = crate::path_utils::rel_path_string(target.source());
        let connection = self.ready.inventory.connection();
        let mut target_units_statement = connection.prepare_cached(&GO_RENAME_TARGET_UNITS_SQL)?;
        let target_units = target_units_statement
            .query_map(params![context_id, target_path], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if target_units.is_empty() {
            return Err(StoreError::new(format!(
                "Go rename target has no selected package unit: {target:?}"
            )));
        }
        let mut summary_ids = Vec::with_capacity(target_units.len());
        for (import_path, for_test, _source_role, summary_role) in target_units {
            let unit_key = super::super::go_unit_summaries::go_unit_key(
                &import_path,
                &for_test,
                &summary_role,
            );
            let Some(summary_id) =
                read_go_live_reverse_summary(connection, summary_context, &unit_key)?
            else {
                return Err(StoreError::new(format!(
                    "Go rename target unit has no live profile-matching summary: {import_path} {for_test} {summary_role}"
                )));
            };
            summary_ids.push(summary_id);
        }
        summary_ids.sort_unstable();
        summary_ids.dedup();
        let summary_ids_json =
            serde_json::to_string(&summary_ids).expect("Go rename summary ids serialize");

        let export_demands_json =
            serde_json::to_string(&identity_ids).expect("Go rename export demands serialize");
        let package_conflicts = connection
            .prepare_cached(GO_RENAME_PACKAGE_NAME_CONFLICT_SQL)?
            .query_map(params![summary_ids_json, export_demands_json], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if let Some((path, namespace, site)) = package_conflicts.first() {
            return Ok(Some(format!(
                "Go rename to {new_name:?} conflicts with the existing {namespace} declaration at {path} (site {site})"
            )));
        }

        let mut reference_rows = Vec::<(i64, i64)>::new();
        for &(mount_ordinal, source_site) in edited_sites {
            if cancellation.is_cancelled() {
                return Err(StoreError::new("Go rename conflict read was cancelled"));
            }
            let mount = SelectedResolutionMountOrdinal::new(mount_ordinal);
            let record = self.ready.inventory.mount_record_by_ordinal(mount)?;
            let blob_id = record.blob_id();
            reference_rows.push((blob_id, i64::from(source_site)));
        }
        reference_rows.sort_unstable();
        reference_rows.dedup();
        let reference_rows_json =
            serde_json::to_string(&reference_rows).expect("Go rename reference sites serialize");

        let scope_rows = connection
            .prepare_cached(GO_RENAME_EDIT_SITE_SCOPE_KEYS_SQL)?
            .query_map([reference_rows_json.as_str()], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let scope_rows_json =
            serde_json::to_string(&scope_rows).expect("Go rename scope endpoints serialize");

        if !scope_rows.is_empty() {
            let conflicts = connection
                .prepare_cached(GO_RENAME_LOCAL_NAME_CONFLICT_SQL)?
                .query_map(params![scope_rows_json, identity_ids_json], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if let Some((path, start, end, spelling, _site)) = conflicts.first() {
                return Ok(Some(format!(
                    "Go rename to {new_name:?} is captured at byte range {start}..{end} in {path} by {spelling:?}"
                )));
            }
        }

        if !reference_rows.is_empty() {
            let imports = connection
                .prepare_cached(GO_RENAME_IMPORT_NAME_CONFLICT_SQL)?
                .query_map(params![reference_rows_json, identity_ids_json], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if let Some((path, import_id, start, end)) = imports.first() {
                return Ok(Some(format!(
                    "Go rename to {new_name:?} conflicts with import binder {import_id} at {path}:{start}..{end}"
                )));
            }
        }

        let universe_scope_name = if [
            ResolutionNamespace::Type,
            ResolutionNamespace::Value,
            ResolutionNamespace::Callable,
        ]
        .into_iter()
        .any(|namespace| {
            crate::analyzer::resolution::go_universe_identity_digest(namespace, new_name).is_some()
        }) {
            new_name
        } else {
            ""
        };
        let rebound = connection
            .prepare_cached(&GO_RENAME_REBOUND_ROOT_REFERENCES_SQL)?
            .query_map(
                params![
                    summary_ids_json,
                    identity_ids_json,
                    reference_rows_json,
                    go_reverse_target_declarations_json(&rename_context.target_declarations),
                    universe_scope_name,
                    summary_context.context_id,
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if let Some((path, start, end, _site)) = rebound.first() {
            return Ok(Some(format!(
                "Go rename to {new_name:?} rebinds an existing root reference at {path}:{start}..{end}"
            )));
        }
        Ok(None)
    }

    /// Select all structured same-package and importing-package sites whose
    /// shared lookup identity could name `target`. The caller still has to
    /// resolve each site in its own file-scoped Go context.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_reverse_candidate_sites(
        &self,
        target: &CodeUnit,
        context_id: i64,
        include_tests: bool,
        profile: &[u8; 32],
        cancellation: &CancellationToken,
    ) -> Result<GoReverseCandidateOutcome> {
        self.require_go_summary_readiness()?;
        let _key_scope = brokk_bifrost_core::cache_db::sql_profile::key_scope(1);
        if cancellation.is_cancelled() {
            return Ok(GoReverseCandidateOutcome::Cancelled);
        }
        let relative_path = crate::path_utils::rel_path_string(target.source());
        let Some(mount) = self.mount_table().mount_for_path("go", &relative_path)? else {
            return Ok(GoReverseCandidateOutcome::TargetUncovered(format!(
                "Go target is outside the selected source mounts: {relative_path}"
            )));
        };
        let record = self
            .ready
            .inventory
            .mount_record_by_ordinal(mount.ordinal())?;
        let connection = self.ready.inventory.connection();
        let Some(file_version) = super::go_context::go_placement_file_version(connection, &record)?
        else {
            // Placement can be absent for the whole publication, not just this target.
            // Read its published evidence before treating the target as uncovered.
            let placement_inventory = connection.prepare_cached("SELECT json(c.gaps),
                            EXISTS(SELECT 1 FROM main.go_package_instances p
                                   WHERE p.context_id=c.context_id)
                            AND NOT EXISTS(SELECT 1 FROM json_each(c.gaps) gap
                                           WHERE json_extract(gap.value, '$.code') IN
                                                 ('domain_discovery_failed', 'build_selection_unavailable'))
                     FROM main.go_context_publications c WHERE c.context_id=?1")?.query_row(
                    [context_id],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
                )
                .optional()?;
            match placement_inventory {
                None => {
                    return Ok(GoReverseCandidateOutcome::Unavailable(
                        "Go package placement publication is absent".into(),
                    ));
                }
                Some((evidence, false)) => {
                    return Ok(GoReverseCandidateOutcome::Unavailable(format!(
                        "Go package placement inventory is absent or failed: {evidence}"
                    )));
                }
                Some((_, true)) => {}
            }
            return Ok(GoReverseCandidateOutcome::TargetUncovered(format!(
                "Go target has no proven selected package placement: {relative_path}"
            )));
        };
        let semantics = match native_units::go_selected_target_match(
            &self.ready,
            mount.ordinal(),
            target,
            cancellation,
            &ResolutionSession::unbounded(),
        )? {
            native_units::GoSelectedTargetMatch::Matched(rows) => rows,
            native_units::GoSelectedTargetMatch::Unavailable => {
                return Ok(GoReverseCandidateOutcome::Unavailable(format!(
                    "Go target definitions are not projectable: {relative_path}"
                )));
            }
            native_units::GoSelectedTargetMatch::Stopped => {
                return Ok(GoReverseCandidateOutcome::Cancelled);
            }
        };
        let mut target_semantics = Vec::new();
        let mut target_declarations = Vec::new();
        let mut target_surfaces = Vec::new();
        for (semantic, namespace, source_site) in semantics {
            target_semantics.push(semantic);
            let namespace = ResolutionNamespace::from_label(&namespace)
                .expect("Go definition semantic has a known lookup namespace");
            if let Some(identity_id) =
                ResolutionLookupSemanticRecipe::new(Language::Go, namespace, target.identifier())
                    .semantic(&self.ready.shared_names())
                    .shared_name_id()
            {
                target_surfaces.push(GoReverseTargetSurface {
                    identity_id: i64::from(identity_id.get()),
                    namespace: namespace.label().to_owned(),
                });
            }
            target_declarations.push((mount.ordinal().get(), source_site));
        }
        target_semantics.sort_unstable();
        target_semantics.dedup();
        target_declarations.sort_unstable();
        target_declarations.dedup();
        target_surfaces.sort_unstable();
        target_surfaces.dedup();
        let Some(target_semantic) = target_semantics.first().copied() else {
            return Ok(GoReverseCandidateOutcome::TargetUncovered(format!(
                "Go target has no selected definition identity: {target:?}"
            )));
        };
        let family = match self.go_method_family(
            context_id,
            target,
            target_semantic,
            include_tests,
            cancellation,
        ) {
            Err(_) if cancellation.is_cancelled() => {
                return Ok(GoReverseCandidateOutcome::Cancelled);
            }
            other => other?,
        };
        if cancellation.is_cancelled() {
            return Ok(GoReverseCandidateOutcome::Cancelled);
        }
        let family_packages =
            serde_json::to_string(&family.packages()).expect("Go family package ids serialize");
        if target_surfaces.is_empty() {
            return Ok(GoReverseCandidateOutcome::TargetUncovered(format!(
                "Go target has no shared summary identity: {target:?}"
            )));
        }
        assert!(
            !target_declarations.is_empty(),
            "a Go target has declaration sites"
        );

        let target_in_standard_package: bool = connection
            .prepare_cached(GO_INTERVAL_GO_REVERSE_CANDIDATE_SITES_0_SQL)?
            .query_row(params![context_id, file_version], |row| row.get(0))?;
        let target_exported = go_identifier_is_exported(target.terminal_name());
        super::super::go_unit_summaries::register_go_summary_sql_functions(connection)?;
        let Some(language) = self
            .ready
            .inventory
            .languages()?
            .iter()
            .find(|language| language.storage_language() == "go")
        else {
            return Ok(GoReverseCandidateOutcome::Unavailable(
                "Go is absent from the selected summary revisions".into(),
            ));
        };
        let producer_epoch: String = connection.prepare_cached("SELECT expected_producer_epoch FROM temp.selected_resolution_languages WHERE storage_language='go'")?.query_row(
            [],
            |row| row.get(0),
        )?;
        let summary_context = GoReverseSummaryContext {
            context_id,
            workspace_id: language.workspace_id().to_owned(),
            generation: language.generation(),
            revision: language.revision(),
            producer_epoch,
            profile: *profile,
        };
        let target_surfaces_json = serde_json::to_string(
            &target_surfaces
                .iter()
                .map(|surface| (surface.identity_id, surface.namespace.as_str()))
                .collect::<Vec<_>>(),
        )
        .expect("Go summary surfaces serialize");
        let inventory_complete: bool = connection
            .prepare_cached(&go_reverse_inventory_complete_sql())?
            .query_row(
                params![
                    context_id,
                    file_version,
                    target_exported,
                    include_tests,
                    target_surfaces_json,
                    summary_context.workspace_id,
                    summary_context.generation,
                    summary_context.revision,
                    summary_context.producer_epoch,
                    summary_context.profile.as_slice(),
                    super::super::go_unit_summaries::go_unit_summary_derivation_identity(),
                    family_packages,
                ],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(false);
        let mut candidate_inventory_complete = inventory_complete;
        // Go owns the package-visible mount set and the namespace surfaces;
        // the shared reader owns the three route arms over those keys.
        let mut candidate_rows = Vec::new();
        let mut candidate_keys = Vec::new();
        let mut candidate_mounts = HashSet::<u32>::default();
        let lexical = self.ready.lexical_source();
        for namespace in ALL_RESOLUTION_NAMESPACES
            .iter()
            .filter(|namespace| **namespace != ResolutionNamespace::TypeOrValue)
        {
            if cancellation.is_cancelled() {
                return Ok(GoReverseCandidateOutcome::Cancelled);
            }
            let lookup =
                ResolutionLookupSemanticRecipe::new(Language::Go, *namespace, target.identifier())
                    .semantic(&self.ready.shared_names());
            let identity = lookup
                .shared_name_id()
                .map(|identity| i64::from(identity.get()));
            #[cfg(any(test, feature = "test-support"))]
            if let Some(identity) = identity {
                LAST_GO_REVERSE_CANDIDATE_PLAN.with(|last| {
                    *last.borrow_mut() = explain_go_reverse_candidate_plan(
                        connection,
                        context_id,
                        file_version,
                        identity,
                        target_exported,
                        include_tests,
                    )
                    .expect("explain populated Go reverse candidate query");
                });
            }
            let mut statement = connection.prepare_cached(&GO_REVERSE_CANDIDATE_SITES_SQL)?;
            for row in statement.query_map(
                params![
                    context_id,
                    file_version,
                    identity,
                    target_exported,
                    include_tests,
                    family_packages
                ],
                |row| {
                    Ok((
                        row.get::<_, u32>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, bool>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, bool>(9)?,
                        row.get::<_, bool>(10)?,
                        row.get::<_, bool>(11)?,
                    ))
                },
            )? {
                let (
                    mount_ordinal,
                    path,
                    source_role,
                    blob_id,
                    package_id,
                    transient,
                    tool_import_path,
                    for_test,
                    summary_role,
                    overlay_masked,
                    has_qualified,
                    has_root,
                ) = row?;
                candidate_mounts.insert(mount_ordinal);
                let unit_key = super::super::go_unit_summaries::go_unit_key(
                    &tool_import_path,
                    &for_test,
                    &summary_role,
                );
                candidate_keys.push(ReverseCandidateKey {
                    input_ordinal: candidate_rows.len(),
                    context: ReverseContextWitness::new(self, mount_ordinal, blob_id),
                    lookup,
                    lexical: true,
                    root: has_root,
                    qualified: has_qualified,
                });
                candidate_rows.push((
                    path,
                    source_role,
                    unit_key,
                    package_id,
                    summary_role,
                    mount_ordinal,
                    blob_id,
                    transient,
                    overlay_masked,
                ));
            }
        }
        let mut candidates = HashMap::<
            (String, String, [u8; 32], i64, String, u32, i64, bool, bool),
            HashSet<ResolutionSiteId>,
        >::default();
        if !candidate_keys.is_empty() {
            let Some(groups) = read_reverse_candidates(self, &candidate_keys, cancellation)? else {
                return Ok(GoReverseCandidateOutcome::Cancelled);
            };
            for (row, group) in candidate_rows.into_iter().zip(groups) {
                candidates
                    .entry(row)
                    .or_default()
                    .extend(group.into_iter().map(|candidate| candidate.site));
            }
        }

        let mut candidate_mounts = candidate_mounts.into_iter().collect::<Vec<_>>();
        candidate_mounts.sort_unstable();
        let fragments = candidate_mounts
            .iter()
            .map(|&ordinal| {
                Ok(self
                    .ready
                    .inventory
                    .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?
                    .fragment_id())
            })
            .collect::<Result<Vec<_>>>()?;
        let Some(enumerations) =
            reverse_mount_inventory_completions(&lexical, &fragments, cancellation)?
        else {
            return Ok(GoReverseCandidateOutcome::Cancelled);
        };
        candidate_inventory_complete &= enumerations
            .iter()
            .all(|enumeration| matches!(enumeration, ResolutionCompletion::Complete));

        let mut candidates = candidates
            .into_iter()
            .flat_map(
                |(
                    (
                        path,
                        source_role,
                        unit_key,
                        package_id,
                        summary_role,
                        mount_ordinal,
                        blob_id,
                        transient,
                        overlay_masked,
                    ),
                    sites,
                )| {
                    sites.into_iter().map(move |site| GoReverseCandidate {
                        locator: SelectedSemanticLocator::new(
                            "go",
                            path.clone(),
                            site,
                            LoweredSemanticRole::Reference,
                        ),
                        source_role: source_role.clone(),
                        unit_key,
                        package_id,
                        summary_role: summary_role.clone(),
                        mount_ordinal,
                        blob_id,
                        transient,
                        overlay_masked,
                    })
                },
            )
            .collect::<Vec<_>>();
        candidates.sort_by(|left, right| {
            left.locator
                .relative_path()
                .cmp(right.locator.relative_path())
                .then_with(|| left.source_role.cmp(&right.source_role))
                .then_with(|| left.locator.cmp(&right.locator))
                // The receiver anchor belongs to the ordinary package. Prefer
                // it over an augmented test unit for the same physical site.
                .then_with(|| {
                    (left.summary_role != left.source_role)
                        .cmp(&(right.summary_role != right.source_role))
                })
        });
        #[cfg(any(test, feature = "test-support"))]
        LAST_GO_REVERSE_CANDIDATE_PATHS.with(|last| {
            *last.borrow_mut() = candidates
                .iter()
                .map(|candidate| candidate.locator.relative_path().to_owned())
                .collect();
        });
        Ok(GoReverseCandidateOutcome::Ready(GoReverseCandidateSet {
            target: target_semantic,
            family,
            target_declarations,
            target_surfaces,
            target_in_standard_package,
            summary_context,
            candidates,
            candidate_inventory_complete,
        }))
    }

    /// Share only target-independent physical work with other independent queries.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn confirm_go_reverse_candidates_with_memo<F>(
        &mut self,
        context_id: i64,
        mut candidates: GoReverseCandidateSet,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        memo: &mut GoReverseConfirmationMemo,
        mut confirm_member_access: F,
    ) -> Result<SelectedResolutionOperationOutcome<GoReverseConfirmed>>
    where
        F: FnMut(
            &Self,
            &GoReverseCandidate,
            FactReferenceSiteMetadata,
        ) -> Result<BoundedResolution<GoReverseMemberConfirmation>>,
    {
        self.require_go_summary_readiness()?;
        #[cfg(any(test, feature = "test-support"))]
        LAST_GO_REVERSE_CONFIRMATION_WORK.with(|work| work.set((0, 0, 0)));
        let candidate_inventory_complete = candidates.candidate_inventory_complete;
        let target_semantic = candidates.target;
        let summary_context = candidates.summary_context.clone();
        let GoReverseConfirmationMemo {
            scopes,
            confirmation_hits,
        } = memo;
        let memo = scopes
            .entry(GoReverseMemoScope {
                inventory: self.ready.inventory.fingerprint(),
                generation: self.ready.project.analysis_generation(),
                context_id,
                base_profile: self.ready.go_base_profile.get(),
                source_scope: self.ready.inventory.scope_identity(),
                stage_epochs: self.ready.inventory.staged_read_epoch(),
                summary: summary_context.clone(),
                publications: go_reverse_publications(self),
            })
            .or_default();
        let connection = self.ready.inventory.connection();
        let lexical = self.ready.lexical_source();
        let demands_json = go_reverse_demand_json(&candidates.target_surfaces);
        let declarations_json =
            go_reverse_target_declarations_json(&candidates.target_declarations);
        let caller_summaries = &mut memo.caller_summaries;
        let mut forward_groups = HashMap::<(String, String), Vec<GoReverseCandidate>>::default();
        let summary_exports = &mut memo.summary_exports;
        let mut typed_forward_groups = HashSet::default();
        // Go rejects duplicate package-level declarations, so a package's test
        // variant cannot change what a non-test file's expressions refer to.
        // Confirm each physical member site once and fan its answer out below.
        let mut member_confirmations = HashMap::<
            SelectedSemanticLocator,
            std::rc::Rc<BoundedResolution<GoReverseMemberConfirmation>>,
        >::default();
        let mut confirmed_answers = Vec::with_capacity(candidates.candidates.len());
        let mut name_candidate_count = 0;
        let mut forward_candidate_count = 0;
        let mut completion = ResolutionCompletion::Complete;
        for candidate in std::mem::take(&mut candidates.candidates) {
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            let reference = SemanticId::local(
                candidate.mount_ordinal,
                candidate
                    .locator
                    .source_site()
                    .expect("Go reverse candidate has a source-site locator")
                    .get(),
            );
            let evidence = match memo.lexical.entry(reference) {
                std::collections::hash_map::Entry::Occupied(entry) => Some(entry.into_mut()),
                // A missing read may mean cancellation. Never cache it across
                // independent queries, which can carry different tokens.
                std::collections::hash_map::Entry::Vacant(entry) => lexical
                    .reference_local_path_evidence(reference, cancellation)?
                    .map(|evidence| entry.insert(evidence)),
            };
            let Some(evidence) = evidence else {
                // Every candidate is a role-0 resolution_sites row of this blob,
                // and the evidence query selects that row with its paths left
                // joined, so only cancellation can leave it unread.
                assert!(
                    cancellation.is_cancelled(),
                    "Go reverse candidate site has no path evidence without cancellation: {candidate:?}"
                );
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            };
            let metadata = evidence.metadata();
            if metadata.site_kind() == ResolutionSiteKind::CompositeLiteralKeyReference {
                // Only the literal's resolved owner distinguishes a struct field
                // label from a map-key expression. Use the point path's typed
                // binding instead of treating the bare name as a lexical lookup.
                name_candidate_count += 1;
                forward_candidate_count += 1;
                let group = (
                    candidate.locator.relative_path().to_owned(),
                    candidate.source_role.clone(),
                );
                typed_forward_groups.insert(group.clone());
                forward_groups.entry(group).or_default().push(candidate);
                continue;
            }
            name_candidate_count += 1;
            if !evidence.local_bindings_certified() {
                // Namespace blockers require full path precedence; missing
                // authority also cannot certify a complete shortcut answer.
                record_go_reverse_fallback(GoReverseFallbackCause::ConflictingNames);
                forward_candidate_count += 1;
                forward_groups
                    .entry((
                        candidate.locator.relative_path().to_owned(),
                        candidate.source_role.clone(),
                    ))
                    .or_default()
                    .push(candidate);
                continue;
            }
            let syntactic_member_access = metadata.site_kind()
                == ResolutionSiteKind::MemberReference
                || metadata.callable_receiver_origin().is_some();
            let mut targets = evidence.local_definitions().to_vec();
            // Selector roots may bind to imports supplied by the selected Go
            // context. File-local paths alone cannot prove that they refer to
            // a package declaration; confirm their binding before using exports.
            if metadata.go_package_qualifier() && targets.is_empty() {
                let has_import_binding =
                    if let Some(found) = memo.named_imports.get(&candidate.blob_id) {
                        *found
                    } else {
                        let found: bool = connection
                            .prepare_cached(
                                "SELECT EXISTS(SELECT 1 FROM main.resolution_go_package_imports
                         WHERE blob_id=?1 AND kind='named')",
                            )?
                            .query_row([candidate.blob_id], |row| row.get(0))?;
                        memo.named_imports.insert(candidate.blob_id, found);
                        found
                    };
                if has_import_binding {
                    record_go_reverse_fallback(GoReverseFallbackCause::QualifiedImportMissing);
                    forward_candidate_count += 1;
                    forward_groups
                        .entry((
                            candidate.locator.relative_path().to_owned(),
                            candidate.source_role.clone(),
                        ))
                        .or_default()
                        .push(candidate);
                    continue;
                }
            }
            let reaches_package_scope =
                metadata.unqualified() && evidence.reaches_package_root_scope();
            let reaches_root_or_package_scope = evidence.reaches_root() || reaches_package_scope;
            let mut caller_summary_id = None;
            let mut qualified_import = None;
            if targets.is_empty() && (!metadata.unqualified() || reaches_root_or_package_scope) {
                caller_summary_id = read_go_live_reverse_summary_cached(
                    caller_summaries,
                    connection,
                    &summary_context,
                    &candidate.unit_key,
                )?;
                if !metadata.unqualified()
                    && evidence.prefix_local_definitions().is_empty()
                    && !evidence.prefix_scope_spellings().is_empty()
                {
                    let scope_spellings_json =
                        go_reverse_scope_spellings_json(evidence.prefix_scope_spellings());
                    let key = (
                        candidate.clone(),
                        caller_summary_id,
                        scope_spellings_json.clone(),
                    );
                    qualified_import = if let Some(binding) = memo.qualified_imports.get(&key) {
                        binding.clone()
                    } else {
                        let binding = read_go_reverse_qualified_import(
                            connection,
                            context_id,
                            caller_summary_id,
                            &candidate,
                            &scope_spellings_json,
                        )?;
                        memo.qualified_imports.insert(key, binding.clone());
                        binding
                    };
                }
            }
            let reaches_summary = reaches_root_or_package_scope
                || (!metadata.unqualified() && qualified_import.is_some());
            // Go package selectors and value member accesses both lower as
            // qualified syntax. The selected Go import binder identifies the
            // former; only the latter needs receiver confirmation.
            let member_access = syntactic_member_access && qualified_import.is_none();
            if member_access && targets.is_empty() {
                let confirmation = match member_confirmations.entry(candidate.locator.clone()) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let key = (candidate.clone(), metadata, go_reverse_publications(self));
                        let answer = if let Some(cached) = memo.members.get(&key) {
                            *confirmation_hits += 1;
                            cached.rebind(self);
                            std::rc::Rc::clone(&cached.value)
                        } else {
                            crate::analyzer::resolution::seam_profile::record_go_reverse_member_access();
                            let answer = std::rc::Rc::new(confirm_member_access(
                                self, &candidate, metadata,
                            )?);
                            if !matches!(answer.as_ref(), BoundedResolution::Cancelled { .. }) {
                                memo.members.insert(
                                    key,
                                    GoReverseMemoValue {
                                        value: std::rc::Rc::clone(&answer),
                                        publications: go_reverse_publications(self),
                                    },
                                );
                            }
                            answer
                        };
                        entry.insert(answer)
                    }
                };
                match confirmation.as_ref() {
                    BoundedResolution::Complete {
                        value: GoReverseMemberConfirmation::ReceiverAnchor(member),
                        ..
                    } => {
                        if *member != target_semantic
                            && (candidates.family.contains(*member)
                                || candidates.family.contains(target_semantic))
                        {
                            // The anchor proves a declaration. Following its
                            // implementations also needs the native call-family
                            // boundary, which a name-only summary cannot prove.
                            forward_candidate_count += 1;
                            let group = (
                                candidate.locator.relative_path().to_owned(),
                                candidate.source_role.clone(),
                            );
                            typed_forward_groups.insert(group.clone());
                            forward_groups.entry(group).or_default().push(candidate);
                        } else if *member == target_semantic {
                            confirmed_answers.push((
                                candidate,
                                FactResolutionAnswer::from_selected_summary_binding(
                                    metadata,
                                    vec![*member],
                                    ResolutionCompletion::Complete,
                                ),
                            ));
                        }
                    }
                    BoundedResolution::Complete {
                        value: GoReverseMemberConfirmation::Unknown,
                        ..
                    } => {
                        forward_candidate_count += 1;
                        let group = (
                            candidate.locator.relative_path().to_owned(),
                            candidate.source_role.clone(),
                        );
                        typed_forward_groups.insert(group.clone());
                        forward_groups.entry(group).or_default().push(candidate);
                    }
                    BoundedResolution::Exceeded { .. } => {
                        completion = completion.combine(&ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::ReceiverBudgetExhausted(target_semantic),
                        ]));
                    }
                    BoundedResolution::Unavailable { .. } => {
                        completion = completion.combine(&ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::UnsupportedSemantic(target_semantic),
                        ]));
                    }
                    BoundedResolution::Cancelled { .. } => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                }
                continue;
            }
            if candidate.overlay_masked && !candidate.transient {
                record_go_reverse_fallback(GoReverseFallbackCause::Overlay);
                forward_candidate_count += 1;
                forward_groups
                    .entry((
                        candidate.locator.relative_path().to_owned(),
                        candidate.source_role.clone(),
                    ))
                    .or_default()
                    .push(candidate);
                continue;
            }
            if targets.is_empty() && reaches_summary {
                match confirm_go_reverse_summary_site(
                    caller_summaries,
                    summary_exports,
                    connection,
                    &summary_context,
                    &candidates,
                    &candidate,
                    caller_summary_id,
                    &demands_json,
                    &declarations_json,
                    qualified_import,
                    metadata,
                )? {
                    GoReverseSummaryResult::Hit => {
                        targets.push(target_semantic);
                    }
                    GoReverseSummaryResult::Miss => {}
                    GoReverseSummaryResult::Fallback(cause) => {
                        record_go_reverse_fallback(cause);
                        forward_candidate_count += 1;
                        forward_groups
                            .entry((
                                candidate.locator.relative_path().to_owned(),
                                candidate.source_role.clone(),
                            ))
                            .or_default()
                            .push(candidate);
                        continue;
                    }
                }
                crate::analyzer::resolution::seam_profile::record_go_reverse_summary_confirmation();
            }
            // An empty Complete answer is a closed disproof, so it needs a tier
            // that disproved the site: a local definition or a summary miss.
            // Unqualified Go references always reach root or package scope, and
            // qualified non-member references carry a root or a selected import.
            assert!(
                !targets.is_empty() || reaches_summary,
                "Go reverse candidate would close empty without a confirmation tier: {candidate:?}"
            );
            confirmed_answers.push((
                candidate,
                FactResolutionAnswer::from_selected_summary_binding(
                    metadata,
                    targets,
                    ResolutionCompletion::Complete,
                ),
            ));
        }
        #[cfg(any(test, feature = "test-support"))]
        LAST_GO_REVERSE_CONFIRMATION_WORK.with(|work| {
            work.set((member_confirmations.len(), 0, 0));
        });
        crate::analyzer::resolution::seam_profile::record_go_reverse_candidates(
            name_candidate_count,
        );
        crate::analyzer::resolution::seam_profile::record_go_reverse_forward_candidates(
            forward_candidate_count,
        );
        drop(lexical);
        let groups = forward_groups;
        // One read of every caller file's import bindings and selected import
        // rows; the per-file context builds below take them from this operation.
        let caller_files = groups
            .keys()
            .map(|(path, role)| (path.as_str(), role.as_str()))
            .collect::<Vec<_>>();
        if !self.prefetch_go_import_inputs(context_id, &caller_files, cancellation)? {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        drop(caller_files);
        // Keep source inventory uncertainty separate from the forward proof of
        // each candidate; the public reverse result reports both independently.
        for ((path, source_role), mut candidates) in groups {
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            candidates.sort_by(|left, right| left.locator.cmp(&right.locator));
            let mode = if typed_forward_groups.contains(&(path.clone(), source_role.clone())) {
                GoReverseForwardMode::FollowDemandedMounts
            } else {
                GoReverseForwardMode::CallerContextOnly
            };
            // Exact ordered seeds preserve singleton chunking, per-root work,
            // role and completion. Different groups still prepare independently.
            let forward_key = (candidates.clone(), mode, go_reverse_publications(self));
            if let Some(cached) = memo.forward.get(&forward_key) {
                *confirmation_hits += 1;
                cached.rebind(self);
                completion = completion.combine(&cached.value.1);
                confirmed_answers.extend(cached.value.0.iter().cloned());
                continue;
            }
            let _context_key_scope = brokk_bifrost_core::cache_db::sql_profile::key_scope(1);
            let prepared = match self.go_file_import_context_with_role(
                context_id,
                &path,
                &source_role,
                cancellation,
            )? {
                GoPreparedImportContextOutcome::Ready(context) => *context,
                GoPreparedImportContextOutcome::Unavailable => {
                    completion = completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(target_semantic),
                    ]));
                    continue;
                }
                GoPreparedImportContextOutcome::Cancelled => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                }
            };
            crate::analyzer::resolution::seam_profile::record_go_prepared_context();
            let demand = prepared.demand;
            let context =
                match self.prepare_context(prepared.context, cancellation, context_metrics)? {
                    SelectedResolutionContextValidationOutcome::Ready(context) => context,
                    SelectedResolutionContextValidationOutcome::Cancelled => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                };
            drop(_context_key_scope);
            let ready = &self.ready;
            let persisted_lexical = ready.lexical_source();
            let persisted_typed = ready.typed_source();
            let observed_lexical = SeamProfiled::observing(&persisted_lexical);
            let observed_typed = SeamProfiled::observing(&persisted_typed);
            let blueprint = match ready.collect_blueprint(context, cancellation)? {
                ConcreteFactOperationBlueprintConstruction::Ready(blueprint) => blueprint,
                ConcreteFactOperationBlueprintConstruction::Cancelled {
                    cancellation_completion,
                    ..
                } => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancellation_completion,
                    ));
                }
            };
            if matches!(
                ready.register_context(&blueprint, cancellation)?,
                ContextRegistrationOutcome::Cancelled
            ) {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            let mut located = Vec::with_capacity(candidates.len());
            for candidate in candidates {
                match ready.lookup_locator(&persisted_lexical, &candidate.locator, cancellation)? {
                    LocatedSemantic::Found(reference) => located.push((candidate, reference)),
                    LocatedSemantic::Missing => {
                        return Err(StoreError::corrupt(format!(
                            "Go reverse candidate locator is absent from selected source: {:?}",
                            candidate.locator
                        )));
                    }
                    LocatedSemantic::Cancelled => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                }
            }
            let operation_context = GoForwardOperationContext {
                blueprint: &blueprint,
                demand,
                caller_path: &path,
                lexical: &observed_lexical,
                typed: &observed_typed,
                cancellation,
                session: &ResolutionSession::unbounded(),
            };
            let confirm = |operation: &mut crate::analyzer::resolution::FactResolutionOperation<
                '_,
            >| {
                // Go rejects duplicate package declarations: test files can add names,
                // but cannot change a non-test site's answer in its package test variant.
                let mut references = Vec::with_capacity(located.len());
                let mut candidates_by_reference = HashMap::default();
                for (candidate, reference) in &located {
                    candidates_by_reference
                        .entry(*reference)
                        .or_insert_with(|| {
                            references.push(*reference);
                            Vec::new()
                        })
                        .push(candidate);
                }
                let mut answers = Vec::with_capacity(located.len());
                for chunk in references.chunks(MAX_REFERENCE_SEEDS_PER_BATCH) {
                    if cancellation.is_cancelled() {
                        return Ok((Vec::new(), cancelled_completion()));
                    }
                    let mut metrics = ResolutionBatchMetrics::default();
                    let batch =
                        operation.resolve_references_by_demand_with_metrics(chunk, &mut metrics)?;
                    crate::analyzer::resolution::seam_profile::record_go_reverse_forward_batch(
                        batch.answers().len(),
                    );
                    #[cfg(any(test, feature = "test-support"))]
                    LAST_GO_REVERSE_CONFIRMATION_WORK.with(|work| {
                        let (members, batches, answers) = work.get();
                        work.set((members, batches + 1, answers + batch.answers().len()));
                    });
                    if batch.answers().len() != chunk.len() {
                        return Ok((Vec::new(), batch.completion().clone()));
                    }
                    for (reference, answer) in chunk.iter().zip(batch.answers()) {
                        assert_eq!(
                            answer.reference(),
                            *reference,
                            "forward resolution preserves requested Go candidate order"
                        );
                        let answer = answer.answer();
                        for candidate in &candidates_by_reference[reference] {
                            if answer
                                .site_metadata()
                                .is_some_and(|site| site.go_package_qualifier())
                            {
                                let binding_keys = answer
                                    .binding()
                                    .targets()
                                    .iter()
                                    .filter(|target| {
                                        target.ordinal() == Some(candidate.mount_ordinal)
                                    })
                                    .map(|target| {
                                        target.local_key().expect("local import binding has a key")
                                    })
                                    .collect::<Vec<_>>();
                                let imported_root: bool = connection
                                    .prepare_cached(
                                        "SELECT EXISTS(
                                       SELECT 1 FROM json_each(?2) AS target
                                       JOIN main.resolution_go_package_imports AS binder
                                         ON binder.blob_id=?1 AND binder.definition_key=target.value
                                       WHERE binder.kind='named')",
                                    )?
                                    .query_row(
                                        params![
                                            candidate.blob_id,
                                            serde_json::to_string(&binding_keys)
                                                .expect("Go import binding keys serialize")
                                        ],
                                        |row| row.get(0),
                                    )?;
                                if imported_root {
                                    continue;
                                }
                            }
                            answers.push(((*candidate).clone(), answer.clone()));
                        }
                    }
                }
                let completion = answers.iter().fold(
                    ResolutionCompletion::Complete,
                    |completion, (_, answer)| {
                        // Usage confirmation needs exact binding evidence;
                        // an incomplete type projection such as a generic
                        // call result does not make the name binding
                        // unproven.
                        completion.combine(answer.binding().completion())
                    },
                );
                Ok((answers, completion))
            };
            // Receivers and literal owners need the point path's admission of foreign
            // declaration contexts inside the same shared demand batch.
            let (answers, forward_completion) =
                if mode == GoReverseForwardMode::FollowDemandedMounts {
                    self.with_go_forward_operation(operation_context, None, confirm)?
                } else {
                    self.with_go_reverse_confirmation_operation(operation_context, confirm)?
                };
            if !cancellation.is_cancelled()
                && !forward_completion.contains_reason(ResolutionIncompleteReason::Cancelled)
            {
                memo.forward.insert(
                    forward_key,
                    GoReverseMemoValue {
                        value: (answers.clone(), forward_completion.clone()),
                        publications: go_reverse_publications(self),
                    },
                );
            }
            completion = completion.combine(&forward_completion);
            confirmed_answers.extend(answers);
        }
        let mut references = Vec::new();
        let mut definition_semantics = Vec::new();
        for (_, answer) in &confirmed_answers {
            if let Some(Some(owner)) = answer.reference_owner() {
                definition_semantics.push(owner);
            }
            definition_semantics.extend(answer.binding().targets().iter().copied());
        }
        definition_semantics.sort_unstable();
        definition_semantics.dedup();
        // One batch for every definition: a definition the batch cannot
        // project (a shared name, or a unit it cannot select) is incomplete on
        // its own and does not force the others to be projected one by one.
        let definitions = match native_units::project_native_definition_units_each(
            &self.ready,
            &definition_semantics,
            cancellation,
        )? {
            Some(rows) => rows,
            None => {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
        };
        let mut owner_units = HashMap::default();
        let mut lexical_definition_locations = HashMap::default();
        for (semantic, definition) in definitions {
            match definition {
                Some(SelectedNativeDefinition::Unit(unit)) => {
                    owner_units.insert(semantic, Some(unit));
                }
                Some(SelectedNativeDefinition::Lexical(definition)) => {
                    if let Some(source_file) = definition.source_file {
                        lexical_definition_locations
                            .insert(semantic, (source_file, definition.name_range));
                    }
                    owner_units.insert(semantic, None);
                }
                Some(SelectedNativeDefinition::Intrinsic { .. })
                | Some(SelectedNativeDefinition::ExternalOwner { .. })
                | None => {
                    completion = completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(semantic),
                    ]));
                }
            }
        }
        let connection = self.ready.inventory.connection();
        let mut lexical_location =
            connection.prepare_cached(GO_REVERSE_DEFINITION_LEXICAL_LOCATION_SQL)?;
        for &semantic in &definition_semantics {
            if owner_units.contains_key(&semantic)
                || lexical_definition_locations.contains_key(&semantic)
            {
                continue;
            }
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            let Some(crate::analyzer::resolution::SelectedSemanticProvenance::FragmentLocal(local)) =
                self.ready
                    .lexical_source()
                    .semantic_provenance(semantic, cancellation)?
            else {
                continue;
            };
            #[cfg(any(test, feature = "test-support"))]
            {
                let plan = explain_go_reverse_definition_plan(
                    connection,
                    i64::from(local.mount().ordinal().get()),
                    local.local_key().get(),
                )?;
                LAST_GO_REVERSE_DEFINITION_PLAN.with(|last| *last.borrow_mut() = plan);
            }
            let location = lexical_location
                .query_row(
                    params![
                        i64::from(local.mount().ordinal().get()),
                        local.local_key().get()
                    ],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            crate::analyzer::Range {
                                start_byte: row.get(1)?,
                                end_byte: row.get(2)?,
                                start_line: row.get(3)?,
                                end_line: row.get(4)?,
                            },
                        ))
                    },
                )
                .optional()?;
            if let Some((relative_path, name_range)) = location {
                lexical_definition_locations.insert(
                    semantic,
                    (
                        crate::analyzer::ProjectFile::new(self.ready.project.root(), relative_path),
                        name_range,
                    ),
                );
            }
        }
        drop(lexical_location);
        // For an interface query, confirm only concrete methods reached by
        // the candidate sites. Reuse the same method-set/signature checker as
        // concrete-to-interface queries; a matching spelling is not evidence.
        let mut implementations = Vec::new();
        if candidates.family.contains(target_semantic) {
            let target_name = match self.go_method_declaration_name(target_semantic) {
                Err(_) if cancellation.is_cancelled() => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                }
                other => other?,
            };
            if target_name.is_none() {
                candidates.family.family_incomplete = true;
            }
            let queried_interfaces = candidates
                .family
                .interfaces
                .iter()
                .filter(|interface| interface.methods.contains(&target_semantic))
                .map(|interface| interface.owner)
                .collect::<Vec<_>>();
            for &semantic in &definition_semantics {
                if semantic == target_semantic || candidates.family.contains(semantic) {
                    continue;
                }
                let Some(Some(unit)) = owner_units.get(&semantic) else {
                    continue;
                };
                if !unit.is_function() || Some(unit.identifier()) != target_name.as_deref() {
                    continue;
                }
                let family = match self.go_method_family(
                    context_id,
                    unit,
                    semantic,
                    candidates.family.include_tests,
                    cancellation,
                ) {
                    Err(_) if cancellation.is_cancelled() => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                    other => other?,
                };
                if cancellation.is_cancelled() {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                }
                candidates.family.family_incomplete |= family.family_incomplete;
                if family.contains(target_semantic) {
                    implementations.push(semantic);
                }
                // Unknown satisfaction cannot nominate an implementation, but
                // must invalidate absence claims for this exact interface.
                candidates
                    .family
                    .interfaces
                    .extend(family.interfaces.into_iter().filter(|interface| {
                        queried_interfaces.contains(&interface.owner)
                            && matches!(
                                interface.outcome,
                                crate::analyzer::resolution::GoMethodSatisfaction::Inconclusive(_)
                            )
                    }));
            }
        }
        for (candidate, answer) in confirmed_answers {
            let owner = answer
                .reference_owner()
                .flatten()
                .and_then(|semantic| owner_units.get(&semantic).cloned().flatten());
            let binding_targets =
                answer
                    .binding()
                    .targets()
                    .iter()
                    .filter_map(|semantic| {
                        if let Some(Some(unit)) = owner_units.get(semantic) {
                            return Some(GoReverseBindingTarget::Unit(unit.clone()));
                        }
                        lexical_definition_locations.get(semantic).map(
                            |(source_file, name_range)| GoReverseBindingTarget::Lexical {
                                source_file: source_file.clone(),
                                name_range: *name_range,
                            },
                        )
                    })
                    .collect();
            references.push(GoReverseConfirmedReference {
                locator: candidate.locator,
                answer,
                owner,
                binding_targets,
            });
        }
        self.ready.finish(
            GoReverseConfirmed {
                implementations,
                target: candidates.target,
                family: candidates.family,
                references,
                completion: completion.clone(),
                candidate_inventory_complete,
            },
            &completion,
            cancellation,
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn explain_go_reverse_candidate_plan(
    connection: &rusqlite::Connection,
    context_id: i64,
    file_version: i64,
    identity: i64,
    target_exported: bool,
    include_tests: bool,
) -> rusqlite::Result<Vec<String>> {
    let mut statement = connection.prepare(&format!(
        "EXPLAIN QUERY PLAN {}",
        GO_REVERSE_CANDIDATE_SITES_SQL.as_str()
    ))?;
    statement
        .query_map(
            params![
                context_id,
                file_version,
                identity,
                target_exported,
                include_tests,
                "[]"
            ],
            |row| row.get(3),
        )?
        .collect()
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn explain_go_reverse_definition_plan(
    connection: &rusqlite::Connection,
    mount_ordinal: i64,
    semantic_key: i64,
) -> rusqlite::Result<Vec<String>> {
    let mut statement = connection.prepare(&format!(
        "EXPLAIN QUERY PLAN {GO_REVERSE_DEFINITION_LEXICAL_LOCATION_SQL}"
    ))?;
    statement
        .query_map(params![mount_ordinal, semantic_key], |row| row.get(3))?
        .collect()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn last_go_reverse_candidate_plan_for_test() -> Vec<String> {
    LAST_GO_REVERSE_CANDIDATE_PLAN.with(|last| last.borrow().clone())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn last_go_reverse_candidate_paths_for_test() -> Vec<String> {
    LAST_GO_REVERSE_CANDIDATE_PATHS.with(|last| last.borrow().clone())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn last_go_reverse_definition_plan_for_test() -> Vec<String> {
    LAST_GO_REVERSE_DEFINITION_PLAN.with(|last| last.borrow().clone())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn last_go_reverse_qualified_imports_for_test() -> Vec<(u32, u32, Option<i64>)> {
    LAST_GO_REVERSE_QUALIFIED_IMPORTS.with(|seen| {
        let mut rows = seen.borrow().clone();
        rows.sort_unstable();
        rows.dedup();
        rows
    })
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_go_reverse_qualified_imports_for_test() {
    LAST_GO_REVERSE_QUALIFIED_IMPORTS.with(|seen| seen.borrow_mut().clear());
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_go_reverse_alias_fallbacks_for_test() {
    LAST_GO_REVERSE_ALIAS_FALLBACKS.with(|count| count.set(0));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn last_go_reverse_alias_fallbacks_for_test() -> usize {
    LAST_GO_REVERSE_ALIAS_FALLBACKS.with(std::cell::Cell::get)
}

/// Conflicting-name fallbacks on this thread since the last call; resets.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_go_reverse_conflicting_names_fallbacks_for_test() -> usize {
    LAST_GO_REVERSE_CONFLICTING_NAMES_FALLBACKS.with(std::cell::Cell::take)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn mark_go_context_incomplete_for_test(
    store: &super::super::AnalyzerStore,
    context_id: i64,
) -> Result<()> {
    store.conn.execute(move |connection| {
        connection.prepare_cached("UPDATE go_context_publications SET complete=0,gaps=jsonb('[{\"code\":\"test_incomplete\"}]') WHERE context_id=?1")?.execute(
            [context_id],
        )?;
        Ok(())
    })
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn mark_go_package_complete_for_test(
    store: &super::super::AnalyzerStore,
    context_id: i64,
    import_path: &'static str,
) -> Result<()> {
    store.conn.execute(move |connection| {
        let changed = connection
            .prepare_cached(
                "UPDATE go_package_instances SET complete=1,gaps=jsonb('[]')
             WHERE context_id=?1 AND tool_import_path=?2 AND for_test=''",
            )?
            .execute(params![context_id, import_path])?;
        assert_eq!(changed, 1, "one selected Go package row is updated");
        Ok(())
    })
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn mark_go_import_incomplete_for_test(
    store: &super::super::AnalyzerStore,
    context_id: i64,
    source_spelling: &'static str,
) -> Result<usize> {
    store.conn.execute(move |connection| {
        Ok(connection.prepare_cached("UPDATE go_package_imports SET complete=0,gaps=jsonb('[{\"code\":\"source_import_provider_unavailable\"}]') WHERE context_id=?1 AND source_spelling=?2")?.execute(
            params![context_id, source_spelling],
        )?)
    })
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn mark_go_unit_summary_unavailable_for_test(
    store: &super::super::AnalyzerStore,
    context_id: i64,
    unit_key: [u8; 32],
) -> Result<usize> {
    store.conn.execute(move |connection| {
        Ok(connection
            .prepare_cached(
                "DELETE FROM resolution_unit_summary_versions AS versions
             WHERE versions.lang='go' AND versions.unit_key=?2 AND versions.valid_until IS NULL
               AND EXISTS(
                 SELECT 1 FROM go_context_publications AS publication
                 JOIN go_context_selections AS selection USING(selection_id)
                 WHERE publication.context_id=?1
                   AND selection.workspace_id=versions.workspace_id
                   AND selection.generation=versions.generation
                   AND selection.profile_digest=versions.profile_digest
                   AND publication.valid_from>=versions.valid_from)",
            )?
            .execute(params![context_id, unit_key.as_slice()])?)
    })
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn seed_go_reverse_plan_decoys_for_test(
    store: &super::super::AnalyzerStore,
    context_id: i64,
    importer_path: &'static str,
    count: usize,
) -> Result<()> {
    store.conn.execute(move |connection| {
        let tx = connection.transaction()?;
        let importer_package: i64 = tx.prepare_cached("SELECT package_id FROM go_context_source_files WHERE context_id=?1 AND rel_path=?2")?.query_row(
            params![context_id, importer_path],
            |row| row.get(0),
        )?;
        for index in 0..count {
            let import_path = format!("example.test/reverse-decoy{index}");
            let unit_key = crate::analyzer::store::go_unit_summaries::go_unit_key(&import_path, "", "go");
            tx.prepare_cached("INSERT INTO go_package_instances(context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key) VALUES(?1,?2,'decoy','','',zeroblob(32),1,jsonb('[]'),?3)")?.execute(
                params![context_id, import_path, unit_key.as_slice()],
            )?;
            let decoy = tx.last_insert_rowid();
            tx.prepare_cached("INSERT INTO go_package_imports(context_id,importer_package_id,source_spelling,import_role,target_package_id,complete,gaps) VALUES(?1,?2,?3,'go',?4,1,jsonb('[]'))")?.execute(
                params![context_id, importer_package, format!("example.test/reverse-decoy{index}"), decoy],
            )?;
        }
        tx.commit()?;
        Ok(())
    })
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn last_go_reverse_confirmation_work_for_test() -> (usize, usize, usize) {
    LAST_GO_REVERSE_CONFIRMATION_WORK.with(std::cell::Cell::get)
}

pub(crate) const GO_INTERVAL_GO_REVERSE_CANDIDATE_SITES_0_SQL: &str = "SELECT EXISTS(
               SELECT 1 FROM temp.selected_go_context_source_files AS members
               JOIN main.go_package_instances AS package USING(package_id)
               WHERE members.context_id=?1 AND package.context_id=?1 AND members.file_version_id=?2 AND members.source_role<>'ignored'
                 AND package.provider_kind='standard')";

#[cfg(test)]
pub(super) fn prepare_callback_bridge_test(
    operation: &SelectedResolutionOperation<'_, '_>,
    candidate: GoReverseCandidate,
    metadata: FactReferenceSiteMetadata,
    memo: &mut GoReverseConfirmationMemo,
) -> GoReverseCandidateSet {
    // Pin a certified member access in the physical-read memo so this boundary
    // test reaches the user callback without requiring a Go summary producer.
    let summary_context = GoReverseSummaryContext {
        context_id: 0,
        workspace_id: String::new(),
        generation: 0,
        revision: 0,
        producer_epoch: String::new(),
        profile: [0; 32],
    };
    let physical = memo
        .scopes
        .entry(GoReverseMemoScope {
            inventory: operation.ready.inventory.fingerprint(),
            generation: operation.ready.project.analysis_generation(),
            context_id: 0,
            base_profile: operation.ready.go_base_profile.get(),
            source_scope: operation.ready.inventory.scope_identity(),
            stage_epochs: operation.ready.inventory.staged_read_epoch(),
            summary: summary_context.clone(),
            publications: go_reverse_publications(operation),
        })
        .or_default();
    physical.lexical.insert(
        SemanticId::local(candidate.mount_ordinal, metadata.site().get()),
        crate::analyzer::resolution::batch::ReferenceLocalPathEvidence::new(
            metadata,
            vec![],
            vec![],
            vec![],
            vec![],
            false,
            false,
        ),
    );
    physical.caller_summaries.insert(candidate.unit_key, None);
    GoReverseCandidateSet {
        target: SemanticId::local(0, 8),
        family: Default::default(),
        target_declarations: vec![],
        target_surfaces: vec![],
        target_in_standard_package: false,
        summary_context,
        candidates: vec![candidate],
        candidate_inventory_complete: true,
    }
}
