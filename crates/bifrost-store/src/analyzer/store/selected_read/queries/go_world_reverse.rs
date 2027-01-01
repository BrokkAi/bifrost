//! Selected inventory of Go test compilation anchors for reverse resolution.
use super::super::{NonEmpty, SelectedDependency};
use crate::analyzer::Language;

type GoReverseTargetPackageRow = (
    Option<i64>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

#[cfg(any(test, feature = "test-support"))]
thread_local! { static WORLD_INTERFACE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(any(test, feature = "test-support"))]
pub fn reset_go_reverse_world_interfaces_reads_for_test() {
    WORLD_INTERFACE_READS.with(|v| v.set(0));
}
#[cfg(any(test, feature = "test-support"))]
pub fn go_reverse_world_interfaces_reads_for_test() -> usize {
    WORLD_INTERFACE_READS.with(|v| v.get())
}

#[cfg(any(test, feature = "test-support"))]
thread_local! { static CONTEXT_COVERAGE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(any(test, feature = "test-support"))]
pub fn reset_go_reverse_context_coverage_reads_for_test() {
    CONTEXT_COVERAGE_READS.with(|v| v.set(0));
}
#[cfg(any(test, feature = "test-support"))]
pub fn go_reverse_context_coverage_reads_for_test() -> usize {
    CONTEXT_COVERAGE_READS.with(|v| v.get())
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SIBLING_MEMBERSHIP_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SIBLING_ROW_LIMIT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}
#[cfg(any(test, feature = "test-support"))]
pub struct GoReverseSiblingRowLimitGuard(Option<usize>);
#[cfg(any(test, feature = "test-support"))]
impl Drop for GoReverseSiblingRowLimitGuard {
    fn drop(&mut self) {
        SIBLING_ROW_LIMIT.with(|v| v.set(self.0));
    }
}
#[cfg(any(test, feature = "test-support"))]
pub fn set_go_reverse_sibling_row_limit_for_test(limit: usize) -> GoReverseSiblingRowLimitGuard {
    GoReverseSiblingRowLimitGuard(SIBLING_ROW_LIMIT.with(|v| v.replace(Some(limit))))
}
#[cfg(any(test, feature = "test-support"))]
pub fn reset_go_reverse_sibling_membership_reads_for_test() {
    SIBLING_MEMBERSHIP_READS.with(|v| v.set(0));
}
#[cfg(any(test, feature = "test-support"))]
pub fn go_reverse_sibling_membership_reads_for_test() -> usize {
    SIBLING_MEMBERSHIP_READS.with(|v| v.get())
}
pub(crate) fn go_reverse_sibling_row_limit() -> usize {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(limit) = SIBLING_ROW_LIMIT.with(|v| v.get()) {
        return limit;
    }
    65_536
}

/// Bounded, context-local inventory before filtering candidate references.
/// The `for_test` index groups identical anchors without a sort; retain every
/// row so an unresolvable anchor cannot disappear from the inventory.
pub(crate) const GO_REVERSE_WORLD_ANCHORS_SQL: &str = "SELECT DISTINCT for_test FROM main.go_package_instances INDEXED BY go_package_instances_for_test \
     WHERE context_id=?1 AND for_test>'' LIMIT 65537";

/// Whether a workspace package or local replacement compiles source that the
/// search cannot read, for example one that Bifrost does not index. Every gap
/// counts, including an unknown one or an incomplete workspace package with no gap of
/// its own, except the listed gaps about the whole package: each compiled
/// file that the tool lists and Bifrost does not admit records its own gap.
/// `?2=1` includes test variants.
pub(crate) const GO_REVERSE_UNSEARCHED_COMPILED_PACKAGE_SOURCE_SQL: &str = r#"
SELECT EXISTS(SELECT 1 FROM main.go_package_instances AS package INDEXED BY go_package_instances_for_test
 WHERE package.context_id=?1 AND (?2=1 OR package.for_test='')
  AND ((package.provider_kind='workspace' AND package.complete=0)
    OR (package.provider_kind='module' AND json_array_length(package.gaps)>0))
  AND (json_array_length(package.gaps)=0 OR EXISTS(SELECT 1 FROM json_each(package.gaps) AS gap
   WHERE gap.type<>'object' OR coalesce(json_extract(gap.value,'$.code'),'') NOT IN ('tool_package_error','tool_incomplete','tool_dependency_error','cgo_build_selection_unavailable','uncaptured_provider_configuration','missing_package_name','missing_selected_package_source'))))
"#;

pub(crate) const GO_REVERSE_TARGET_PACKAGES_SQL: &str = r#"
SELECT package.package_id,package.tool_import_path,package.package_name,package.for_test,package.provider_kind
FROM temp.selected_workspace_revisions AS probe
CROSS JOIN main.workspace_file_versions AS versions ON versions.file_version_id=?2 AND versions.input_kind='source' AND versions.workspace_id=probe.workspace_id AND versions.lang=probe.lang AND versions.generation=probe.generation AND versions.valid_from<=probe.revision AND (versions.valid_until IS NULL OR probe.revision<versions.valid_until)
CROSS JOIN main.go_context_publications AS publication ON publication.context_id=?1 AND publication.workspace_id=versions.workspace_id AND publication.lang=versions.lang AND publication.generation=versions.generation AND publication.valid_from<=probe.revision AND (publication.valid_until IS NULL OR probe.revision<publication.valid_until)
CROSS JOIN main.go_package_files AS source INDEXED BY idx_go_package_files_file_role ON source.rel_path=versions.rel_path AND source.package_id >= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id ASC LIMIT 1) AND source.package_id <= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id DESC LIMIT 1)
LEFT JOIN main.go_package_instances AS package ON package.package_id=source.package_id AND package.context_id=publication.context_id AND source.source_role<>'ignored'
WHERE probe.lang='go' LIMIT ?3
"#;
pub(crate) const GO_REVERSE_OWN_TEST_PACKAGES_SQL: &str = r#"
SELECT test_package.package_id,test_package.for_test,test_package.package_name,
 EXISTS(SELECT 1 FROM main.go_package_files AS f WHERE f.package_id=test_package.package_id AND f.source_role='test')
FROM main.go_package_instances AS test_package INDEXED BY go_package_instances_for_test
WHERE test_package.context_id=?1 AND test_package.for_test=?2 AND test_package.for_test<>'' LIMIT ?3
"#;
pub(crate) const GO_REVERSE_PACKAGE_IMPORTERS_SQL: &str = r#"
SELECT imports.importer_package_id,importer.for_test FROM main.go_package_imports AS imports INDEXED BY idx_go_package_imports_target
CROSS JOIN main.go_package_instances AS importer ON importer.package_id=imports.importer_package_id AND importer.context_id=?1
WHERE imports.target_package_id=?2 AND imports.context_id=?1 LIMIT ?3
"#;
pub(crate) const GO_REVERSE_PACKAGES_HAVE_UNATTESTED_TESTS_SQL: &str = r#"
SELECT (NOT EXISTS(SELECT 1 FROM main.go_context_publications AS publication
 CROSS JOIN temp.selected_workspace_revisions AS selected ON selected.lang=publication.lang AND selected.workspace_id=publication.workspace_id AND selected.generation=publication.generation AND publication.valid_from<=selected.revision AND (publication.valid_until IS NULL OR selected.revision<publication.valid_until)
 WHERE publication.context_id=?1)) OR EXISTS(
 SELECT 1 FROM json_each(?2) AS p
 CROSS JOIN main.go_package_instances AS package ON package.context_id=?1 AND package.package_id=p.value AND package.for_test=''
 CROSS JOIN json_each(?3) AS role
 WHERE EXISTS(SELECT 1 FROM main.go_package_files AS f WHERE f.package_id=package.package_id AND f.source_role=role.value))
"#;

/// Scoped interface census for one compilation-world family. World membership
/// is attested separately using `go_world_mount` before proving satisfaction.
pub(crate) const GO_REVERSE_WORLD_INTERFACES_SQL: &str = r#"
SELECT mount.mount_ordinal,definition.semantic_key,package.package_id,
       package.tool_import_path,declaration.name,
       EXISTS (SELECT 1 FROM main.source_go_callables method INDEXED BY source_go_callables_by_owner
               WHERE method.blob_id=declaration.blob_id AND method.owner_type_id=declaration.type_id AND method.name=?2)
FROM temp.selected_workspace_revisions probe
CROSS JOIN main.go_context_publications publication ON publication.context_id=?1 AND publication.workspace_id=probe.workspace_id AND publication.lang=probe.lang AND publication.generation=probe.generation AND publication.valid_from<=probe.revision AND (publication.valid_until IS NULL OR probe.revision<publication.valid_until)
CROSS JOIN temp.selected_resolution_mounts mount ON mount.semantic_language='go'
CROSS JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
CROSS JOIN main.source_go_type_declarations declaration ON declaration.blob_id=mount.blob_id
CROSS JOIN main.source_go_types ty ON ty.blob_id=declaration.blob_id AND ty.type_id=declaration.type_id AND ty.kind=13
CROSS JOIN main.workspace_file_versions versions ON versions.file_version_id=coalesce(mount.file_version_id,(SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement WHERE placement.mount_ordinal=mount.mount_ordinal)) AND versions.input_kind='source' AND versions.workspace_id=publication.workspace_id AND versions.lang=publication.lang AND versions.generation=publication.generation AND versions.valid_from<=probe.revision AND (versions.valid_until IS NULL OR probe.revision<versions.valid_until)
CROSS JOIN main.go_package_files source INDEXED BY idx_go_package_files_file_role ON source.rel_path=versions.rel_path AND source.source_role<>'ignored' AND source.package_id >= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id ASC LIMIT 1) AND source.package_id <= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id DESC LIMIT 1)
CROSS JOIN main.go_package_instances package ON package.package_id=source.package_id AND package.context_id=publication.context_id AND package.provider_kind='workspace'
CROSS JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=declaration.blob_id AND bridge.declaration_id=declaration.declaration_id
CROSS JOIN main.resolution_semantic_sites definition ON definition.blob_id=bridge.blob_id AND definition.source_site=bridge.source_site AND definition.semantic_role='definition'
WHERE probe.lang='go'
 AND (EXISTS(SELECT 1 FROM main.source_go_callables method INDEXED BY source_go_callables_by_owner
             WHERE method.blob_id=declaration.blob_id AND method.owner_type_id=declaration.type_id AND method.name=?2)
      OR EXISTS(SELECT 1 FROM main.source_go_embeddings emb INDEXED BY source_go_embeddings_by_owner
                WHERE emb.blob_id=declaration.blob_id AND emb.owner_type_id=declaration.type_id))
LIMIT 65537
"#;

/// Method-bearing packages are nominations, not implementation proofs.
/// The package instance is checked in each world before any edge is returned.
pub(crate) const GO_REVERSE_METHOD_PACKAGES_SQL: &str = r#"
SELECT package.package_id
FROM temp.selected_workspace_revisions probe
CROSS JOIN main.go_context_publications publication ON publication.context_id=?1 AND publication.workspace_id=probe.workspace_id AND publication.lang=probe.lang AND publication.generation=probe.generation AND publication.valid_from<=probe.revision AND (publication.valid_until IS NULL OR probe.revision<publication.valid_until)
CROSS JOIN temp.selected_resolution_mounts mount ON mount.semantic_language='go'
CROSS JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
CROSS JOIN main.source_go_callables callable ON callable.blob_id=mount.blob_id AND callable.is_method=1 AND callable.name=?2
CROSS JOIN main.workspace_file_versions versions ON versions.file_version_id=coalesce(mount.file_version_id,(SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement WHERE placement.mount_ordinal=mount.mount_ordinal)) AND versions.input_kind='source' AND versions.workspace_id=publication.workspace_id AND versions.lang=publication.lang AND versions.generation=publication.generation AND versions.valid_from<=probe.revision AND (versions.valid_until IS NULL OR probe.revision<versions.valid_until)
CROSS JOIN main.go_package_files source INDEXED BY idx_go_package_files_file_role ON source.rel_path=versions.rel_path AND source.source_role<>'ignored' AND source.package_id >= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id ASC LIMIT 1) AND source.package_id <= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id DESC LIMIT 1)
CROSS JOIN main.go_package_instances package ON package.package_id=source.package_id AND package.context_id=publication.context_id
WHERE probe.lang='go' AND (?3=1 OR (package.for_test='' AND source.source_role IN ('go','cgo')))
LIMIT 65537
"#;

pub(crate) const GO_REVERSE_UNPLACED_OVERLAYS_SQL: &str = r#"
SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_mounts mount
 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
 WHERE mount.storage_language='go' AND mount.file_version_id IS NULL
   AND NOT EXISTS(SELECT 1 FROM temp.selected_go_transient_placements placed WHERE placed.mount_ordinal=mount.mount_ordinal))
"#;

pub(crate) const GO_REVERSE_CONTEXT_COVERAGE_SQL: &str = r#"
SELECT NULL, 2, NULL WHERE NOT EXISTS (
 SELECT 1 FROM main.go_context_publications publication
 CROSS JOIN temp.selected_workspace_revisions probe ON probe.workspace_id=publication.workspace_id AND probe.lang=publication.lang AND probe.generation=publication.generation AND publication.valid_from<=probe.revision AND (publication.valid_until IS NULL OR probe.revision<publication.valid_until)
 WHERE publication.context_id=?1 AND probe.lang='go'
)
UNION ALL
SELECT mount.mount_ordinal,
 CASE WHEN versions.file_version_id IS NULL THEN 2
 WHEN (SELECT 1 FROM main.go_package_files source INDEXED BY idx_go_package_files_file_role
  CROSS JOIN main.go_package_instances package ON package.package_id=source.package_id AND package.context_id=publication.context_id
  WHERE source.rel_path=versions.rel_path
   AND source.package_id >= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id ASC LIMIT 1)
   AND source.package_id <= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id DESC LIMIT 1)
  LIMIT 1 OFFSET 256) IS NOT NULL THEN 2 ELSE (
  SELECT CASE WHEN COUNT(*)=0 THEN -1
    WHEN SUM(CASE WHEN source.source_role NOT IN ('go','cgo','test','xtest','ignored') THEN 1 ELSE 0 END)>0 THEN 2
    WHEN ?2=1 THEN CASE WHEN SUM(CASE WHEN source.source_role<>'ignored' THEN 1 ELSE 0 END)>0 THEN 1 ELSE 0 END
    WHEN SUM(CASE WHEN package.for_test='' AND source.source_role IN ('go','cgo') THEN 1 ELSE 0 END)>0 THEN
      CASE WHEN MIN(CASE WHEN package.for_test='' AND source.source_role IN ('go','cgo') THEN package.complete END)=0
        OR MIN(CASE WHEN package.for_test='' AND source.source_role IN ('go','cgo') THEN package.package_id END)<>MAX(CASE WHEN package.for_test='' AND source.source_role IN ('go','cgo') THEN package.package_id END)
        OR MIN(CASE WHEN package.for_test='' AND source.source_role IN ('go','cgo') THEN source.source_role END)<>MAX(CASE WHEN package.for_test='' AND source.source_role IN ('go','cgo') THEN source.source_role END) THEN 2 ELSE 1 END
    WHEN SUM(CASE WHEN source.source_role NOT IN ('test','xtest','ignored') THEN 1 ELSE 0 END)=0 THEN 0 ELSE 2 END
  FROM main.go_package_files source INDEXED BY idx_go_package_files_file_role
  CROSS JOIN main.go_package_instances package ON package.package_id=source.package_id AND package.context_id=publication.context_id
  WHERE source.rel_path=versions.rel_path
   AND source.package_id >= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id ASC LIMIT 1)
   AND source.package_id <= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id DESC LIMIT 1)
 ) END, versions.rel_path
FROM temp.selected_workspace_revisions probe
CROSS JOIN main.go_context_publications publication ON publication.context_id=?1 AND publication.workspace_id=probe.workspace_id AND publication.lang=probe.lang AND publication.generation=probe.generation AND publication.valid_from<=probe.revision AND (publication.valid_until IS NULL OR probe.revision<publication.valid_until)
CROSS JOIN main.go_context_selections selection ON selection.selection_id=publication.selection_id
CROSS JOIN temp.selected_resolution_mounts mount ON mount.semantic_language='go'
CROSS JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
LEFT JOIN main.workspace_file_versions versions ON versions.file_version_id=coalesce(mount.file_version_id,(SELECT placed.file_version_id FROM temp.selected_go_transient_placements placed WHERE placed.mount_ordinal=mount.mount_ordinal)) AND versions.input_kind='source' AND versions.workspace_id=publication.workspace_id AND versions.lang=publication.lang AND versions.generation=publication.generation AND versions.valid_from<=probe.revision AND (versions.valid_until IS NULL OR probe.revision<versions.valid_until)
WHERE probe.lang='go' LIMIT 65537
"#;

/// Every mounted Go file in the target's directory, with what decides whether
/// its unexported method can be reached only from that directory:
/// the file's package placement in this context (NULL when it has none, 0 when
/// every placement is build-ignored), whether its Go facts are published, and
/// whether an interface in it can require the method.
///
/// Go writes an anonymous interface's members only into a declared type's
/// facts. An interface with written members and no member rows is therefore
/// unread, and counts as one that can require the method.
///
/// The grammar reads the value `x.run` in `new(x.run)` as a type. No package
/// can name another's unexported type, so a qualified type that spells the
/// method is such a method value, and also keeps the answer open.
///
/// `?2` is the directory with its trailing slash, or empty for the root. The
/// path range seeks to that directory: `0` follows `/`, and for the root every
/// text sorts before a blob.
pub(crate) const GO_REVERSE_TARGET_DIRECTORY_SQL: &str = r#"
SELECT mount.mount_ordinal,
 (SELECT MAX(source.source_role<>'ignored') FROM main.go_package_files source INDEXED BY idx_go_package_files_file_role
  CROSS JOIN main.go_package_instances package ON package.package_id=source.package_id AND package.context_id=publication.context_id
  WHERE source.rel_path=versions.rel_path
   AND source.package_id >= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id ASC LIMIT 1)
   AND source.package_id <= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id DESC LIMIT 1)),
 EXISTS(SELECT 1 FROM main.source_fact_manifests facts
  CROSS JOIN main.source_language_manifests go_facts ON go_facts.blob_id=facts.blob_id AND go_facts.family=2
  WHERE facts.blob_id=mount.blob_id AND facts.publication_state='complete'),
 EXISTS(SELECT 1 FROM main.source_go_callables method
  WHERE method.blob_id=mount.blob_id AND method.owner_type_id IS NOT NULL AND method.name=?3)
 OR EXISTS(SELECT 1 FROM main.source_go_types ty
  WHERE ty.blob_id=mount.blob_id AND ty.kind=13 AND ty.has_named_children=1
   AND NOT EXISTS(SELECT 1 FROM main.source_go_callables method INDEXED BY source_go_callables_by_owner
    WHERE method.blob_id=ty.blob_id AND method.owner_type_id=ty.type_id)
   AND NOT EXISTS(SELECT 1 FROM main.source_go_embeddings embedding INDEXED BY source_go_embeddings_by_owner
    WHERE embedding.blob_id=ty.blob_id AND embedding.owner_type_id=ty.type_id))
 OR EXISTS(SELECT 1 FROM main.source_go_type_names name
  WHERE name.blob_id=mount.blob_id AND name.ordinal>0 AND name.name=?3)
FROM temp.selected_workspace_revisions probe
CROSS JOIN main.go_context_publications publication ON publication.context_id=?1 AND publication.workspace_id=probe.workspace_id AND publication.lang=probe.lang AND publication.generation=probe.generation AND publication.valid_from<=probe.revision AND (publication.valid_until IS NULL OR probe.revision<publication.valid_until)
CROSS JOIN temp.selected_resolution_mounts mount ON mount.storage_language='go'
 AND mount.persisted_relative_path>=?2
 AND mount.persisted_relative_path<CASE ?2 WHEN '' THEN x'' ELSE substr(?2,1,length(?2)-1)||'0' END
 AND instr(substr(mount.persisted_relative_path,length(?2)+1),'/')=0
LEFT JOIN main.workspace_file_versions versions ON versions.file_version_id=coalesce(mount.file_version_id,(SELECT placed.file_version_id FROM temp.selected_go_transient_placements placed WHERE placed.mount_ordinal=mount.mount_ordinal)) AND versions.input_kind='source' AND versions.workspace_id=publication.workspace_id AND versions.lang=publication.lang AND versions.generation=publication.generation AND versions.valid_from<=probe.revision AND (versions.valid_until IS NULL OR probe.revision<versions.valid_until)
WHERE probe.lang='go' LIMIT 65537
"#;
type GoReverseSiblingMembershipResult = (Vec<(i64, i64, [u8; 32])>, bool);

pub(crate) const GO_REVERSE_SIBLING_MEMBERSHIPS_SQL: &str = r#"
SELECT other_s.selection_id,other_c.context_id,other_c.publication_digest,CASE WHEN other_p.provider_kind='workspace' THEN other_f.rel_path END
FROM temp.selected_workspace_revisions probe
CROSS JOIN main.go_context_publications publication ON publication.context_id=?1 AND publication.workspace_id=probe.workspace_id AND publication.lang=probe.lang AND publication.generation=probe.generation AND publication.valid_from<=probe.revision AND (publication.valid_until IS NULL OR probe.revision<publication.valid_until)
CROSS JOIN main.go_context_selections selection ON selection.selection_id=publication.selection_id
CROSS JOIN main.go_context_selections other_s ON other_s.workspace_id=selection.workspace_id AND other_s.lang=selection.lang AND other_s.generation=selection.generation AND other_s.base_profile_digest=selection.base_profile_digest
LEFT JOIN main.go_context_publications other_c ON other_s.derivation_identity=selection.derivation_identity AND other_c.context_id=COALESCE(
 (SELECT p.context_id FROM main.go_context_publications p INDEXED BY go_context_publications_open WHERE p.selection_id=other_s.selection_id AND p.valid_until IS NULL AND p.valid_from<=probe.revision LIMIT 1),
 (SELECT CASE WHEN p.valid_until IS NULL OR probe.revision<p.valid_until THEN p.context_id END FROM main.go_context_publications p WHERE p.selection_id=other_s.selection_id AND p.valid_from<=probe.revision ORDER BY p.valid_from DESC,p.valid_until DESC LIMIT 1)
) AND other_c.context_id<>publication.context_id
LEFT JOIN main.go_package_instances other_p INDEXED BY go_package_instances_for_test ON other_p.context_id=other_c.context_id
LEFT JOIN main.go_package_files other_f ON other_p.provider_kind='workspace' AND other_f.package_id=other_p.package_id
WHERE probe.lang='go' LIMIT ?2
"#;

/// Whether the `mounted` file mentions a name whose identity meets the condition.
macro_rules! go_file_mentions_name {
    ($identity:literal) => {
        concat!(
            "(
    EXISTS(
      SELECT 1 FROM main.resolution_reference_lookup_identities AS names
        INDEXED BY resolution_reference_lookup_identities_identity
      WHERE names.blob_id=mounted.blob_id AND names.identity_id",
            $identity,
            "
    )
    OR EXISTS(
      SELECT 1 FROM main.resolution_qualified_routes AS qualified
        INDEXED BY resolution_qualified_routes_source_lookup
      WHERE qualified.blob_id=mounted.blob_id AND qualified.source_lookup",
            $identity,
            "
    )
    OR EXISTS(
      SELECT 1 FROM main.resolution_paths AS root
        INDEXED BY resolution_paths_root_terminal
      WHERE root.blob_id=mounted.blob_id AND root.root_terminal",
            $identity,
            "
        AND root.end_node=-1
    )
  )"
        )
    };
}
pub(crate) use go_file_mentions_name;

/// Each Go file in scope that mentions one of the listed names, or whose
/// reference inventory is not certain to be complete. An uncertain file
/// has a recorded inventory gap, which may since have been closed, or no longer
/// has the published interior that was selected.
pub(crate) const GO_REVERSE_FILES_TO_CHECK_SQL: &str = concat!(
    "
SELECT mounted.mount_ordinal, mounted.persisted_relative_path, ",
    go_file_mentions_name!(" IN (SELECT value FROM json_each(?1))"),
    " AS mentions_name,
  EXISTS(
    SELECT 1 FROM main.resolution_fragment_interiors AS interior
    WHERE interior.blob_id=mounted.blob_id AND interior.lang=mounted.storage_language
      AND interior.semantic_language=mounted.semantic_language
      AND interior.producer_epoch=mounted.producer_epoch
      AND interior.interior_digest=mounted.interior_digest
      AND interior.publication_state='complete'
  )
  AND NOT EXISTS(
    SELECT 1 FROM main.resolution_gaps AS gap
    WHERE gap.blob_id=mounted.blob_id AND gap.covers IN (0,1)
  )
  AND NOT EXISTS(
    SELECT 1 FROM temp.selected_resolution_stage_gaps AS gap
    WHERE gap.host_ordinal=mounted.mount_ordinal AND gap.covers IN (0,1)
  ) AS certain
FROM temp.selected_resolution_scope_mounts AS scope
CROSS JOIN temp.selected_resolution_mounts AS mounted
  ON mounted.mount_ordinal=scope.mount_ordinal
WHERE mounted.storage_language='go' AND (mentions_name OR NOT certain)"
);
pub(crate) const GO_REVERSE_UNATTESTED_TEST_MEMBERS_SQL: &str = r#"
SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM main.go_context_publications AS publication
 CROSS JOIN temp.selected_workspace_revisions AS selected ON selected.lang=publication.lang AND selected.workspace_id=publication.workspace_id AND selected.generation=publication.generation AND publication.valid_from<=selected.revision AND (publication.valid_until IS NULL OR selected.revision<publication.valid_until)
 WHERE publication.context_id=?1)
UNION ALL
SELECT EXISTS(SELECT 1 FROM main.go_package_files AS f WHERE f.package_id=package.package_id AND f.source_role IN ('test','xtest'))
FROM main.go_context_publications AS publication
CROSS JOIN temp.selected_workspace_revisions AS selected ON selected.lang=publication.lang AND selected.workspace_id=publication.workspace_id AND selected.generation=publication.generation AND publication.valid_from<=selected.revision AND (publication.valid_until IS NULL OR selected.revision<publication.valid_until)
CROSS JOIN main.go_package_instances AS package INDEXED BY go_package_instances_for_test ON package.context_id=publication.context_id AND package.for_test=''
WHERE publication.context_id=?1 LIMIT ?2
"#;

/// Liveness check for every staged unit in the world inventory. A stale or
/// missing summary never closes the inventory.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct GoReverseWorldSummaryKey {
    pub units_json: String,
    pub unit_keys: Vec<[u8; 32]>,
    pub workspace: String,
    pub generation: i64,
    pub revision: i64,
    pub producer_epoch: String,
    pub derivation: [u8; 32],
    pub profile: [u8; 32],
    pub surface_list: [u8; 32],
    pub facts_version: i64,
    pub format_tag: Option<[u8; 32]>,
    pub surface_epoch: String,
    pub go_source_version: i64,
}

pub(crate) const GO_REVERSE_WORLD_SUMMARY_COVERAGE_SQL: &str = r#"
SELECT NOT EXISTS (
 SELECT 1 FROM json_each(?1) wanted
 WHERE NOT EXISTS (
  SELECT 1 FROM (SELECT CASE WHEN versions.valid_until IS NULL OR ?4<versions.valid_until THEN versions.summary_id END AS live_summary_id
   FROM main.resolution_unit_summary_versions versions
   WHERE versions.workspace_id=?2 AND versions.lang='go' AND versions.generation=?3
    AND versions.unit_key=unhex(wanted.value->>0) AND versions.profile_digest=?7 AND versions.valid_from<=?4
   ORDER BY versions.valid_from DESC LIMIT 1) latest
  CROSS JOIN main.resolution_unit_summaries summary ON summary.summary_id=latest.live_summary_id
  WHERE summary.publication_state='complete' AND summary.producer_epoch=?5 AND summary.derivation_identity=?6
    AND EXISTS (SELECT 1 FROM main.resolution_unit_summary_reads profile
      WHERE profile.summary_id=summary.summary_id
        AND profile.key_digest=unhex(wanted.value->>1) AND profile.digest=?7)
    AND EXISTS (SELECT 1 FROM main.resolution_unit_summary_members present WHERE present.summary_id=summary.summary_id)
    AND NOT EXISTS (SELECT 1 FROM main.resolution_unit_summary_members member
      WHERE member.summary_id=summary.summary_id AND NOT EXISTS (
       SELECT 1 FROM temp.selected_resolution_mounts mount
       JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
       CROSS JOIN main.blobs blob ON blob.id=mount.blob_id
       WHERE mount.storage_language='go' AND mount.persisted_relative_path=member.rel_path
         AND (EXISTS (SELECT 1 FROM main.surface_sets surface
                      WHERE surface.blob_id=blob.id AND surface.list_digest=?8
                        AND surface.fingerprint=member.member_surface_fingerprint
                        AND surface.admitted=1 AND surface.source_facts_version=?9
                        AND surface.format_tag IS ?10 AND surface.producer_epoch=?11
                        AND surface.go_source_version=?12)
           OR (member.member_no_facts_oid=blob.blob_oid
               AND NOT EXISTS (SELECT 1 FROM main.source_fact_manifests source WHERE source.blob_id=blob.id)
               AND NOT EXISTS (SELECT 1 FROM main.surface_sets surface WHERE surface.blob_id=blob.id AND surface.list_digest=?8)))))
 ))
"#;

selected_queries! {
    selection GoReverseUnplacedOverlays {
        params: (), answer: bool, sql: GO_REVERSE_UNPLACED_OVERLAYS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, _: &()| Ok(statement.query_row([], |row| row.get(0))?),
        bytes: |_: &bool| 1,
        params_bytes: |_: &()| 0,
        contract: |_: &(), _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoReverseWorldSummaryCoverage {
        params: GoReverseWorldSummaryKey, answer: bool, sql: GO_REVERSE_WORLD_SUMMARY_COVERAGE_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &GoReverseWorldSummaryKey| {
            Ok(statement.query_row(rusqlite::params![key.units_json,key.workspace,key.generation,key.revision,key.producer_epoch,key.derivation.as_slice(),key.profile.as_slice(),key.surface_list.as_slice(),key.facts_version,key.format_tag.as_ref().map(|tag| tag.as_slice()),key.surface_epoch,key.go_source_version], |row| row.get(0))?)
        },
        bytes: |_: &bool| 1,
        params_bytes: |key: &GoReverseWorldSummaryKey| key.units_json.len()+key.unit_keys.len()*32+key.workspace.len()+key.producer_epoch.len()+key.surface_epoch.len()+192,
        contract: |key: &GoReverseWorldSummaryKey, _: &bool| NonEmpty {
            first: SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() },
            rest: key.unit_keys.iter().copied().map(|unit| SelectedDependency::Derivation {
                kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId("derivation:unit_summary:v1"),
                question: Box::new(brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion {
                    language: Some(Language::Go), subject: Some(unit), rel_path: None, name: None,
                }),
            }).collect(),
        },
        cache_in_memo: false, selection_stable: false
    }
    selection GoReverseContextCoverage {
        params: (i64,bool), answer: (Vec<u32>,Vec<String>,bool), sql: GO_REVERSE_CONTEXT_COVERAGE_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,bool)| {
            #[cfg(any(test, feature = "test-support"))]
            CONTEXT_COVERAGE_READS.with(|v| v.set(v.get()+1));
            let mut rows=statement.query(rusqlite::params![key.0,key.1])?;
            let mut mounts=Vec::new(); let mut pending=std::collections::BTreeSet::new(); let mut complete=true; let mut seen=0usize;
            while let Some(row)=rows.next()? {
                seen+=1; if seen>65_536 { complete=false; break; }
                let mount: Option<u32> = row.get(0)?; let state: i64 = row.get(1)?;
                match (mount,state) {
                    (Some(ord),1) => mounts.push(ord), (_,0) => {},
                    (Some(_),-1) => { if let Some(path) = row.get::<_,Option<String>>(2)? { pending.insert(path); } else { complete=false; } },
                    _ => complete=false
                }
            }
            Ok((mounts,pending.into_iter().collect(),complete))
        },
        bytes: |(mounts,paths,_): &(Vec<u32>,Vec<String>,bool)| std::mem::size_of::<(Vec<u32>,Vec<String>,bool)>() + mounts.capacity()*std::mem::size_of::<u32>() + paths.capacity()*std::mem::size_of::<String>() + paths.iter().map(String::capacity).sum::<usize>(),
        params_bytes: |_: &(i64,bool)| 16,
        contract: |_: &(i64,bool), _: &(Vec<u32>,Vec<String>,bool)| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: true, selection_stable: false
    }
    selection GoReverseTargetDirectory {
        params: (i64,String,String), answer: Vec<(u32,Option<bool>,bool,bool)>, sql: GO_REVERSE_TARGET_DIRECTORY_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,String,String)| {
            Ok(statement.query_map(rusqlite::params![key.0,key.1,key.2], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<(u32,Option<bool>,bool,bool)>| rows.len()*std::mem::size_of::<(u32,Option<bool>,bool,bool)>(),
        params_bytes: |key: &(i64,String,String)| key.1.len()+key.2.len()+8,
        contract: |_: &(i64,String,String), _: &Vec<(u32,Option<bool>,bool,bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: true, selection_stable: false
    }
    selection GoReverseSiblingMemberships {
        params: (i64,usize,Vec<String>), answer: GoReverseSiblingMembershipResult, sql: GO_REVERSE_SIBLING_MEMBERSHIPS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,usize,Vec<String>)| {
            #[cfg(any(test, feature = "test-support"))]
            SIBLING_MEMBERSHIP_READS.with(|v| v.set(v.get()+1));
            let mut remaining: std::collections::HashSet<&str> = key.2.iter().map(String::as_str).collect();
            let mut consulted = std::collections::BTreeSet::new();
            let limit = i64::try_from(key.1.saturating_add(1)).unwrap_or(i64::MAX);
            let mut rows = statement.query(rusqlite::params![key.0,limit])?;
            let mut seen=0usize;
            while let Some(row)=rows.next()? {
                seen+=1; if seen>key.1 { return Ok((Vec::new(),false)); }
                let selection: Option<i64> = row.get(0)?; let context: Option<i64> = row.get(1)?;
                let digest: Option<Vec<u8>> = row.get(2)?; let path: Option<String> = row.get(3)?;
                if let (Some(selection),Some(context),Some(digest),Some(path))=(selection,context,digest,path)
                    && remaining.remove(path.as_str()) {
                    let digest: [u8;32] = digest.try_into().map_err(|_| rusqlite::Error::FromSqlConversionFailure(2,rusqlite::types::Type::Blob,Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData,"invalid Go publication digest"))))?;
                    consulted.insert((selection,context,digest));
                    if remaining.is_empty() { break; }
                }
            }
            Ok((consulted.into_iter().collect(),remaining.is_empty()))
        },
        bytes: |(rows,_): &GoReverseSiblingMembershipResult| std::mem::size_of::<GoReverseSiblingMembershipResult>() + rows.capacity()*std::mem::size_of::<(i64,i64,[u8;32])>(),
        params_bytes: |key: &(i64,usize,Vec<String>)| std::mem::size_of::<(i64,usize,Vec<String>)>() + key.2.capacity()*std::mem::size_of::<String>() + key.2.iter().map(String::capacity).sum::<usize>(),
        contract: |_: &(i64,usize,Vec<String>), _: &GoReverseSiblingMembershipResult| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: true, selection_stable: false
    }
    selection GoReverseFilesToCheck {
        params: String, answer: Vec<(u32,String,bool,bool)>, sql: GO_REVERSE_FILES_TO_CHECK_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, identities: &String| {
            Ok(statement.query_map([identities], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |files: &Vec<(u32,String,bool,bool)>| files.iter().map(|(_,path,_,_)| path.len()+std::mem::size_of::<(u32,String,bool,bool)>()).sum(),
        params_bytes: |identities: &String| identities.len(),
        contract: |_: &String, _: &Vec<(u32,String,bool,bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoReverseUnattestedTestMembers {
        params: (i64,i64), answer: bool, sql: GO_REVERSE_UNATTESTED_TEST_MEMBERS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, context: &(i64,i64)| {
            let mut rows=statement.query(rusqlite::params![context.0,context.1])?; let mut count=0; while let Some(row)=rows.next()? { count+=1; if row.get::<_,bool>(0)? || count > 65536 { return Ok(true); } } Ok(false)
        },
        bytes: |_: &bool| 1,
        params_bytes: |_: &(i64,i64)| 16,
        contract: |_: &(i64,i64), _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoReverseMethodPackages {
        params: (i64,String,bool), answer: Vec<i64>,
        sql: GO_REVERSE_METHOD_PACKAGES_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,String,bool)| {
            Ok(statement.query_map(rusqlite::params![key.0,key.1,key.2], |row| row.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<i64>| rows.len()*8,
        params_bytes: |key: &(i64,String,bool)| key.1.len()+16,
        contract: |_: &(i64,String,bool), _: &Vec<i64>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoReverseWorldInterfaces {
        params: (i64,String), answer: Vec<(u32,u32,i64,String,String,bool)>,
        sql: GO_REVERSE_WORLD_INTERFACES_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,String)| {
            #[cfg(any(test, feature = "test-support"))]
            WORLD_INTERFACE_READS.with(|v| v.set(v.get() + 1));
            Ok(statement.query_map(rusqlite::params![key.0,key.1], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<(u32,u32,i64,String,String,bool)>| rows.iter().map(|(_,_,_,path,name,_)| path.len()+name.len()+48).sum(),
        params_bytes: |key: &(i64,String)| key.1.len()+16,
        contract: |_: &(i64,String), _: &Vec<(u32,u32,i64,String,String,bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: true, selection_stable: false
    }
    selection GoReverseTargetPackages {
        params: (i64,i64,i64), answer: Vec<GoReverseTargetPackageRow>, sql: GO_REVERSE_TARGET_PACKAGES_SQL,
        read: |st: &mut rusqlite::Statement<'_>, k: &(i64,i64,i64)| Ok(st.query_map(rusqlite::params![k.0,k.1,k.2], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<GoReverseTargetPackageRow>| rows.iter().map(|(_,a,b,c,d)| 128+a.as_ref().map_or(0,String::len)+b.as_ref().map_or(0,String::len)+c.as_ref().map_or(0,String::len)+d.as_ref().map_or(0,String::len)).sum(),
        params_bytes: |_: &(i64,i64,i64)| 24,
        contract: |_: &(i64,i64,i64), _: &Vec<GoReverseTargetPackageRow>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoReverseOwnTestPackages {
        params: (i64,String,i64), answer: Vec<(i64,String,String,bool)>, sql: GO_REVERSE_OWN_TEST_PACKAGES_SQL,
        read: |st: &mut rusqlite::Statement<'_>, k: &(i64,String,i64)| Ok(st.query_map(rusqlite::params![k.0,k.1,k.2], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(i64,String,String,bool)>| rows.iter().map(|(_,a,b,_)| a.len()+b.len()+24).sum(),
        params_bytes: |k: &(i64,String,i64)| k.1.len()+16,
        contract: |_: &(i64,String,i64), _: &Vec<(i64,String,String,bool)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoReversePackageImporters {
        params: (i64,i64,i64), answer: Vec<(i64,String)>, sql: GO_REVERSE_PACKAGE_IMPORTERS_SQL,
        read: |st: &mut rusqlite::Statement<'_>, k: &(i64,i64,i64)| Ok(st.query_map(rusqlite::params![k.0,k.1,k.2], |r| Ok((r.get(0)?,r.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?),
        bytes: |rows: &Vec<(i64,String)>| rows.iter().map(|(_,s)| s.len()+16).sum(),
        params_bytes: |_: &(i64,i64,i64)| 24,
        contract: |_: &(i64,i64,i64), _: &Vec<(i64,String)>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoReversePackagesHaveUnattestedTests {
        params: (i64,String,String), answer: bool, sql: GO_REVERSE_PACKAGES_HAVE_UNATTESTED_TESTS_SQL,
        read: |st: &mut rusqlite::Statement<'_>, k: &(i64,String,String)| Ok(st.query_row(rusqlite::params![k.0,k.1,k.2], |row| row.get(0))?),
        bytes: |_: &bool| 1,
        params_bytes: |k: &(i64,String,String)| k.1.len()+k.2.len()+8,
        contract: |_: &(i64,String,String), _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
    selection GoReverseUnsearchedCompiledPackageSource {
        params: (i64,bool), answer: bool, sql: GO_REVERSE_UNSEARCHED_COMPILED_PACKAGE_SOURCE_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, key: &(i64,bool)| Ok(statement.query_row(rusqlite::params![key.0,key.1], |row| row.get(0))?),
        bytes: |_: &bool| 1,
        params_bytes: |_: &(i64,bool)| 16,
        contract: |_: &(i64,bool), _: &bool| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: true, selection_stable: false
    }
    selection GoReverseWorldAnchors {
        params: i64, answer: Vec<String>,
        sql: GO_REVERSE_WORLD_ANCHORS_SQL,
        read: |statement: &mut rusqlite::Statement<'_>, context: &i64| {
            Ok(statement.query_map([context], |row| row.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?)
        },
        bytes: |rows: &Vec<String>| rows.iter().map(|path| path.len()+24).sum(),
        params_bytes: |_: &i64| std::mem::size_of::<i64>(),
        contract: |_: &i64, _: &Vec<String>| NonEmpty::one(SelectedDependency::Scope { languages: vec![Language::Go].into_boxed_slice() }),
        cache_in_memo: false, selection_stable: false
    }
}

#[cfg(test)]
mod tests {
    use super::GO_REVERSE_UNSEARCHED_COMPILED_PACKAGE_SOURCE_SQL;

    /// Only gaps about the whole package leave every listed compiled file
    /// readable. An incomplete package without gaps, or with any other gap,
    /// may hide a caller.
    #[test]
    fn unsearched_compiled_package_source_fails_closed_by_default() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE go_package_instances(package_id INTEGER PRIMARY KEY, context_id INTEGER NOT NULL, for_test TEXT NOT NULL, complete INTEGER NOT NULL, gaps BLOB NOT NULL, provider_kind TEXT NOT NULL);
             CREATE INDEX go_package_instances_for_test ON go_package_instances(context_id, for_test);",
        )
        .unwrap();
        let unseen = |kind: &str, for_test: &str, complete: bool, gaps: &str, tests: bool| {
            conn.execute("DELETE FROM go_package_instances", [])
                .unwrap();
            conn.execute(
                "INSERT INTO go_package_instances(context_id,for_test,complete,gaps,provider_kind) VALUES(1,?1,?2,jsonb(?3),?4)",
                rusqlite::params![for_test, complete, gaps, kind],
            )
            .unwrap();
            conn.query_row(
                GO_REVERSE_UNSEARCHED_COMPILED_PACKAGE_SOURCE_SQL,
                rusqlite::params![1, tests],
                |row| row.get::<_, bool>(0),
            )
            .unwrap()
        };
        let tool = r#"[{"code":"tool_package_error","evidence":{}},{"code":"tool_incomplete","evidence":"m/p"}]"#;
        assert!(!unseen("workspace", "", false, tool, false));
        // A package that the tool cannot find lists no file.
        let missing = r#"[{"code":"missing_package_name"},{"code":"missing_selected_package_source"},{"code":"tool_package_error"}]"#;
        assert!(!unseen("workspace", "", false, missing, false));
        assert!(unseen("workspace", "", false, "[]", false));
        assert!(unseen(
            "workspace",
            "",
            false,
            r#"[{"code":"tool_package_error","evidence":{}},{"code":"unselected_source_input","evidence":{"path":"/r/p/x.go"}}]"#,
            false
        ));
        assert!(unseen(
            "workspace",
            "",
            false,
            r#"[{"code":"future_gap"}]"#,
            false
        ));
        assert!(unseen(
            "workspace",
            "",
            false,
            r#"["not an object"]"#,
            false
        ));
        assert!(!unseen("workspace", "", true, "[]", false));
        assert!(!unseen("module", "", false, "[]", false));
        assert!(!unseen("module", "", true, "[]", false));
        assert!(!unseen("module", "", true, tool, false));
        for gap in [
            r#"[{"code":"unselected_source_input"}]"#,
            r#"[{"code":"source_admission_refused"}]"#,
            r#"[{"code":"future_gap"}]"#,
        ] {
            assert!(unseen("module", "", true, gap, false));
            assert!(!unseen("standard", "", true, gap, false));
            assert!(!unseen("module", "m/p [m/p.test]", true, gap, false));
            assert!(unseen("module", "m/p [m/p.test]", true, gap, true));
        }
        assert!(!unseen("workspace", "m/p [m/p.test]", false, "[]", false));
        assert!(unseen("workspace", "m/p [m/p.test]", false, "[]", true));
    }
}
