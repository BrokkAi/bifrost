//! Possible references outside the selected Go build for usage and rename queries.

use super::*;
use crate::analyzer::resolution::ResolutionLookupSemanticRecipe;
use crate::analyzer::store::selected_read::queries::go_world_reverse::go_file_mentions_name;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ALL_RESOLUTION_NAMESPACES, ResolutionNamespace,
};
use brokk_bifrost_go::declarations::go_identifier_is_exported;

// Both branches include mounted overlays without a persisted version.
// Usage queries cover all participating contexts, including source_inventory
// and build-selection fallbacks. Rename (?15) needs go_tool membership to
// prove real build participation and must also account for refused sources.
// Read the publications in the same statement as the membership decision.
// A null path distinguishes the publication rows from the excluded files.
//
// A cross-directory file can name only an exported old name (?16). An
// exported package-level new name (?10) also enters the file block of every
// dot importer of the target, so uncertain files count in every directory
// and a declaration of the new name counts in a dot importer's package and in
// a build-excluded file of a package that a dot importer also dot-imports.
pub(crate) const GO_OUTSIDE_BUILD_MENTIONS_SQL: &str = concat!(
    "
WITH known_packages AS NOT MATERIALIZED (
  SELECT meta.blob_id, meta.content_package
  FROM main.blob_meta AS meta
  JOIN main.source_fact_manifests AS facts ON facts.blob_id=meta.blob_id
  WHERE meta.is_complete=1 AND meta.content_package<>''
    AND facts.publication_state='complete' AND facts.facts_version=?13
    AND facts.structural_format_identity IS ?14
),
-- The writer records every shared identity from the three mention arms
-- in resolution_semantic_catalog for the same blob. Reject unmounted postings
-- before DISTINCT, then expand each selected blob to all its mounted paths.
mention_blobs AS (
  SELECT DISTINCT cat.blob_id
  FROM main.resolution_semantic_catalog AS cat INDEXED BY resolution_semantic_catalog_shared_identity
  WHERE NOT ?15 AND cat.shared_identity IS NOT NULL
    AND cat.shared_identity IN (SELECT value FROM json_each(?6))
    AND EXISTS (
      SELECT 1 FROM temp.selected_resolution_mounts AS selected INDEXED BY selected_resolution_mounts_blob_ordinal
      WHERE selected.blob_id=cat.blob_id AND selected.storage_language='go'
    )
),
candidates AS (
  SELECT m.* FROM temp.selected_resolution_mounts AS m
  WHERE ?15 AND m.storage_language='go'
  UNION ALL
  SELECT m.* FROM mention_blobs AS hits
  CROSS JOIN temp.selected_resolution_mounts AS m INDEXED BY selected_resolution_mounts_blob_ordinal
    ON m.blob_id=hits.blob_id
  WHERE m.storage_language='go'
),
-- Packages that compile the target file, from the Go tool or the source
-- inventory when the Go tool is unavailable.
target_packages AS (
  SELECT p.package_id, p.context_id, p.tool_import_path, p.for_test, f.source_role ",
    super::super::go_package_context::participating_context_files_sql!(),
    "
    AND ?15 AND ?10 AND f.rel_path=?12
),
-- Import paths of the target package: the plain package, the package under
-- test of an internal test file, and every selected spelling that resolves to
-- a target package. An external test package cannot be imported.
target_spellings AS (
  SELECT CASE WHEN for_test='' THEN tool_import_path ELSE for_test END AS spelling
  FROM target_packages
  WHERE (for_test='' AND source_role IN ('go','cgo','test'))
    OR (for_test<>'' AND source_role='test')
  UNION ALL
  SELECT binding.source_spelling
  FROM target_packages AS target
  CROSS JOIN main.go_package_imports AS binding INDEXED BY idx_go_package_imports_target
    ON binding.target_package_id=target.package_id
  WHERE target.source_role<>'xtest'
),
-- Go mounts that dot-import the target or lack complete import facts. Without
-- a target package, every dot import may name the target.
dot_importers AS MATERIALIZED (
  SELECT m.mount_ordinal, m.blob_id, m.persisted_relative_path AS path
  FROM temp.selected_resolution_mounts AS m
  WHERE ?15 AND ?10 AND m.storage_language='go' AND (
    NOT EXISTS(
      SELECT 1 FROM main.source_fact_manifests AS manifest
      WHERE manifest.blob_id=m.blob_id AND manifest.publication_state='complete'
    )
    OR EXISTS(
      SELECT 1 FROM main.source_imports AS dot
      WHERE dot.blob_id=m.blob_id AND dot.alias='.'
        AND (NOT EXISTS(SELECT 1 FROM target_packages)
          OR (SELECT group_concat(segment, '/') FROM (
                SELECT segment FROM main.source_import_segments
                WHERE blob_id=dot.blob_id AND import_id=dot.import_id ORDER BY ordinal))
            IN (SELECT spelling FROM target_spellings))
    )
  )
),
-- Directory and package clause of each dot importer. A null package clause
-- is unknown and matches every package in that directory.
dot_groups AS (
  SELECT json_group_array(json_array(
    rtrim(path, replace(path, '/', '')),
    (SELECT own.content_package FROM known_packages AS own WHERE own.blob_id=dot.blob_id))) AS doc
  FROM dot_importers AS dot
)
SELECT mounted.persisted_relative_path, NULL, NULL, NULL
FROM candidates AS mounted
WHERE NOT EXISTS (SELECT 1 ",
    super::super::go_package_context::participating_context_files_sql!(),
    "
    AND (NOT ?15 OR p.provider_provenance='go_tool')
    AND f.rel_path=mounted.persisted_relative_path
  )
  -- The target file itself is the selected file being edited, not an unseen
  -- outside-build reference.
  AND (NOT ?15 OR mounted.persisted_relative_path<>?12)
  AND ((",
    go_file_mentions_name!(" IN (SELECT value FROM json_each(?6))"),
    " AND (?16 OR (substr(mounted.persisted_relative_path,1,length(?11))=?11
      AND instr(substr(mounted.persisted_relative_path,length(?11)+1),'/')=0)))
  OR (?15 AND (?16 OR ?10 OR (substr(mounted.persisted_relative_path,1,length(?11))=?11
      AND instr(substr(mounted.persisted_relative_path,length(?11)+1),'/')=0)) AND NOT (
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
    )
  ))
  OR (?8 <> ''
      AND substr(mounted.persisted_relative_path,1,length(?11))=?11
      AND instr(substr(mounted.persisted_relative_path,length(?11)+1),'/')=0
      -- A different package (such as p_test) binds the new name only through
      -- a dot import of the target, checked below.
      AND NOT EXISTS(
        SELECT 1 FROM temp.selected_resolution_mounts AS target
        JOIN known_packages AS own ON own.blob_id=target.blob_id
        JOIN known_packages AS sibling ON sibling.blob_id=mounted.blob_id
        WHERE target.storage_language='go' AND target.persisted_relative_path=?12
          AND own.content_package<>sibling.content_package
      )
      AND (
        ?9
        OR (?10 AND EXISTS(
          SELECT 1 FROM main.resolution_root_imports AS imp
          WHERE imp.blob_id=mounted.blob_id AND imp.kind='glob'
        ))
        OR EXISTS(
          SELECT 1 FROM main.resolution_semantic_catalog AS name
          JOIN main.resolution_package_members AS member
            ON member.blob_id=name.blob_id AND member.lookup_key=name.local_key
          WHERE name.blob_id=mounted.blob_id
            AND name.shared_identity IN (SELECT value FROM json_each(?6) UNION ALL SELECT value FROM json_each(?7))
        )
        OR EXISTS(
          SELECT 1 FROM temp.selected_resolution_stage_package_members AS member
          WHERE member.host_ordinal=mounted.mount_ordinal
            AND member.lookup_shared IN (SELECT value FROM json_each(?6) UNION ALL SELECT value FROM json_each(?7))
        )
        OR NOT EXISTS(
          SELECT 1 FROM main.source_fact_manifests AS manifest
          WHERE manifest.blob_id=mounted.blob_id AND manifest.publication_state='complete'
        )
        OR EXISTS(
          SELECT 1 FROM main.source_imports AS imp
          WHERE imp.blob_id=mounted.blob_id AND imp.alias=?8
        )
        -- A default import binds the provider's package name. Excluded files
        -- lack the selected provider, so conservatively pair an unaliased import
        -- with an unqualified reference. This excludes selector members but
        -- can still refuse a reference to a local with the same spelling.
        OR (EXISTS(
          SELECT 1 FROM main.resolution_go_package_imports AS imp
          CROSS JOIN main.source_imports AS source_import INDEXED BY source_imports_declaration_range
            ON source_import.blob_id=imp.blob_id
           AND source_import.declaration_start_byte=imp.start_byte
           AND source_import.declaration_end_byte=imp.end_byte
          WHERE imp.blob_id=mounted.blob_id AND imp.kind='named' AND source_import.alias IS NULL
        ) AND EXISTS(
          SELECT 1 FROM main.resolution_reference_lookup_identities AS names
            INDEXED BY resolution_reference_lookup_identities_identity
          -- Go publishes the package lookup key as a blob-level identity.
          -- Follow its package references to the individual source sites.
          CROSS JOIN main.resolution_package_references AS ref
            ON ref.blob_id=names.blob_id AND ref.lookup_key=names.semantic_key
          CROSS JOIN main.resolution_semantic_sites AS semantic
            ON semantic.blob_id=ref.blob_id AND semantic.semantic_role='reference'
           AND semantic.semantic_key=ref.reference_key
          CROSS JOIN main.resolution_sites AS site
            ON site.blob_id=semantic.blob_id AND site.site=semantic.source_site
           AND site.role=0 AND site.unqualified=1
          WHERE names.blob_id=mounted.blob_id AND names.identity_id IN (SELECT value FROM json_each(?7))
        ))
        OR EXISTS(
          SELECT 1 FROM main.resolution_paths AS path INDEXED BY resolution_paths_root_terminal
          JOIN main.resolution_sites AS site
            ON site.blob_id=path.blob_id AND site.site=path.start_node
           AND site.role=0 AND site.unqualified=1
          WHERE path.blob_id=mounted.blob_id AND path.end_node=-1
            AND path.root_terminal IN (SELECT value FROM json_each(?7))
        )
      ))
  -- Files that compile in a target context (the source inventory when the Go
  -- tool is unavailable) are selected, and the selected rename check covers
  -- their imports and declarations.
  OR (?15 AND ?10 AND NOT EXISTS(
        SELECT 1 FROM main.go_package_files AS peer INDEXED BY idx_go_package_files_file_role
        CROSS JOIN main.go_package_instances AS peer_package ON peer_package.package_id=peer.package_id
        WHERE peer.rel_path=mounted.persisted_relative_path AND peer.source_role<>'ignored'
          AND peer_package.context_id IN (SELECT context_id FROM target_packages)
      ) AND (
  -- A dot importer receives the new name in its file block.
  mounted.mount_ordinal IN (SELECT mount_ordinal FROM dot_importers)
  -- A package-level declaration of the new name collides with it in the
  -- dot importer's own package, or arrives through a second dot import of
  -- the declaring package in the target package or a dot importer.
  OR ((
        EXISTS(
          SELECT 1 FROM main.resolution_semantic_catalog AS name
          JOIN main.resolution_package_members AS member
            ON member.blob_id=name.blob_id AND member.lookup_key=name.local_key
          WHERE name.blob_id=mounted.blob_id
            AND name.shared_identity IN (SELECT value FROM json_each(?7))
        )
        OR EXISTS(
          SELECT 1 FROM temp.selected_resolution_stage_package_members AS member
          WHERE member.host_ordinal=mounted.mount_ordinal
            AND member.lookup_shared IN (SELECT value FROM json_each(?7))
        )
        OR NOT EXISTS(SELECT 1 FROM known_packages AS own WHERE own.blob_id=mounted.blob_id)
      ) AND (
        EXISTS(
          SELECT 1 FROM json_each((SELECT doc FROM dot_groups)) AS dot
          WHERE dot.value->>0=rtrim(mounted.persisted_relative_path, replace(mounted.persisted_relative_path, '/', ''))
            AND COALESCE(dot.value->>1=(
              SELECT own.content_package FROM known_packages AS own WHERE own.blob_id=mounted.blob_id), 1)
        )
        -- Go decides package versus external-test membership per build, so the
        -- selected package clause cannot clear an excluded member of Q; refuse.
        OR EXISTS(
          SELECT 1 FROM main.go_package_files AS ignored INDEXED BY idx_go_package_files_file_role
          CROSS JOIN main.go_package_instances AS provider ON provider.package_id=ignored.package_id
          CROSS JOIN main.go_package_imports AS binding INDEXED BY idx_go_package_imports_target
            ON binding.target_package_id=provider.package_id
          CROSS JOIN main.go_package_files AS importer
            ON importer.package_id=binding.importer_package_id AND importer.source_role=binding.import_role
          CROSS JOIN temp.selected_resolution_mounts AS file
            ON file.storage_language='go' AND file.persisted_relative_path=importer.rel_path
          WHERE ignored.rel_path=mounted.persisted_relative_path AND ignored.source_role='ignored'
            AND provider.context_id IN (SELECT context_id FROM target_packages)
            AND (binding.importer_package_id IN (SELECT package_id FROM target_packages)
              OR file.mount_ordinal IN (SELECT mount_ordinal FROM dot_importers))
            AND (NOT EXISTS(
                SELECT 1 FROM main.source_fact_manifests AS manifest
                WHERE manifest.blob_id=file.blob_id AND manifest.publication_state='complete'
              )
              OR EXISTS(
                SELECT 1 FROM main.source_imports AS dot
                WHERE dot.blob_id=file.blob_id AND dot.alias='.'
                  AND binding.source_spelling=(SELECT group_concat(segment, '/') FROM (
                    SELECT segment FROM main.source_import_segments
                    WHERE blob_id=dot.blob_id AND import_id=dot.import_id ORDER BY ordinal))
              ))
        )
      ))))
  )
UNION ALL
-- Refused sources have no mount and no usable inventory.
SELECT rel_path, NULL, NULL, NULL FROM main.workspace_source_refusals
WHERE ?15 AND workspace_id=?1 AND lang='go' AND generation=?2
  AND (?16 OR ?10 OR (substr(rel_path,1,length(?11))=?11
    AND instr(substr(rel_path,length(?11)+1),'/')=0))
  AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until)
UNION ALL
SELECT NULL, c.selection_id, c.context_id, c.publication_digest
FROM go_context_selections s
JOIN go_context_publications c ON c.selection_id=s.selection_id
WHERE s.workspace_id=?1 AND s.lang='go' AND s.generation=?2
  AND s.base_profile_digest=?4 AND s.derivation_identity=?5
  AND c.valid_from<=?3 AND (c.valid_until IS NULL OR ?3<c.valid_until)
ORDER BY 1, 3"
);

impl SelectedResolutionOperation<'_, '_> {
    fn go_rename_lookup_ids(&self, name: &str) -> String {
        let identities = ALL_RESOLUTION_NAMESPACES
            .iter()
            .filter(|namespace| **namespace != ResolutionNamespace::TypeOrValue)
            .filter_map(|namespace| {
                ResolutionLookupSemanticRecipe::new(Language::Go, *namespace, name)
                    .semantic(&self.ready.shared_names())
                    .shared_name_id()
                    .map(|identity| identity.get())
            })
            .collect::<Vec<_>>();
        serde_json::to_string(&identities).expect("Go name ids serialize")
    }

    pub(super) fn go_outside_build_files(
        &self,
        target: &CodeUnit,
        destination: Option<&str>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<String>> {
        use super::go_world::GoReadError;
        use crate::analyzer::store::selected_read::queries::go::GoOutsideBuildMentions;

        let cancellation = self.go_effective_cancellation(cancellation);
        let snapshot = self.captured_input.snapshots().get("go").ok_or_else(|| {
            StoreError::new("Go outside-build check requires a selected Go snapshot")
        })?;
        let base = self.ready.go_base_profile.get().ok_or_else(|| {
            StoreError::new("Go outside-build check requires a selected Go base profile")
        })?;
        let name = target.identifier();
        let new_name = destination.unwrap_or_default();
        let package_level = destination.is_some()
            && (((target.is_function() || target.is_field()) && !target.owner_is_type_scope())
                || (target.is_class() && target.declaration_segment_count() == 1));
        let universe = matches!(new_name, "true" | "false" | "nil" | "iota")
            || [
                ResolutionNamespace::Type,
                ResolutionNamespace::Value,
                ResolutionNamespace::Callable,
            ]
            .into_iter()
            .any(|ns| {
                crate::analyzer::resolution::go_universe_identity_digest(ns, new_name).is_some()
            });
        let target_path = crate::path_utils::rel_path_string(target.source());
        let prefix = target_path
            .rsplit_once('/')
            .map_or_else(String::new, |(dir, _)| format!("{dir}/"));
        let params = (
            snapshot.workspace_id.as_str().to_owned(),
            snapshot.generation.get(),
            snapshot.revision,
            base,
            super::super::go_package_context::derivation_identity(),
            self.go_rename_lookup_ids(name),
            if package_level {
                self.go_rename_lookup_ids(new_name)
            } else {
                "[]".to_owned()
            },
            if package_level {
                new_name.to_owned()
            } else {
                String::new()
            },
            (
                package_level && universe,
                destination.is_some(),
                go_identifier_is_exported(name),
            ),
            package_level && go_identifier_is_exported(new_name),
            prefix,
            target_path,
        );
        let cancelled = || StoreError::cancelled("Go outside-build check was cancelled");
        let (paths, publications) = self
            .ready
            .go_selection::<GoOutsideBuildMentions>(&params, &cancellation)
            .map_err(|error| match error {
                GoReadError::Cancelled => cancelled(),
                GoReadError::Store(error) => error,
            })?;
        for publication in publications {
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Err(cancelled());
            }
            self.bind_go_context_publication(publication);
        }
        Ok(paths)
    }
}
