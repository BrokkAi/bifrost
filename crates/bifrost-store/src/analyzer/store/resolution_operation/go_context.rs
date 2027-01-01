// Go-only context rows use the empty parse variant.
//! Demand-local Go dot-import composition over immutable package publications.
//!
//! This is one caller's query. Package membership stays in SQLite; the source
//! halves, candidate export halves and compiled bridges die with the query.

pub use crate::analyzer::resolution::named_reasons::{
    GO_EXTERNAL_MEMBER_UNPROVIDED, GO_IMPORT_INCOMPLETE,
};

use super::file_context::RootHalfRequest;
use super::placement_access::read_placement_rows;
use super::root_bridges::{
    RootBridgePair, RootBridgeRules, RootBridgeStep, RootImportRules, RootTargetRules,
    drive_root_imports,
};
use super::*;
use crate::analyzer::resolution::{
    ResolutionLookupSemanticRecipe, SelectedResolutionMountContext, SelectedRootPathHalf,
    SharedNameId, SharedNameInterner,
};

use crate::analyzer::store::selected_read::queries::go::{
    GoCandidateParticipation, GoDotImportTargets,
};

type GoCandidateKey = (i64, SelectedResolutionMountOrdinal, [u8; 32], (u64, u64));

#[derive(Default)]
pub(super) struct GoCandidateBuilds {
    // Recorded by the existing package inventory read, including demand
    // providers whose caller's prepared context came from a shared cache.
    source_inventory: HashMap<(i64, i64), bool>,
    selected: ExactReadMemo<GoCandidateKey, bool>,
}

impl GoCandidateBuilds {
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn is_empty(&self) -> bool {
        self.source_inventory.is_empty() && self.selected.is_empty()
    }
}

impl SelectedResolutionOperation<'_, '_> {
    pub(super) fn go_is_inventory_package(&self, context_id: i64, package_id: i64) -> bool {
        *self
            .go_candidate_builds
            .borrow()
            .source_inventory
            .get(&(context_id, package_id))
            .expect("candidate admission follows provider inventory selection")
    }

    // Only inventory providers need a participation read. Keep the candidate
    // even when participation is unproven, and open only routes to that
    // target. The provider's context selects the publication for these mounts.
    pub(super) fn go_candidate_gaps(
        &self,
        context_id: i64,
        mounts: &[SelectedResolutionMountOrdinal],
        cancellation: &CancellationToken,
    ) -> Result<Option<HashMap<SelectedResolutionMountOrdinal, ResolutionCompletion>>> {
        let mut gaps = HashMap::default();
        if mounts.is_empty() {
            return Ok(Some(gaps));
        }
        let revision = self
            .ready
            .snapshot("go")
            .expect("Go mounts have a selected snapshot")
            .revision;
        let inventory = &self.ready.inventory;
        let scope = inventory.scope_identity();
        let epoch = inventory.staged_read_epoch();
        let key = |mount| (context_id, mount, scope, epoch);
        let mut cache = self.go_candidate_builds.borrow_mut();
        let mut pending = Vec::new();
        let mut unproven = Vec::new();
        let mut seen = HashSet::default();
        for &mount in mounts {
            if cancellation.is_cancelled() || inventory.selected_read_cancelled() {
                return Ok(None);
            }
            if seen.insert(mount) {
                match cache.selected.get(&key(mount)) {
                    Some(true) => (),
                    Some(false) => unproven.push(mount),
                    None => pending.push(mount),
                }
            }
        }
        for batch in pending.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
            let ordinals = batch.iter().map(|mount| mount.get()).collect();
            let selected = go_read_or!(
                self.ready.go_selection::<GoCandidateParticipation>(
                    &(ordinals, context_id, revision),
                    cancellation,
                ),
                None
            );
            for (&mount, participates) in batch.iter().zip(selected) {
                cache.selected.insert_bounded(key(mount), participates);
                if !participates {
                    unproven.push(mount);
                }
            }
        }
        drop(cache);
        for mount in unproven {
            if cancellation.is_cancelled() || inventory.selected_read_cancelled() {
                return Ok(None);
            }
            let record = inventory.mount_record_by_ordinal(mount)?;
            let path = record.persisted_relative_path();
            let evidence = format!("Go target file {path:?} has no proven build selection");
            let mut hash = CanonicalHasher::new(b"bifrost-go-file-build-selection-unavailable:v1");
            hash.field("context", &context_id.to_le_bytes());
            hash.field("evidence", evidence.as_bytes());
            let reason = self.ready.context_identities.named_unaudited_semantic(
                hash.finish(),
                brokk_bifrost_store_api::resolution::FrozenLabel::GoFileBuildSelectionUnavailable,
                &evidence,
            );
            gaps.insert(
                mount,
                ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(reason),
                ]),
            );
        }
        Ok(Some(gaps))
    }
}

// The go_context_source_files view's semantics in version-led order for
// file-keyed probes. The view keeps context-led order for plan stability.
// `probe` supplies the selected revision; the caller constrains the version.
macro_rules! go_context_source_file_by_version_join {
    () => {
        r#"
CROSS JOIN main.workspace_file_versions versions
  ON versions.input_kind='source'
 AND versions.valid_from<=probe.revision
 AND (versions.valid_until IS NULL OR probe.revision<versions.valid_until)
CROSS JOIN main.go_package_files source ON source.rel_path=versions.rel_path
CROSS JOIN main.go_package_instances package
  ON package.package_id=source.package_id
CROSS JOIN main.go_context_publications publication
  ON publication.context_id=package.context_id
 AND versions.workspace_id=publication.workspace_id AND versions.lang=publication.lang
 AND versions.generation=publication.generation
 AND publication.valid_from<=probe.revision
 AND (publication.valid_until IS NULL OR probe.revision<publication.valid_until)
"#
    };
}
pub(in crate::analyzer::store) use go_context_source_file_by_version_join;

// File-keyed users of the selected view use this equivalent derived table.
// Outer file predicates push into `versions` before package membership is read.
pub(super) static GO_SELECTED_SOURCE_FILE_BY_VERSION: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"
SELECT package.context_id, package.package_id, source.source_role,
       versions.file_version_id, versions.rel_path, versions.blob_oid,
       versions.projection_digest, versions.valid_from, versions.valid_until,
       publication.valid_from AS publication_valid_from,
       publication.valid_until AS publication_valid_until,
       versions.workspace_id, versions.lang, versions.generation
FROM temp.selected_workspace_revisions probe
{}
WHERE probe.lang='go' AND versions.workspace_id=probe.workspace_id AND versions.lang=probe.lang
  AND versions.generation=probe.generation
"#,
            go_context_source_file_by_version_join!()
        )
    });

/// Unsaved Go replacements that keep their predecessor's package placement.
/// The Go tool placed the predecessor from its bytes through the imports; an
/// equal membership digest proves the same build constraints, package name,
/// cgo use and import spellings. NULL digests never compare equal. The masks
/// are the request's overlays, so this view stays small, and every join seeks
/// an index. A replacement absent here has no selected placement.
pub(in crate::analyzer::store) const GO_TRANSIENT_PLACEMENTS_SQL: &str = r#"
CREATE TEMP VIEW IF NOT EXISTS selected_go_context_source_files AS
SELECT source.*
FROM main.go_context_source_files source
JOIN temp.selected_workspace_revisions selected
  ON selected.workspace_id=source.workspace_id AND selected.lang=source.lang AND selected.generation=source.generation
WHERE source.valid_from<=selected.revision AND (source.valid_until IS NULL OR selected.revision<source.valid_until)
  AND source.publication_valid_from<=selected.revision
  AND (source.publication_valid_until IS NULL OR selected.revision<source.publication_valid_until);
CREATE INDEX IF NOT EXISTS temp.selected_resolution_overlay_masks_version
  ON selected_resolution_overlay_masks(masked_file_version_id);
CREATE TEMP VIEW IF NOT EXISTS selected_go_transient_placements(mount_ordinal, file_version_id) AS
SELECT mounted.mount_ordinal, mask.masked_file_version_id
FROM temp.selected_resolution_overlay_masks AS mask
JOIN temp.selected_resolution_mounts AS mounted
  ON mounted.storage_language = mask.storage_language
 AND mounted.persisted_relative_path = mask.persisted_relative_path
JOIN main.source_go_manifests AS replacement ON replacement.blob_id = mounted.blob_id
JOIN main.blobs AS predecessor_blob
  ON predecessor_blob.lang = 'go' AND predecessor_blob.generation = mounted.generation
 AND predecessor_blob.blob_oid = mask.masked_blob_oid
 AND predecessor_blob.parse_variant = x''
JOIN main.source_go_manifests AS predecessor ON predecessor.blob_id = predecessor_blob.id
WHERE mask.storage_language = 'go' AND mounted.file_version_id IS NULL
  AND replacement.membership_digest = predecessor.membership_digest;
"#;

pub(crate) const CALLER_CONTEXT_PUBLISHES_FILE: &str = "
SELECT EXISTS(SELECT 1 FROM main.go_package_files source
 JOIN main.go_package_instances package ON package.package_id=source.package_id
 WHERE source.rel_path=?1 AND package.context_id=?2)
";

pub(in crate::analyzer::store) const TRANSIENT_PLACEMENT: &str =
    "SELECT file_version_id FROM temp.selected_go_transient_placements WHERE mount_ordinal = ?1";

// A transient Go source without a proven placement leaves only its containing
// Go package's inventory open. Go package files share a directory.
pub(crate) const UNPLACED_TRANSIENT_SOURCES: &str = r#"
SELECT mounted.persisted_relative_path
FROM temp.selected_resolution_mounts AS mounted
WHERE mounted.storage_language = 'go' AND mounted.file_version_id IS NULL
  AND NOT EXISTS(SELECT 1 FROM temp.selected_go_transient_placements AS placed
                 WHERE placed.mount_ordinal = mounted.mount_ordinal)
ORDER BY mounted.persisted_relative_path
"#;

// Go root-import paths have LexicalBinding tier code 0 and ordinal 0. Go root
// reference paths use PackageOrModule, so this selects only import demands.
const GO_ROOT_IMPORT_TERMINAL_TARGETS: &str = r#"
SELECT DISTINCT root_terminal
FROM main.resolution_paths INDEXED BY resolution_paths_root_terminal
WHERE blob_id=?1 AND end_node=-1 AND root_terminal IS NOT NULL
  AND json_extract(body, '$[8][0][0]')=0
  AND json_extract(body, '$[8][0][1]')=0
ORDER BY root_terminal
"#;

pub(crate) const PACKAGE_SOURCE_MOUNTS: &str = r#"
SELECT mounted.mount_ordinal
FROM temp.selected_go_context_source_files AS source
JOIN temp.selected_resolution_mounts AS mounted
  ON mounted.file_version_id=source.file_version_id
WHERE source.context_id=?1 AND source.package_id=?2 AND source.source_role<>'ignored'
UNION
SELECT placed.mount_ordinal
FROM temp.selected_go_context_source_files AS source
JOIN temp.selected_go_transient_placements AS placed
  ON placed.file_version_id=source.file_version_id
WHERE source.context_id=?1 AND source.package_id=?2 AND source.source_role<>'ignored'
ORDER BY 1
"#;

/// The selected file version whose package placement this mount uses: its
/// own, or the predecessor an unsaved replacement provably keeps.
pub(in crate::analyzer::store) fn go_placement_file_version(
    connection: &rusqlite::Connection,
    record: &crate::analyzer::store::resolution_selection::SelectedResolutionMountRecord,
) -> Result<Option<i64>> {
    if let Some(version) = record.file_version_id() {
        return Ok(Some(version));
    }
    Ok(connection
        .prepare_cached(TRANSIENT_PLACEMENT)?
        .query_row([record.ordinal().get()], |row| row.get(0))
        .optional()?)
}

// A context is usable only for the exact revision selected by this operation.
// The head is checked again before a caller may publish its answer.
const CONTEXT_SELECTION: &str = r#"
SELECT json(c.gaps),
       (SELECT COUNT(*)
        FROM json_each(c.gaps) AS gap
        WHERE COALESCE(json_extract(gap.value, '$.code'), '') NOT IN (
          'build_selection_unavailable',
          'domain_discovery_failed',
          'source_cgo_build_selection_unavailable',
          'conflicting_source_package_names',
          'source_import_provider_unavailable'
        ) OR (
          COALESCE(json_extract(gap.value, '$.code'), '') IN ('build_selection_unavailable','domain_discovery_failed')
          AND ?3 = 'xtest'
        )),
       c.selection_id, c.publication_digest, selected.revision
FROM main.go_context_publications AS c
JOIN main.go_context_selections AS s ON s.selection_id = c.selection_id
JOIN temp.selected_workspace_revisions AS selected
  ON selected.workspace_id = s.workspace_id AND selected.lang = s.lang
 AND selected.generation = s.generation
 AND c.valid_from<=selected.revision AND (c.valid_until IS NULL OR selected.revision<c.valid_until)
WHERE c.context_id = ?1 AND s.derivation_identity = ?2
"#;

// Exact file placement and import mapping, then only the selected provider's
// admitted Go files. No package-name or path-suffix lookup is authority here.
pub(crate) const DOT_IMPORT_TARGET_MOUNTS: &str = r#"
SELECT mounted.mount_ordinal, target_package.provider_provenance='source_inventory'
FROM main.go_package_imports AS imports
JOIN temp.selected_go_context_source_files AS provider
  ON provider.context_id = imports.context_id
 AND provider.package_id = imports.target_package_id
JOIN main.go_package_instances AS target_package
  ON target_package.context_id=provider.context_id AND target_package.package_id=provider.package_id
 AND (provider.source_role='go' OR (provider.source_role='test' AND target_package.for_test<>''))
JOIN temp.selected_resolution_mounts AS mounted
  ON mounted.file_version_id = provider.file_version_id
WHERE imports.context_id = ?1 AND imports.importer_package_id = ?2
  AND imports.import_role = ?3 AND imports.source_spelling = ?4
UNION ALL
SELECT placed.mount_ordinal, target_package.provider_provenance='source_inventory'
FROM main.go_package_imports AS imports
JOIN temp.selected_go_context_source_files AS provider
  ON provider.context_id = imports.context_id
 AND provider.package_id = imports.target_package_id
JOIN main.go_package_instances AS target_package
  ON target_package.context_id=provider.context_id AND target_package.package_id=provider.package_id
 AND (provider.source_role='go' OR (provider.source_role='test' AND target_package.for_test<>''))
JOIN temp.selected_go_transient_placements AS placed
  ON placed.file_version_id = provider.file_version_id
WHERE imports.context_id = ?1 AND imports.importer_package_id = ?2
  AND imports.import_role = ?3 AND imports.source_spelling = ?4
"#;

pub use brokk_bifrost_resolution::operation::go::GoPackageInventoryState;

pub(super) struct GoSelectedPackageInventory {
    package_complete: bool,
    package_evidence: String,
    pub(super) inventory: GoPackageInventoryState,
    unplaced_source: Option<String>,
}

#[derive(Clone)]
pub(crate) struct GoContextSelection {
    pub(crate) identity: super::super::GoContextIdentity,
    pub(super) evidence: String,
    global_gap_count: i64,
}

/// Whether the operation's Go mounts cover the active context's source files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoHierarchySelectionCoverage {
    Workspace,
    Partial,
}

impl GoHierarchySelectionCoverage {
    pub const fn incomplete_reason(self) -> Option<&'static str> {
        match self {
            Self::Workspace => None,
            Self::Partial => Some("selection does not cover workspace"),
        }
    }
}

pub(crate) const GO_HIERARCHY_SELECTION_COVERAGE_SQL: &str = r#"
-- Coverage compares the request with the whole non-ignored context inventory.
-- go_same_package's source_role IN ('go', ?3) rule filters visible peers for
-- the consumer; it does not restrict the inventory tested here.
WITH active(file_version_id) AS (
  SELECT source.file_version_id
  FROM temp.selected_go_context_source_files AS source
  WHERE source.context_id=?1 AND source.source_role<>'ignored'
), requested(file_version_id) AS (
  -- A keyed read per transient mount; a LEFT JOIN would materialize the view.
  SELECT COALESCE(mounted.file_version_id,
                  (SELECT placed.file_version_id
                   FROM temp.selected_go_transient_placements AS placed
                   WHERE placed.mount_ordinal=mounted.mount_ordinal))
  FROM temp.selected_resolution_scope_mounts AS scope
  JOIN temp.selected_resolution_mounts AS mounted ON mounted.mount_ordinal=scope.mount_ordinal
  WHERE mounted.storage_language='go'
)
SELECT NOT EXISTS(SELECT file_version_id FROM active EXCEPT SELECT file_version_id FROM requested)
   AND NOT EXISTS(SELECT file_version_id FROM requested EXCEPT SELECT file_version_id FROM active)
"#;

// A transient return value: the ready payload is moved out immediately, so
// boxing it would add an allocation to every context read.
#[allow(clippy::large_enum_variant)]
#[doc(hidden)]
pub enum GoDotImportContext {
    Ready {
        context: SelectedResolutionContextSet,
        inventory: GoPackageInventoryState,
    },
    Unavailable,
    Cancelled,
}

impl SelectedResolutionOperation<'_, '_> {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_resolve_reference_in_world_for_test(
        &self,
        context_id: i64,
        world: crate::analyzer::resolution::go_external_authority::GoBuildWorld,
        caller_path: &str,
        span: std::ops::Range<usize>,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<SemanticId>>> {
        let Some(selection) =
            go_read_or!(self.select_go_world(context_id, world, cancellation), None)
        else {
            return Ok(None);
        };
        let _guard = self.enter_go_world(selection);
        self.go_resolve_reference_in_caller_for_test(
            context_id,
            caller_path,
            span.start,
            span.end,
            cancellation,
        )
    }

    /// Failure metadata is independent of whether package membership admits a file.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_domain_discovery_failure(
        &self,
        context_id: i64,
    ) -> Result<Option<super::graph_stage::GraphDomainDiscoveryFailure>> {
        self.ready
            .inventory
            .connection()
            .prepare_cached(DOMAIN_DISCOVERY_FAILURE_SQL)?
            .query_row([context_id], |row| {
                Ok(super::graph_stage::GraphDomainDiscoveryFailure {
                    domain_dir: row.get(0)?,
                    gowork_path: row.get(1)?,
                    discovery_error: row.get(2)?,
                })
            })
            .optional()
            .map_err(Into::into)
    }

    /// Report the Go tool's errors for failed imports of these callers. A
    /// package elsewhere in the domain must not open an unrelated rooted graph.
    /// These are discovery failures, even though Go returned partial JSON and
    /// the graph can still retain the callers' proven same-package edges.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_import_discovery_failures(
        &self,
        context_id: i64,
        caller_files: &[ProjectFile],
    ) -> Result<Vec<super::graph_stage::GraphDomainDiscoveryFailure>> {
        let paths = caller_files
            .iter()
            .map(crate::path_utils::rel_path_string)
            .collect::<Vec<_>>();
        let paths = serde_json::to_string(&paths).expect("caller paths are JSON strings");
        let mut statement = self
            .ready
            .inventory
            .connection()
            .prepare_cached(GO_IMPORT_DISCOVERY_FAILURES_SQL)?;
        Ok(statement
            .query_map(rusqlite::params![context_id, paths], |row| {
                Ok(super::graph_stage::GraphDomainDiscoveryFailure {
                    domain_dir: row.get(0)?,
                    gowork_path: row.get(1)?,
                    discovery_error: row.get(2)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Select the publication(s) containing this workspace source at R.
    /// Results and bound identities live only for this request.
    #[doc(hidden)]
    pub fn go_contexts_for_file(
        &self,
        base: &[u8; 32],
        path: &str,
    ) -> Result<Vec<(super::super::GoContextIdentity, [u8; 32])>> {
        self.bound_go_contexts_for_file(
            base,
            path,
            super::super::go_package_context::CONTEXTS_FOR_FILE_SQL,
        )
    }

    /// The one context that owns this workspace source: its package belongs
    /// to one of the context's main modules.
    #[doc(hidden)]
    pub fn go_context_for_file(
        &self,
        base: &[u8; 32],
        path: &str,
    ) -> Result<Option<super::super::GoContextIdentity>> {
        let mut contexts = self.bound_go_contexts_for_file(
            base,
            path,
            super::super::go_package_context::OWNER_CONTEXT_FOR_FILE_SQL,
        )?;
        assert!(
            contexts.len() <= 1,
            "one workspace source belongs to one discovery domain: {contexts:?}"
        );
        Ok(contexts.pop().map(|(context, _)| context))
    }

    /// Select the immutable Go profile on this operation, including worker readers.
    pub fn initialize_go_base_profile(&self, base: &[u8; 32]) {
        if let Some(previous) = self.ready.go_base_profile.get() {
            assert_eq!(previous, *base, "one request uses one Go base profile");
        } else {
            self.ready.go_base_profile.set(Some(*base));
        }
    }

    /// Run one file-to-context lookup at the request's snapshot and bind every
    /// returned publication for this request.
    fn bound_go_contexts_for_file(
        &self,
        base: &[u8; 32],
        path: &str,
        sql: &'static str,
    ) -> Result<Vec<(super::super::GoContextIdentity, [u8; 32])>> {
        let Some(snapshot) = self.captured_input.snapshots().get("go") else {
            return Ok(Vec::new());
        };
        self.initialize_go_base_profile(base);
        let contexts = read_placement_rows(
            &self.ready.inventory,
            sql,
            rusqlite::params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
                base,
                super::super::go_package_context::derivation_identity(),
                path
            ],
            |row: &rusqlite::Row<'_>| {
                Ok(super::super::go_package_context::context_for_file_row(
                    row, snapshot,
                )?)
            },
        )?;
        for (context, _) in &contexts {
            self.bind_go_context_publication(context.clone());
        }
        Ok(contexts)
    }

    /// Compose only source-owned dot-import demands for one selected file.
    /// Named qualifiers and same-package continuation have separate binding
    /// rules and are not claimed by this operation.
    #[doc(hidden)]
    pub fn go_dot_import_context(
        &self,
        context_id: i64,
        caller_path: &str,
        source_role: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoDotImportContext> {
        assert!(matches!(source_role, "go" | "test" | "xtest"));
        if cancellation.is_cancelled() {
            return Ok(GoDotImportContext::Cancelled);
        }
        let Some(selection) = go_read_or!(
            self.go_context_selection(context_id, source_role, cancellation),
            GoDotImportContext::Cancelled
        ) else {
            return Ok(GoDotImportContext::Unavailable);
        };
        let outcome = self.go_dot_import_context_for_selection(
            context_id,
            caller_path,
            source_role,
            &selection,
            cancellation,
        )?;
        if let GoDotImportContext::Ready { inventory, .. } = &outcome {
            self.record_go_package_inventory_state(inventory);
        }
        Ok(outcome)
    }

    pub(super) fn go_context_selection(
        &self,
        context_id: i64,
        source_role: &str,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<GoContextSelection>, super::go_world::GoReadError> {
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        // The selection is a constant of this operation (its workspace
        // revision and the Go head are fixed for the request) but reading it
        // scans the publication's whole gap list, so a request that prepares
        // hundreds of files must not repeat it per file.
        let memo_key = (context_id, source_role.to_owned());
        if let Some(selection) = self.go_context_selections.borrow().get(&memo_key) {
            return Ok(selection.clone());
        }
        let selection = self.read_go_context_selection(context_id, source_role, cancellation)?;
        self.go_context_selections
            .borrow_mut()
            .insert(memo_key, selection.clone());
        Ok(selection)
    }

    /// The context helper fixes the same generation and revision used by the
    /// selected source-file view; this adds no second context inventory read.
    pub fn go_hierarchy_selection_coverage(
        &self,
        context_id: i64,
        source_role: &str,
        cancellation: &CancellationToken,
    ) -> Result<GoHierarchySelectionCoverage> {
        Ok(go_read_or_error!(self.go_selection_coverage(
            context_id,
            source_role,
            cancellation
        )))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(super) fn go_selection_coverage(
        &self,
        context_id: i64,
        source_role: &str,
        cancellation: &CancellationToken,
    ) -> std::result::Result<GoHierarchySelectionCoverage, super::go_world::GoReadError> {
        let Some(_selection) = self.go_context_selection(context_id, source_role, cancellation)?
        else {
            return Ok(GoHierarchySelectionCoverage::Partial);
        };
        let complete: bool = self
            .ready
            .inventory
            .connection()
            .prepare_cached(GO_HIERARCHY_SELECTION_COVERAGE_SQL)
            .map_err(StoreError::from)?
            .query_row(rusqlite::params![context_id], |row| row.get(0))
            .map_err(StoreError::from)?;
        #[cfg(test)]
        super::go_world::cancel_at("coverage");
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        Ok(if complete {
            GoHierarchySelectionCoverage::Workspace
        } else {
            GoHierarchySelectionCoverage::Partial
        })
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn read_go_context_selection(
        &self,
        context_id: i64,
        source_role: &str,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<GoContextSelection>, super::go_world::GoReadError> {
        let connection = self.ready.inventory.connection();
        let selected = connection
            .prepare_cached(CONTEXT_SELECTION)
            .map_err(StoreError::from)?
            .query_row(
                rusqlite::params![
                    context_id,
                    super::super::go_package_context::derivation_identity(),
                    source_role,
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(StoreError::from)?;
        #[cfg(test)]
        super::go_world::cancel_at("selection");
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        let Some((evidence, global_gap_count, selection_id, digest, revision)) = selected else {
            return Ok(None);
        };
        let publication = super::super::GoContextIdentity {
            revision,
            selection_id,
            context_id,
            publication_digest: digest
                .try_into()
                .map_err(|_| StoreError::corrupt("Go publication digest must have 32 bytes"))?,
        };
        self.bind_go_context_publication(publication.clone());
        Ok(Some(GoContextSelection {
            identity: publication,
            evidence,
            global_gap_count,
        }))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(super) fn go_dot_import_context_for_selection(
        &self,
        context_id: i64,
        caller_path: &str,
        source_role: &str,
        selection: &GoContextSelection,
        cancellation: &CancellationToken,
    ) -> Result<GoDotImportContext> {
        if cancellation.is_cancelled() {
            return Ok(GoDotImportContext::Cancelled);
        }
        let connection = self.ready.inventory.connection();
        let Some(source) = go_read_or!(
            self.go_mount_for_path(caller_path, cancellation),
            GoDotImportContext::Cancelled
        ) else {
            return Ok(GoDotImportContext::Unavailable);
        };
        let source_record = self
            .ready
            .inventory
            .mount_record_by_ordinal(source.ordinal())?;
        // An unsaved replacement whose membership inputs changed has no
        // selected placement; its disk predecessor cannot authorize it.
        let Some(file_version) = go_read_or!(
            self.ready
                .go_placement_version(&source_record, cancellation),
            GoDotImportContext::Cancelled
        ) else {
            return Ok(GoDotImportContext::Unavailable);
        };
        let Some(package_id) = go_read_or!(
            self.go_selected_package_id(context_id, file_version, source_role, cancellation),
            GoDotImportContext::Cancelled
        ) else {
            return Ok(GoDotImportContext::Unavailable);
        };
        let Some(GoSelectedPackageInventory {
            package_complete,
            package_evidence,
            inventory,
            unplaced_source,
        }) = self.go_package_inventory_for_selected_package(
            context_id,
            package_id,
            &source_record,
            cancellation,
        )?
        else {
            return Ok(GoDotImportContext::Cancelled);
        };
        let identities = self.ready.context_identities.clone();
        let mut reasons = Vec::new();
        let (source_inventory, caller_rel_path, has_build_directive): (bool, String, bool) =
            connection
                .prepare_cached(SOURCE_INVENTORY_CALLER_BUILD_CONSTRAINTS_SQL)?
                .query_row(
                    rusqlite::params![context_id, package_id, file_version],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )?;
        if source_role == "ignored" {
            // The selected configuration excludes this caller. Answering
            // against the production package and the caller alone is a
            // best-effort view of a build that does not compile it, so it
            // cannot be complete (#20492).
            const NAME: &str = "GoIgnoredCallerExcluded";
            let evidence = format!(
                "Go file {caller_rel_path:?} is excluded from its package by the selected build configuration"
            );
            let mut hash = CanonicalHasher::new(b"bifrost-go-ignored-caller-excluded:v1");
            hash.field("context", &context_id.to_le_bytes());
            hash.field("package", &package_id.to_le_bytes());
            hash.field("evidence", evidence.as_bytes());
            reasons.push(identities.named_semantic(
                hash.finish(),
                NAME,
                crate::analyzer::resolution::ReasonDeterminism::RequestPinned {
                    inputs: "selected Go context, caller package placement and caller source role",
                },
                &evidence,
            ));
        } else if source_inventory
            && brokk_bifrost_go::packages::source_path_has_build_constraints(
                std::path::Path::new(&caller_rel_path),
                has_build_directive,
            )
        {
            // Source inventory places every constrained file because no Go
            // tool selection exists (discovery failed or is disabled). Whether
            // the selected configuration compiles this caller is unknown, so
            // its answers cannot be complete (#9869). Unconstrained callers
            // are compiled under every selection and keep exact answers.
            let evidence = format!(
                "Go file {caller_rel_path:?} has build constraints, but its package has no Go-tool build selection"
            );
            let mut hash = CanonicalHasher::new(b"bifrost-go-file-build-selection-unavailable:v1");
            hash.field("context", &context_id.to_le_bytes());
            hash.field("evidence", evidence.as_bytes());
            reasons.push(identities.named_unaudited_semantic(
                hash.finish(),
                brokk_bifrost_store_api::resolution::FrozenLabel::GoFileBuildSelectionUnavailable,
                &evidence,
            ));
        }
        if selection.global_gap_count != 0 {
            let mut hash = CanonicalHasher::new(b"bifrost-go-context-incomplete:v1");
            hash.field("context", &context_id.to_le_bytes());
            hash.field("evidence", selection.evidence.as_bytes());
            reasons.push(identities.named_unaudited_semantic(
                hash.finish(),
                brokk_bifrost_store_api::resolution::FrozenLabel::GoContextIncomplete,
                &selection.evidence,
            ));
        }
        if !package_complete {
            let mut hash = CanonicalHasher::new(b"bifrost-go-package-incomplete:v1");
            hash.field("context", &context_id.to_le_bytes());
            hash.field("package", &package_id.to_le_bytes());
            hash.field("evidence", package_evidence.as_bytes());
            reasons.push(identities.named_unaudited_semantic(
                hash.finish(),
                brokk_bifrost_store_api::resolution::FrozenLabel::GoPackageIncomplete,
                &package_evidence,
            ));
        }
        if let Some(path) = unplaced_source {
            let evidence = format!(
                "unsaved Go source {path:?} has no proven placement in the caller package directory"
            );
            let mut hash = CanonicalHasher::new(b"bifrost-go-transient-placement-unproven:v2");
            hash.field("context", &context_id.to_le_bytes());
            hash.field("package", &package_id.to_le_bytes());
            hash.field("evidence", evidence.as_bytes());
            reasons.push(identities.named_unaudited_semantic(
                hash.finish(),
                brokk_bifrost_store_api::resolution::FrozenLabel::GoTransientPlacementUnproven,
                &evidence,
            ));
        }
        let completion = if reasons.is_empty() {
            ResolutionCompletion::Complete
        } else {
            ResolutionCompletion::incomplete(
                reasons
                    .iter()
                    .map(|&reason| ResolutionIncompleteReason::UnsupportedSemantic(reason)),
            )
        };
        let lexical = self.ready.lexical_source();
        let witness = go_read_or!(
            self.go_world_witness(context_id, source.ordinal(), cancellation),
            GoDotImportContext::Cancelled
        );
        let authority = super::go_named::GoImportAuthority::new(
            source.ordinal(),
            context_id,
            file_version,
            source_role,
            witness,
        );
        if !self.go_import_inputs_loaded(&authority)
            && !self.load_go_import_inputs(
                context_id,
                &[(
                    source.ordinal(),
                    file_version,
                    source_role,
                    authority.clone(),
                )],
                cancellation,
            )?
        {
            return Ok(GoDotImportContext::Cancelled);
        }
        let bridges = match drive_root_imports(
            &self.ready,
            &GoDotImportRules {
                operation: self,
                source: &source,
                lexical: &lexical,
                context_id,
                package_id,
                file_version,
                source_role,
                completion: &completion,
            },
            cancellation,
        )? {
            RootBridgeStep::Ready(bridges) => bridges,
            RootBridgeStep::Unavailable => return Ok(GoDotImportContext::Unavailable),
            RootBridgeStep::Cancelled => return Ok(GoDotImportContext::Cancelled),
        };
        #[cfg(test)]
        super::go_world::cancel_at("dot-targets");
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Ok(GoDotImportContext::Cancelled);
        }
        let mount = SelectedResolutionMountContext::new(
            source.ordinal(),
            source.fragment(),
            Language::Go,
            bridges,
            completion,
        )?;
        let mounts = self.mount_table();
        let context = SelectedResolutionContextSet::new(
            identities,
            vec![mount],
            mounts.mount_count(),
            &selected_mount_lookup(mounts),
        )?;
        Ok(GoDotImportContext::Ready {
            context: reasons.into_iter().fold(
                context,
                SelectedResolutionContextSet::with_context_owned_inventory_reason,
            ),
            inventory,
        })
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_root_import_terminal_targets(
        &self,
        blob_id: i64,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<SharedNameId>>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let connection = self.ready.inventory.connection();
        let names = self.ready.shared_names();
        let mut targets = Vec::new();
        let mut statement = connection.prepare_cached(GO_ROOT_IMPORT_TERMINAL_TARGETS)?;
        let mut rows = statement.query([blob_id])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let persisted = SharedNameId::interned(row.get(0)?);
            targets.push(names.from_persisted(persisted));
        }
        Ok(Some(targets))
    }

    /// Read the exact selected package, including a ForTest instance whose
    /// ordinary Go files also occur in the normal package. Source role alone
    /// cannot choose the inventory of an imported package.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub(super) fn go_package_inventory_for_selected_package(
        &self,
        context_id: i64,
        package_id: i64,
        source_record: &crate::analyzer::store::resolution_selection::SelectedResolutionMountRecord,
        cancellation: &CancellationToken,
    ) -> Result<Option<GoSelectedPackageInventory>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let connection = self.ready.inventory.connection();
        let (package_complete, package_evidence, source_inventory): (bool, String, bool) = connection
            .prepare_cached(
                "SELECT complete, json(gaps), provider_provenance='source_inventory' FROM main.go_package_instances
                 WHERE context_id=?1 AND package_id=?2",
            )?
            .query_row(rusqlite::params![context_id, package_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()?
            .ok_or_else(|| StoreError::corrupt("selected Go caller package disappeared"))?;
        self.go_candidate_builds
            .borrow_mut()
            .source_inventory
            .insert((context_id, package_id), source_inventory);
        let caller_directory =
            std::path::Path::new(source_record.persisted_relative_path()).parent();
        let mut unplaced_sources = connection.prepare_cached(UNPLACED_TRANSIENT_SOURCES)?;
        let mut rows = unplaced_sources.query([])?;
        let mut unplaced_source = None;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let path: String = row.get(0)?;
            if std::path::Path::new(&path).parent() == caller_directory {
                unplaced_source = Some(path);
                break;
            }
        }
        drop(rows);
        drop(unplaced_sources);
        let package_inventory_complete = package_complete && unplaced_source.is_none();
        let mut package_fragments = vec![source_record.fragment_id()];
        let mut statement = connection.prepare_cached(PACKAGE_SOURCE_MOUNTS)?;
        let mut rows = statement.query(rusqlite::params![context_id, package_id])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let ordinal = SelectedResolutionMountOrdinal::new(row.get(0)?);
            package_fragments.push(self.mount_table().mount_by_ordinal(ordinal)?.fragment());
        }
        drop(rows);
        drop(statement);
        #[cfg(test)]
        super::go_world::cancel_at("inventory");
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Ok(None);
        }
        package_fragments.sort_unstable();
        package_fragments.dedup();
        let inventory = GoPackageInventoryState {
            complete: package_inventory_complete,
            fragments: package_fragments
                .into_iter()
                .map(|fragment| (fragment, package_inventory_complete))
                .collect(),
        };
        Ok(Some(GoSelectedPackageInventory {
            package_complete,
            package_evidence,
            inventory,
            unplaced_source,
        }))
    }

    pub(super) fn record_go_package_inventory_state(&self, inventory: &GoPackageInventoryState) {
        let mut changed = false;
        let mut complete = self.ready.go_package_inventory_complete.borrow_mut();
        let next = Some(complete.unwrap_or(false) || inventory.complete);
        if *complete != next {
            *complete = next;
            changed = true;
        }
        drop(complete);
        let mut fragments = self.ready.go_package_inventory_fragments.borrow_mut();
        for (&fragment, &is_complete) in &inventory.fragments {
            match fragments.entry(fragment) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(is_complete);
                    changed = true;
                }
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    let next = *entry.get() && is_complete;
                    if *entry.get() != next {
                        entry.insert(next);
                        changed = true;
                    }
                }
            }
        }
        drop(fragments);
        if changed
            && self
                .ready
                .go_definition_contexts
                .borrow()
                .partial_inventory_depth
                == 0
        {
            self.go_prepared_contexts.invalidate_blueprint_witnesses();
        }
    }

    /// Completion of one Go import spelling of a mounted file, from the file's
    /// selected import rows. Loads them as a one-element batch when no
    /// prefetch has; `None` means cancelled.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn go_import_completion(
        &self,
        context_id: i64,
        mount: SelectedResolutionMountOrdinal,
        file_version: i64,
        source_role: &str,
        spelling: &str,
        base_completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> Result<Option<ResolutionCompletion>> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let witness = go_read_or!(self.go_world_witness(context_id, mount, cancellation), None);
        let authority = super::go_named::GoImportAuthority::new(
            mount,
            context_id,
            file_version,
            source_role,
            witness,
        );
        if !self.go_import_inputs_loaded(&authority)
            && !self.load_go_import_inputs(
                context_id,
                &[(mount, file_version, source_role, authority.clone())],
                cancellation,
            )?
        {
            return Ok(None);
        }
        let row = self.go_import_row(&authority, spelling);
        Ok(Some(self.go_import_completion_for(
            context_id,
            file_version,
            source_role,
            spelling,
            row.as_ref(),
            base_completion,
        )))
    }

    /// The completion a selected import row states; a spelling without a row
    /// is incomplete.
    pub(super) fn go_import_completion_for(
        &self,
        context_id: i64,
        file_version: i64,
        source_role: &str,
        spelling: &str,
        selected: Option<&super::go_named::GoFileImportRow>,
        base_completion: &ResolutionCompletion,
    ) -> ResolutionCompletion {
        if selected.is_some_and(|row| row.complete) {
            return base_completion.clone();
        }
        let evidence = selected.map_or_else(
            || format!("missing selected Go import row for {source_role}:{spelling}"),
            |row| row.gaps.clone(),
        );
        let mut hash = CanonicalHasher::new(b"bifrost-go-import-incomplete:v1");
        hash.field("context", &context_id.to_le_bytes());
        hash.field("file-version", &file_version.to_le_bytes());
        hash.field("role", source_role.as_bytes());
        hash.field("spelling", spelling.as_bytes());
        hash.field("evidence", evidence.as_bytes());
        let reason = self.ready.context_identities.named_unaudited_semantic(
            hash.finish(),
            brokk_bifrost_store_api::resolution::FrozenLabel::GoImportIncomplete,
            &evidence,
        );
        base_completion.combine(&ResolutionCompletion::incomplete([
            ResolutionIncompleteReason::UnsupportedSemantic(reason),
        ]))
    }
}

pub(crate) const GO_IMPORT_DISCOVERY_FAILURES_SQL: &str = r#"
SELECT DISTINCT selection.domain_dir, selection.gowork_path,
       json_extract(error.value, '$.evidence.error')
FROM json_each(?2) requested
CROSS JOIN temp.selected_resolution_mounts mounted
  ON mounted.storage_language='go' AND mounted.persisted_relative_path=requested.value
 AND NOT EXISTS(SELECT 1 FROM temp.selected_resolution_overlay_masks mask
                WHERE mask.masked_file_version_id=mounted.file_version_id)
CROSS JOIN main.source_imports source_import ON source_import.blob_id=mounted.blob_id
CROSS JOIN main.go_package_files source ON source.rel_path=requested.value
CROSS JOIN main.go_package_instances caller
  ON caller.package_id=source.package_id AND caller.context_id=?1
 AND ((source.source_role='go' AND caller.for_test='')
   OR (source.source_role IN ('test','xtest') AND caller.for_test<>'')
   OR (source.source_role='test' AND caller.for_test='' AND caller.complete=0
       AND NOT EXISTS(SELECT 1 FROM main.go_package_files test_source
         JOIN main.go_package_instances test_package ON test_package.package_id=test_source.package_id
         WHERE test_package.context_id=caller.context_id AND test_source.rel_path=source.rel_path
           AND test_source.source_role='test' AND test_package.for_test<>''))
   OR (source.source_role IN ('test','xtest') AND caller.provider_provenance='source_inventory'))
CROSS JOIN main.go_package_imports imported
  ON imported.context_id=caller.context_id AND imported.importer_package_id=caller.package_id
 AND imported.import_role=source.source_role AND imported.complete=0
 AND imported.source_spelling=(
   SELECT group_concat(segment.segment, '/' ORDER BY segment.ordinal)
   FROM main.source_import_segments segment
   WHERE segment.blob_id=source_import.blob_id AND segment.import_id=source_import.import_id)
CROSS JOIN main.go_package_instances provider
  ON provider.context_id=imported.context_id AND provider.package_id=imported.target_package_id
CROSS JOIN main.go_context_publications publication ON publication.context_id=caller.context_id
CROSS JOIN main.go_context_selections selection ON selection.selection_id=publication.selection_id
CROSS JOIN json_each(provider.gaps) error
WHERE json_extract(error.value, '$.code')='tool_package_error'
ORDER BY selection.domain_dir, selection.gowork_path, json_extract(error.value, '$.evidence.error')
"#;

/// Whether a caller's package came from source inventory, with the caller's
/// path and whether its source carries a build directive. Filename GOOS/GOARCH
/// suffixes are read from the path by the caller.
const SOURCE_INVENTORY_CALLER_BUILD_CONSTRAINTS_SQL: &str = r#"
SELECT package.provider_provenance='source_inventory', file.rel_path,
       COALESCE(manifest.has_build_constraints, 0)
FROM main.go_package_instances AS package
CROSS JOIN main.workspace_file_versions AS file
LEFT JOIN main.blobs AS blob
  ON blob.blob_oid=file.blob_oid AND blob.lang=file.lang AND blob.parse_variant=x''
 AND blob.generation=file.generation
LEFT JOIN main.source_go_manifests AS manifest ON manifest.blob_id=blob.id
WHERE package.context_id=?1 AND package.package_id=?2 AND file.file_version_id=?3
"#;

pub(crate) const DOMAIN_DISCOVERY_FAILURE_SQL: &str = r#"
SELECT s.domain_dir, s.gowork_path, json_extract(gap.value, '$.evidence')
FROM go_context_publications c JOIN go_context_selections s ON s.selection_id=c.selection_id,
     json_each(c.gaps) gap
WHERE c.context_id=?1 AND c.complete=0
  AND json_extract(gap.value, '$.code')='domain_discovery_failed'
  AND EXISTS(SELECT 1 FROM go_package_instances p WHERE p.context_id=c.context_id
             AND p.provider_provenance='source_inventory')
LIMIT 1
"#;

/// Exact context reads owned by ReadySelectedResolution, never by its retained
/// selection. Scope and stage changes replace the ordinal-indexed answers.
#[derive(Clone, Copy, PartialEq, Eq)]
struct GoDefinitionContextAuthority {
    scope: [u8; 32],
    stage: (u64, u64),
    base_profile: [u8; 32],
    world: Option<crate::analyzer::resolution::go_external_authority::GoBuildWorld>,
}

type GoTopLevelWorldKey = (i64, u32, String, [u8; 32], (u64, u64));
type GoTopLevelWorldValue = (
    crate::analyzer::resolution::go_external_authority::GoBuildWorld,
    i64,
);
type GoWorldInventory = (Option<bool>, HashMap<BindingFragmentId, bool>);

#[derive(Default)]
pub(super) struct GoDefinitionContextMemo {
    pub(super) active_world: Option<std::sync::Arc<super::go_world::GoBuildWorldSelection>>,
    pub(super) default_world_key: Option<super::go_world::GoWorldMemoKey>,
    pub(super) active_world_keys: Vec<super::go_world::GoWorldMemoKey>,
    pub(super) partial_inventory_depth: usize,
    pub(super) partial_inventory: HashMap<super::go_world::GoPartialInventoryKey, GoWorldInventory>,
    pub(super) partial_inventory_order:
        std::collections::VecDeque<super::go_world::GoPartialInventoryKey>,
    pub(super) active_partial_keys: Vec<super::go_world::GoPartialInventoryKey>,
    pub(super) top_level_worlds: HashMap<GoTopLevelWorldKey, GoTopLevelWorldValue>,
    pub(super) production_versions: HashMap<
        (super::go_world::GoWorldMemoKey, i64),
        Option<crate::analyzer::resolution::go_external_authority::GoWorldPlacement>,
    >,
    pub(super) production_placements: HashMap<
        (super::go_world::GoWorldMemoKey, u32),
        (
            crate::analyzer::resolution::go_external_authority::GoDeclaringPackage,
            Option<crate::analyzer::resolution::go_external_authority::GoWorldPlacement>,
        ),
    >,
    pub(super) worlds: std::collections::VecDeque<(
        super::go_world::GoWorldMemoKey,
        std::sync::Arc<super::go_world::GoBuildWorldSelection>,
    )>,
    pub(super) world_inventory: HashMap<super::go_world::GoWorldMemoKey, GoWorldInventory>,
    pub(super) world_inventory_order: std::collections::VecDeque<super::go_world::GoWorldMemoKey>,
    authority: Option<GoDefinitionContextAuthority>,
    contexts: Vec<Option<Option<super::super::GoContextIdentity>>>,
    // Whether a caller context publishes a file. A context's package files are
    // written once, in the transaction that creates its id, so these answers
    // need no authority. Keyed by path because an ordinal changes with scope.
    caller_context_files: HashMap<i64, HashMap<String, bool>>,
}

#[cfg(any(test, feature = "test-support"))]
impl GoDefinitionContextMemo {
    pub(super) fn is_empty(&self) -> bool {
        self.active_world.is_none()
            && self.default_world_key.is_none()
            && self.active_world_keys.is_empty()
            && self.partial_inventory_depth == 0
            && self.partial_inventory.is_empty()
            && self.partial_inventory_order.is_empty()
            && self.active_partial_keys.is_empty()
            && self.top_level_worlds.is_empty()
            && self.production_placements.is_empty()
            && self.production_versions.is_empty()
            && self.worlds.is_empty()
            && self.world_inventory.is_empty()
            && self.authority.is_none()
            && self.contexts.is_empty()
            && self.caller_context_files.is_empty()
    }
}

impl super::super::resolution_typed::GoDefinitionContextBinder
    for super::ReadySelectedResolution<'_, '_>
{
    fn active_package(&self) -> Option<(i64, Option<&'static str>)> {
        self.go_active_package
            .get()
            .map(|(_, package, role)| (package, role))
    }

    fn active_world(
        &self,
    ) -> Option<(
        i64,
        crate::analyzer::resolution::go_external_authority::GoBuildWorld,
    )> {
        self.go_definition_contexts
            .borrow()
            .active_world
            .as_ref()
            .map(|world| (world.context_id, world.world))
    }

    fn world_package_members(
        &self,
        package_id: i64,
        cancellation: &CancellationToken,
    ) -> Option<Vec<SemanticId>> {
        self.record_go_world_scope();
        let memo = self.go_definition_contexts.borrow();
        let world = memo.active_world.as_ref()?;
        let members = world.complete_package_members(package_id)?;
        let mut result = Vec::with_capacity(members.len());
        for mount in members {
            if cancellation.is_cancelled() {
                return None;
            }
            result.push(SemanticId::local(*mount, 0));
        }
        Some(result)
    }

    fn selected_placement(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> std::result::Result<
        Option<crate::analyzer::resolution::go_external_authority::GoWorldPlacement>,
        super::go_world::GoReadError,
    > {
        if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        let world = self.go_definition_contexts.borrow().active_world.clone();
        let Some(world) = world else {
            return Ok(None);
        };
        let (declaring, placement) = self.go_world_mount(&world, ordinal.get(), cancellation)?;
        Ok(
            if matches!(
                declaring,
                crate::analyzer::resolution::go_external_authority::GoDeclaringPackage::Selected(_)
            ) {
                placement
            } else {
                None
            },
        )
    }

    fn declaring_package(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> std::result::Result<
        crate::analyzer::resolution::go_external_authority::GoDeclaringPackage,
        super::go_world::GoReadError,
    > {
        if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        let world = self.go_definition_contexts.borrow().active_world.clone();
        let Some(world) = world else {
            return Ok(crate::analyzer::resolution::go_external_authority::GoDeclaringPackage::Indeterminate);
        };
        Ok(self.go_world_mount(&world, ordinal.get(), cancellation)?.0)
    }

    fn production_placement(
        &self,
        context_id: i64,
        ordinal: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> std::result::Result<
        (
            crate::analyzer::resolution::go_external_authority::GoDeclaringPackage,
            Option<crate::analyzer::resolution::go_external_authority::GoWorldPlacement>,
        ),
        super::go_world::GoReadError,
    > {
        self.go_production_mount(context_id, ordinal.get(), cancellation)
    }

    // The caller has already selected this request's base profile. Candidate
    // declarations can belong to other domains under that same profile.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn bind_context(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
        path: &str,
        candidates: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<super::super::GoContextIdentity>, super::go_world::GoReadError>
    {
        if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        // A file that the caller's context publishes, in any of its package
        // variants, takes the caller's publication: that build is the authority
        // for this caller. A file outside the caller's context still needs its
        // owner publication to prove exclusion (for example, a Windows-only
        // Execute method in another module).
        if let Some((context_id, _, _)) = self.go_active_package.get() {
            let known = self
                .go_definition_contexts
                .borrow()
                .caller_context_files
                .get(&context_id)
                .and_then(|files| files.get(path).copied());
            let publishes = match known {
                Some(publishes) => publishes,
                None => {
                    let publishes = self
                        .inventory
                        .connection()
                        .prepare_cached(CALLER_CONTEXT_PUBLISHES_FILE)
                        .map_err(StoreError::from)?
                        .query_row(rusqlite::params![path, context_id], |row| {
                            row.get::<_, bool>(0)
                        })
                        .map_err(StoreError::from)?;
                    if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
                        return Err(super::go_world::GoReadError::Cancelled);
                    }
                    self.go_definition_contexts
                        .borrow_mut()
                        .caller_context_files
                        .entry(context_id)
                        .or_default()
                        .insert(path.to_owned(), publishes);
                    publishes
                }
            };
            if publishes {
                return Ok(Some(
                    self.go_publications
                        .borrow()
                        .get(&context_id)
                        .expect("the active Go package has a bound publication")
                        .clone(),
                ));
            }
        }
        let Some(snapshot) = self.snapshot("go") else {
            return Ok(None);
        };
        let base = self.go_base_profile.get().unwrap_or_else(|| {
            panic!("Go candidate participation requires a base profile: file={path}, candidates={candidates:?}")
        });
        let authority = GoDefinitionContextAuthority {
            scope: self.inventory.scope_identity(),
            stage: self.inventory.staged_read_epoch(),
            base_profile: base,
            world: self
                .go_definition_contexts
                .borrow()
                .active_world
                .as_ref()
                .map(|world| world.world),
        };
        {
            let mut memo = self.go_definition_contexts.borrow_mut();
            if memo.authority != Some(authority) {
                memo.authority = Some(authority);
                memo.contexts = vec![None; self.inventory.persisted_mount_count()];
            }
            if let Some(context) = &memo.contexts[ordinal.get() as usize] {
                return Ok(context.clone());
            }
        }
        let mut contexts =
            super::super::go_package_context::go_owner_context_for_definition_file_on(
                self.inventory.connection(),
                snapshot,
                &base,
                path,
            )?;
        #[cfg(test)]
        super::go_world::cancel_at("bind");
        if cancellation.is_cancelled() || self.inventory.selected_read_cancelled() {
            return Err(super::go_world::GoReadError::Cancelled);
        }
        assert!(
            contexts.len() <= 1,
            "one workspace source belongs to one discovery domain: {contexts:?}"
        );
        let context = contexts.pop().map(|(context, _)| context);
        if let Some(context) = &context {
            self.bind_go_context_publication(context.clone());
        }
        self.go_definition_contexts.borrow_mut().contexts[ordinal.get() as usize] =
            Some(context.clone());
        Ok(context)
    }
}

/// Source authority is loaded by the caller before the shared precheck.
struct GoDotImportRules<'a, 'store, 'input> {
    operation: &'a SelectedResolutionOperation<'store, 'input>,
    source: &'a SelectedResolutionOperationMount,
    lexical: &'a SelectedResolutionLexicalSource<'a, 'store>,
    context_id: i64,
    package_id: i64,
    file_version: i64,
    source_role: &'a str,
    completion: &'a ResolutionCompletion,
}

struct GoDotImportPreparation {
    recipes: Vec<ResolutionLookupSemanticRecipe>,
    demand_recipe: ResolutionLookupSemanticRecipe,
    targets: Vec<SelectedResolutionMountOrdinal>,
    gaps: HashMap<SelectedResolutionMountOrdinal, ResolutionCompletion>,
    import_completion: ResolutionCompletion,
}

impl<'store, 'input> RootImportRules for GoDotImportRules<'_, 'store, 'input> {
    type Prepared = GoDotImportPreparation;
    type Target = SelectedResolutionMountOrdinal;
    type TargetRules<'a>
        = GoDotTargetRules<'a, 'store, 'input>
    where
        Self: 'a;

    fn has_imports(&self) -> bool {
        // Only dot imports publish root import paths. Skip the root inventory
        // entirely for the common file without a dot import.
        self.operation
            .go_mount_has_dot_import(self.source.ordinal())
    }

    fn read_imports(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<RootBridgeStep<Vec<SelectedRootPathHalf>>> {
        let (halves, outcome) = self.operation.read_root_inventory(
            RootHalfRequest::Imports(&[self.source.ordinal()]),
            cancellation,
        )?;
        Ok(if outcome.is_cancelled() {
            RootBridgeStep::Cancelled
        } else {
            RootBridgeStep::Ready(halves)
        })
    }

    fn prepare(
        &self,
        import: &SelectedRootPathHalf,
        cancellation: &CancellationToken,
    ) -> Result<RootBridgeStep<Self::Prepared>> {
        let SelectedRootPathHalf::Import { route, demand, .. } = import else {
            unreachable!("import-only driver");
        };
        let mut semantics = route.to_vec();
        semantics.push(*demand);
        let requests = semantics
            .iter()
            .map(|&semantic| SelectedLookupRecipeRequest {
                fragment: self.source.fragment(),
                semantic,
            })
            .collect::<Vec<_>>();
        let Some(rows) =
            self.operation
                .read_context_recipes(self.lexical, &requests, cancellation, |_| {})?
        else {
            return Ok(RootBridgeStep::Cancelled);
        };
        let mut recipes = rows
            .into_iter()
            .map(|row| {
                row.ok_or_else(|| {
                    StoreError::corrupt("selected Go root lookup has no shared recipe")
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let demand_recipe = recipes.pop().expect("one import demand");
        let spelling = recipes
            .iter()
            .map(ResolutionLookupSemanticRecipe::spelling)
            .collect::<Vec<_>>()
            .join("/");
        let Some(import_completion) = self.operation.go_import_completion(
            self.context_id,
            self.source.ordinal(),
            self.file_version,
            self.source_role,
            &spelling,
            self.completion,
            cancellation,
        )?
        else {
            return Ok(RootBridgeStep::Cancelled);
        };
        // Preserve the unique mount order across ordinary and transient
        // placements. Only inventory providers need to prove participation.
        let rows = go_read_or!(
            self.operation.ready.go_selection::<GoDotImportTargets>(
                &(
                    self.context_id,
                    self.package_id,
                    self.source_role.to_owned(),
                    spelling
                ),
                cancellation,
            ),
            RootBridgeStep::Cancelled
        );
        let mut targets = Vec::new();
        let mut inventory = Vec::new();
        for (ordinal, source_inventory) in rows {
            let mount = SelectedResolutionMountOrdinal::new(ordinal);
            if targets.last() != Some(&mount) {
                targets.push(mount);
            }
            if source_inventory {
                inventory.push(mount);
            }
        }
        let Some(gaps) =
            self.operation
                .go_candidate_gaps(self.context_id, &inventory, cancellation)?
        else {
            return Ok(RootBridgeStep::Cancelled);
        };
        Ok(RootBridgeStep::Ready(GoDotImportPreparation {
            recipes,
            demand_recipe,
            targets,
            gaps,
            import_completion,
        }))
    }

    fn targets(&self, prepared: &Self::Prepared) -> Result<impl Iterator<Item = Self::Target>> {
        Ok(prepared.targets.iter().copied())
    }

    fn target_rules<'a>(
        &'a self,
        prepared: &'a Self::Prepared,
        target: Self::Target,
    ) -> Self::TargetRules<'a> {
        GoDotTargetRules {
            operation: self.operation,
            prepared,
            target,
        }
    }
}

struct GoDotTargetRules<'a, 'store, 'input> {
    operation: &'a SelectedResolutionOperation<'store, 'input>,
    prepared: &'a GoDotImportPreparation,
    target: SelectedResolutionMountOrdinal,
}

/// The target inventory has already proved exact package and source-role
/// authority. Admission compares the canonical import and export lookups.
struct GoDotRootBridgeRules<'a> {
    names: super::super::resolution::StoreSharedNames<'a>,
    target: SelectedResolutionMountOrdinal,
    route: &'a [ResolutionLookupSemanticRecipe],
    demand: &'a ResolutionLookupSemanticRecipe,
    completion: &'a ResolutionCompletion,
    target_gap: Option<&'a ResolutionCompletion>,
}

impl RootBridgeRules for GoDotRootBridgeRules<'_> {
    type Extra = ();
    type Admission = ();

    fn admit(
        &self,
        _operation: &ReadySelectedResolution<'_, '_>,
        pair: &RootBridgePair<'_, Self::Extra>,
        _cancellation: &CancellationToken,
    ) -> Result<Option<Self::Admission>> {
        let () = pair.extra;
        let SelectedRootPathHalf::Import { demand, .. } = pair.import_half else {
            unreachable!("dot imports use import halves")
        };
        let SelectedRootPathHalf::Export {
            identity,
            demand: export_demand,
            ..
        } = pair.export_half
        else {
            unreachable!("export-only visitor")
        };
        debug_assert_eq!(identity.fragment().ordinal(), self.target.get());
        Ok((export_demand == demand).then_some(()))
    }

    fn descriptor(
        &self,
        pair: &RootBridgePair<'_, Self::Extra>,
        (): Self::Admission,
    ) -> SelectedRootBridgeDescriptor {
        let SelectedRootPathHalf::Import {
            identity: source,
            token,
            anchor,
            anchor_semantic,
            ..
        } = pair.import_half
        else {
            unreachable!("dot imports use import halves")
        };
        let SelectedRootPathHalf::Export {
            identity,
            token: export_token,
            ..
        } = pair.export_half
        else {
            unreachable!("export-only visitor")
        };
        SelectedRootBridgeDescriptor::from_selected_path_tokens(
            source.fragment(),
            Language::Go,
            *token,
            *anchor,
            *anchor_semantic,
            identity.fragment(),
            Language::Go,
            *export_token,
            self.route.to_vec(),
            self.demand.clone(),
            self.demand.clone(),
            self.target_gap.map_or_else(
                || self.completion.clone(),
                |gap| self.completion.combine(gap),
            ),
        )
        .with_selected_export(&self.names, pair.export_half)
    }
}

impl<'a> RootTargetRules for GoDotTargetRules<'a, '_, '_> {
    type Exports = Vec<SelectedRootPathHalf>;
    type Bridges = GoDotRootBridgeRules<'a>;

    fn read_exports(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<RootBridgeStep<Self::Exports>> {
        let (exports, outcome) = self
            .operation
            .read_root_inventory(RootHalfRequest::Exports(&[self.target]), cancellation)?;
        Ok(if outcome.is_cancelled() {
            RootBridgeStep::Cancelled
        } else {
            RootBridgeStep::Ready(exports)
        })
    }

    fn bridge_rules(&mut self, _exports: &Self::Exports) -> Self::Bridges {
        GoDotRootBridgeRules {
            names: self.operation.ready.shared_names(),
            target: self.target,
            route: &self.prepared.recipes,
            demand: &self.prepared.demand_recipe,
            completion: &self.prepared.import_completion,
            target_gap: self.prepared.gaps.get(&self.target),
        }
    }

    fn pairs<'b>(
        &'b self,
        import: &'b SelectedRootPathHalf,
        exports: &'b Self::Exports,
        _rules: &'b Self::Bridges,
    ) -> impl Iterator<Item = RootBridgePair<'b, ()>> {
        // Demand equality deliberately stays in GoDotRootBridgeRules::admit.
        exports.iter().map(move |export_half| RootBridgePair {
            import_half: import,
            export_half,
            extra: (),
        })
    }
}
