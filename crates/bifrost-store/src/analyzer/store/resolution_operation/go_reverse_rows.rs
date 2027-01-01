//! Query-local Go reverse candidates from selected package rows and shared
//! reference lookup identities. Every row is provisional until the selected
//! Go forward operation confirms it.

use super::reverse_candidates::{
    ReverseCandidateKey, ReverseContextWitness, read_reverse_candidates,
    reverse_mount_inventory_completions,
};
use super::*;
use crate::analyzer::resolution::GoMethodSatisfaction;
use crate::analyzer::resolution::seam_profile::GoReverseFallbackCause;
use crate::analyzer::resolution::{
    LoweredSemanticRole, MAX_REFERENCE_SEEDS_PER_BATCH, ResolutionLookupSemanticRecipe,
    SelectedSemanticLocator, SharedNameInterner,
};
use crate::analyzer::store::resolution_operation::ConcreteFactOperationBlueprintConstruction;
use crate::analyzer::store::resolution_operation::native_units;
use crate::analyzer::store::selected_read::queries::go_world_reverse::go_file_mentions_name;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ALL_RESOLUTION_NAMESPACES, ResolutionNamespace, ResolutionSiteKind,
};
use brokk_bifrost_go::declarations::go_identifier_is_exported;
use rusqlite::{OptionalExtension, params};

#[cfg(any(test, feature = "test-support"))]
pub use crate::analyzer::store::selected_read::queries::go_world_reverse::{
    go_reverse_context_coverage_reads_for_test, go_reverse_sibling_membership_reads_for_test,
    reset_go_reverse_context_coverage_reads_for_test,
    reset_go_reverse_sibling_membership_reads_for_test, set_go_reverse_sibling_row_limit_for_test,
};

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static DISPATCH_WORLD_VISITS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    static CONTRACT_CLASSIFICATION_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static BOUND_WORLD_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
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

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_go_bound_world_visits_for_test() {
    BOUND_WORLD_VISITS.with(|v| v.set(0));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn go_bound_world_visits_for_test() -> usize {
    BOUND_WORLD_VISITS.with(|v| v.get())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn last_go_reverse_contract_classification_reads_for_test() -> usize {
    CONTRACT_CLASSIFICATION_READS.with(|reads| reads.get())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn go_reverse_dispatch_world_visits() -> (usize, usize) {
    DISPATCH_WORLD_VISITS.with(|v| v.get())
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum DispatchKey {
    Implementation(SemanticId),
    Contract(SemanticId, SemanticId),
}

#[derive(Clone)]
struct SharedWorldBundleKey(std::sync::Arc<[brokk_bifrost_resolution::operation::go::GoWorldKey]>);
impl PartialEq for SharedWorldBundleKey {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for SharedWorldBundleKey {}
impl std::hash::Hash for SharedWorldBundleKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(
            &(std::sync::Arc::as_ptr(&self.0)
                as *const brokk_bifrost_resolution::operation::go::GoWorldKey
                as usize),
            state,
        );
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "dispatch checks share the request budget and memo"
)]
fn go_reverse_matches_dispatch(
    operation: &SelectedResolutionOperation<'_, '_>,
    budget: &mut super::go_method_family::GoReverseProofBudget,
    memo: &mut HashMap<(DispatchKey, SharedWorldBundleKey), bool>,
    key: DispatchKey,
    worlds: Option<
        &std::collections::BTreeSet<brokk_bifrost_resolution::operation::go::GoWorldKey>,
    >,
    primary: brokk_bifrost_resolution::operation::go::GoWorldKey,
    additional: &std::sync::Arc<[brokk_bifrost_resolution::operation::go::GoWorldKey]>,
    cancellation: &CancellationToken,
) -> std::result::Result<Option<bool>, super::go_world::GoReadError> {
    let check = || {
        if cancellation.is_cancelled() || operation.ready.inventory.selected_read_cancelled() {
            Err(super::go_world::GoReadError::Cancelled)
        } else {
            Ok(())
        }
    };
    #[cfg(any(test, feature = "test-support"))]
    super::go_method_family::go_reverse_proof_cancel_boundary(
        operation,
        super::go_method_family::GoReverseProofCancelTarget::Enumeration,
    );
    check()?;
    if budget.is_exhausted() || !budget.try_charge_enumeration(1) {
        return Ok(None);
    }
    let Some(worlds) = worlds else {
        return Ok(Some(false));
    };
    if worlds.contains(&primary) {
        return Ok(Some(true));
    }
    if additional.is_empty() {
        return Ok(Some(false));
    }
    let memo_key = (key, SharedWorldBundleKey(additional.clone()));
    if let Some(&value) = memo.get(&memo_key) {
        return Ok(Some(value));
    }
    if budget.is_exhausted() {
        return Ok(None);
    }
    let from_witnesses = worlds.len() < additional.len();
    let iter: Box<dyn Iterator<Item = &_>> = if from_witnesses {
        Box::new(worlds.iter())
    } else {
        Box::new(additional.iter())
    };
    let mut matched = false;
    for world in iter {
        #[cfg(any(test, feature = "test-support"))]
        super::go_method_family::go_reverse_proof_cancel_boundary(
            operation,
            super::go_method_family::GoReverseProofCancelTarget::Enumeration,
        );
        check()?;
        if !budget.try_charge_enumeration(1) {
            return Ok(None);
        }
        #[cfg(any(test, feature = "test-support"))]
        DISPATCH_WORLD_VISITS.with(|v| {
            let (d, i) = v.get();
            v.set((d, i + 1));
        });
        if if from_witnesses {
            additional.binary_search(world).is_ok()
        } else {
            worlds.contains(world)
        } {
            matched = true;
            break;
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    super::go_method_family::go_reverse_proof_cancel_boundary(
        operation,
        super::go_method_family::GoReverseProofCancelTarget::RetainedWeight,
    );
    check()?;
    if !budget.try_charge_retained_weight(1) {
        return Ok(None);
    }
    memo.insert(memo_key, matched);
    Ok(Some(matched))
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

/// The target's package, the listed packages and the packages that import them.
fn go_reverse_importing_packages() -> String {
    format!(
        r#"WITH RECURSIVE target_package(package_id, tool_import_path, package_name) AS (
  SELECT package.package_id, package.tool_import_path, package.package_name
  FROM ({}) AS members
  JOIN main.go_package_instances AS package
    ON package.package_id=members.package_id
  WHERE members.context_id=?1 AND package.context_id=?1 AND members.file_version_id=?2 AND members.source_role<>'ignored'
    AND (?5=1 OR package.for_test='')
  UNION
  SELECT package.package_id,package.tool_import_path,package.package_name
  FROM main.go_package_instances AS package JOIN json_each(?6) AS family ON family.value=package.package_id
  WHERE package.context_id=?1
), visible_packages(package_id) AS (
  SELECT package_id FROM target_package
  UNION
  SELECT test_package.package_id
  FROM target_package AS target
  CROSS JOIN main.go_package_instances AS test_package INDEXED BY go_package_instances_for_test
    ON test_package.context_id=?1 AND test_package.for_test=target.tool_import_path
  WHERE test_package.context_id=?1 AND test_package.for_test<>'' AND ?5=1
    AND (?4=1 OR test_package.package_name=target.package_name)
  UNION
  SELECT imports.importer_package_id
  FROM main.go_package_imports AS imports INDEXED BY idx_go_package_imports_target
  JOIN visible_packages AS visible ON visible.package_id=imports.target_package_id
  WHERE imports.context_id=?1 AND ?4=1
)"#,
        super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
    )
}

// Admit source members before confirming candidates or their completeness.
// A go member stays in scope even when mounted in an augmented test variant.
fn go_reverse_candidate_sql(visible: &str, union: &str) -> String {
    let mentions_name = go_file_mentions_name!("=?3");
    format!(
        r#"{visible}, candidate_mounts(mount_ordinal, source_role, package_id, transient, summary_role) AS (
  SELECT mounted.mount_ordinal, members.source_role, package.package_id, 0,
         CASE WHEN package.for_test<>'' AND members.source_role='go'
              THEN CASE WHEN EXISTS (SELECT 1 FROM main.go_package_files AS role
                         WHERE role.package_id=package.package_id AND role.source_role='test')
                         AND NOT EXISTS (SELECT 1 FROM main.go_package_files AS role
                         WHERE role.package_id=package.package_id AND role.source_role='xtest') THEN 'test'
                        WHEN EXISTS (SELECT 1 FROM main.go_package_files AS role
                         WHERE role.package_id=package.package_id AND role.source_role='xtest')
                         AND NOT EXISTS (SELECT 1 FROM main.go_package_files AS role
                         WHERE role.package_id=package.package_id AND role.source_role='test') THEN 'xtest'
                        ELSE 'recompiled_go_only' END
              ELSE members.source_role END
  FROM visible_packages AS visible
  CROSS JOIN main.go_package_instances AS package
    ON package.context_id=?1 AND package.package_id=visible.package_id
  CROSS JOIN temp.selected_go_context_source_files AS members
    ON members.package_id=package.package_id
  JOIN temp.selected_resolution_mounts AS mounted
    ON mounted.file_version_id=members.file_version_id
  WHERE mounted.storage_language='go' AND members.source_role<>'ignored'
    AND (?5=1 OR (package.for_test='' AND members.source_role NOT IN ('test','xtest')))
  {union}
  SELECT placed.mount_ordinal, members.source_role, package.package_id, 1,
         CASE WHEN package.for_test<>'' AND members.source_role='go'
              THEN CASE WHEN EXISTS (SELECT 1 FROM main.go_package_files AS role
                         WHERE role.package_id=package.package_id AND role.source_role='test')
                         AND NOT EXISTS (SELECT 1 FROM main.go_package_files AS role
                         WHERE role.package_id=package.package_id AND role.source_role='xtest') THEN 'test'
                        WHEN EXISTS (SELECT 1 FROM main.go_package_files AS role
                         WHERE role.package_id=package.package_id AND role.source_role='xtest')
                         AND NOT EXISTS (SELECT 1 FROM main.go_package_files AS role
                         WHERE role.package_id=package.package_id AND role.source_role='test') THEN 'xtest'
                        ELSE 'recompiled_go_only' END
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
    AND (?5=1 OR (package.for_test='' AND members.source_role NOT IN ('test','xtest')))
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
CROSS JOIN temp.selected_resolution_mounts AS mounted
  ON mounted.mount_ordinal=candidate.mount_ordinal
JOIN main.go_package_instances AS package
  ON package.context_id=?1 AND package.package_id=candidate.package_id
WHERE mounted.storage_language='go'
  AND {mentions_name}"#
    )
}

pub(crate) static GO_REVERSE_CANDIDATE_SITES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        go_reverse_candidate_sql(&go_reverse_importing_packages(), "UNION")
    });
pub(crate) static GO_REVERSE_ADMITTED_CANDIDATE_SITES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        go_reverse_candidate_sql(
            "WITH visible_packages(package_id) AS (SELECT value FROM json_each(?6))",
            "UNION ALL",
        )
    });
/// Reads every package, including indexed files of a replaced or vendored
/// module that the context does not own.
pub(crate) static GO_REVERSE_EVERY_PACKAGE_CANDIDATE_SITES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        go_reverse_candidate_sql(
            "WITH visible_packages(package_id) AS (
  SELECT package_id FROM main.go_package_instances
  WHERE context_id=?1 AND (?5=1 OR for_test=''))",
            "UNION ALL",
        )
    });

impl SelectedResolutionOperation<'_, '_> {
    /// Whether a live context of another module lists every path. The answer
    /// then depends on those contexts, so this binds their publications.
    fn go_other_contexts_list(
        &self,
        context_id: i64,
        paths: Vec<String>,
        cancellation: &CancellationToken,
    ) -> std::result::Result<bool, super::go_world::GoReadError> {
        use crate::analyzer::store::selected_read::queries::go_world_reverse::{
            GoReverseSiblingMemberships, go_reverse_sibling_row_limit,
        };
        let (siblings, all_matched) = self.ready.go_selection::<GoReverseSiblingMemberships>(
            &(context_id, go_reverse_sibling_row_limit(), paths),
            cancellation,
        )?;
        let revision = self
            .ready
            .snapshot("go")
            .expect("selected Go snapshot")
            .revision;
        for (selection_id, sibling_context_id, publication_digest) in siblings {
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Err(super::go_world::GoReadError::Cancelled);
            }
            self.bind_go_context_publication(super::super::GoContextIdentity {
                revision,
                selection_id,
                context_id: sibling_context_id,
                publication_digest,
            });
        }
        Ok(all_matched)
    }

    /// Whether the candidate search over every production package can see each
    /// indexed file that might mention the name. Only a file that mentions it,
    /// or that was not fully read, matters. Such a file must have one
    /// production package, be excluded from the build, or belong to another
    /// module's context. A production package that lacks some of its source
    /// may compile a file that is not indexed, so the search cannot see it.
    fn go_production_search_sees_name(
        &self,
        context_id: i64,
        name: &str,
        cancellation: &CancellationToken,
    ) -> std::result::Result<bool, super::go_world::GoReadError> {
        use super::go_world::GoReadError;
        use crate::analyzer::resolution::go_external_authority::GoDeclaringPackage;
        use crate::analyzer::store::selected_read::queries::go::GoWorldProductionMount;
        use crate::analyzer::store::selected_read::queries::go_world_reverse::{
            GoReverseFilesToCheck, GoReverseUnsearchedCompiledPackageSource,
        };
        if self
            .ready
            .go_selection::<GoReverseUnsearchedCompiledPackageSource>(
                &(context_id, false),
                cancellation,
            )?
        {
            return Ok(false);
        }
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
        let identities = serde_json::to_string(&identities).expect("Go name ids serialize");
        let files = self
            .ready
            .go_selection::<GoReverseFilesToCheck>(&identities, cancellation)?;
        let lexical = self.ready.lexical_source();
        let mut unlisted = Vec::new();
        for (ordinal, path, mentions_name, certain) in files {
            let (package, placement) =
                self.ready
                    .go_production_mount(context_id, ordinal, cancellation)?;
            if package == GoDeclaringPackage::Excluded {
                continue;
            }
            // Few files record a gap, so only those need their own read.
            let readable = certain || {
                let fragment = self
                    .ready
                    .inventory
                    .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?
                    .fragment_id();
                reverse_mount_inventory_completions(&lexical, &[fragment], cancellation)?
                    .ok_or(GoReadError::Cancelled)?
                    == [ResolutionCompletion::Complete]
            };
            if readable && !mentions_name {
                continue;
            }
            match placement {
                // The candidate search reads this file.
                Some(_) if readable => {}
                Some(_) => return Ok(false),
                None => {
                    let ambiguous = !self
                        .ready
                        .go_selection::<GoWorldProductionMount>(
                            &(ordinal, context_id),
                            cancellation,
                        )?
                        .is_empty();
                    if ambiguous {
                        return Ok(false);
                    }
                    unlisted.push(path);
                }
            }
        }
        Ok(unlisted.is_empty()
            || self.go_other_contexts_list(context_id, unlisted, cancellation)?)
    }
}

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
  SELECT source_import.import_id,COALESCE(imports.state,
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
   AND (?1 IS NOT NULL OR overlay_import.complete=1)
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
  SELECT dot.import_id,dot.state,dot.dependency_unit_key AS unit_key,summary.summary_id,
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
       child.boundary,child.has_selected_sources,child.import_id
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
    AND ((role.value='go' AND package.for_test='') OR (role.value IN ('test','xtest') AND package.for_test<>''))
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
  WHERE ?3=1 AND versions.workspace_id=?6 AND versions.lang='go' AND versions.generation=?7
    AND versions.profile_digest=?10
    AND EXISTS(
      SELECT 1 FROM main.resolution_unit_summary_members AS member
      JOIN ({}) AS source
        ON source.context_id=?1 AND source.rel_path=member.rel_path
       AND source.source_role<>'ignored'
      WHERE member.summary_id=versions.summary_id)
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
  FROM visible_units AS visible NOT INDEXED
  CROSS JOIN main.resolution_unit_summary_versions AS versions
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
            OR NOT EXISTS(
              SELECT 1 FROM main.resolution_unit_summary_versions AS checked_versions
              CROSS JOIN main.resolution_unit_summaries AS checked_summary
                ON checked_summary.summary_id=checked_versions.summary_id
              WHERE checked_versions.workspace_id=?6 AND checked_versions.lang='go'
                AND checked_versions.generation=?7 AND checked_versions.profile_digest=?10
                AND checked_versions.unit_key=visible.unit_key AND checked_versions.valid_from<=?8
                AND (checked_versions.valid_until IS NULL OR ?8<checked_versions.valid_until)
                AND {}))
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
         CROSS JOIN target_units AS target NOT INDEXED ON (target.tool_import_path||'')=gap.subject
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
        ),
        go_live_child_sql(
            "checked_summary",
            "checked_versions",
            ["?6", "?7", "?8", "?9", "?11", "?10"]
        )
    )
}

#[derive(Default)]
struct GoVisibleNonmethodInventory {
    admitted: std::collections::BTreeSet<i64>,
    ordinary: std::collections::BTreeSet<i64>,
    tests: std::collections::BTreeMap<String, std::collections::BTreeSet<i64>>,
    queue: std::collections::VecDeque<i64>,
    complete: bool,
    unattested: bool,
}

impl GoVisibleNonmethodInventory {
    fn admit(&mut self, pid: i64, anchor: String) {
        if anchor.is_empty() {
            self.ordinary.insert(pid);
        } else {
            self.tests.entry(anchor).or_default().insert(pid);
        }
        if self.admitted.insert(pid) {
            self.queue.push_back(pid);
        }
    }
    fn json(&self) -> String {
        format!(
            "[{}]",
            self.admitted
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(",")
        )
    }
}

struct FrontierBudget {
    remaining: usize,
    exhausted: bool,
}
impl FrontierBudget {
    fn reserve_seek(&mut self, seeks: usize) -> bool {
        if self.exhausted || seeks > self.remaining {
            self.exhausted = true;
            false
        } else {
            self.remaining -= seeks;
            super::go_method_family::go_reverse_record_frontier(seeks);
            true
        }
    }
    fn limit(&self) -> i64 {
        self.remaining.saturating_add(1) as i64
    }
    fn charge_rows(&mut self, rows: usize) -> bool {
        super::go_method_family::go_reverse_record_frontier(rows);
        if rows > self.remaining {
            self.exhausted = true;
            false
        } else {
            self.remaining -= rows;
            true
        }
    }
}

fn go_reverse_visible_nonmethod_inventory(
    operation: &SelectedResolutionOperation<'_, '_>,
    context: i64,
    version: i64,
    exported: bool,
    cancellation: &CancellationToken,
) -> std::result::Result<GoVisibleNonmethodInventory, super::go_world::GoReadError> {
    use super::go_method_family::go_reverse_budget_limits;
    use super::go_world::GoReadError;
    use crate::analyzer::store::selected_read::queries::go_world_reverse::{
        GoReverseOwnTestPackages, GoReversePackageImporters, GoReversePackagesHaveUnattestedTests,
        GoReverseTargetPackages,
    };
    let mut result = GoVisibleNonmethodInventory {
        complete: true,
        ..Default::default()
    };
    let mut budget = FrontierBudget {
        remaining: go_reverse_budget_limits().2,
        exhausted: false,
    };
    let check = || {
        if cancellation.is_cancelled() || operation.ready.inventory.selected_read_cancelled() {
            Err(GoReadError::Cancelled)
        } else {
            Ok(())
        }
    };
    check()?;
    if !budget.reserve_seek(1) {
        result.complete = false;
        return Ok(result);
    }
    let rows = operation.ready.go_selection::<GoReverseTargetPackages>(
        &(context, version, budget.limit()),
        cancellation,
    )?;
    #[cfg(any(test, feature = "test-support"))]
    super::go_method_family::go_reverse_frontier_cancel_boundary(operation);
    check()?;
    if !budget.charge_rows(rows.len()) {
        result.complete = false;
        return Ok(result);
    }
    let mut seeds = std::collections::BTreeSet::new();
    for (pid, path, name, anchor, _provider) in rows {
        if let (Some(pid), Some(path), Some(name), Some(anchor)) = (pid, path, name, anchor) {
            seeds.insert((path, name));
            result.admit(pid, anchor);
        }
    }
    if result.admitted.is_empty() {
        result.complete = false;
    }
    for (path, name) in seeds {
        check()?;
        if !budget.reserve_seek(1) {
            break;
        }
        let rows = operation.ready.go_selection::<GoReverseOwnTestPackages>(
            &(context, path, budget.limit()),
            cancellation,
        )?;
        #[cfg(any(test, feature = "test-support"))]
        super::go_method_family::go_reverse_frontier_cancel_boundary(operation);
        check()?;
        if !budget.charge_rows(rows.len()) {
            break;
        }
        for (pid, anchor, package_name, has_test_role) in rows {
            if exported || (package_name == name && has_test_role) {
                result.admit(pid, anchor);
            }
        }
    }
    if exported && !budget.exhausted {
        while let Some(pid) = result.queue.pop_front() {
            check()?;
            if !budget.reserve_seek(1) {
                break;
            }
            let rows = operation.ready.go_selection::<GoReversePackageImporters>(
                &(context, pid, budget.limit()),
                cancellation,
            )?;
            #[cfg(any(test, feature = "test-support"))]
            super::go_method_family::go_reverse_frontier_cancel_boundary(operation);
            check()?;
            if !budget.charge_rows(rows.len()) {
                break;
            }
            for (pid, anchor) in rows {
                result.admit(pid, anchor);
            }
        }
    }
    if !budget.exhausted && result.complete && !result.ordinary.is_empty() {
        let role_count = if exported { 2 } else { 1 };
        let seeks = result.ordinary.len().saturating_mul(role_count);
        check()?;
        if !budget.reserve_seek(seeks) {
            result.complete = false;
        } else {
            let ids = format!(
                "[{}]",
                result
                    .ordinary
                    .iter()
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            );
            let roles = if exported {
                "[\"test\",\"xtest\"]"
            } else {
                "[\"test\"]"
            };
            result.unattested = operation
                .ready
                .go_selection::<GoReversePackagesHaveUnattestedTests>(
                    &(context, ids, roles.to_owned()),
                    cancellation,
                )?;
            #[cfg(any(test, feature = "test-support"))]
            super::go_method_family::go_reverse_frontier_cancel_boundary(operation);
            check()?;
        }
    }
    result.complete &= !budget.exhausted;
    check()?;
    Ok(result)
}

fn go_reverse_select_world_cached(
    operation: &SelectedResolutionOperation<'_, '_>,
    worlds: &mut super::go_method_family::GoBoundedReverseWorlds,
    key: brokk_bifrost_resolution::operation::go::GoWorldKey,
    cancellation: &CancellationToken,
) -> std::result::Result<
    Option<std::sync::Arc<super::go_world::GoBuildWorldSelection>>,
    super::go_world::GoReadError,
> {
    use super::go_method_family::GoBoundedWorldOutcome;
    Ok(match worlds.select_world(operation, key, cancellation)? {
        GoBoundedWorldOutcome::Selected(world) => Some(world),
        GoBoundedWorldOutcome::Unavailable | GoBoundedWorldOutcome::BudgetExhausted => None,
    })
}

fn source_inventory_package(
    operation: &SelectedResolutionOperation<'_, '_>,
    cache: &mut HashMap<i64, bool>,
    context_id: i64,
    package_id: i64,
    cancellation: &CancellationToken,
) -> std::result::Result<bool, super::go_world::GoReadError> {
    if cancellation.is_cancelled() || operation.ready.inventory.selected_read_cancelled() {
        return Err(super::go_world::GoReadError::Cancelled);
    }
    if let Some(&valid) = cache.get(&package_id) {
        return Ok(valid);
    }
    use crate::analyzer::store::selected_read::queries::go::GoWorldPackageDetails;
    let rows = operation
        .ready
        .go_selection::<GoWorldPackageDetails>(&(context_id, package_id), cancellation)?;
    if cancellation.is_cancelled() || operation.ready.inventory.selected_read_cancelled() {
        return Err(super::go_world::GoReadError::Cancelled);
    }
    let valid = matches!(rows.as_slice(), [row] if row.0 == package_id && row.2.is_empty() && row.4 == "workspace" && row.5 == "source_inventory");
    cache.insert(package_id, valid);
    Ok(valid)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum GoForwardGroupWorld {
    Attested(brokk_bifrost_resolution::operation::go::GoWorldKey),
    SourceInventory(i64),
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
    import_id: i64,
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
SELECT package.tool_import_path,package.for_test,package.package_id,
       CASE WHEN package.for_test<>'' AND members.source_role='go'
            THEN CASE WHEN EXISTS (SELECT 1 FROM main.go_package_files AS role
                       WHERE role.package_id=package.package_id AND role.source_role='test')
                       AND NOT EXISTS (SELECT 1 FROM main.go_package_files AS role
                       WHERE role.package_id=package.package_id AND role.source_role='xtest') THEN 'test'
                      WHEN EXISTS (SELECT 1 FROM main.go_package_files AS role
                       WHERE role.package_id=package.package_id AND role.source_role='xtest')
                       AND NOT EXISTS (SELECT 1 FROM main.go_package_files AS role
                       WHERE role.package_id=package.package_id AND role.source_role='test') THEN 'xtest'
                      ELSE 'recompiled_go_only' END
            ELSE roles.value END, members.source_role, package.provider_provenance
FROM temp.selected_resolution_mounts AS mounted
JOIN ({}) AS members
  ON members.file_version_id=mounted.file_version_id
JOIN main.go_package_instances AS package
  ON package.package_id=members.package_id AND package.context_id=?1
CROSS JOIN json_each(CASE WHEN package.provider_provenance='source_inventory'
 AND members.source_role='go' THEN '["go","test","xtest"]'
 ELSE json_array(members.source_role) END) roles
WHERE mounted.storage_language='go' AND mounted.persisted_relative_path=?2 AND members.source_role<>'ignored'
 AND (roles.value=members.source_role OR EXISTS (
 SELECT 1 FROM main.go_package_files extra
 WHERE extra.package_id=package.package_id AND extra.source_role=roles.value))
"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

// Check selected headers before asking for any dependent summary. A stale
// summary cannot establish the import kind. Placed overlays keep the header.
pub(crate) const GO_RENAME_DOT_IMPORTERS_SQL: &str = r#"
SELECT file.rel_path, facts.blob_id, importer.tool_import_path, importer.for_test,
       file.source_role,
       EXISTS(SELECT 1 FROM main.go_package_files tests
              WHERE tests.package_id=file.package_id AND tests.source_role='test'),
       EXISTS(SELECT 1 FROM main.go_package_files tests
              WHERE tests.package_id=file.package_id AND tests.source_role='xtest'),
       importer.package_id, importer.complete, binding.complete,
       target.package_id, importer.provider_directory=target.provider_directory
FROM json_each(?1) ids
CROSS JOIN main.go_package_instances target ON target.package_id=ids.value
CROSS JOIN main.go_package_imports binding INDEXED BY idx_go_package_imports_target
 ON binding.target_package_id=ids.value AND binding.context_id=?2
CROSS JOIN main.go_package_instances importer ON importer.package_id=binding.importer_package_id
CROSS JOIN main.go_package_files file
 ON file.package_id=importer.package_id AND file.source_role=binding.import_role
LEFT JOIN temp.selected_resolution_mounts mount
 ON mount.storage_language='go' AND mount.persisted_relative_path=file.rel_path
LEFT JOIN main.source_fact_manifests facts
 ON facts.blob_id=mount.blob_id AND facts.publication_state='complete'
WHERE facts.blob_id IS NULL OR EXISTS(
 SELECT 1 FROM main.source_imports i
 WHERE i.blob_id=facts.blob_id AND i.alias='.'
 AND binding.source_spelling=(SELECT group_concat(segment,'/') FROM (
   SELECT segment FROM main.source_import_segments
   WHERE blob_id=i.blob_id AND import_id=i.import_id ORDER BY ordinal)))
LIMIT 65537
"#;

// Only share declarations and named imports across identical selected files.
// Dot imports still require the bindings of each recompiled instance.
pub(crate) const GO_RENAME_TWIN_SQL: &str = r#"
SELECT plain.tool_import_path, plain.complete=1 AND plain.provider_provenance='go_tool'
FROM main.go_package_files member INDEXED BY idx_go_package_files_file_role
CROSS JOIN main.go_package_instances plain ON plain.package_id=member.package_id
WHERE member.rel_path=?2 AND member.source_role='go'
 AND plain.context_id=?1 AND plain.for_test=''
 AND NOT EXISTS (
 SELECT 1 FROM main.go_package_files f WHERE f.package_id=?3 AND f.source_role<>'ignored'
 AND NOT EXISTS (SELECT 1 FROM main.go_package_files other WHERE other.package_id=plain.package_id
 AND other.source_role=f.source_role AND other.rel_path=f.rel_path))
 AND NOT EXISTS (
 SELECT 1 FROM main.go_package_files f WHERE f.package_id=plain.package_id AND f.source_role<>'ignored'
 AND NOT EXISTS (SELECT 1 FROM main.go_package_files other WHERE other.package_id=?3
 AND other.source_role=f.source_role AND other.rel_path=f.rel_path))
LIMIT 2
"#;

pub(crate) const GO_RENAME_RECOMPILED_PROVIDER_SQL: &str = r#"
SELECT provider.package_id,
 (SELECT rel_path FROM main.go_package_files
  WHERE package_id=provider.package_id AND source_role='go' LIMIT 1)
FROM main.go_package_instances provider INDEXED BY go_package_instances_unit_key
WHERE provider.context_id=?1 AND provider.unit_key=?2 AND provider.for_test<>''
 AND provider.complete=1 AND provider.provider_provenance='go_tool'
 AND EXISTS (SELECT 1 FROM main.go_package_files
             WHERE package_id=provider.package_id AND source_role='go')
 AND NOT EXISTS (SELECT 1 FROM main.go_package_files
                 WHERE package_id=provider.package_id AND source_role NOT IN ('go','ignored'))
LIMIT 2
"#;

struct GoRenameTwin {
    complete_go_tool: bool,
    summary_id: Option<i64>,
}

fn go_rename_twin(
    connection: &rusqlite::Connection,
    context: &GoReverseSummaryContext,
    live: &mut HashMap<[u8; 32], Option<i64>>,
    path: &str,
    package: i64,
    check_cancelled: &impl Fn() -> Result<()>,
) -> Result<Option<GoRenameTwin>> {
    let twins = connection
        .prepare_cached(GO_RENAME_TWIN_SQL)?
        .query_map(params![context.context_id, path, package], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    check_cancelled()?;
    let [(plain, complete_go_tool)] = twins.as_slice() else {
        return Ok(None);
    };
    let key = super::super::go_unit_summaries::go_unit_key(plain, "", "go");
    Ok(Some(GoRenameTwin {
        complete_go_tool: *complete_go_tool,
        summary_id: read_go_live_reverse_summary_cached(live, connection, context, &key)?,
    }))
}

fn go_rename_recompiled_provider(
    connection: &rusqlite::Connection,
    context: &GoReverseSummaryContext,
    live: &mut HashMap<[u8; 32], Option<i64>>,
    unit_key: &[u8],
    demands: &str,
    check_cancelled: &impl Fn() -> Result<()>,
) -> Result<Option<i64>> {
    let providers = connection
        .prepare_cached(GO_RENAME_RECOMPILED_PROVIDER_SQL)?
        .query_map(params![context.context_id, unit_key], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    check_cancelled()?;
    let [(package, path)] = providers.as_slice() else {
        return Ok(None);
    };
    let Some(GoRenameTwin {
        complete_go_tool: true,
        summary_id: Some(id),
    }) = go_rename_twin(connection, context, live, path, *package, check_cancelled)?
    else {
        return Ok(None);
    };
    check_cancelled()?;
    // The missing child contributed no gap flags. Only certify declared
    // names here: recompilation can change the targets of aliases.
    let exports =
        read_go_reverse_summary_exports(connection, context, id, demands, true, false, "[]", None)?;
    check_cancelled()?;
    Ok((!exports
        .iter()
        .any(|row| row.incomplete_provider || row.conflicting_names))
    .then_some(id))
}

pub(crate) const GO_RENAME_PROVIDER_TEST_SQL: &str = r#"
SELECT package.tool_import_path,member.source_role,
       importer.provider_directory=package.provider_directory, importer.package_id=package.package_id
FROM main.go_package_instances package INDEXED BY go_package_instances_unit_key
CROSS JOIN main.go_package_files member INDEXED BY idx_go_package_files_file_role
 ON member.rel_path=?3 AND member.source_role<>'ignored'
CROSS JOIN main.go_package_instances importer ON importer.package_id=member.package_id
 AND importer.context_id=?1
WHERE package.context_id=?1 AND package.unit_key=?2 AND package.provider_provenance='source_inventory'
 AND EXISTS (SELECT 1 FROM main.go_package_files f WHERE f.package_id=package.package_id AND f.source_role='test')
"#;

pub(crate) const GO_RENAME_IMPORT_FILES_SQL: &str = r#"
SELECT target.unit_key,target.summary_id,member.rel_path,member.blob_id,member.member_ordinal
FROM json_each(?1) ids
CROSS JOIN main.resolution_unit_summaries target ON target.summary_id=ids.value
CROSS JOIN temp.selected_unit_member_blobs member ON member.summary_id=target.summary_id
UNION ALL
SELECT NULL,member.summary_id,member.rel_path,
 (SELECT b.blob_id FROM temp.selected_unit_member_blobs b
 WHERE b.summary_id=member.summary_id AND b.member_ordinal=member.member_ordinal),member.member_ordinal
FROM json_each(?2) dot
LEFT JOIN main.resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_path
 ON member.rel_path=dot.value->>1 AND member.summary_id=dot.value->>0
LIMIT 65537
"#;

// Placement preserves the import header, but declarations come from current content.
pub(crate) const GO_RENAME_DECLARATIONS_SQL: &str = r#"
SELECT member.rel_path,m.mount_ordinal IS NULL OR
 EXISTS(SELECT 1 FROM main.resolution_fragment_interiors interior
 JOIN main.source_fact_manifests source ON source.blob_id=interior.blob_id
 WHERE interior.blob_id=m.blob_id AND interior.lang=m.storage_language
 AND interior.semantic_language=m.semantic_language AND interior.producer_epoch=m.producer_epoch
 AND interior.interior_digest=m.interior_digest AND interior.publication_state='complete'
 AND source.publication_state='complete'),
 CASE WHEN m.mount_ordinal IS NULL THEN EXISTS(
 SELECT 1 FROM json_each(?2) ids
 CROSS JOIN main.resolution_unit_summary_exports e
 ON e.summary_id=member.summary_id AND e.identity_id=ids.value
 AND e.declaration_member_ordinal=member.member_ordinal AND e.target_kind='own')
 ELSE EXISTS(SELECT 1 FROM main.resolution_semantic_catalog l INDEXED BY resolution_semantic_catalog_shared_identity
 CROSS JOIN main.resolution_package_members decl INDEXED BY resolution_package_members_lookup
 ON decl.blob_id=l.blob_id AND decl.lookup_key=l.local_key
 WHERE l.blob_id=m.blob_id AND l.shared_identity IN (SELECT value FROM json_each(?2)))
 OR EXISTS(SELECT 1 FROM temp.selected_resolution_stage_package_members staged
 WHERE staged.host_ordinal=m.mount_ordinal AND staged.lookup_shared IN (SELECT value FROM json_each(?2)))
 END,m.mount_ordinal IS NOT NULL
FROM json_each(?1) affected
CROSS JOIN main.resolution_unit_summary_members member ON member.summary_id=affected.value
LEFT JOIN temp.selected_resolution_mounts m ON m.storage_language='go'
 AND m.persisted_relative_path=member.rel_path AND m.file_version_id IS NULL
LIMIT 65537
"#;

pub(crate) const GO_RENAME_NAMED_IMPORTS_SQL: &str = r#"
SELECT i.import_id, coalesce(i.alias, provider.package_name)
FROM main.source_imports i
LEFT JOIN main.resolution_unit_summary_imports imp ON imp.summary_id=?2
 AND imp.member_ordinal=?3 AND imp.import_surface_ordinal=(SELECT surface.surface_ordinal FROM temp.surface_dense surface WHERE surface.blob_id=i.blob_id AND surface.id_space=5 AND surface.dense_id=i.import_id)
 AND imp.kind='named' AND imp.state='resolved'
LEFT JOIN main.resolution_unit_summary_dependencies dep ON dep.summary_id=imp.summary_id
 AND dep.dependency_ordinal=imp.dependency_ordinal
LEFT JOIN main.go_package_instances provider ON provider.context_id=?4
 AND provider.unit_key=dep.dependency_unit_key AND provider.complete=1 AND provider.package_name<>''
WHERE i.blob_id=?1 AND (i.alias IS NULL OR (i.alias=?5 AND i.alias NOT IN ('_','.')))
LIMIT 65537
"#;

pub(crate) const GO_RENAME_IMPORT_PATH_SQL: &str = r#"
SELECT segment FROM main.source_import_segments WHERE blob_id=?1 AND import_id=?2 ORDER BY ordinal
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

struct GoImportFile<'a> {
    blob_id: i64,
    package_id: i64,
    summary_role: &'a str,
    transient: bool,
    row_limit: usize,
}

fn read_go_reverse_dot_exports(
    connection: &rusqlite::Connection,
    context: &GoReverseSummaryContext,
    caller_summary_id: Option<i64>,
    candidate: &GoImportFile<'_>,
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
        if exports.len() >= candidate.row_limit {
            break;
        }
        exports.push(GoReverseDotExport {
            import_id: row.get(20)?,
            state: row
                .get::<_, Option<String>>(0)?
                .unwrap_or_else(|| "unresolved".into()),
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
        Some(caller_summary_id),
        &GoImportFile {
            blob_id: candidate.blob_id,
            package_id: candidate.package_id,
            summary_role: &candidate.summary_role,
            transient: candidate.transient,
            row_limit: usize::MAX,
        },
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
            // A type-alias declaration can itself be the reverse target; match
            // it before following the alias to its underlying target.
            if export.target_declaration {
                found_target = true;
                continue;
            }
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
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn clear_go_context_publication_for_test(&self, context_id: i64) {
        self.ready.go_publications.borrow_mut().remove(&context_id);
    }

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

    /// Whether an indexed `//go:linkname` directive can name the package-level
    /// declaration `name` in the package containing `relative_path`. Reverse
    /// reads probe the current name and renames probe the proposed name. An
    /// unknown placement (`file_version` None) or overflowing directive set
    /// counts as reached.
    #[expect(
        clippy::too_many_arguments,
        reason = "one probe shared by reverse reads and renames"
    )]
    fn go_linkname_reaches(
        &self,
        name: &str,
        relative_path: &str,
        method: bool,
        package_type: bool,
        context_id: i64,
        file_version: Option<i64>,
        cancellation: &CancellationToken,
    ) -> std::result::Result<bool, super::go_world::GoReadError> {
        use crate::analyzer::store::selected_read::queries::{
            go_linkname::{GoLinknameLocals, GoLinknameTargets, reaches},
            go_world_reverse::GoReverseTargetPackages,
        };
        use brokk_bifrost_core::analyzer::go_facts::GoLinkname;
        let name = name.to_owned();
        let targets = self
            .ready
            .go_selection::<GoLinknameTargets>(&name, cancellation)?;
        if targets.len() > 65_536 {
            return Ok(true);
        }
        if !method && !package_type {
            let directory = std::path::Path::new(relative_path).parent();
            let locals = self
                .ready
                .go_selection::<GoLinknameLocals>(&name, cancellation)?;
            if locals.iter().any(|path| {
                let parent = std::path::Path::new(path).parent();
                directory.is_none() || parent.is_none() || parent == directory
            }) {
                return Ok(true);
            }
        }
        let mut prefixes = targets
            .iter()
            .flat_map(|target| GoLinkname::symbol_prefixes(target, &name))
            .peekable();
        if prefixes.peek().is_none() {
            return Ok(false);
        }
        let Some(file_version) = file_version else {
            return Ok(true);
        };
        let packages = self.ready.go_selection::<GoReverseTargetPackages>(
            &(context_id, file_version, i64::MAX),
            cancellation,
        )?;
        Ok(packages.is_empty()
            || prefixes.any(|before| {
                packages.iter().any(|(_, path, package, _, _)| {
                    path.as_deref()
                        .zip(package.as_deref())
                        .is_none_or(|(path, package)| reaches(before, path, package, method))
                })
            }))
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
        edited_files: &[(u32, &str)],
        new_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<String>> {
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "Go rename conflict read was cancelled",
            ));
        }
        let check_cancelled = || {
            if cancellation.is_cancelled() {
                Err(StoreError::cancelled(
                    "Go rename conflict read was cancelled",
                ))
            } else {
                Ok(())
            }
        };
        self.require_go_summary_readiness()?;
        check_cancelled()?;
        assert!(
            !rename_context.target_declarations.is_empty(),
            "a selected Go rename target has declaration sites"
        );
        let package_target = ((target.is_function() || target.is_field())
            && !target.owner_is_type_scope())
            || (target.is_class() && target.declaration_segment_count() == 1);
        if new_name == "_" || (package_target && new_name == "init") {
            return Ok(Some(format!(
                "Go rename to {new_name:?} cannot introduce a binding here"
            )));
        }
        // A renamed method can be captured by another member on a receiver,
        // including a receiver recompiled in a test world. Lexical scope and
        // package summary checks below do not establish that selector proof.
        if target.is_function() && target.owner_is_type_scope() {
            return Ok(Some(
                "Go method rename cannot certify selector rebinding in every world".to_owned(),
            ));
        }
        let summary_context = &rename_context.summary_context;
        let context_id = summary_context.context_id;
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "Go rename conflict read was cancelled",
            ));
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
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        check_cancelled()?;
        if target_units.is_empty() {
            return Err(StoreError::new(format!(
                "Go rename target has no selected package unit: {target:?}"
            )));
        }
        let mut summary_ids = Vec::with_capacity(target_units.len());
        let mut packages = std::collections::BTreeSet::new();
        let mut inventory_test_targets = std::collections::BTreeSet::new();
        let mut import_paths = std::collections::BTreeSet::new();
        for (import_path, for_test, package, summary_role, member_role, provenance) in target_units
        {
            if provenance == "source_inventory" && member_role == "test" {
                inventory_test_targets.insert(package);
            }
            packages.insert(package);
            if summary_role == "recompiled_go_only" {
                return Err(StoreError::new(format!(
                    "Go rename cannot certify a recompiled go-only unit: {import_path} {for_test}"
                )));
            }
            let unit_key = super::super::go_unit_summaries::go_unit_key(
                &import_path,
                &for_test,
                &summary_role,
            );
            let summary = read_go_live_reverse_summary(connection, summary_context, &unit_key)?;
            check_cancelled()?;
            let Some(summary_id) = summary else {
                return Err(StoreError::new(format!(
                    "Go rename target unit has no live profile-matching summary: {import_path} {for_test} {summary_role}"
                )));
            };
            summary_ids.push(summary_id);
            import_paths.insert(import_path);
        }

        let excluded = |mount| {
            use super::go_world::GoReadError;
            use crate::analyzer::resolution::go_external_authority::GoDeclaringPackage;
            match self
                .ready
                .go_production_mount(context_id, mount, cancellation)
            {
                Ok((package, _)) => Ok(package == GoDeclaringPackage::Excluded),
                Err(GoReadError::Store(error)) => Err(error),
                Err(GoReadError::Cancelled) => {
                    Err(StoreError::cancelled("Go rename placement cancelled"))
                }
            }
        };
        let mut test_only = true;
        for &(mount, _) in &rename_context.target_declarations {
            if !excluded(mount)? {
                test_only = false;
                break;
            }
        }
        let loses_export =
            go_identifier_is_exported(target.identifier()) && !go_identifier_is_exported(new_name);
        for &(mount, path) in edited_files {
            check_cancelled()?;
            if test_only && !excluded(mount)? {
                return Ok(Some(format!(
                    "Go rename target is declared only in test files, but {path} may also compile in the production build"
                )));
            }
            if loses_export {
                let mut units = target_units_statement.query(params![context_id, path])?;
                let mut seen = false;
                while let Some(row) = units.next()? {
                    let package: String = row.get(0)?;
                    if !import_paths.contains(&package) {
                        return Ok(Some(format!(
                            "Go rename to {new_name:?} makes `{}` unexported, but {path} in another package ({package}) uses it",
                            target.identifier()
                        )));
                    }
                    seen = true;
                }
                if !seen {
                    return Ok(Some(format!(
                        "Go rename cannot certify package visibility in {path}"
                    )));
                }
            }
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
        check_cancelled()?;
        if let Some((path, namespace, site)) = package_conflicts.first() {
            return Ok(Some(format!(
                "Go rename to {new_name:?} conflicts with the existing {namespace} declaration at {path} (site {site})"
            )));
        }

        // A linker directive naming the new symbol would bind the renamed
        // declaration (a pull) or duplicate it at link time (a push), even in
        // a build or file that Go bindings do not see.
        let package_field = target.is_field() && !target.owner_is_type_scope();
        let package_type = target.is_class() && target.declaration_segment_count() == 1;
        if target.is_function() || package_field || package_type {
            let (mount_ordinal, _) = rename_context.target_declarations[0];
            let record = self
                .ready
                .inventory
                .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(mount_ordinal))?;
            let reached = match record.file_version_id() {
                Some(version) => Ok(Some(version)),
                None => self.ready.go_selection::<crate::analyzer::store::selected_read::queries::go::GoTransientPlacement>(
                    &record.ordinal().get(), cancellation,
                ),
            }
            .and_then(|file_version| {
                self.go_linkname_reaches(
                    new_name,
                    &target_path,
                    false,
                    package_type,
                    context_id,
                    file_version,
                    cancellation,
                )
            });
            match reached {
                Ok(false) => {}
                Ok(true) => {
                    return Ok(Some(format!(
                        "Go rename to {new_name:?} can bind or duplicate a //go:linkname linker symbol"
                    )));
                }
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Err(StoreError::cancelled(
                        "Go rename conflict read was cancelled",
                    ));
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            }
        }

        if package_target {
            let exported = go_identifier_is_exported(new_name);
            let c = summary_context;
            let mut target_keys = std::collections::HashSet::new();
            let mut files = std::collections::BTreeSet::new();
            use crate::analyzer::store::selected_read::queries::{
                go::GoWorldUnplaced, go_world_reverse::GoReverseUnplacedOverlays,
            };
            let unplaced = if exported {
                self.ready
                    .go_selection::<GoReverseUnplacedOverlays>(&(), cancellation)
            } else {
                let snapshot = self.ready.snapshot("go").expect("selected Go snapshot");
                self.ready
                    .go_selection::<GoWorldUnplaced>(&(), cancellation)
                    .map(|rows| {
                        rows.len() > 65536
                            || rows.iter().any(|(workspace, generation, path, _)| {
                                workspace == snapshot.workspace_id.as_str()
                                    && *generation == snapshot.generation.get()
                                    && std::path::Path::new(path).parent()
                                        == std::path::Path::new(&target_path).parent()
                            })
                    })
            };
            match unplaced {
                Ok(false) => {}
                Ok(true) => {
                    return Ok(Some(
                        "Go rename cannot certify unplaced overlay imports".into(),
                    ));
                }
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Err(StoreError::cancelled(
                        "Go rename conflict read was cancelled",
                    ));
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            }
            let mut affected = std::collections::BTreeSet::new();
            let mut budget = 65536;
            // Inventory does not identify the ordinary packages recompiled
            // for a test. Only its sibling external tests certainly see the
            // test exports. Other packages' test files never participate.
            enum TestVisibility {
                Certain,
                Possible,
                Hidden,
            }
            let visibility = |role: &str, same_directory: bool, same_package: bool| match role {
                "xtest" if same_directory => TestVisibility::Certain,
                "go" if !same_package => TestVisibility::Possible,
                _ => TestVisibility::Hidden,
            };
            let mut uncertain = std::collections::BTreeSet::new();
            let mut target_uncertain = false;
            let mut dot_reads = std::collections::BTreeSet::new();
            let mut dot_files = std::collections::BTreeSet::new();
            if exported {
                let mut selected = connection.prepare_cached(GO_RENAME_DOT_IMPORTERS_SQL)?;
                let mut rows = selected.query(params![
                    serde_json::to_string(&packages).expect("Go package ids serialize"),
                    context_id
                ])?;
                let mut live = HashMap::default();
                while let Some(row) = rows.next()? {
                    check_cancelled()?;
                    if budget == 0 {
                        return Ok(Some("Go rename exceeds dot importer limit".into()));
                    }
                    budget -= 1;
                    if row.get::<_, Option<i64>>(1)?.is_none() {
                        return Ok(Some(
                            "Go rename cannot certify selected importer facts".into(),
                        ));
                    }
                    let path = row.get::<_, String>(0)?;
                    let import_path = row.get::<_, String>(2)?;
                    let for_test = row.get::<_, String>(3)?;
                    let role = row.get::<_, String>(4)?;
                    let package = row.get::<_, i64>(7)?;
                    let target_package = row.get::<_, i64>(10)?;
                    if inventory_test_targets.contains(&target_package) {
                        match visibility(&role, row.get(11)?, package == target_package) {
                            TestVisibility::Certain => {}
                            TestVisibility::Possible => {
                                target_uncertain = true;
                                continue;
                            }
                            TestVisibility::Hidden => continue,
                        }
                    }
                    // Mirror STAGE_UNITS_SQL and UNIT_MEMBERS_SQL: ordinary Go
                    // members also participate in the package's test units.
                    let mut found = false;
                    for (unit_role, included) in [
                        ("go", role == "go" && for_test.is_empty()),
                        (
                            "test",
                            role == "test" || (role == "go" && row.get::<_, bool>(5)?),
                        ),
                        (
                            "xtest",
                            role == "xtest" || (role == "go" && row.get::<_, bool>(6)?),
                        ),
                    ] {
                        if !included {
                            continue;
                        }
                        let key = super::super::go_unit_summaries::go_unit_key(
                            &import_path,
                            &for_test,
                            unit_role,
                        );
                        let Some(id) =
                            read_go_live_reverse_summary_cached(&mut live, connection, c, &key)?
                        else {
                            return Ok(Some(
                                "Go rename cannot certify live dot importer summary".into(),
                            ));
                        };
                        found = true;
                        dot_files.insert((id, path.clone()));
                    }
                    if !row.get::<_, bool>(9)? {
                        return Ok(Some("Go rename cannot certify dot importer binding".into()));
                    }
                    if !found {
                        if role != "go" || for_test.is_empty() || !row.get::<_, bool>(8)? {
                            return Ok(Some("Go rename cannot certify dot importer unit".into()));
                        }
                        if budget < 2 {
                            return Ok(Some("Go rename exceeds dot importer limit".into()));
                        }
                        budget -= 2;
                        let Some(twin) = go_rename_twin(
                            connection,
                            c,
                            &mut live,
                            &path,
                            package,
                            &check_cancelled,
                        )?
                        else {
                            return Ok(Some("Go rename cannot certify dot importer twin".into()));
                        };
                        let Some(id) = twin.summary_id else {
                            return Ok(Some(
                                "Go rename cannot certify live dot importer twin".into(),
                            ));
                        };
                        dot_reads.insert((path.clone(), None, row.get::<_, i64>(1)?, package));
                        dot_files.insert((id, path));
                    }
                }
            }
            let mut provider_twins = HashMap::default();
            let mut provider_live = HashMap::default();
            let mut stmt = connection.prepare_cached(GO_RENAME_IMPORT_FILES_SQL)?;
            let mut rows = stmt.query(params![
                summary_ids_json,
                serde_json::to_string(&dot_files).expect("Go dot files serialize")
            ])?;
            while let Some(row) = rows.next()? {
                check_cancelled()?;
                if budget == 0 {
                    return Ok(Some("Go rename exceeds import file limit".into()));
                }
                budget -= 1;
                if let Some(key) = row.get::<_, Option<Vec<u8>>>(0)? {
                    target_keys.insert(key);
                }
                let (Some(id), Some(path), Some(blob)) = (
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ) else {
                    return Ok(Some(
                        "Go rename cannot certify live dot importer summary".into(),
                    ));
                };
                affected.insert(id);
                files.insert((path, id, blob, row.get::<_, i64>(4)?));
            }
            let demands = ALL_RESOLUTION_NAMESPACES
                .iter()
                .filter(|n| **n != ResolutionNamespace::TypeOrValue)
                .filter_map(|n| {
                    ResolutionLookupSemanticRecipe::new(Language::Go, *n, new_name)
                        .semantic(&self.ready.shared_names())
                        .shared_name_id()
                        .map(|id| (id.get(), n.label()))
                })
                .collect::<Vec<_>>();
            let demands = serde_json::to_string(&demands).expect("Go rename demands serialize");
            let mut named = connection.prepare_cached(GO_RENAME_NAMED_IMPORTS_SQL)?;
            for (path, id, blob, ordinal) in files {
                check_cancelled()?;
                let mut imports = named.query(params![blob, id, ordinal, context_id, new_name])?;
                let mut unknown = None;
                let mut conflict = false;
                while let Some(row) = imports.next()? {
                    check_cancelled()?;
                    if budget == 0 {
                        return Ok(Some("Go rename exceeds import limit".into()));
                    }
                    budget -= 1;
                    if let Some(name) = row.get::<_, Option<String>>(1)? {
                        conflict |= name == new_name;
                    } else {
                        let import = row.get::<_, i64>(0)?;
                        unknown = Some(unknown.map_or(import, |id: i64| id.min(import)));
                    }
                }
                if conflict {
                    return Ok(Some(format!(
                        "Go rename to {new_name:?} conflicts with import binder in {path}"
                    )));
                }
                if let Some(import) = unknown {
                    let provider = connection
                        .prepare_cached(GO_RENAME_IMPORT_PATH_SQL)?
                        .query_map(params![blob, import], |row| row.get::<_, String>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?
                        .join("/");
                    return Ok(Some(format!(
                        "Go rename cannot certify the import name of {provider} in {path}"
                    )));
                }
                if !exported {
                    continue;
                }
                dot_reads.insert((path, Some(id), blob, 0));
            }
            for (path, id, blob, package_id) in dot_reads {
                check_cancelled()?;
                let file = GoImportFile {
                    blob_id: blob,
                    package_id,
                    summary_role: "go",
                    transient: id.is_none(),
                    row_limit: budget + 1,
                };
                let mut dots =
                    read_go_reverse_dot_exports(connection, c, id, &file, &demands, "[]")?;
                if dots.len() > budget {
                    return Ok(Some("Go rename exceeds dot import limit".into()));
                }
                budget -= dots.len();
                dots.sort_by_key(|d| d.import_id);
                for dot in dots {
                    if dot
                        .unit_key
                        .as_ref()
                        .is_some_and(|key| target_keys.contains(key))
                    {
                        continue;
                    }
                    let summary = if dot.state != "resolved" || !dot.provider.has_selected_sources {
                        None
                    } else if let Some(id) = dot.summary_id {
                        (!dot.export.incomplete_provider && !dot.export.conflicting_names)
                            .then_some(id)
                    } else if let Some(key) = dot.unit_key.as_ref() {
                        if let Some(&id) = provider_twins.get(key) {
                            Some(id)
                        } else {
                            if budget < 4 {
                                return Ok(Some("Go rename exceeds dot import limit".into()));
                            }
                            budget -= 4;
                            check_cancelled()?;
                            let id = go_rename_recompiled_provider(
                                connection,
                                c,
                                &mut provider_live,
                                key,
                                &demands,
                                &check_cancelled,
                            )?;
                            if let Some(id) = id {
                                provider_twins.insert(key.clone(), id);
                            }
                            id
                        }
                    } else {
                        None
                    };
                    let Some(summary) = summary else {
                        let provider = connection
                            .prepare_cached(GO_RENAME_IMPORT_PATH_SQL)?
                            .query_map(params![file.blob_id, dot.import_id], |row| {
                                row.get::<_, String>(0)
                            })?
                            .collect::<rusqlite::Result<Vec<_>>>()?
                            .join("/");
                        return Ok(Some(format!(
                            "Go rename cannot certify dot-imported names of {provider} in {path}"
                        )));
                    };
                    affected.insert(summary);
                    if budget == 0 {
                        return Ok(Some("Go rename exceeds dot import limit".into()));
                    }
                    budget -= 1;
                    check_cancelled()?;
                    let mut provider = connection.prepare_cached(GO_RENAME_PROVIDER_TEST_SQL)?;
                    let mut tests = provider.query(params![context_id, dot.unit_key, path])?;
                    while let Some(test) = tests.next()? {
                        check_cancelled()?;
                        let summaries = match visibility(
                            &test.get::<_, String>(1)?,
                            test.get(2)?,
                            test.get(3)?,
                        ) {
                            TestVisibility::Certain => &mut affected,
                            TestVisibility::Possible => &mut uncertain,
                            TestVisibility::Hidden => continue,
                        };
                        if budget == 0 {
                            return Ok(Some("Go rename exceeds dot import limit".into()));
                        }
                        budget -= 1;
                        check_cancelled()?;
                        let key = super::super::go_unit_summaries::go_unit_key(
                            &test.get::<_, String>(0)?,
                            "",
                            "test",
                        );
                        let Some(id) = read_go_live_reverse_summary(connection, c, &key)? else {
                            return Ok(Some(
                                "Go rename cannot certify dot provider test summary".into(),
                            ));
                        };
                        summaries.insert(id);
                    }
                }
            }
            let mut declarations = connection.prepare_cached(GO_RENAME_DECLARATIONS_SQL)?;
            uncertain.retain(|id| !affected.contains(id));
            for (summaries, possible) in [(&affected, false), (&uncertain, true)] {
                if summaries.is_empty() {
                    continue;
                }
                let mut rows = declarations.query(params![
                    serde_json::to_string(summaries).expect("Go summaries serialize"),
                    identity_ids_json
                ])?;
                let mut problems = std::collections::BTreeSet::new();
                while let Some(row) = rows.next()? {
                    check_cancelled()?;
                    if budget == 0 {
                        return Ok(Some("Go rename exceeds declaration file limit".into()));
                    }
                    budget -= 1;
                    let path = row.get::<_, String>(0)?;
                    if possible {
                        if !row.get::<_, bool>(1)? || row.get::<_, bool>(2)? {
                            problems.insert(format!(
                                "Go rename cannot certify test-only declaration in {path}"
                            ));
                        }
                    } else if !row.get::<_, bool>(1)? {
                        problems.insert(format!(
                            "Go rename cannot certify overlay declarations in {path}"
                        ));
                    } else if row.get::<_, bool>(2)? {
                        let source = if row.get::<_, bool>(3)? {
                            "overlay "
                        } else {
                            ""
                        };
                        problems.insert(format!(
                            "Go rename to {new_name:?} conflicts with {source}declaration in {path}"
                        ));
                    }
                }
                if let Some(message) = problems.pop_first() {
                    return Ok(Some(message));
                }
            }
            // Any package of the context can dot-import the target package and
            // declare an exported new name. The walk above reads only indexed
            // files and their import edges, so a compiled file it cannot read
            // may hold the collision. Rename always includes tests.
            if exported {
                use crate::analyzer::store::selected_read::queries::go_world_reverse::GoReverseUnsearchedCompiledPackageSource;
                match self
                    .ready
                    .go_selection::<GoReverseUnsearchedCompiledPackageSource>(
                        &(context_id, true),
                        cancellation,
                    ) {
                    Ok(false) => {}
                    Ok(true) => {
                        return Ok(Some(
                            "Go rename cannot certify dot importers in unsearched compiled source"
                                .into(),
                        ));
                    }
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Err(StoreError::cancelled(
                            "Go rename conflict read was cancelled",
                        ));
                    }
                    Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                }
            }
            if target_uncertain {
                return Ok(Some(
                    "Go rename cannot certify importers of a test-only target".into(),
                ));
            }
        }

        // The outward walk can also see a dot importer's package bindings.
        // Give the more specific import diagnostics above precedence.
        let mut reference_rows = Vec::<(i64, i64)>::new();
        let mut ordered_sites = edited_sites.to_vec();
        ordered_sites.sort_unstable();
        ordered_sites.dedup();
        // One query per edited file: every site of the file shares its blob.
        for file_sites in ordered_sites.chunk_by(|left, right| left.0 == right.0) {
            let mount = SelectedResolutionMountOrdinal::new(file_sites[0].0);
            let record = self.ready.inventory.mount_record_by_ordinal(mount)?;
            let blob_id = record.blob_id();
            let sites = file_sites.iter().map(|&(_, site)| site).collect::<Vec<_>>();
            let sites_json =
                serde_json::to_string(&sites).expect("Go rename edited sites serialize");
            let binding = connection
                .prepare_cached(super::super::resolution_lexical::RENAME_LOCAL_BINDINGS_SQL)?
                .query_row(params![blob_id, sites_json, identity_ids_json], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                    ))
                })
                .optional()?;
            check_cancelled()?;
            if let Some((kind, start, end, site)) = binding {
                let path = record.persisted_relative_path();
                return Ok(Some(match (kind, start, end, site) {
                    (0, Some(start), Some(end), _) => format!(
                        "Go rename to {new_name:?} is captured at byte range {start}..{end} in {path} by {new_name:?}"
                    ),
                    (_, _, _, Some(site)) => {
                        format!("Go rename cannot certify lexical scope in {path} at site {site}")
                    }
                    _ => format!("Go rename cannot certify lexical scope in {path}"),
                }));
            }
            reference_rows.extend(
                file_sites
                    .iter()
                    .map(|&(_, site)| (blob_id, i64::from(site))),
            );
        }
        reference_rows.sort_unstable();
        reference_rows.dedup();
        let reference_rows_json =
            serde_json::to_string(&reference_rows).expect("Go rename reference sites serialize");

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
        check_cancelled()?;
        if let Some((path, start, end, _site)) = rebound.first() {
            return Ok(Some(format!(
                "Go rename to {new_name:?} rebinds an existing root reference at {path}:{start}..{end}"
            )));
        }
        Ok(None)
    }

    /// The build-selected mounts that hold every possible call of an
    /// unexported method, when the target's directory alone holds them.
    ///
    /// Go qualifies an unexported method name with its package. Only that
    /// package can select the method or declare an interface that requires
    /// it, and all of a package's files are in one directory. A type in
    /// another package that embeds the receiver can still carry the method
    /// into this package through such an interface (#21422), so the answer is
    /// `None` when any interface in the directory can require the name.
    ///
    /// The target's own mount must be among the answers. A retired context
    /// reads as an empty directory, which proves nothing.
    fn go_reverse_own_directory(
        &self,
        context_id: i64,
        target_mount: u32,
        relative_path: &str,
        method: &str,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<Vec<u32>>, super::go_world::GoReadError> {
        use crate::analyzer::store::selected_read::queries::go_world_reverse::GoReverseTargetDirectory;
        let directory = relative_path
            .rfind('/')
            .map_or("", |separator| &relative_path[..=separator]);
        let rows = self.ready.go_selection::<GoReverseTargetDirectory>(
            &(context_id, directory.to_owned(), method.to_owned()),
            cancellation,
        )?;
        if rows.is_empty() || rows.len() > 65_536 {
            return Ok(None);
        }
        let mut mounts = Vec::with_capacity(rows.len());
        for (mount, built, facts_published, may_require_method) in rows {
            let (Some(built), true, false) = (built, facts_published, may_require_method) else {
                return Ok(None);
            };
            if built {
                mounts.push(mount);
            }
        }
        if !mounts.contains(&target_mount) {
            return Ok(None);
        }
        Ok(Some(mounts))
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
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        self.require_go_summary_readiness()?;
        let _key_scope = brokk_bifrost_core::cache_db::sql_profile::key_scope(1);
        if cancellation.is_cancelled() {
            return Ok(GoReverseCandidateOutcome::Cancelled);
        }
        let relative_path = crate::path_utils::rel_path_string(target.source());
        let Some(mount) = go_read_or!(
            self.go_mount_for_path(&relative_path, cancellation),
            GoReverseCandidateOutcome::Cancelled
        ) else {
            return Ok(GoReverseCandidateOutcome::TargetUncovered(format!(
                "Go target is outside the selected source mounts: {relative_path}"
            )));
        };
        let record = self
            .ready
            .inventory
            .mount_record_by_ordinal(mount.ordinal())?;
        let connection = self.ready.inventory.connection();
        let Some(file_version) = go_read_or!(
            self.ready.go_placement_version(&record, cancellation),
            GoReverseCandidateOutcome::Cancelled
        ) else {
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
            #[cfg(test)]
            super::go_world::cancel_at("reverse");
            if cancellation.is_cancelled() {
                return Ok(GoReverseCandidateOutcome::Cancelled);
            }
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
        use super::go_method_family::{
            GoBoundedReverseWorlds, GoBoundedWorldOutcome, GoMethodFamily, GoPlannedMethodFamily,
            GoReverseWorldPlan, GoTargetCallableKind, GoWorldInterfaceCensusCache,
        };
        use brokk_bifrost_resolution::operation::go::{
            GoCandidateMode, GoWorldCandidate, GoWorldCandidateKey, GoWorldKey,
        };
        use brokk_bifrost_resolution::resolution::go_external_authority::{
            GoBuildWorld, GoDeclaringPackage,
        };
        let target_exported = go_identifier_is_exported(target.terminal_name());
        let kind = match self.go_target_callable_kind(target, target_semantic, cancellation) {
            Ok(kind) => kind,
            Err(error) if error.is_cancelled() => return Ok(GoReverseCandidateOutcome::Cancelled),
            Err(error) => return Err(error),
        };
        #[cfg(any(test, feature = "test-support"))]
        self.go_method_family_cancel_boundary_for_test(1);
        let target_is_package_function =
            target.is_function() && kind == GoTargetCallableKind::NonMethod;
        let mut visible_test_packages = std::collections::BTreeMap::new();
        let mut visible_unattested = false;
        let mut admitted_packages = String::from("[]");
        let own_directory = if kind == GoTargetCallableKind::Method && !target_exported {
            match self.go_reverse_own_directory(
                context_id,
                mount.ordinal().get(),
                &relative_path,
                target.terminal_name(),
                cancellation,
            ) {
                Ok(mounts) => mounts,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            }
        } else {
            None
        };
        let plan = if kind == GoTargetCallableKind::NonMethod || own_directory.is_some() {
            let production =
                match self.select_go_world(context_id, GoBuildWorld::Production, cancellation) {
                    Ok(Some(world)) => world,
                    Ok(None) => {
                        return Ok(GoReverseCandidateOutcome::Unavailable(
                            "Go production world unavailable".into(),
                        ));
                    }
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Ok(GoReverseCandidateOutcome::Cancelled);
                    }
                    Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                };
            let mut worlds = GoBoundedReverseWorlds::new(std::sync::Arc::clone(&production));
            let mut anchors_complete = true;
            if include_tests {
                let inventory = match go_reverse_visible_nonmethod_inventory(
                    self,
                    context_id,
                    file_version,
                    target_exported,
                    cancellation,
                ) {
                    Ok(inventory) => inventory,
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Ok(GoReverseCandidateOutcome::Cancelled);
                    }
                    Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                };
                admitted_packages = inventory.json();
                anchors_complete &= inventory.complete;
                visible_unattested = inventory.unattested;
                visible_test_packages = inventory.tests;
                for (anchor, pids) in &visible_test_packages {
                    let world =
                        match worlds.admit_test_anchor(self, context_id, anchor, cancellation) {
                            Ok(GoBoundedWorldOutcome::Selected(world)) => Some(world),
                            Ok(GoBoundedWorldOutcome::Unavailable) => None,
                            Ok(GoBoundedWorldOutcome::BudgetExhausted) => {
                                anchors_complete = false;
                                break;
                            }
                            Err(super::go_world::GoReadError::Cancelled) => {
                                return Ok(GoReverseCandidateOutcome::Cancelled);
                            }
                            Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                        };
                    if let Some(world) = &world {
                        anchors_complete &= pids.iter().all(|pid| {
                            world.package_complete(*pid)
                                && world.complete_package_members(*pid).is_some()
                        });
                    } else {
                        anchors_complete = false;
                    }
                }
            }
            GoReverseWorldPlan {
                worlds,
                anchors_complete,
                include_tests,
            }
        } else {
            match self.go_reverse_world_plan(context_id, include_tests, cancellation) {
                Ok(plan) => plan,
                Err(error) if error.is_cancelled() => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(error) => return Err(error),
            }
        };
        let mut family_proof_budget = super::go_method_family::GoReverseProofBudget::new();
        let planned = match kind {
            GoTargetCallableKind::NonMethod => GoMethodFamily::default().into(),
            // No interface can require the method, so it has no family.
            GoTargetCallableKind::Method if own_directory.is_some() => GoMethodFamily {
                family_incomplete: !plan.anchors_complete || visible_unattested,
                include_tests,
                interfaces: Vec::new(),
            }
            .into(),
            GoTargetCallableKind::Unknown => GoMethodFamily {
                family_incomplete: true,
                include_tests,
                interfaces: Vec::new(),
            }
            .into(),
            GoTargetCallableKind::Method => match self.go_method_family_with_plan(
                context_id,
                target,
                target_semantic,
                &plan,
                &mut GoWorldInterfaceCensusCache::default(),
                &mut family_proof_budget,
                cancellation,
            ) {
                Ok(planned) => planned,
                Err(error) if error.is_cancelled() => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(error) => return Err(error),
            },
        };
        let GoPlannedMethodFamily {
            mut family,
            used_embedding_closure,
        } = planned;
        let mut world_inventory_complete =
            plan.anchors_complete && !visible_unattested && !family_proof_budget.is_exhausted();
        // Any package of the context can name an exported declaration, and a
        // field is reachable through a value without importing its package.
        // The search reads only indexed files and their import edges, so a
        // compiled file it cannot read may hold a use.
        if kind == GoTargetCallableKind::NonMethod && target_exported {
            use crate::analyzer::store::selected_read::queries::go_world_reverse::GoReverseUnsearchedCompiledPackageSource;
            let unsearched = match self
                .ready
                .go_selection::<GoReverseUnsearchedCompiledPackageSource>(
                    &(context_id, include_tests),
                    cancellation,
                ) {
                Ok(value) => value,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            };
            world_inventory_complete &= !unsearched;
        }
        let production = &plan.worlds.production;
        let test_worlds = &plan.worlds;
        use crate::analyzer::store::selected_read::queries::go_world_reverse::GoReverseUnplacedOverlays;
        let unplaced_overlay = if own_directory.is_some() {
            // The directory read placed every overlay it returned.
            false
        } else if kind == GoTargetCallableKind::NonMethod && !target_exported {
            use crate::analyzer::store::selected_read::queries::go::GoWorldUnplaced;
            let rows = match self
                .ready
                .go_selection::<GoWorldUnplaced>(&(), cancellation)
            {
                Ok(rows) => rows,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            };
            let snapshot = self.ready.snapshot("go").expect("selected Go snapshot");
            rows.len() > 65_536
                || rows.iter().any(|(workspace, generation, path, _)| {
                    workspace == snapshot.workspace_id.as_str()
                        && *generation == snapshot.generation.get()
                        && std::path::Path::new(path).parent()
                            == std::path::Path::new(&relative_path).parent()
                })
        } else {
            match self
                .ready
                .go_selection::<GoReverseUnplacedOverlays>(&(), cancellation)
            {
                Ok(value) => value,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            }
        };
        world_inventory_complete &= !unplaced_overlay;
        family.family_incomplete |= unplaced_overlay && kind != GoTargetCallableKind::NonMethod;
        let interface_target = family.interfaces.iter().any(|interface| {
            interface.outcome == GoMethodSatisfaction::Satisfies
                && interface.methods.contains(&target_semantic)
        });
        if include_tests && kind != GoTargetCallableKind::NonMethod && own_directory.is_none() {
            use crate::analyzer::store::selected_read::queries::go_world_reverse::GoReverseUnattestedTestMembers;
            let unattested = match self
                .ready
                .go_selection::<GoReverseUnattestedTestMembers>(&(context_id, 65537), cancellation)
            {
                Ok(value) => value,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            };
            world_inventory_complete &= !unattested;
            family.family_incomplete |= unattested;
        }
        let target_is_method = kind != GoTargetCallableKind::NonMethod;
        // An embedding closure is complete only over the files it could read,
        // even when it found no promoting type.
        let covered_mounts = if let Some(mounts) = &own_directory {
            Some(mounts.clone())
        } else if target_is_method && (interface_target || include_tests || used_embedding_closure)
        {
            use crate::analyzer::store::selected_read::queries::go_world_reverse::{
                GoReverseContextCoverage, GoReverseUnsearchedCompiledPackageSource,
            };
            let (scoped, pending_missing_paths, mut coverage_mounts_complete) =
                match self.ready.go_selection::<GoReverseContextCoverage>(
                    &(context_id, include_tests),
                    cancellation,
                ) {
                    Ok(value) => value,
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Ok(GoReverseCandidateOutcome::Cancelled);
                    }
                    Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                };
            // The mounts cover only indexed files. A package that lacks some of
            // its source may compile a file that none of them shows.
            if coverage_mounts_complete {
                coverage_mounts_complete = match self
                    .ready
                    .go_selection::<GoReverseUnsearchedCompiledPackageSource>(
                        &(context_id, include_tests),
                        cancellation,
                    ) {
                    Ok(incomplete) => !incomplete,
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Ok(GoReverseCandidateOutcome::Cancelled);
                    }
                    Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                };
            }
            if coverage_mounts_complete && !pending_missing_paths.is_empty() {
                coverage_mounts_complete &= match self.go_other_contexts_list(
                    context_id,
                    pending_missing_paths,
                    cancellation,
                ) {
                    Ok(value) => value,
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Ok(GoReverseCandidateOutcome::Cancelled);
                    }
                    Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                };
            }
            world_inventory_complete &= coverage_mounts_complete;
            family.family_incomplete |= !world_inventory_complete;
            Some(scoped)
        } else {
            None
        };
        let every_file_covered = covered_mounts.is_some();
        if let Some(scoped) = covered_mounts {
            let mut fragments = Vec::with_capacity(scoped.len());
            for ordinal in scoped {
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                let record = self
                    .ready
                    .inventory
                    .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
                fragments.push(record.fragment_id());
            }
            let Some(coverage) = reverse_mount_inventory_completions(
                &self.ready.lexical_source(),
                &fragments,
                cancellation,
            )?
            else {
                return Ok(GoReverseCandidateOutcome::Cancelled);
            };
            let coverage_complete = coverage
                .iter()
                .all(|completion| *completion == ResolutionCompletion::Complete);
            world_inventory_complete &= coverage_complete;
            family.family_incomplete |= !coverage_complete;
        }
        let mut family_packages = family.packages();
        // Any package can call an exported method through an interface, even an
        // interface that is not indexed. The family lists only proven
        // interfaces, so an otherwise complete answer must read every package.
        // These packages stay out of the family: only a call site found in one
        // matters, not whether its summary is complete.
        let every_package = target_is_method
            && target_exported
            && !interface_target
            && !family.family_incomplete
            && world_inventory_complete;
        if every_package && !every_file_covered {
            world_inventory_complete = match self.go_production_search_sees_name(
                context_id,
                target.identifier(),
                cancellation,
            ) {
                Ok(value) => value,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            };
        }
        // The same source can compile as a dependency of a different test
        // anchor even if that package has no test-role files of its own.
        for (_, world) in test_worlds
            .test_worlds()
            .filter_map(|(anchor, world)| world.map(|world| (anchor, world)))
        {
            match self
                .ready
                .go_world_mount(world, mount.ordinal().get(), cancellation)
            {
                Ok((GoDeclaringPackage::Selected(package), Some(_))) => {
                    family_packages.push(package)
                }
                Ok((GoDeclaringPackage::Excluded, _)) => {}
                Ok(_) => world_inventory_complete = false,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            }
        }
        let mut method_census_complete = true;
        if interface_target {
            use crate::analyzer::store::selected_read::queries::go_world_reverse::GoReverseMethodPackages;
            let packages = match self.ready.go_selection::<GoReverseMethodPackages>(
                &(context_id, target.identifier().to_owned(), include_tests),
                cancellation,
            ) {
                Ok(rows) => rows,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            };
            method_census_complete = packages.len() <= 65_536;
            if method_census_complete {
                family_packages.extend(packages);
            }
            family_packages.sort_unstable();
            family_packages.dedup();
        }
        family_packages.sort_unstable();
        family_packages.dedup();
        let family_packages =
            serde_json::to_string(&family_packages).expect("Go family package ids serialize");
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
        if cancellation.is_cancelled() {
            return Ok(GoReverseCandidateOutcome::Cancelled);
        }
        super::super::go_unit_summaries::register_go_summary_sql_functions(connection)?;
        let languages = self.ready.inventory.languages()?;
        if cancellation.is_cancelled() {
            return Ok(GoReverseCandidateOutcome::Cancelled);
        }
        let Some(language) = languages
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
        if cancellation.is_cancelled() {
            return Ok(GoReverseCandidateOutcome::Cancelled);
        }
        let summary_context = GoReverseSummaryContext {
            context_id,
            workspace_id: language.workspace_id().to_owned(),
            generation: language.generation(),
            revision: language.revision(),
            producer_epoch,
            profile: *profile,
        };
        // Establish all test-world summary obligations before looking for
        // candidate references. Go-only recompilations have no staged summary;
        // their complete mounted source inventory is checked separately and
        // their occurrences are always forward-confirmed in the exact world.
        if include_tests && test_worlds.has_test_anchors() {
            use crate::analyzer::store::selected_read::queries::go::GoWorldPackageDetails;
            use crate::analyzer::store::selected_read::queries::go_world_reverse::{
                GoReverseWorldSummaryCoverage, GoReverseWorldSummaryKey,
            };
            let mut units = std::collections::BTreeSet::new();
            for (anchor, world) in test_worlds
                .test_worlds()
                .filter_map(|(anchor, world)| world.map(|world| (anchor, world)))
            {
                let demanded: Vec<_> =
                    if kind == GoTargetCallableKind::NonMethod || own_directory.is_some() {
                        visible_test_packages
                            .get(anchor)
                            .into_iter()
                            .flatten()
                            .filter_map(|pid| {
                                world
                                    .package_members
                                    .get(pid)
                                    .map(|members| (*pid, members))
                            })
                            .collect()
                    } else {
                        world
                            .package_members
                            .iter()
                            .map(|(&pid, members)| (pid, members))
                            .collect()
                    };
                for (package_id, members) in demanded {
                    let rows = match self.ready.go_selection::<GoWorldPackageDetails>(
                        &(context_id, package_id),
                        cancellation,
                    ) {
                        Ok(rows) => rows,
                        Err(super::go_world::GoReadError::Cancelled) => {
                            return Ok(GoReverseCandidateOutcome::Cancelled);
                        }
                        Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                    };
                    let [package] = rows.as_slice() else {
                        world_inventory_complete = false;
                        continue;
                    };
                    if package.4 != "workspace" {
                        continue;
                    }
                    let Some(members) = members else {
                        world_inventory_complete = false;
                        continue;
                    };
                    let mut go = false;
                    let mut test = false;
                    let mut xtest = false;
                    for member in members {
                        let Some(placement) = world.placement(*member) else {
                            world_inventory_complete = false;
                            continue;
                        };
                        match placement.source_role.as_str() {
                            "go" => go = true,
                            "test" => test = true,
                            "xtest" => xtest = true,
                            _ => world_inventory_complete = false,
                        }
                    }
                    let role = if package.2.is_empty() {
                        if go {
                            Some("go")
                        } else {
                            world_inventory_complete = false;
                            None
                        }
                    } else if test && !xtest {
                        Some("test")
                    } else if xtest && !test {
                        Some("xtest")
                    } else if go && !test && !xtest {
                        None
                    } else {
                        world_inventory_complete = false;
                        None
                    };
                    if let Some(role) = role {
                        units.insert((package.1.clone(), package.2.clone(), role));
                    }
                }
            }
            let unit_keys = units
                .iter()
                .map(|(path, for_test, role)| {
                    super::super::go_unit_summaries::go_unit_key(path, for_test, role)
                })
                .collect::<Vec<_>>();
            let unit_witnesses = unit_keys
                .iter()
                .map(|unit| {
                    (
                        crate::analyzer::canonical_hash::lower_hex_string(unit),
                        crate::analyzer::canonical_hash::lower_hex_string(
                            &super::super::go_unit_summaries::go_profile_read_key(unit),
                        ),
                    )
                })
                .collect::<Vec<_>>();
            let structural =
                brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                    Language::Go,
                );
            let key = GoReverseWorldSummaryKey {
                surface_list: super::super::surface_relations::list_digest(
                    super::super::surface_relations::GO_RELATIONS,
                ),
                facts_version: structural.facts_version,
                format_tag: structural.witness,
                surface_epoch: super::super::resolution::resolution_bundle_epoch(Language::Go)
                    .to_owned(),
                go_source_version: brokk_bifrost_core::analyzer::go_facts::GO_SOURCE_FACTS_VERSION,
                units_json: serde_json::to_string(&unit_witnesses)
                    .expect("Go world units serialize"),
                unit_keys,
                workspace: summary_context.workspace_id.clone(),
                generation: summary_context.generation,
                revision: summary_context.revision,
                producer_epoch: summary_context.producer_epoch.clone(),
                derivation: super::super::go_unit_summaries::go_unit_summary_derivation_identity(),
                profile: summary_context.profile,
            };
            let summaries_complete = match self
                .ready
                .go_selection::<GoReverseWorldSummaryCoverage>(&key, cancellation)
            {
                Ok(complete) => complete,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            };
            world_inventory_complete &= summaries_complete;
        }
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
        if cancellation.is_cancelled() {
            return Ok(GoReverseCandidateOutcome::Cancelled);
        }
        if interface_target {
            family.family_incomplete |=
                !inventory_complete || !method_census_complete || !world_inventory_complete;
        }
        let method = kind == GoTargetCallableKind::Method;
        let package_field = target.is_field() && !target.owner_is_type_scope();
        // Go aliases are field units with a type-namespace definition.
        let package_type = (target.is_class() && target.declaration_segment_count() == 1)
            || (package_field
                && target_surfaces
                    .iter()
                    .any(|surface| surface.namespace == ResolutionNamespace::Type.label()));
        let linkname = if method || target_is_package_function || package_field || package_type {
            match self.go_linkname_reaches(
                target.terminal_name(),
                &relative_path,
                method,
                package_type,
                context_id,
                Some(file_version),
                cancellation,
            ) {
                Ok(found) => found,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            }
        } else {
            false
        };
        let mut candidate_inventory_complete =
            !linkname && inventory_complete && method_census_complete && world_inventory_complete;
        // Go owns the package-visible mount set and the namespace surfaces;
        // the shared reader owns the three route arms over those keys.
        let mut candidate_rows = Vec::new();
        let mut candidate_keys = Vec::new();
        let mut candidate_mounts = HashSet::<u32>::default();
        let mut inventory_packages = HashMap::default();
        type AdditionalWorldKey = (u32, i64, Option<i64>, String);
        let mut additional_world_cache: HashMap<
            AdditionalWorldKey,
            (std::sync::Arc<[GoWorldKey]>, bool),
        > = HashMap::default();
        let mut placements_by_mount =
            HashMap::<(u32, i64), Vec<(GoWorldKey, Option<i64>, String, bool)>>::default();
        if kind != GoTargetCallableKind::NonMethod {
            for test_world in test_worlds.test_worlds().filter_map(|(_, world)| world) {
                for (mount, placement) in test_world.placements() {
                    if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled()
                    {
                        return Ok(GoReverseCandidateOutcome::Cancelled);
                    }
                    placements_by_mount
                        .entry((mount, placement.package_id))
                        .or_default()
                        .push((
                            GoWorldKey {
                                context_id,
                                world: test_world.world,
                            },
                            placement.file_version_id,
                            placement.source_role.clone(),
                            test_world.package_complete(placement.package_id),
                        ));
                }
            }
        }
        let lexical = self.ready.lexical_source();
        for namespace in ALL_RESOLUTION_NAMESPACES
            .iter()
            .filter(|namespace| **namespace != ResolutionNamespace::TypeOrValue)
        {
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Ok(GoReverseCandidateOutcome::Cancelled);
            }
            let lookup =
                ResolutionLookupSemanticRecipe::new(Language::Go, *namespace, target.identifier())
                    .semantic(&self.ready.shared_names());
            let Some(identity) = lookup
                .shared_name_id()
                .map(|identity| i64::from(identity.get()))
            else {
                continue;
            };
            let admitted = kind == GoTargetCallableKind::NonMethod && include_tests;
            let sql = if admitted {
                &*GO_REVERSE_ADMITTED_CANDIDATE_SITES_SQL
            } else if every_package {
                &*GO_REVERSE_EVERY_PACKAGE_CANDIDATE_SITES_SQL
            } else {
                &*GO_REVERSE_CANDIDATE_SITES_SQL
            };
            let package_ids = if admitted {
                &admitted_packages
            } else {
                &family_packages
            };
            #[cfg(any(test, feature = "test-support"))]
            {
                LAST_GO_REVERSE_CANDIDATE_PLAN.with(|last| {
                    *last.borrow_mut() = explain_go_reverse_candidate_plan(
                        connection,
                        (
                            context_id,
                            file_version,
                            identity,
                            target_exported,
                            include_tests,
                        ),
                        sql,
                        package_ids,
                    )
                    .expect("explain populated Go reverse candidate query");
                });
            }
            let mut statement = connection.prepare_cached(sql)?;
            // The search over every package takes no package list.
            let bound = statement.parameter_count();
            for row in statement.query_map(
                &params![
                    context_id,
                    file_version,
                    identity,
                    target_exported,
                    include_tests,
                    package_ids
                ][..bound],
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
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Ok(GoReverseCandidateOutcome::Cancelled);
                }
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
                let selected_world = if for_test.is_empty() {
                    Some(production)
                } else {
                    test_worlds.world_for_anchor(&for_test)
                };
                let placement = if overlay_masked && !transient {
                    None
                } else if let Some(world) = selected_world {
                    match self
                        .ready
                        .go_world_mount(world, mount_ordinal, cancellation)
                    {
                        Ok((GoDeclaringPackage::Selected(selected), Some(placement)))
                            if selected == package_id && placement.source_role == source_role =>
                        {
                            Some(placement)
                        }
                        Ok(_) => None,
                        Err(super::go_world::GoReadError::Cancelled) => {
                            return Ok(GoReverseCandidateOutcome::Cancelled);
                        }
                        Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                    }
                } else {
                    None
                };
                let mut additional_worlds: std::sync::Arc<[GoWorldKey]> = std::sync::Arc::from([]);
                if kind != GoTargetCallableKind::NonMethod
                    && for_test.is_empty()
                    && let Some(prod_placement) = placement.as_ref()
                {
                    let (worlds, complete) = additional_world_cache
                        .entry((
                            mount_ordinal,
                            package_id,
                            prod_placement.file_version_id,
                            prod_placement.source_role.clone(),
                        ))
                        .or_insert_with(|| {
                            let mut worlds = Vec::new();
                            let mut complete = true;
                            if let Some(placements) =
                                placements_by_mount.get(&(mount_ordinal, package_id))
                            {
                                for (world, version, role, package_complete) in placements {
                                    if *package_complete
                                        && *version == prod_placement.file_version_id
                                        && *role == prod_placement.source_role
                                    {
                                        worlds.push(*world);
                                    } else {
                                        complete = false;
                                    }
                                }
                            }
                            worlds.sort_unstable();
                            worlds.dedup();
                            (worlds.into(), complete)
                        });
                    additional_worlds.clone_from(worlds);
                    candidate_inventory_complete &= *complete;
                }
                let world = if let Some(placement) = placement {
                    GoWorldCandidate::Attested(GoWorldCandidateKey {
                        world: GoWorldKey {
                            context_id,
                            world: placement.world,
                        },
                        package_id,
                        mount_ordinal,
                        file_version_id: placement.file_version_id,
                        source_role: source_role.clone(),
                        mode: if summary_role == "recompiled_go_only" {
                            GoCandidateMode::RecompiledGoOnly
                        } else if transient {
                            GoCandidateMode::Transient
                        } else {
                            GoCandidateMode::Saved
                        },
                        overlay_masked,
                    })
                } else {
                    candidate_inventory_complete = false;
                    if (overlay_masked && !transient)
                        || !for_test.is_empty()
                        || !matches!(source_role.as_str(), "test" | "xtest")
                        || summary_role == "recompiled_go_only"
                    {
                        continue;
                    }
                    match source_inventory_package(
                        self,
                        &mut inventory_packages,
                        context_id,
                        package_id,
                        cancellation,
                    ) {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(super::go_world::GoReadError::Cancelled) => {
                            return Ok(GoReverseCandidateOutcome::Cancelled);
                        }
                        Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                    }
                    GoWorldCandidate::SourceInventory {
                        context_id,
                        package_id,
                        mount_ordinal,
                        source_role: source_role.clone(),
                    }
                };
                candidate_mounts.insert(mount_ordinal);
                let unit_key = (summary_role != "recompiled_go_only").then(|| {
                    super::super::go_unit_summaries::go_unit_key(
                        &tool_import_path,
                        &for_test,
                        &summary_role,
                    )
                });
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
                    world,
                    additional_worlds,
                ));
            }
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Ok(GoReverseCandidateOutcome::Cancelled);
            }
        }
        let mut candidates = HashMap::<
            (
                String,
                String,
                Option<[u8; 32]>,
                i64,
                String,
                u32,
                i64,
                bool,
                bool,
                GoWorldCandidate,
            ),
            (std::sync::Arc<[GoWorldKey]>, HashSet<ResolutionSiteId>),
        >::default();
        if !candidate_keys.is_empty() {
            let Some(groups) = read_reverse_candidates(self, &candidate_keys, cancellation)? else {
                return Ok(GoReverseCandidateOutcome::Cancelled);
            };
            for (row, group) in candidate_rows.into_iter().zip(groups) {
                let (
                    path,
                    role,
                    unit,
                    package,
                    summary,
                    mount,
                    blob,
                    transient,
                    masked,
                    world,
                    additional_worlds,
                ) = row;
                let entry = candidates
                    .entry((
                        path, role, unit, package, summary, mount, blob, transient, masked, world,
                    ))
                    .or_insert_with(|| (additional_worlds, HashSet::default()));
                entry
                    .1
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
                        world,
                    ),
                    (additional_worlds, sites),
                )| {
                    sites.into_iter().map(move |site| GoReverseCandidate {
                        world: world.clone(),
                        additional_worlds: additional_worlds.clone(),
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
                .then_with(|| left.world.cmp(&right.world))
                .then_with(|| {
                    if std::sync::Arc::ptr_eq(&left.additional_worlds, &right.additional_worlds) {
                        std::cmp::Ordering::Equal
                    } else {
                        left.additional_worlds.cmp(&right.additional_worlds)
                    }
                })
                .then_with(|| left.package_id.cmp(&right.package_id))
                .then_with(|| left.summary_role.cmp(&right.summary_role))
                .then_with(|| left.unit_key.cmp(&right.unit_key))
                .then_with(|| left.blob_id.cmp(&right.blob_id))
                .then_with(|| left.transient.cmp(&right.transient))
                .then_with(|| left.overlay_masked.cmp(&right.overlay_masked))
        });
        #[cfg(any(test, feature = "test-support"))]
        LAST_GO_REVERSE_CANDIDATE_PATHS.with(|last| {
            *last.borrow_mut() = candidates
                .iter()
                .map(|candidate| candidate.locator.relative_path().to_owned())
                .collect();
        });
        if cancellation.is_cancelled() {
            return Ok(GoReverseCandidateOutcome::Cancelled);
        }
        Ok(GoReverseCandidateOutcome::Ready(GoReverseCandidateSet {
            proof_budget: Some(family_proof_budget.snapshot()),
            target: target_semantic,
            target_is_package_function,
            family,
            target_declarations,
            target_surfaces,
            target_in_standard_package,
            summary_context,
            candidates,
            candidate_inventory_complete,
            linkname,
            callable_only_in_package: !linkname && own_directory.is_some(),
        }))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_transient_placement_for_test(
        &self,
        mount: u32,
        cancellation: &CancellationToken,
    ) -> Result<Option<i64>> {
        match self.ready.go_selection::<crate::analyzer::store::selected_read::queries::go::GoTransientPlacement>(&mount, cancellation) {
            Ok(value) => Ok(value),
            Err(super::go_world::GoReadError::Cancelled) => Err(StoreError::cancelled("Go transient placement cancelled")),
            Err(super::go_world::GoReadError::Store(error)) => Err(error),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn go_target_name_cancel_probe() -> &'static std::thread::LocalKey<std::cell::Cell<bool>> {
        thread_local! { static ARMED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
        &ARMED
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn arm_go_target_name_cancel_for_test(&self) {
        Self::go_target_name_cancel_probe().with(|probe| probe.set(true));
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_reverse_memo_scopes_for_test(&self, memo: &GoReverseConfirmationMemo) -> usize {
        memo.scopes.len()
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
        let effective = self.go_effective_cancellation(cancellation);
        let cancellation = &effective;
        if cancellation.is_cancelled() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        #[cfg(any(test, feature = "test-support"))]
        LAST_GO_REVERSE_CONFIRMATION_WORK.with(|work| work.set((0, 0, 0)));
        #[cfg(any(test, feature = "test-support"))]
        CONTRACT_CLASSIFICATION_READS.with(|reads| reads.set(0));
        #[cfg(any(test, feature = "test-support"))]
        DISPATCH_WORLD_VISITS.with(|visits| visits.set((0, 0)));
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
        use brokk_bifrost_resolution::operation::go::{GoWorldCandidate, GoWorldKey};
        use brokk_bifrost_resolution::resolution::go_external_authority::GoBuildWorld;
        let mut forward_groups = std::collections::BTreeMap::<
            (String, String, GoForwardGroupWorld),
            Vec<GoReverseCandidate>,
        >::default();
        let production =
            match self.select_go_world(context_id, GoBuildWorld::Production, cancellation) {
                Ok(Some(world)) => world,
                Ok(None) => return Err(StoreError::new("Go production world unavailable")),
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                }
                Err(super::go_world::GoReadError::Store(error)) => return Err(error),
            };
        let mut selected_worlds = super::go_method_family::GoBoundedReverseWorlds::new(production);
        let summary_exports = &mut memo.summary_exports;
        let mut typed_forward_groups = HashSet::default();
        // A physical selector can bind differently in different package
        // variants. Preserve the full candidate identity for this operation.
        let mut member_confirmations = HashMap::<
            GoReverseCandidate,
            std::rc::Rc<BoundedResolution<GoReverseMemberConfirmation>>,
        >::default();
        let mut inventory_packages = HashMap::default();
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
            let key = match &candidate.world {
                GoWorldCandidate::Attested(key) if key.world.context_id == context_id => key.world,
                GoWorldCandidate::Attested(_) => {
                    completion = completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(target_semantic),
                    ]));
                    continue;
                }
                GoWorldCandidate::SourceInventory {
                    context_id: cand_ctx,
                    package_id,
                    mount_ordinal,
                    source_role,
                } => {
                    let valid = *cand_ctx == context_id
                        && *package_id == candidate.package_id
                        && *mount_ordinal == candidate.mount_ordinal
                        && *source_role == candidate.source_role
                        && matches!(source_role.as_str(), "test" | "xtest")
                        && (!candidate.overlay_masked || candidate.transient)
                        && candidate.additional_worlds.is_empty();
                    completion = completion.combine(&ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(target_semantic),
                    ]));
                    if !valid {
                        continue;
                    }
                    match source_inventory_package(
                        self,
                        &mut inventory_packages,
                        context_id,
                        *package_id,
                        cancellation,
                    ) {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(super::go_world::GoReadError::Cancelled) => {
                            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                cancelled_completion(),
                            ));
                        }
                        Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                    }
                    let mount = SelectedResolutionMountOrdinal::new(*mount_ordinal);
                    let record = self.ready.inventory.mount_record_by_ordinal(mount)?;
                    let Some(version) = go_read_or!(
                        self.ready.go_placement_version(&record, cancellation),
                        SelectedResolutionOperationOutcome::Cancelled(cancelled_completion())
                    ) else {
                        continue;
                    };
                    match self.go_caller_admission(
                        context_id,
                        mount,
                        version,
                        source_role,
                        cancellation,
                    )? {
                        super::go_named::GoCallerAdmission::PartialInventoryTest {
                            package_id: actual,
                        } if actual == *package_id => {}
                        super::go_named::GoCallerAdmission::Cancelled => {
                            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                cancelled_completion(),
                            ));
                        }
                        _ => continue,
                    }
                    name_candidate_count += 1;
                    forward_candidate_count += 1;
                    let group = (
                        candidate.locator.relative_path().to_owned(),
                        candidate.source_role.clone(),
                        GoForwardGroupWorld::SourceInventory(*package_id),
                    );
                    typed_forward_groups.insert(group.clone());
                    forward_groups.entry(group).or_default().push(candidate);
                    continue;
                }
            };
            let world_key = GoForwardGroupWorld::Attested(key);
            let selection =
                match go_reverse_select_world_cached(self, &mut selected_worlds, key, cancellation)
                {
                    Ok(Some(world)) => world,
                    Ok(None) => {
                        completion = completion.combine(&ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::UnsupportedSemantic(target_semantic),
                        ]));
                        continue;
                    }
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                    Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                };
            let _world_guard = self.enter_go_world(selection);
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
            let in_test_world = matches!(key.world, GoBuildWorld::Test { .. });
            let fallback_mode = if in_test_world {
                GoReverseForwardMode::FollowDemandedMounts
            } else {
                GoReverseForwardMode::CallerContextOnly
            };
            let mut push_forward = |candidate: GoReverseCandidate, mode: GoReverseForwardMode| {
                forward_candidate_count += 1;
                let group = (
                    candidate.locator.relative_path().to_owned(),
                    candidate.source_role.clone(),
                    world_key,
                );
                if mode == GoReverseForwardMode::FollowDemandedMounts {
                    typed_forward_groups.insert(group.clone());
                }
                forward_groups.entry(group).or_default().push(candidate);
            };
            name_candidate_count += 1;
            // A test-world unit key names the tested package's own test unit, so
            // its saved summary answers in that world. A go-only recompilation
            // has no summary, and an overlay's bytes are not the summarized ones:
            // resolve those in their actual world.
            let test_summary_unavailable = in_test_world
                && (candidate.unit_key.is_none()
                    || candidate.transient
                    || candidate.overlay_masked);
            // Only the literal's resolved owner distinguishes a struct field
            // label from a map-key expression. Use the point path's typed
            // binding instead of treating the bare name as a lexical lookup.
            if test_summary_unavailable
                || metadata.site_kind() == ResolutionSiteKind::CompositeLiteralKeyReference
            {
                push_forward(candidate, GoReverseForwardMode::FollowDemandedMounts);
                continue;
            }
            if !evidence.local_bindings_certified() {
                // Namespace blockers require full path precedence; missing
                // authority also cannot certify a complete shortcut answer.
                record_go_reverse_fallback(GoReverseFallbackCause::ConflictingNames);
                push_forward(candidate, fallback_mode);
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
                    push_forward(candidate, fallback_mode);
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
                    candidate
                        .unit_key
                        .as_ref()
                        .expect("summary-routed Go candidate has a unit key"),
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
                // The receiver's member set can differ in a test world. Syntax
                // cannot, and it alone can rule out a package-level function.
                if in_test_world && !candidates.target_is_package_function {
                    push_forward(candidate, fallback_mode);
                    continue;
                }
                let confirmation = match member_confirmations.entry(candidate.clone()) {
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
                        value: GoReverseMemberConfirmation::ValueSelector(_),
                        ..
                    } if candidates.target_is_package_function => {
                        confirmed_answers.push((
                            candidate,
                            FactResolutionAnswer::from_selected_summary_binding(
                                metadata,
                                Vec::new(),
                                ResolutionCompletion::Complete,
                            ),
                        ));
                    }
                    BoundedResolution::Complete {
                        value:
                            GoReverseMemberConfirmation::ReceiverAnchor(member)
                            | GoReverseMemberConfirmation::ValueSelector(Some(member)),
                        ..
                    } => {
                        if *member != target_semantic {
                            // The anchor proves a declaration. Following its
                            // implementations also needs the native call-family
                            // boundary, which a name-only summary cannot prove.
                            push_forward(candidate, GoReverseForwardMode::FollowDemandedMounts);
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
                        value:
                            GoReverseMemberConfirmation::Unknown
                            | GoReverseMemberConfirmation::ValueSelector(None),
                        ..
                    } => {
                        push_forward(candidate, GoReverseForwardMode::FollowDemandedMounts);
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
                push_forward(candidate, fallback_mode);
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
                        push_forward(candidate, fallback_mode);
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
            .map(|(path, role, _)| (path.as_str(), role.as_str()))
            .collect::<Vec<_>>();
        if !self.prefetch_go_import_inputs(context_id, &caller_files, cancellation)? {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        drop(caller_files);
        // Keep source inventory uncertainty separate from the forward proof of
        // each candidate; the public reverse result reports both independently.
        for ((path, source_role, world_key), mut candidates) in groups {
            if cancellation.is_cancelled() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            let selection = if let GoForwardGroupWorld::Attested(key) = world_key {
                match go_reverse_select_world_cached(self, &mut selected_worlds, key, cancellation)
                {
                    Ok(Some(world)) => Some(world),
                    Ok(None) => {
                        completion = completion.combine(&ResolutionCompletion::incomplete([
                            ResolutionIncompleteReason::UnsupportedSemantic(target_semantic),
                        ]));
                        continue;
                    }
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                    Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                }
            } else {
                None
            };
            let _world_guard = selection.map(|world| self.enter_go_world(world));
            candidates.sort_by(|left, right| left.locator.cmp(&right.locator));
            let mode =
                if typed_forward_groups.contains(&(path.clone(), source_role.clone(), world_key)) {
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
            let forward = if mode == GoReverseForwardMode::FollowDemandedMounts {
                self.with_go_forward_operation_effective(operation_context, confirm)?
            } else {
                self.with_go_reverse_confirmation_operation_effective(operation_context, confirm)?
            };
            let (answers, forward_completion) = match forward {
                std::ops::ControlFlow::Continue(value) => value,
                std::ops::ControlFlow::Break(super::go_demand::GoForwardStop::Cancelled(
                    completion,
                )) => return Ok(SelectedResolutionOperationOutcome::Cancelled(completion)),
                std::ops::ControlFlow::Break(super::go_demand::GoForwardStop::Unavailable) => {
                    return Ok(SelectedResolutionOperationOutcome::Unavailable(
                        SelectedResolutionUnavailable::GoContextUnavailable {
                            persisted_relative_path: path.to_owned(),
                        },
                    ));
                }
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
        confirmed_answers.sort_by(|left, right| {
            left.0
                .locator
                .cmp(&right.0.locator)
                .then_with(|| left.0.world.cmp(&right.0.world))
                .then_with(|| {
                    if std::sync::Arc::ptr_eq(&left.0.additional_worlds, &right.0.additional_worlds)
                    {
                        std::cmp::Ordering::Equal
                    } else {
                        left.0.additional_worlds.cmp(&right.0.additional_worlds)
                    }
                })
                .then_with(|| left.0.source_role.cmp(&right.0.source_role))
                .then_with(|| left.0.summary_role.cmp(&right.0.summary_role))
                .then_with(|| left.0.unit_key.cmp(&right.0.unit_key))
                .then_with(|| left.0.blob_id.cmp(&right.0.blob_id))
                .then_with(|| left.0.transient.cmp(&right.0.transient))
                .then_with(|| left.0.overlay_masked.cmp(&right.0.overlay_masked))
        });
        let mut implementations = Vec::new();
        let interface_target = candidates.family.interfaces.iter().any(|interface| {
            interface.outcome == GoMethodSatisfaction::Satisfies
                && interface.methods.contains(&target_semantic)
        });
        let mut proof_budget = candidates.proof_budget.map_or_else(
            super::go_method_family::GoReverseProofBudget::new,
            super::go_method_family::GoReverseProofBudget::from_snapshot,
        );
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                cancelled_completion(),
            ));
        }
        if proof_budget.is_exhausted() {
            candidates.family.family_incomplete = true;
        }
        if interface_target && !proof_budget.is_exhausted() {
            #[cfg(any(test, feature = "test-support"))]
            Self::go_target_name_cancel_probe().with(|probe| {
                if probe.replace(false) {
                    self.ready.inventory.selected_read_cancellation().cancel();
                }
            });
            let target_name = match self.go_method_declaration_name(target_semantic, cancellation) {
                Err(error) if error.is_cancelled() || cancellation.is_cancelled() => {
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
            if target_name.is_none() {
                candidates.family.family_incomplete = true;
            }
            let mut queried_by_world = std::collections::BTreeMap::<
                GoWorldKey,
                std::collections::BTreeMap<SemanticId, Vec<usize>>,
            >::new();
            for (index, interface) in candidates.family.interfaces.iter().enumerate() {
                if interface.outcome == GoMethodSatisfaction::Satisfies
                    && interface.methods.contains(&target_semantic)
                {
                    queried_by_world
                        .entry(interface.world)
                        .or_default()
                        .entry(interface.owner)
                        .or_default()
                        .push(index);
                }
            }
            let mut bound_by_world = std::collections::BTreeMap::<
                GoWorldKey,
                std::collections::BTreeSet<SemanticId>,
            >::new();
            let satisfied_family_methods: HashSet<_> = candidates
                .family
                .interfaces
                .iter()
                .filter(|i| i.outcome == GoMethodSatisfaction::Satisfies)
                .flat_map(|i| i.methods.iter().copied())
                .collect();
            let mut intersections = HashMap::<SharedWorldBundleKey, Vec<GoWorldKey>>::default();
            let mut expanded_world_bundles = HashSet::default();
            let impl_pair_limit = super::go_method_family::go_reverse_impl_proof_pair_limit();
            let mut impl_pairs_admitted = 0usize;
            let mut impl_pairs_exhausted = false;
            'answers: for (candidate, answer) in &confirmed_answers {
                if queried_by_world.is_empty() {
                    break;
                }
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                }
                let primary = match &candidate.world {
                    GoWorldCandidate::Attested(key) => Some(key.world),
                    GoWorldCandidate::SourceInventory { .. } => continue,
                };
                for &semantic in answer.binding().targets() {
                    if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled()
                    {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                    if semantic == target_semantic
                        || satisfied_family_methods.contains(&semantic)
                        || !owner_units
                            .get(&semantic)
                            .and_then(Option::as_ref)
                            .is_some_and(|unit| {
                                unit.is_function()
                                    && Some(unit.identifier()) == target_name.as_deref()
                            })
                    {
                        continue;
                    }
                    let bundle_key = SharedWorldBundleKey(candidate.additional_worlds.clone());
                    if !candidate.additional_worlds.is_empty()
                        && !intersections.contains_key(&bundle_key)
                    {
                        let mut relevant = Vec::new();
                        let slice = &candidate.additional_worlds;
                        if queried_by_world.len() < slice.len() {
                            for &world in queried_by_world.keys() {
                                #[cfg(any(test, feature = "test-support"))]
                                super::go_method_family::go_reverse_proof_cancel_boundary(self, super::go_method_family::GoReverseProofCancelTarget::Enumeration);
                                if cancellation.is_cancelled()
                                    || self.ready.inventory.selected_read_cancelled()
                                {
                                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                        cancelled_completion(),
                                    ));
                                }
                                if !proof_budget.try_charge_enumeration(1) {
                                    impl_pairs_exhausted = true;
                                    break 'answers;
                                }
                                #[cfg(any(test, feature = "test-support"))]
                                BOUND_WORLD_VISITS.with(|v| v.set(v.get() + 1));
                                if slice.binary_search(&world).is_ok() {
                                    relevant.push(world);
                                }
                            }
                        } else {
                            for &world in slice.iter() {
                                #[cfg(any(test, feature = "test-support"))]
                                super::go_method_family::go_reverse_proof_cancel_boundary(self, super::go_method_family::GoReverseProofCancelTarget::Enumeration);
                                if cancellation.is_cancelled()
                                    || self.ready.inventory.selected_read_cancelled()
                                {
                                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                        cancelled_completion(),
                                    ));
                                }
                                if !proof_budget.try_charge_enumeration(1) {
                                    impl_pairs_exhausted = true;
                                    break 'answers;
                                }
                                #[cfg(any(test, feature = "test-support"))]
                                BOUND_WORLD_VISITS.with(|v| v.set(v.get() + 1));
                                if queried_by_world.contains_key(&world) {
                                    relevant.push(world);
                                }
                            }
                        }
                        if cancellation.is_cancelled()
                            || self.ready.inventory.selected_read_cancelled()
                        {
                            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                cancelled_completion(),
                            ));
                        }
                        intersections.insert(bundle_key.clone(), relevant);
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    super::go_method_family::go_reverse_proof_cancel_boundary(
                        self,
                        super::go_method_family::GoReverseProofCancelTarget::Enumeration,
                    );
                    if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled()
                    {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                    if !proof_budget.try_charge_enumeration(1) {
                        impl_pairs_exhausted = true;
                        break 'answers;
                    }
                    let primary_relevant = primary.filter(|w| queried_by_world.contains_key(w));
                    let relevant: &[GoWorldKey] = if candidate.additional_worlds.is_empty() {
                        &[]
                    } else {
                        intersections.get(&bundle_key).expect("intersection")
                    };
                    if primary_relevant.is_none() && relevant.is_empty() {
                        continue;
                    }
                    if !expanded_world_bundles.insert((semantic, primary_relevant, bundle_key)) {
                        continue;
                    }
                    for world in primary_relevant.into_iter().chain(relevant.iter().copied()) {
                        #[cfg(any(test, feature = "test-support"))]
                        super::go_method_family::go_reverse_proof_cancel_boundary(
                            self,
                            super::go_method_family::GoReverseProofCancelTarget::Enumeration,
                        );
                        if cancellation.is_cancelled()
                            || self.ready.inventory.selected_read_cancelled()
                        {
                            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                cancelled_completion(),
                            ));
                        }
                        if !proof_budget.try_charge_enumeration(1) {
                            impl_pairs_exhausted = true;
                            break 'answers;
                        }
                        if bound_by_world
                            .get(&world)
                            .is_some_and(|set| set.contains(&semantic))
                        {
                            continue;
                        }
                        if impl_pairs_admitted >= impl_pair_limit {
                            impl_pairs_exhausted = true;
                            break 'answers;
                        }
                        impl_pairs_admitted += 1;
                        super::go_method_family::go_reverse_record_impl_proof_pair();
                        bound_by_world.entry(world).or_default().insert(semantic);
                    }
                }
            }
            candidates.family.family_incomplete |=
                impl_pairs_exhausted || proof_budget.is_exhausted();
            let mut callable_kinds = HashMap::default();
            for (world_key, bound_methods) in bound_by_world {
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                }
                if proof_budget.owner_attempts_exhausted() || proof_budget.weight_exhausted() {
                    candidates.family.family_incomplete = true;
                    break;
                }
                let world = match go_reverse_select_world_cached(
                    self,
                    &mut selected_worlds,
                    world_key,
                    cancellation,
                ) {
                    Ok(Some(world)) => world,
                    Ok(None) => {
                        candidates.family.family_incomplete = true;
                        continue;
                    }
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                    Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                };
                let queried = &queried_by_world[&world_key];
                let owner_ids: Vec<_> = queried.keys().copied().collect();
                for semantic in bound_methods {
                    #[cfg(any(test, feature = "test-support"))]
                    self.go_method_family_cancel_boundary_for_test(2);
                    if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled()
                    {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                    if proof_budget.owner_attempts_exhausted() || proof_budget.weight_exhausted() {
                        candidates.family.family_incomplete = true;
                        break;
                    }
                    let unit = owner_units
                        .get(&semantic)
                        .and_then(Option::as_ref)
                        .expect("bound unit selected");
                    let kind = if let Some(kind) = callable_kinds.get(&semantic) {
                        *kind
                    } else {
                        let kind = match self.go_target_callable_kind(unit, semantic, cancellation)
                        {
                            Ok(kind) => kind,
                            Err(error) if error.is_cancelled() => {
                                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                    cancelled_completion(),
                                ));
                            }
                            Err(error) => return Err(error),
                        };
                        if cancellation.is_cancelled()
                            || self.ready.inventory.selected_read_cancelled()
                        {
                            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                cancelled_completion(),
                            ));
                        }
                        callable_kinds.insert(semantic, kind);
                        kind
                    };
                    match kind {
                        super::go_method_family::GoTargetCallableKind::NonMethod => continue,
                        super::go_method_family::GoTargetCallableKind::Unknown => {
                            candidates.family.family_incomplete = true;
                            continue;
                        }
                        super::go_method_family::GoTargetCallableKind::Method => {}
                    }
                    let proof = match self.go_prove_method_against_owners_in_world(
                        context_id,
                        unit,
                        semantic,
                        &world,
                        &owner_ids,
                        &mut proof_budget,
                        cancellation,
                        |row, budget| {
                            let owner = row.owner;
                            let satisfied = row.outcome == GoMethodSatisfaction::Satisfies
                                && row.selection_witnesses.iter().any(|w| {
                                    w.contract == owner
                                        && w.required_method == target_semantic
                                        && w.selected_method == semantic
                                });
                            let inconclusive =
                                matches!(row.outcome, GoMethodSatisfaction::Inconclusive(_));
                            if !satisfied && !inconclusive {
                                return Ok(true);
                            }
                            let Some(indices) = queried.get(&owner) else {
                                return Ok(true);
                            };
                            let mut methods = Some(row.methods);
                            let mut witnesses = Some(row.selection_witnesses);
                            for (index, &source_index) in indices.iter().enumerate() {
                                let interface = &candidates.family.interfaces[source_index];
                                let metadata =
                                    super::go_method_family::GoFamilyInterfaceAdmission {
                                        world: world_key,
                                        owner,
                                        name: interface.name.clone(),
                                        package_id: interface.package_id,
                                        declares_target: interface.declares_target,
                                        outcome: row.outcome.clone(),
                                    };
                                let Some(projected) =
                                    super::go_method_family::go_admit_family_interface(
                                        self,
                                        budget,
                                        metadata,
                                        &mut methods,
                                        &mut witnesses,
                                        index + 1 == indices.len(),
                                        cancellation,
                                    )?
                                else {
                                    return Ok(false);
                                };
                                if satisfied {
                                    implementations.push(projected);
                                } else {
                                    candidates.family.family_incomplete = true;
                                    candidates.family.interfaces.push(projected);
                                }
                            }
                            Ok(true)
                        },
                    ) {
                        Ok(proof) => proof,
                        Err(error) if error.is_cancelled() => {
                            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                cancelled_completion(),
                            ));
                        }
                        Err(error) => return Err(error),
                    };
                    candidates.family.family_incomplete |= proof.family_incomplete;
                }
            }
        }
        use brokk_bifrost_resolution::operation::go::GoReverseDispatchDecision;
        let mut family_methods = HashSet::<SemanticId>::default();
        let mut implementation_index =
            HashMap::<SemanticId, std::collections::BTreeSet<GoWorldKey>>::default();
        let mut family_index =
            HashMap::<(SemanticId, SemanticId), std::collections::BTreeSet<GoWorldKey>>::default();
        for interface in &candidates.family.interfaces {
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            family_methods.extend(interface.methods.iter().copied());
            if !interface_target && interface.outcome == GoMethodSatisfaction::Satisfies {
                for witness in &interface.selection_witnesses {
                    if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled()
                    {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                    if witness.contract == interface.owner
                        && witness.selected_method == target_semantic
                    {
                        family_index
                            .entry((witness.contract, witness.required_method))
                            .or_default()
                            .insert(interface.world);
                    }
                }
            }
        }
        if interface_target {
            for interface in &implementations {
                if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    ));
                }
                if interface.outcome != GoMethodSatisfaction::Satisfies {
                    continue;
                }
                for witness in &interface.selection_witnesses {
                    if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled()
                    {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                            cancelled_completion(),
                        ));
                    }
                    if witness.contract == interface.owner
                        && witness.required_method == target_semantic
                    {
                        implementation_index
                            .entry(witness.selected_method)
                            .or_default()
                            .insert(interface.world);
                    }
                }
            }
        }
        let mut dispatch_memo = HashMap::default();
        let mut owner_kind_cache: HashMap<(GoWorldKey, SemanticId), Option<bool>> =
            HashMap::default();
        for (candidate, answer) in confirmed_answers {
            if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                    cancelled_completion(),
                ));
            }
            let targets = answer.binding().targets();
            let direct = targets.contains(&target_semantic);
            if matches!(candidate.world, GoWorldCandidate::SourceInventory { .. }) && !direct {
                continue;
            }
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
            let dispatch = if direct {
                GoReverseDispatchDecision::Direct
            } else if targets.is_empty() {
                GoReverseDispatchDecision::NoInterfaceDispatch
            } else {
                let GoWorldCandidate::Attested(key) = &candidate.world else {
                    unreachable!("non-direct source-inventory candidates were pruned above");
                };
                let world_key = key.world;
                let mut owner_evidence_missing = false;
                let mut interface_dispatch = false;
                if interface_target {
                    for &method in targets {
                        match go_reverse_matches_dispatch(
                            self,
                            &mut proof_budget,
                            &mut dispatch_memo,
                            DispatchKey::Implementation(method),
                            implementation_index.get(&method),
                            world_key,
                            &candidate.additional_worlds,
                            cancellation,
                        ) {
                            Ok(Some(true)) => {
                                interface_dispatch = true;
                                break;
                            }
                            Ok(Some(false)) => {}
                            Ok(None) => {
                                candidates.family.family_incomplete = true;
                                owner_evidence_missing = true;
                                break;
                            }
                            Err(super::go_world::GoReadError::Cancelled) => {
                                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                    cancelled_completion(),
                                ));
                            }
                            Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                        }
                    }
                } else if !family_methods.is_empty() {
                    let mut has_relevant = false;
                    for method in targets {
                        #[cfg(any(test, feature = "test-support"))]
                        super::go_method_family::go_reverse_proof_cancel_boundary(
                            self,
                            super::go_method_family::GoReverseProofCancelTarget::Enumeration,
                        );
                        if cancellation.is_cancelled()
                            || self.ready.inventory.selected_read_cancelled()
                        {
                            return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                cancelled_completion(),
                            ));
                        }
                        if proof_budget.is_exhausted() || !proof_budget.try_charge_enumeration(1) {
                            candidates.family.family_incomplete = true;
                            owner_evidence_missing = true;
                            break;
                        }
                        has_relevant |= family_methods.contains(method);
                    }
                    if has_relevant && !owner_evidence_missing {
                        let world = match go_reverse_select_world_cached(
                            self,
                            &mut selected_worlds,
                            world_key,
                            cancellation,
                        ) {
                            Ok(Some(world)) => Some(world),
                            Ok(None) => {
                                completion =
                                    completion.combine(&ResolutionCompletion::incomplete([
                                        ResolutionIncompleteReason::UnsupportedSemantic(
                                            target_semantic,
                                        ),
                                    ]));
                                owner_evidence_missing = true;
                                None
                            }
                            Err(super::go_world::GoReadError::Cancelled) => {
                                return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                    cancelled_completion(),
                                ));
                            }
                            Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                        };
                        if let Some(world) = world {
                            let bound: HashSet<_> = targets.iter().copied().collect();
                            let mut seen_contract_methods = HashSet::default();
                            let mut world_guard = None;
                            let typed = self.ready.typed_source();
                            'members: for member in answer.member_owners() {
                                #[cfg(any(test, feature = "test-support"))]
                            super::go_method_family::go_reverse_proof_cancel_boundary(self, super::go_method_family::GoReverseProofCancelTarget::Enumeration);
                                if cancellation.is_cancelled()
                                    || self.ready.inventory.selected_read_cancelled()
                                {
                                    return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                        cancelled_completion(),
                                    ));
                                }
                                if proof_budget.is_exhausted()
                                    || !proof_budget.try_charge_enumeration(1)
                                {
                                    candidates.family.family_incomplete = true;
                                    owner_evidence_missing = true;
                                    break 'members;
                                }
                                if !bound.contains(&member.target())
                                    || !family_methods.contains(&member.target())
                                {
                                    continue;
                                }
                                let mut contract = None;
                                for &identity in member.owner_path() {
                                    #[cfg(any(test, feature = "test-support"))]
                                super::go_method_family::go_reverse_proof_cancel_boundary(self, super::go_method_family::GoReverseProofCancelTarget::Enumeration);
                                    if cancellation.is_cancelled()
                                        || self.ready.inventory.selected_read_cancelled()
                                    {
                                        return Ok(SelectedResolutionOperationOutcome::Cancelled(
                                            cancelled_completion(),
                                        ));
                                    }
                                    if proof_budget.is_exhausted()
                                        || !proof_budget.try_charge_enumeration(1)
                                    {
                                        candidates.family.family_incomplete = true;
                                        owner_evidence_missing = true;
                                        break 'members;
                                    }
                                    let cache_key = (world_key, identity);
                                    let kind = if let Some(&kind) = owner_kind_cache.get(&cache_key)
                                    {
                                        kind
                                    } else {
                                        #[cfg(any(test, feature = "test-support"))]
                                    super::go_method_family::go_reverse_proof_cancel_boundary(self, super::go_method_family::GoReverseProofCancelTarget::RetainedWeight);
                                        if cancellation.is_cancelled()
                                            || self.ready.inventory.selected_read_cancelled()
                                        {
                                            return Ok(
                                                SelectedResolutionOperationOutcome::Cancelled(
                                                    cancelled_completion(),
                                                ),
                                            );
                                        }
                                        if !proof_budget.try_charge_retained_weight(1) {
                                            candidates.family.family_incomplete = true;
                                            owner_evidence_missing = true;
                                            break 'members;
                                        }
                                        if world_guard.is_none() {
                                            world_guard = Some(self.enter_go_world(world.clone()));
                                        }
                                        #[cfg(any(test, feature = "test-support"))]
                                        CONTRACT_CLASSIFICATION_READS
                                            .with(|reads| reads.set(reads.get() + 1));
                                        let Some(declarations) = typed
                                            .go_member_declarations(&[identity], cancellation)?
                                        else {
                                            return Ok(
                                                SelectedResolutionOperationOutcome::Cancelled(
                                                    cancelled_completion(),
                                                ),
                                            );
                                        };
                                        if cancellation.is_cancelled()
                                            || self.ready.inventory.selected_read_cancelled()
                                        {
                                            return Ok(
                                                SelectedResolutionOperationOutcome::Cancelled(
                                                    cancelled_completion(),
                                                ),
                                            );
                                        }
                                        let kind = declarations.iter().find(|row| row.definition == identity).map(|row| matches!(row.kind, crate::analyzer::resolution::fact_source::GoMemberDeclarationKind::Interface { .. }));
                                        owner_kind_cache.insert(cache_key, kind);
                                        kind
                                    };
                                    match kind {
                                        Some(true) => {
                                            contract = Some(identity);
                                            break;
                                        }
                                        Some(false) => {}
                                        None => {
                                            owner_evidence_missing = true;
                                            break;
                                        }
                                    }
                                }
                                if let Some(contract) = contract {
                                    seen_contract_methods.insert(member.target());
                                    match go_reverse_matches_dispatch(
                                        self,
                                        &mut proof_budget,
                                        &mut dispatch_memo,
                                        DispatchKey::Contract(contract, member.target()),
                                        family_index.get(&(contract, member.target())),
                                        world_key,
                                        &candidate.additional_worlds,
                                        cancellation,
                                    ) {
                                        Ok(Some(true)) => {
                                            interface_dispatch = true;
                                            break;
                                        }
                                        Ok(Some(false)) => {}
                                        Ok(None) => {
                                            candidates.family.family_incomplete = true;
                                            owner_evidence_missing = true;
                                            break;
                                        }
                                        Err(super::go_world::GoReadError::Cancelled) => {
                                            return Ok(
                                                SelectedResolutionOperationOutcome::Cancelled(
                                                    cancelled_completion(),
                                                ),
                                            );
                                        }
                                        Err(super::go_world::GoReadError::Store(error)) => {
                                            return Err(error);
                                        }
                                    }
                                }
                            }
                            if !interface_dispatch
                                && !owner_evidence_missing
                                && targets.iter().any(|method| {
                                    family_methods.contains(method)
                                        && !seen_contract_methods.contains(method)
                                })
                            {
                                owner_evidence_missing = true;
                            }
                        }
                    }
                }
                if interface_dispatch {
                    GoReverseDispatchDecision::WitnessedInterfaceDispatch {
                        evidence_complete: !owner_evidence_missing,
                    }
                } else if owner_evidence_missing {
                    GoReverseDispatchDecision::Unresolved
                } else {
                    GoReverseDispatchDecision::NoInterfaceDispatch
                }
            };
            references.push(GoReverseConfirmedReference {
                world: candidate.world,
                dispatch,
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
                linkname: candidates.linkname,
                callable_only_in_package: candidates.callable_only_in_package,
            },
            &completion,
            cancellation,
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn explain_go_reverse_candidate_plan(
    connection: &rusqlite::Connection,
    key: (i64, i64, i64, bool, bool),
    sql: &str,
    packages: &str,
) -> rusqlite::Result<Vec<String>> {
    let mut statement = connection.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
    let bound = statement.parameter_count();
    statement
        .query_map(
            &params![key.0, key.1, key.2, key.3, key.4, packages][..bound],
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

pub(crate) const GO_INTERVAL_GO_REVERSE_CANDIDATE_SITES_0_SQL: &str = r#"SELECT EXISTS(
 SELECT 1 FROM temp.selected_workspace_revisions probe
 CROSS JOIN main.workspace_file_versions versions ON versions.file_version_id=?2 AND versions.input_kind='source' AND versions.workspace_id=probe.workspace_id AND versions.lang=probe.lang AND versions.generation=probe.generation AND versions.valid_from<=probe.revision AND (versions.valid_until IS NULL OR probe.revision<versions.valid_until)
 CROSS JOIN main.go_context_publications publication ON publication.context_id=?1 AND publication.workspace_id=versions.workspace_id AND publication.lang=versions.lang AND publication.generation=versions.generation AND publication.valid_from<=probe.revision AND (publication.valid_until IS NULL OR probe.revision<publication.valid_until)
 CROSS JOIN main.go_package_files source INDEXED BY idx_go_package_files_file_role ON source.rel_path=versions.rel_path AND source.source_role<>'ignored' AND source.package_id >= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id ASC LIMIT 1) AND source.package_id <= (SELECT package_id FROM main.go_package_instances WHERE context_id=?1 ORDER BY package_id DESC LIMIT 1)
 CROSS JOIN main.go_package_instances package ON package.package_id=source.package_id AND package.context_id=publication.context_id AND package.provider_kind='standard'
 WHERE probe.lang='go')"#;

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
    physical
        .caller_summaries
        .insert(candidate.unit_key.expect("fixture summary key"), None);
    GoReverseCandidateSet {
        proof_budget: None,
        target: SemanticId::local(0, 8),
        target_is_package_function: false,
        family: Default::default(),
        target_declarations: vec![],
        target_surfaces: vec![],
        target_in_standard_package: false,
        summary_context,
        candidates: vec![candidate],
        candidate_inventory_complete: true,
        linkname: false,
        callable_only_in_package: false,
    }
}
