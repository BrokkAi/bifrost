//! Public declaration identities for selected native definition semantics.
//! Package anchors come from the selected revision, never live path discovery.

use super::imports::SelectedImportRouteKind;
use super::*;
use crate::analyzer::PackageAnchor;
use crate::analyzer::resolution::SharedNameInterner;
use crate::analyzer::resolution::{LoweredDeclarationTypeProperty, NamedArgumentLabelRead};
use brokk_bifrost_core::analyzer::model::DeclarationKind;
use brokk_bifrost_core::analyzer::resolution_facts::DeclarationTypeRole;

#[derive(Debug)]
pub(in crate::analyzer::store) struct JvmExternalMemberMetadata {
    pub member_name: String,
    is_static: bool,
    callable_parameter_count: Option<u32>,
    declaration_is_abstract: Option<bool>,
}

pub(in crate::analyzer::store) fn selected_jvm_external_member_metadata(
    connection: &rusqlite::Connection,
    owner: &crate::analyzer::resolution::ExternalOwnerIdentity,
    ordinal: u32,
    generation: i64,
) -> Result<JvmExternalMemberMetadata> {
    let guarded = super::super::jvm_external_publication::jvm_inventory_guarded_sql(
        "SELECT member_name,is_static,CASE WHEN signature_present=1 AND member_kind IN ('method','function','constructor') THEN json_array_length(parameters_jsonb) END,is_abstract FROM jvm_external_owner_members WHERE provider_id=?1 AND owner_fqn=?2 AND ordinal=?3",
        4,
    );
    let mut statement = connection.prepare_cached(&guarded)?;
    let mut rows = statement.query(rusqlite::params![
        owner.provider_id.as_ref(),
        owner.owner_fqn.as_ref(),
        ordinal,
        generation
    ])?;
    let row = rows
        .next()?
        .expect("the generation guard always returns a row");
    if !row.get::<_, bool>(5)? {
        return Err(StoreError::stale_resolution(
            "JVM provider inventory changed during the request",
        ));
    }
    Ok(JvmExternalMemberMetadata {
        member_name: row.get(0)?,
        is_static: row.get(1)?,
        callable_parameter_count: row.get(2)?,
        declaration_is_abstract: row.get(3)?,
    })
}

pub(in crate::analyzer::store) const NATIVE_ARGUMENT_REASON_IDENTITY_DIGEST_SQL: &str =
    "SELECT CAST(input.key AS INTEGER), catalog.identity_digest
     FROM json_each(?1) AS input
     LEFT JOIN main.resolution_semantic_catalog AS catalog
       ON catalog.blob_id=CAST(input.value->>0 AS INTEGER)
      AND catalog.local_key=CAST(input.value->>1 AS INTEGER)
      AND catalog.identity_digest IS NOT NULL
     ORDER BY CAST(input.key AS INTEGER)";

pub(in crate::analyzer::store) const NATIVE_ARGUMENT_REASON_GAP_REASONS_SQL: &str =
    "SELECT CAST(input.key AS INTEGER), gap.site, gap.origin
     FROM json_each(?1) AS input
     LEFT JOIN main.resolution_gap_reasons AS gap
       ON gap.blob_id=CAST(input.value->>0 AS INTEGER)
      AND gap.reason=CAST(input.value->>1 AS INTEGER)
     ORDER BY CAST(input.key AS INTEGER)";

pub(in crate::analyzer::store) const GO_DEFINITION_PACKAGE_ANCHOR: &str =
    "SELECT package_name FROM main.workspace_file_anchor_rows AS anchors
     WHERE file_version_id=?1 AND anchor_kind='own_module' AND anchor_pop=0";

#[derive(Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SelectedNativeDefinition {
    Unit(CodeUnit),
    Lexical(LexicalDefinition),
    Intrinsic {
        canonical_name: String,
        tier: Option<crate::analyzer::structural::PrecedenceTier>,
    },
    ExternalOwner {
        owner: crate::analyzer::resolution::ExternalOwnerIdentity,
        authority: ExternalOwnerDefinitionAuthority,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ExternalOwnerDefinitionAuthority {
    IndexedDeclaration,
    ModelDeclared,
    CanonicalLanguageRoot,
    OtherIntrinsicOwner,
}

fn external_owner_definition_authority(
    owner: &crate::analyzer::resolution::ExternalOwnerIdentity,
    reference_language: Option<Language>,
    authority: crate::analyzer::resolution::fact_resolution::demand_scheduler::ExternalNominalAuthority,
) -> ExternalOwnerDefinitionAuthority {
    use crate::analyzer::resolution::fact_resolution::demand_scheduler::ExternalNominalAuthority;
    match authority {
        ExternalNominalAuthority::IndexedDeclaration => {
            ExternalOwnerDefinitionAuthority::IndexedDeclaration
        }
        ExternalNominalAuthority::UnindexedModelDeclaration => {
            ExternalOwnerDefinitionAuthority::ModelDeclared
        }
        ExternalNominalAuthority::LanguageRoot => {
            if reference_language.is_some_and(|language| {
                brokk_bifrost_jvm::intrinsics::intrinsic_root_owner(&owner.owner_fqn).is_some()
                    && brokk_bifrost_jvm::intrinsics::language_root_member_inventory(
                        language,
                        &owner.owner_fqn,
                    )
                    .is_some()
            }) {
                ExternalOwnerDefinitionAuthority::CanonicalLanguageRoot
            } else {
                ExternalOwnerDefinitionAuthority::OtherIntrinsicOwner
            }
        }
    }
}

#[cfg(test)]
mod external_owner_definition_authority_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8500: nonroot compiler owners shared the intrinsic provider with canonical roots"
    )]
    fn canonical_root_requires_selected_language_and_owner() {
        let owner = |name: &str| crate::analyzer::resolution::ExternalOwnerIdentity {
            provider_id: std::sync::Arc::from("jvm-intrinsic"),
            owner_fqn: std::sync::Arc::from(name),
        };
        assert_eq!(
            external_owner_definition_authority(
                &owner("scala.AnyRef"),
                Some(Language::Scala),
                crate::analyzer::resolution::fact_resolution::demand_scheduler::ExternalNominalAuthority::LanguageRoot
            ),
            ExternalOwnerDefinitionAuthority::CanonicalLanguageRoot
        );
        assert_eq!(
            external_owner_definition_authority(
                &owner("scala.AnyRef"),
                Some(Language::Java),
                crate::analyzer::resolution::fact_resolution::demand_scheduler::ExternalNominalAuthority::LanguageRoot
            ),
            ExternalOwnerDefinitionAuthority::OtherIntrinsicOwner
        );
        assert_eq!(
            external_owner_definition_authority(
                &owner("scala.AnyRef"),
                None,
                crate::analyzer::resolution::fact_resolution::demand_scheduler::ExternalNominalAuthority::LanguageRoot
            ),
            ExternalOwnerDefinitionAuthority::OtherIntrinsicOwner
        );
        for name in [
            "java.lang.Enum",
            "java.lang.Record",
            "java.lang.annotation.Annotation",
        ] {
            assert_eq!(
                external_owner_definition_authority(
                    &owner(name),
                    Some(Language::Java),
                    crate::analyzer::resolution::fact_resolution::demand_scheduler::ExternalNominalAuthority::LanguageRoot
                ),
                ExternalOwnerDefinitionAuthority::OtherIntrinsicOwner,
                "{name}"
            );
        }
        assert_eq!(
            external_owner_definition_authority(
                &crate::analyzer::resolution::ExternalOwnerIdentity {
                    provider_id: std::sync::Arc::from("pack"),
                    owner_fqn: std::sync::Arc::from("java.nio.file.Path"),
                },
                Some(Language::Java),
                crate::analyzer::resolution::fact_resolution::demand_scheduler::ExternalNominalAuthority::UnindexedModelDeclaration,
            ),
            ExternalOwnerDefinitionAuthority::ModelDeclared,
        );
    }
}

#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Debug))]
pub enum SelectedNativeDefinitions {
    Ready(Vec<(SemanticId, SelectedNativeDefinition)>),
    Unavailable,
    Cancelled,
}

/// A Go definition crosswalk preserves authoritative absence and operational
/// failure separately from a unique selected identity.
#[derive(Debug, PartialEq, Eq)]
pub enum GoHierarchyDefinitionMatch {
    Missing,
    Found(SemanticId),
    Ambiguous(Vec<SemanticId>),
    Stopped {
        budget_limit:
            Option<brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit>,
    },
    Unavailable,
}

pub(super) enum GoSelectedTargetMatch {
    Matched(Vec<(SemanticId, String, i64)>),
    Unavailable,
    Stopped,
}

#[derive(Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum GoTargetKeys {
    Keys(Vec<i64>),
    Unavailable,
    Stopped,
}

static GO_TARGET_KEY_ACQUISITION_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            "SELECT {columns}, units.identifier
             {selected_view}
             JOIN main.code_units AS units INDEXED BY idx_code_units_lang_identifier
               ON units.blob_id=mount.blob_id
             WHERE mount.mount_ordinal=?1 AND mount.storage_language='go'
               AND units.lang=?2 AND units.identifier=?3
               AND (units.in_declarations = 1 OR units.in_definition_lookup = 1)
               AND units.in_declarations = 1 AND units.blob_id=mount.blob_id
               AND {complete}",
            columns = super::super::selected_definition::SELECTED_UNIT_COLUMNS,
            selected_view = super::go_reverse_rows::GO_TARGET_SELECTED_VIEW_JOINS,
            complete = super::super::PARSED_BLOB_COMPLETE_CONDITION,
        )
    });

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn go_target_keys(
    ready: &ReadySelectedResolution<'_, '_>,
    ordinal: SelectedResolutionMountOrdinal,
    target: &CodeUnit,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<GoTargetKeys> {
    if !session.observe_cancellation() || cancellation.is_cancelled() {
        return Ok(GoTargetKeys::Stopped);
    }
    let connection = ready.inventory.connection();
    let candidates = {
        let mut statement = connection.prepare_cached(GO_TARGET_KEY_ACQUISITION_SQL.as_str())?;
        let mut rows = statement.query(rusqlite::params![
            i64::from(ordinal.get()),
            "go",
            target.identifier()
        ])?;
        let mut candidates = Vec::new();
        while let Some(row) = rows.next()? {
            if !session.scope_step() || cancellation.is_cancelled() {
                return Ok(GoTargetKeys::Stopped);
            }
            candidates.push((
                super::super::candidate_row_from_row(row)?,
                row.get::<_, String>(20)?,
            ));
        }
        candidates
    };
    if !session.observe_cancellation() || cancellation.is_cancelled() {
        return Ok(GoTargetKeys::Stopped);
    }
    let Some(rows) =
        super::super::hydrate_candidate_rows(connection, candidates, Some(cancellation))?
    else {
        return Ok(GoTargetKeys::Stopped);
    };
    let mount = SelectedMountTable::new(&ready.inventory).mount_by_ordinal(ordinal)?;
    let file = ProjectFile::new(ready.project.root(), mount.persisted_relative_path());
    let mut keys = Vec::new();
    for (row, identifier) in rows {
        if !session.observe_cancellation() || cancellation.is_cancelled() {
            return Ok(GoTargetKeys::Stopped);
        }
        // A row whose unit cannot be rebuilt or verified may still be the
        // target, and so may a row whose stored identifier disagrees with its
        // rebuilt unit. Corrupt rows are store errors, as in projection.
        let Some(unit) = hydrate_fragment_unit(ready, ordinal, &file, &row)? else {
            return Ok(GoTargetKeys::Unavailable);
        };
        if unit.identifier() != identifier {
            return Ok(GoTargetKeys::Unavailable);
        }
        if unit == *target {
            keys.push(row.unit_key);
        }
    }
    Ok(GoTargetKeys::Keys(keys))
}

#[cfg(any(test, feature = "test-support"))]
impl ReadySelectedResolution<'_, '_> {
    #[doc(hidden)]
    pub fn go_target_keys_for_test(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoTargetKeys> {
        go_target_keys(self, ordinal, target, cancellation, session)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn go_target_key_acquisition_sql_for_test() -> &'static str {
    GO_TARGET_KEY_ACQUISITION_SQL.as_str()
}

#[derive(Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum GoUnresolvedRoute {
    Clear,
    Unavailable,
    Stopped,
}

static GO_UNRESOLVED_ROUTE_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        r#"SELECT direct.unit_key IS NOT NULL, bridge.declaration_id IS NOT NULL,
       declaration.name_occurrence_id IS NULL,
       CASE WHEN anonymous_type.kind IN (12,13) THEN 1 ELSE 0 END,
       EXISTS(SELECT 1 FROM main.resolution_root_imports AS root_import
              WHERE root_import.blob_id=semantic.blob_id
                AND root_import.import_site=semantic.source_site),
       link.unit_key IS NOT NULL
{selected_view}
JOIN main.resolution_semantic_sites AS semantic
  ON semantic.blob_id=interior.blob_id AND semantic.semantic_role='definition'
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
LEFT JOIN main.code_units AS linked_unit
  ON linked_unit.blob_id=link.blob_id AND linked_unit.unit_key=link.unit_key
LEFT JOIN main.source_go_types AS anonymous_type
  ON anonymous_type.blob_id=declaration.blob_id
 AND anonymous_type.occurrence_id=declaration.occurrence_id
WHERE mount.mount_ordinal=?1 AND {complete}
  AND ((direct.unit_key IS NOT NULL
        AND (direct_unit.unit_key IS NULL OR direct_unit.in_declarations=0))
       OR (direct.unit_key IS NULL AND bridge.declaration_id IS NULL)
       -- A lexical declaration projects to Lexical, never to a unit.
       OR (bridge.declaration_id IS NOT NULL AND link.unit_key IS NULL
           AND (direct.unit_key IS NOT NULL
                OR declaration.lexical_kind IS NULL
                OR declaration.lexical_identifier IS NULL
                OR declaration.name_occurrence_id IS NULL))
       OR (link.unit_key IS NOT NULL
           AND (linked_unit.unit_key IS NULL OR linked_unit.in_declarations=0)))
"#,
        selected_view = super::go_reverse_rows::GO_TARGET_SELECTED_VIEW_JOINS,
        complete = super::super::PARSED_BLOB_COMPLETE_CONDITION,
    )
});

fn go_unresolved_route_exempt(
    direct: bool,
    bridge: bool,
    has_links: bool,
    nameless: bool,
    anonymous_type: bool,
    root_import: bool,
    target: &CodeUnit,
) -> bool {
    (!direct
        && !bridge
        && root_import
        && (target.is_class() || target.is_function() || target.is_field()))
        || (!direct && bridge && !has_links && nameless && anonymous_type)
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn go_unresolved_route_check(
    ready: &ReadySelectedResolution<'_, '_>,
    ordinal: SelectedResolutionMountOrdinal,
    target: &CodeUnit,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<GoUnresolvedRoute> {
    if !session.observe_cancellation() || cancellation.is_cancelled() {
        return Ok(GoUnresolvedRoute::Stopped);
    }
    let connection = ready.inventory.connection();
    let mut statement = connection.prepare_cached(GO_UNRESOLVED_ROUTE_SQL.as_str())?;
    let mut rows = statement.query([i64::from(ordinal.get())])?;
    while let Some(row) = rows.next()? {
        if !session.scope_step() || cancellation.is_cancelled() {
            return Ok(GoUnresolvedRoute::Stopped);
        }
        let direct = row.get::<_, i64>(0)? != 0;
        let bridge = row.get::<_, i64>(1)? != 0;
        let nameless = row.get::<_, i64>(2)? != 0;
        let anonymous_type = row.get::<_, i64>(3)? != 0;
        let root_import = row.get::<_, i64>(4)? != 0;
        // An unresolved bridge row has no link exactly when the joined link is NULL.
        // The query's other branches can also return linked rows, so carry this
        // bit in the query rather than infer it from the failure predicate.
        let has_links = row.get::<_, i64>(5)? != 0;
        if !go_unresolved_route_exempt(
            direct,
            bridge,
            has_links,
            nameless,
            anonymous_type,
            root_import,
            target,
        ) {
            return Ok(GoUnresolvedRoute::Unavailable);
        }
    }
    if !session.observe_cancellation() || cancellation.is_cancelled() {
        return Ok(GoUnresolvedRoute::Stopped);
    }
    Ok(GoUnresolvedRoute::Clear)
}

#[cfg(any(test, feature = "test-support"))]
impl ReadySelectedResolution<'_, '_> {
    #[doc(hidden)]
    pub fn go_unresolved_route_check_for_test(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoUnresolvedRoute> {
        go_unresolved_route_check(self, ordinal, target, cancellation, session)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn go_unresolved_route_sql_for_test() -> &'static str {
    GO_UNRESOLVED_ROUTE_SQL.as_str()
}

struct GoDefinitionCandidate {
    id: SemanticId,
    namespace: String,
    source_site: i64,
    direct_unit: Option<i64>,
    declaration: Option<i64>,
    links: Vec<i64>,
    nameless: bool,
    anonymous_type: bool,
    direct_hydrates: bool,
    root_import: bool,
}

static GO_TARGET_NOMINATED_SEMANTICS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        let prefix = format!(
            r#"WITH selected_blob AS MATERIALIZED (
  SELECT mount.blob_id {selected_view}
  WHERE mount.mount_ordinal=?1 AND {complete}
), target_keys AS MATERIALIZED (
  SELECT CAST(value AS INTEGER) AS unit_key FROM json_each(?2)
), nominated AS MATERIALIZED (
  SELECT direct.blob_id, direct.definition_semantic_key AS semantic_key
  FROM selected_blob AS selected
  CROSS JOIN target_keys AS target_key
  CROSS JOIN main.resolution_definition_unit_crosswalks AS direct
  WHERE direct.blob_id=selected.blob_id AND direct.unit_key=target_key.unit_key
  UNION
  SELECT semantic.blob_id, semantic.semantic_key
  FROM selected_blob AS selected
  CROSS JOIN target_keys AS target_key
  CROSS JOIN main.source_declaration_units AS link
  CROSS JOIN main.source_native_declaration_bridges AS bridge
  CROSS JOIN main.resolution_semantic_sites AS semantic
  WHERE link.blob_id=selected.blob_id AND link.unit_key=target_key.unit_key
    AND bridge.blob_id=link.blob_id AND bridge.declaration_id=link.declaration_id
    AND semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site
    AND semantic.semantic_role='definition'
)"#,
            selected_view = super::go_reverse_rows::GO_TARGET_SELECTED_VIEW_JOINS,
            complete = super::super::PARSED_BLOB_COMPLETE_CONDITION,
        );
        super::go_reverse_rows::go_target_definition_semantics_sql(
            &prefix,
            "CROSS JOIN nominated AS nominated",
            "AND semantic.blob_id=nominated.blob_id AND semantic.semantic_key=nominated.semantic_key",
        )
    },
);

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn go_target_nominated_semantics_sql_for_test() -> &'static str {
    GO_TARGET_NOMINATED_SEMANTICS_SQL.as_str()
}

/// The same selected target proof serves hierarchy and reverse references.
///
/// It projects only the definitions nominated by the target's stored keys.
/// Every other definition of the file may be ignored only because stored
/// route and equality data proves it cannot denote the target: its routes
/// end in stored unit keys, none of which has the target's identifier.
/// Incomplete route data anywhere in the file keeps the match
/// `Unavailable`; a reverse query returning no row is not that proof.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn go_selected_target_match(
    ready: &ReadySelectedResolution<'_, '_>,
    ordinal: SelectedResolutionMountOrdinal,
    target: &CodeUnit,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<GoSelectedTargetMatch> {
    if !session.observe_cancellation() || cancellation.is_cancelled() {
        return Ok(GoSelectedTargetMatch::Stopped);
    }
    let keys = match go_target_keys(ready, ordinal, target, cancellation, session)? {
        GoTargetKeys::Keys(keys) => keys,
        GoTargetKeys::Unavailable => return Ok(GoSelectedTargetMatch::Unavailable),
        GoTargetKeys::Stopped => return Ok(GoSelectedTargetMatch::Stopped),
    };
    match go_unresolved_route_check(ready, ordinal, target, cancellation, session)? {
        GoUnresolvedRoute::Clear => {}
        GoUnresolvedRoute::Unavailable => return Ok(GoSelectedTargetMatch::Unavailable),
        GoUnresolvedRoute::Stopped => return Ok(GoSelectedTargetMatch::Stopped),
    }
    if keys.is_empty() {
        return Ok(GoSelectedTargetMatch::Matched(Vec::new()));
    }
    let connection = ready.inventory.connection();
    let mut statement = connection.prepare_cached(GO_TARGET_NOMINATED_SEMANTICS_SQL.as_str())?;
    let keys_json = serde_json::to_string(&keys).expect("i64 keys serialize as JSON");
    let mut rows = statement.query(rusqlite::params![i64::from(ordinal.get()), keys_json])?;
    let mut candidates: Vec<GoDefinitionCandidate> = Vec::new();
    while let Some(row) = rows.next()? {
        if !session.scope_step() || cancellation.is_cancelled() {
            return Ok(GoSelectedTargetMatch::Stopped);
        }
        let key = u32::try_from(row.get::<_, i64>(0)?)
            .map_err(|_| StoreError::corrupt("Go semantic key does not fit u32"))?;
        let id = SemanticId::local(ordinal.get(), key);
        let link: Option<i64> = row.get(5)?;
        if candidates
            .last()
            .is_some_and(|candidate| candidate.id == id)
        {
            if let Some(link) = link {
                candidates
                    .last_mut()
                    .expect("same candidate")
                    .links
                    .push(link);
            }
            continue;
        }
        let mut candidate = GoDefinitionCandidate {
            id,
            namespace: row.get(1)?,
            source_site: row.get(2)?,
            direct_unit: row.get(3)?,
            declaration: row.get(4)?,
            links: Vec::new(),
            nameless: row.get::<_, Option<i64>>(6)?.is_none(),
            anonymous_type: row.get::<_, i64>(7)? != 0,
            direct_hydrates: row.get::<_, Option<i64>>(8)?.is_some(),
            root_import: row.get::<_, i64>(9)? != 0,
        };
        if let Some(link) = link {
            candidate.links.push(link);
        }
        candidates.push(candidate);
    }
    drop(rows);
    drop(statement);
    if !session.observe_cancellation() || cancellation.is_cancelled() {
        return Ok(GoSelectedTargetMatch::Stopped);
    }
    let mut matched = Vec::new();
    for candidate in candidates {
        if !session.observe_cancellation() || cancellation.is_cancelled() {
            return Ok(GoSelectedTargetMatch::Stopped);
        }
        // Conflicting authorities cannot be resolved by choosing one route.
        if candidate.direct_unit.is_some_and(|direct| {
            candidate.declaration.is_some()
                && (candidate.links.is_empty()
                    || candidate.links.iter().any(|link| *link != direct))
        }) {
            return Ok(GoSelectedTargetMatch::Unavailable);
        }
        if candidate.direct_unit.is_some() && !candidate.direct_hydrates {
            return Ok(GoSelectedTargetMatch::Unavailable);
        }
        match project_native_definition_units(ready, &[candidate.id], cancellation, session)? {
            SelectedNativeDefinitions::Ready(units) => {
                if units.into_iter().any(|(_, definition)| matches!(definition, SelectedNativeDefinition::Unit(unit) if unit == *target)) {
                    matched.push((candidate.id, candidate.namespace, candidate.source_site));
                }
            }
            SelectedNativeDefinitions::Cancelled => return Ok(GoSelectedTargetMatch::Stopped),
            SelectedNativeDefinitions::Unavailable => {
                if go_unresolved_route_exempt(
                    candidate.direct_unit.is_some(),
                    candidate.declaration.is_some(),
                    !candidate.links.is_empty(),
                    candidate.nameless,
                    candidate.anonymous_type,
                    candidate.root_import,
                    target,
                ) {
                    continue;
                }
                // Check every independently hydrated bridge unit. A missing or
                // failed row is still a possible target, never negative proof.
                if candidate.direct_unit.is_some() || candidate.links.is_empty() {
                    return Ok(GoSelectedTargetMatch::Unavailable);
                }
                let coordinate = (ordinal, ResolutionLocalKey::new(i64::from(candidate.id.local_key().expect("local Go definition"))));
                let Some(mut projection_rows) = read_fragment_definition_rows(ready, &[coordinate], cancellation)? else {
                    return Ok(GoSelectedTargetMatch::Stopped);
                };
                let Some(unit_rows) = projection_rows.units.remove(&coordinate) else {
                    return Ok(GoSelectedTargetMatch::Unavailable);
                };
                if unit_rows.len() != candidate.links.len() {
                    return Ok(GoSelectedTargetMatch::Unavailable);
                }
                for row in unit_rows {
                    if !session.scope_step() || cancellation.is_cancelled() {
                        return Ok(GoSelectedTargetMatch::Stopped);
                    }
                    let mut one = FragmentDefinitionRows {
                        units: BTreeMap::from([(coordinate, vec![row])]),
                        lexical: BTreeMap::new(),
                    };
                    match project_fragment_definition(ready, coordinate, &mut one)? {
                        Some(SelectedNativeDefinition::Unit(unit)) if unit != *target => {}
                        _ => return Ok(GoSelectedTargetMatch::Unavailable),
                    }
                }
            }
        }
    }
    Ok(GoSelectedTargetMatch::Matched(matched))
}

/// Completed Go projections remain available if a later identity fails.
pub enum GoHierarchyHydration {
    Complete(Vec<(SemanticId, SelectedNativeDefinition)>),
    Stopped(Vec<(SemanticId, SelectedNativeDefinition)>),
    Unavailable(Vec<(SemanticId, SelectedNativeDefinition)>),
}

/// Classify a complete selected runtime binding before source-unit projection.
pub(super) fn project_predeclared_symbol(
    ready: &ReadySelectedResolution<'_, '_>,
    storage_language: &str,
    answer: &FactResolutionAnswer,
    definitions: &mut SelectedNativeDefinitions,
    cancellation: &CancellationToken,
) -> Result<bool> {
    if !matches!(storage_language, "go" | "python") {
        return Ok(false);
    }
    let mut predeclared_symbol = false;
    if matches!(definitions, SelectedNativeDefinitions::Unavailable)
        && answer.binding().targets().len() == 1
        && answer.binding().completion() == &ResolutionCompletion::Complete
    {
        let source = ready.lexical_source();
        match crate::analyzer::resolution::is_predeclared_universe_identity(
            &source,
            answer.binding().targets()[0],
            cancellation,
        )? {
            Some(true) => predeclared_symbol = true,
            Some(false) => {}
            None => {
                assert!(cancellation.is_cancelled());
                *definitions = SelectedNativeDefinitions::Cancelled;
            }
        }
    }
    Ok(predeclared_symbol)
}

/// Ownership of one reason in the final native binding completion.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct NativeCompletionReasonOwnership {
    pub kind: &'static str,
    pub name: Option<&'static str>,
    pub context_owned: bool,
    pub operation_local: bool,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static NATIVE_COMPLETION_REASON_PROBE: std::cell::RefCell<Option<Vec<NativeCompletionReasonOwnership>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn start_native_completion_reason_probe_for_test() {
    NATIVE_COMPLETION_REASON_PROBE.with(|probe| *probe.borrow_mut() = Some(Vec::new()));
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_native_completion_reason_probe_for_test() -> Vec<NativeCompletionReasonOwnership> {
    NATIVE_COMPLETION_REASON_PROBE.with(|probe| {
        probe
            .borrow_mut()
            .take()
            .expect("native completion reason probe started")
    })
}

#[cfg(any(test, feature = "test-support"))]
fn record_native_completion_reason_ownership(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
) {
    NATIVE_COMPLETION_REASON_PROBE.with(|probe| {
        let mut probe = probe.borrow_mut();
        let Some(records) = probe.as_mut() else {
            return;
        };
        let ResolutionCompletion::Incomplete(reasons) = completion else {
            return;
        };
        for reason in reasons.iter() {
            let (kind, Some(semantic)) = public_reason_details(reason) else {
                continue;
            };
            let key = crate::analyzer::resolution::ResolutionIdentityDigestKey::from(semantic);
            records.push(NativeCompletionReasonOwnership {
                kind,
                name: ready
                    .context_identities
                    .named_reason(semantic)
                    .map(|(name, _)| name),
                context_owned: key
                    .context_number()
                    .and_then(|number| ready.context_identities.content_digest(number))
                    .is_some(),
                operation_local: semantic.is_operation_local(),
            });
        }
    });
}

#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Debug))]
pub struct ProjectedNativeExternalMember {
    #[doc(hidden)]
    pub coordinate: crate::analyzer::resolution::ExternalMemberCoordinate,
    #[doc(hidden)]
    pub identity: crate::analyzer::resolution::ExternalMemberIdentity,
    #[doc(hidden)]
    pub member_name: String,
    #[doc(hidden)]
    pub is_static: bool,
    /// Whether this row comes from the built-in intrinsic member surface
    /// rather than an artifact inventory. An intrinsic row names a member but
    /// is not evidence enough to mint an inherited-call receipt.
    pub is_intrinsic: bool,
    /// Abstract flag of this exact inventory row; NULL remains unknown.
    pub declaration_is_abstract: Option<bool>,
    /// The parameter count of a method or constructor whose signature the
    /// inventory records; `None` for fields and signature-less rows.
    #[doc(hidden)]
    pub callable_parameter_count: Option<u32>,
    /// The language of the active pack that declares the member, when one does.
    #[doc(hidden)]
    pub declaring_language: Option<Language>,
    #[doc(hidden)]
    pub pack: Option<(String, String)>,
}

/// Stable coordinates and shape facts projected from one reached native
/// candidate. Request-minted SemanticIds never leave the selected operation
/// through call-target caches, even though its fact answer uses them locally.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ProjectedNativeModelMember {
    pub member: crate::analyzer::semantic_model::overlay::ModelSymbolRef,
    pub declaration: crate::analyzer::semantic_model::overlay::SemanticModelSymbol,
    pub owner: crate::analyzer::resolution::ExternalOwnerIdentity,
    pub owner_path: Box<[Option<crate::analyzer::resolution::ExternalOwnerIdentity>]>,
    pub receiver_owner: Option<crate::analyzer::resolution::ExternalOwnerIdentity>,
    pub receiver_pointer_depth: u32,
    pub receiver_addressable: Option<bool>,
    pub receiver_runtime: bool,
    pub receiver_proven: bool,
    pub selected: bool,
    pub selection_complete: bool,
    pub abstract_owner: bool,
    pub owner_path_members_exact: bool,
    pub receiver_is_declaring_owner: bool,
    pub complete: bool,
    pub incomplete_reasons: Vec<String>,
    pub rejected: bool,
}

/// Native's invocation verdict, independently of family completeness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeInvocationOutcome {
    NoApplicable,
    Ambiguous,
    Unproven(NativeInvocationContentCause),
}

/// Open argument/formal types, incomplete shapes, or the deterministic syntax
/// depth cap. Dynamic budget/cancellation stops never become this cause: Java's
/// argument collector propagates JavaNativePointStop from the nested
/// BoundedResolution::Exceeded/Cancelled arms before invocation selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeInvocationContentCause {
    OpenEvidence,
}

/// An inventory overload without a model identity still competes for a layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeInvocationShape {
    pub parameter_count: usize,
    pub variadic: bool,
}

impl ProjectedNativeModelMember {
    /// Stable reached-record projection. Language adapters add only independently
    /// proven receiver and route facts to this initially unselected record.
    pub fn reached(
        declaration: crate::analyzer::semantic_model::overlay::SemanticModelSymbol,
        member: crate::analyzer::semantic_model::overlay::ModelSymbolRef,
        owner: crate::analyzer::resolution::ExternalOwnerIdentity,
    ) -> Self {
        Self {
            declaration,
            member,
            owner,
            owner_path: Box::new([]),
            receiver_owner: None,
            receiver_pointer_depth: 0,
            receiver_addressable: None,
            receiver_runtime: false,
            receiver_proven: false,
            selected: false,
            selection_complete: false,
            abstract_owner: false,
            owner_path_members_exact: false,
            receiver_is_declaring_owner: false,
            complete: false,
            incomplete_reasons: Vec::new(),
            rejected: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ProjectedNativeModelMemberSelection {
    pub outcome: Option<NativeInvocationOutcome>,
    pub identityless_shapes: Vec<NativeInvocationShape>,
    pub native_target_count: usize,
    pub candidates: Vec<ProjectedNativeModelMember>,
    pub complete: bool,
}

impl ProjectedNativeModelMemberSelection {
    /// A diagnostic family never supplies an executable candidate.
    pub fn selected_candidate(&self) -> Option<&ProjectedNativeModelMember> {
        if self.outcome.is_some() {
            return None;
        }
        let mut selected = self.candidates.iter().filter(|c| c.selected && !c.rejected);
        let candidate = selected.next()?;
        selected.next().is_none().then_some(candidate)
    }
}

#[doc(hidden)]
pub fn project_native_model_member_selection(
    selection: &crate::analyzer::resolution::FactModelMemberSelection,
    cancellation: &CancellationToken,
) -> Option<Box<ProjectedNativeModelMemberSelection>> {
    let mut candidates = Vec::with_capacity(selection.candidates.len());
    for candidate in &selection.candidates {
        if cancellation.is_cancelled() {
            return None;
        }
        candidates.push(ProjectedNativeModelMember {
            owner_path: candidate.owner_coordinates.clone(),
            receiver_owner: candidate.receiver_owner.clone(),
            receiver_pointer_depth: candidate.receiver.ty().indirection(),
            receiver_addressable: candidate.receiver.addressable(),
            receiver_runtime: matches!(
                candidate.receiver,
                crate::analyzer::resolution::ResolutionSlotValue::Runtime { .. }
            ),
            receiver_proven: candidate.receiver_proven,
            selected: candidate.selected,
            selection_complete: candidate.selection_complete,
            abstract_owner: candidate.abstract_owner,
            owner_path_members_exact: candidate.owner_path_members_exact,
            receiver_is_declaring_owner: candidate.receiver_is_declaring_owner,
            complete: candidate.completion == ResolutionCompletion::Complete,
            incomplete_reasons: candidate.incomplete_reasons.clone(),
            rejected: candidate.rejected,
            ..ProjectedNativeModelMember::reached(
                candidate.declaration.clone(),
                candidate.member.clone(),
                candidate.owner.clone(),
            )
        });
    }
    Some(Box::new(ProjectedNativeModelMemberSelection {
        outcome: None,
        identityless_shapes: Vec::new(),
        native_target_count: selection.native_target_count,
        candidates,
        complete: selection.completion == ResolutionCompletion::Complete,
    }))
}

/// One selected inherited external instance member reached from a source type.
/// This request-local receipt permits invocation proving, not publication.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct SelectedInheritedExternalMember {
    pub identity: crate::analyzer::resolution::ExternalMemberIdentity,
    pub member_name: String,
    pub declaration_is_abstract: Option<bool>,
}

#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Debug))]
pub struct SelectedNativeReferenceUnits {
    /// Receiver admission and post-overload concrete-method proof for this answer.
    pub java_qualified_super_proven: bool,
    pub java_inherited_external_member: Option<SelectedInheritedExternalMember>,
    pub query_obligations: crate::analyzer::resolution::QueryObligations,
    #[doc(hidden)]
    pub answer: FactResolutionAnswer,
    /// Binding after a separately proven exact argument conversion. The
    /// original answer and every result-type frontier keep their obligations.
    #[doc(hidden)]
    pub argument_binding: Option<crate::analyzer::resolution::ResolutionAnswer>,
    /// Canonical identities let a proved nested call discharge only its own
    /// call-local obligations in another selected point operation.
    #[doc(hidden)]
    pub argument_reason_digests: Vec<(crate::analyzer::resolution::SemanticId, [u8; 32])>,
    #[doc(hidden)]
    pub call_binding_reason_digests: Vec<[u8; 32]>,
    #[doc(hidden)]
    pub constructor_hierarchy_reason_digests: Vec<(std::sync::Arc<str>, [u8; 32])>,
    #[doc(hidden)]
    pub static_type_qualifier_reason_digests:
        Vec<(crate::analyzer::resolution::ExternalOwnerIdentity, [u8; 32])>,
    /// Reasons that keep an ambiguous qualifier name open; see
    /// `JVM_IMPORT_MEMBER_ROUTE_OPEN_OBSCURING`.
    #[doc(hidden)]
    pub obscuring_name_reason_digests: Vec<[u8; 32]>,
    #[doc(hidden)]
    pub definitions: SelectedNativeDefinitions,
    #[doc(hidden)]
    pub external_members: Vec<ProjectedNativeExternalMember>,
    pub model_member_selection: Option<Box<ProjectedNativeModelMemberSelection>>,
    #[doc(hidden)]
    pub direct_target: Option<NativeExternalMemberTarget>,
    #[doc(hidden)]
    pub named_argument: Option<SelectedNativeNamedArgument>,
    #[doc(hidden)]
    pub predeclared_symbol: bool,
    #[doc(hidden)]
    pub callable_applicability_candidates: Vec<(SemanticId, CodeUnit)>,
    #[doc(hidden)]
    pub member_contexts: Vec<ProjectedNativeMemberContext>,
    #[doc(hidden)]
    pub trace_provenance: ProjectedNativeTraceProvenance,
    #[doc(hidden)]
    pub declared_visibilities: Vec<(CodeUnit, crate::analyzer::structural::DeclaredVisibility)>,
    /// The owner types of the answer's absent-member fact, projected to their
    /// declarations. Empty when the answer has no such fact or an owner has no
    /// source-unit projection, so a consumer never names part of the owner set.
    #[doc(hidden)]
    pub absent_member_owners: Vec<CodeUnit>,
    #[doc(hidden)]
    pub named_reasons: Vec<(&'static str, String)>,
    #[doc(hidden)]
    pub diagnostic_identities: Vec<(SemanticId, String)>,
    /// The Java single-type import that wins this reference's simple type
    /// name, when the answer has no target and the import's own proof found
    /// no workspace source declaration.
    #[doc(hidden)]
    pub explicit_import_boundary:
        Option<crate::analyzer::resolution::SelectedExplicitImportBoundary>,
}

/// Query-local projection reader that runs before the selected fact operation ends.
pub type SelectedNativeReferenceReader<'a> = dyn FnMut(
        &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        &SelectedNativeReferenceUnits,
    ) -> Result<()>
    + 'a;

#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Debug))]
pub enum SelectedNativeNamedArgument {
    Resolved(SemanticId, SelectedNativeDefinition),
    Incomplete(String),
    Absent(String),
}

#[derive(Debug)]
#[doc(hidden)]
pub struct ProjectedNativeMemberContext {
    #[doc(hidden)]
    pub target_identity: SemanticId,
    #[doc(hidden)]
    pub target: CodeUnit,
    #[doc(hidden)]
    pub owner_path: Vec<CodeUnit>,
    #[doc(hidden)]
    pub route_kind: crate::analyzer::resolution::FactMemberRouteKind,
    #[doc(hidden)]
    pub go_interface_owner: Option<bool>,
    #[doc(hidden)]
    pub selected: bool,
    #[doc(hidden)]
    pub rejection: Option<crate::analyzer::structural::RejectionReason>,
    /// The native callable verdict for this member's target, or `Unknown` when
    /// the answer recorded none. Member attribution reports it as the
    /// candidate's applicability.
    #[doc(hidden)]
    pub applicability: brokk_bifrost_core::analyzer::structural::callable::ApplicabilityVerdict,
}

#[doc(hidden)]
pub enum SelectedNativeTypes {
    Ready {
        nominal: Vec<(SemanticId, SelectedNativeDefinition)>,
        intrinsic: Box<[crate::analyzer::resolution::FactIntrinsicTypeDescriptor]>,
        external_owners: Vec<(
            SemanticId,
            crate::analyzer::resolution::ExternalOwnerIdentity,
        )>,
    },
    Unavailable,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum NativeExternalMemberTarget {
    Indexed(crate::analyzer::resolution::ExternalMemberIdentity),
    Unindexed {
        provider_path: std::sync::Arc<str>,
        provider_package_id: Option<i64>,
        member_name: String,
    },
}

#[doc(hidden)]
pub struct SelectedNativeReferenceTypes {
    #[doc(hidden)]
    pub diagnostic_identities: Vec<(SemanticId, String)>,
    #[doc(hidden)]
    pub named_reasons: Vec<(&'static str, String)>,
    #[doc(hidden)]
    pub answer: FactResolutionAnswer,
    #[doc(hidden)]
    pub value_types: SelectedNativeTypes,
    /// A whole expression selects its exact value slot independently of the
    /// binding projections that its callee reference happens to publish.
    #[doc(hidden)]
    pub query_result_slot: Option<SemanticId>,
    /// Direct external-member evidence from the same selected answer, with
    /// indexed identities distinguished from unknown provider frontiers.
    /// Keeping this beside the projected expression type prevents consumers
    /// from trying to join mount-local semantic IDs from separate operations.
    #[doc(hidden)]
    pub direct_target: Option<NativeExternalMemberTarget>,
}

type NativeReferenceUnitsOutcome =
    SelectedResolutionOperationOutcome<SelectedResolutionLocated<SelectedNativeReferenceUnits>>;
type NativeReferenceTypesOutcome =
    SelectedResolutionOperationOutcome<SelectedResolutionLocated<SelectedNativeReferenceTypes>>;

type SelectedTypeSiteQuery = std::result::Result<
    (
        Option<(SelectedSemanticLocator, SemanticId)>,
        Option<SemanticId>,
    ),
    BoundedResolution<NativeReferenceTypesOutcome>,
>;

enum SelectedTypeSite {
    Reference,
    Missing,
    Declaration((SelectedSemanticLocator, SemanticId)),
    Incomplete(Box<SelectedNativeReferenceTypes>),
    Cancelled,
}

// A declaration's value is already a published typed slot. Its canonical
// source bridge supplies the name range; no synthetic reference or source-text
// inference is needed. Value and parameter roles share the same value query.
const SELECTED_DECLARATION_VALUE_SITE: &str = r#"
SELECT native.source_site, declared.slot
FROM temp.selected_resolution_mounts mounted
JOIN main.source_declarations source
  ON source.blob_id=mounted.blob_id
 AND source.name_start_byte=?2 AND source.name_end_byte=?3
JOIN main.source_native_declaration_bridges native
  ON native.blob_id=source.blob_id AND native.declaration_id=source.declaration_id
JOIN main.resolution_semantic_sites semantic
  ON semantic.blob_id=native.blob_id AND semantic.source_site=native.source_site
 AND semantic.semantic_role='definition'
JOIN main.resolution_declaration_types declared
  ON declared.blob_id=semantic.blob_id AND declared.definition=semantic.semantic_key
 AND declared.role IN (0,1) -- DeclarationTypeRole::Value, Parameter
WHERE mounted.mount_ordinal=?1
ORDER BY native.source_site,declared.slot
"#;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct SelectedNativeAssignmentValue {
    #[doc(hidden)]
    pub types: SelectedNativeReferenceTypes,
    #[doc(hidden)]
    pub observed_frontier_complete: bool,
}

#[cfg(any(test, feature = "test-support"))]
type NativeAssignmentValueOutcome =
    SelectedResolutionOperationOutcome<SelectedResolutionLocated<SelectedNativeAssignmentValue>>;

/// Apply the session's cancellation and budget boundary even when setup or a
/// projection returns an explicit missing-evidence error.
///
/// A latched `Stale` is the operation's answer and survives a cancelled token,
/// as in [`super::finish_bounded_operation`].
#[cfg(any(test, feature = "test-support"))]
fn finish_assignment_value_query<T>(
    session: &ResolutionSession,
    outcome: Result<SelectedResolutionOperationOutcome<T>>,
) -> Result<BoundedResolution<SelectedResolutionOperationOutcome<T>>> {
    if let Ok(SelectedResolutionOperationOutcome::Stale(reason)) = outcome {
        return Ok(BoundedResolution::Complete {
            value: SelectedResolutionOperationOutcome::Stale(reason),
            work: session.finish(()).work(),
        });
    }
    Ok(match session.finish(outcome) {
        BoundedResolution::Complete { value, work } => BoundedResolution::Complete {
            value: value?,
            work,
        },
        BoundedResolution::Unavailable { reason, work } => {
            BoundedResolution::Unavailable { reason, work }
        }
        BoundedResolution::Cancelled { work } => BoundedResolution::Cancelled { work },
        BoundedResolution::Exceeded { limit, work } => BoundedResolution::Exceeded { limit, work },
    })
}

#[cfg(any(test, feature = "test-support"))]
fn assignment_value_answer(
    ready: &ReadySelectedResolution<'_, '_>,
    answer: FactResolutionAnswer,
    slot: SemanticId,
    value_types: SelectedNativeTypes,
    cancellation: &CancellationToken,
) -> Result<SelectedNativeAssignmentValue> {
    let frontier = answer
        .projected_frontiers()
        .iter()
        .find(|frontier| frontier.slot() == slot)
        .ok_or_else(|| StoreError::new("assignment-value probe has no observed frontier"))?;
    let observed_frontier_complete = frontier.completion() == &ResolutionCompletion::Complete;
    let named_reasons =
        super::deduplicated_named_reason_details(ready, answer.completion(), cancellation)?;
    let diagnostic_identities = native_type_diagnostic_identities(
        ready,
        &answer,
        &value_types,
        "",
        &CancellationToken::new(),
    )?;
    Ok(SelectedNativeAssignmentValue {
        types: SelectedNativeReferenceTypes {
            named_reasons,
            diagnostic_identities,
            answer,
            value_types,
            query_result_slot: Some(slot),
            direct_target: None,
        },
        observed_frontier_complete,
    })
}

/// A selected local binder, with selected-inventory admission preserved.
#[doc(hidden)]
pub type SelectedLocalDeclarationOutcome =
    SelectedResolutionOperationOutcome<Option<(SemanticId, LexicalDefinition)>>;

/// A certified lexical candidate, without package-wide binding authority.
#[doc(hidden)]
pub type SelectedSourceDeclarationCandidateOutcome =
    SelectedResolutionOperationOutcome<Option<(SemanticId, SelectedNativeDefinition)>>;

/// The canonical path of one selected unindexed Go import, if unique.
#[doc(hidden)]
pub type SelectedGoUnindexedImportOutcome = SelectedResolutionOperationOutcome<
    super::SelectedResolutionLocated<Option<std::sync::Arc<str>>>,
>;

fn go_hierarchy_stop(session: &ResolutionSession) -> GoHierarchyDefinitionMatch {
    let budget_limit = match session.finish(()) {
        BoundedResolution::Exceeded { limit, .. } => Some(limit),
        BoundedResolution::Cancelled { .. }
        | BoundedResolution::Unavailable { .. }
        | BoundedResolution::Complete { .. } => None,
    };
    GoHierarchyDefinitionMatch::Stopped { budget_limit }
}

impl SelectedResolutionOperation<'_, '_> {
    pub fn go_hierarchy_definition_units(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoHierarchyHydration> {
        let mut completed = Vec::new();
        for &definition in definitions {
            if !session.observe_cancellation() || cancellation.is_cancelled() {
                return Ok(GoHierarchyHydration::Stopped(completed));
            }
            match self.selected_hierarchy_definition_units(&[definition], cancellation, session)? {
                SelectedNativeDefinitions::Ready(mut units) => completed.append(&mut units),
                SelectedNativeDefinitions::Unavailable => {
                    return Ok(GoHierarchyHydration::Unavailable(completed));
                }
                SelectedNativeDefinitions::Cancelled => {
                    return Ok(GoHierarchyHydration::Stopped(completed));
                }
            }
        }
        Ok(GoHierarchyHydration::Complete(completed))
    }

    /// Match the whole source unit through Go's selected source-native route.
    pub fn go_hierarchy_definition_match(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoHierarchyDefinitionMatch> {
        if !session.observe_cancellation() || cancellation.is_cancelled() {
            return Ok(go_hierarchy_stop(session));
        }
        let path = crate::path_utils::rel_path_string(target.source());
        let Some(mount) = self.mount_table().mount_for_path("go", &path)? else {
            return Ok(GoHierarchyDefinitionMatch::Missing);
        };
        let found = match go_selected_target_match(
            &self.ready,
            mount.ordinal(),
            target,
            cancellation,
            session,
        )? {
            GoSelectedTargetMatch::Matched(rows) => {
                rows.into_iter().map(|(id, _, _)| id).collect::<Vec<_>>()
            }
            GoSelectedTargetMatch::Unavailable => {
                return Ok(GoHierarchyDefinitionMatch::Unavailable);
            }
            GoSelectedTargetMatch::Stopped => return Ok(go_hierarchy_stop(session)),
        };
        Ok(match found.as_slice() {
            [] => GoHierarchyDefinitionMatch::Missing,
            [id] => GoHierarchyDefinitionMatch::Found(*id),
            _ => GoHierarchyDefinitionMatch::Ambiguous(found),
        })
    }

    /// Project a unique unindexed Go import selected at this package reference.
    /// The binder, rather than source spelling, owns aliases and shadowing.
    #[doc(hidden)]
    pub fn resolve_go_unindexed_import_bounded(
        &mut self,
        prepared: super::GoPreparedImportContext,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<SelectedGoUnindexedImportOutcome>> {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let projected = self.resolve_reference_with_projection(
            super::NativeReferenceQuery {
                context: prepared.context,
                locator,
                cancellation,
                context_metrics: &mut SelectedResolutionContextMetrics,
                session: &session,
                artifacts: None,
                language_demand: super::NativeLanguageDemand::Go {
                    demand: Box::new(prepared.demand),
                    receiver_overlay: None,
                },
                selected_import_gap: None,
                query_result_slot: None,
                point_metrics: None,
            },
            |ready, _, _, answer| {
                Ok(match answer.binding().targets() {
                    [binder] => ready
                        .context_identities
                        .unindexed_go_import(*binder)
                        .filter(|frontier| frontier.member.is_none())
                        .map(|frontier| frontier.provider_path),
                    _ => None,
                })
            },
        )?;
        Ok(super::finish_bounded_operation(&session, projected))
    }

    /// Select only a certified, unique local declaration through lexical facts.
    /// This does not dispatch members, imports, or callable definitions.
    #[doc(hidden)]
    pub fn resolve_local_declaration_bounded(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<SelectedLocalDeclarationOutcome>> {
        Ok(self
            .resolve_source_declaration_candidate_bounded(locator, budget, cancellation)?
            .map(|outcome| match outcome {
                SelectedResolutionOperationOutcome::Native(candidate) => {
                    SelectedResolutionOperationOutcome::Native(candidate.and_then(
                        |(identity, definition)| match definition {
                            SelectedNativeDefinition::Lexical(definition)
                                if matches!(
                                    definition.kind,
                                    DeclarationKind::LocalVariable
                                        | DeclarationKind::Parameter
                                        | DeclarationKind::ReceiverParameter
                                ) =>
                            {
                                Some((identity, definition))
                            }
                            _ => None,
                        },
                    ))
                }
                SelectedResolutionOperationOutcome::Unavailable(reason) => {
                    SelectedResolutionOperationOutcome::Unavailable(reason)
                }
                SelectedResolutionOperationOutcome::Stale(reason) => {
                    SelectedResolutionOperationOutcome::Stale(reason)
                }
                SelectedResolutionOperationOutcome::Cancelled(completion) => {
                    SelectedResolutionOperationOutcome::Cancelled(completion)
                }
            }))
    }

    /// Select one source declaration through the existing certified lexical facts.
    /// A package field is only a candidate: this does not finish package lookup.
    /// Missing candidates remain unknown, not evidence of binding absence.
    #[doc(hidden)]
    pub fn resolve_source_declaration_candidate_bounded(
        &mut self,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<SelectedSourceDeclarationCandidateOutcome>> {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        use crate::analyzer::resolution::BatchResolutionFragmentSource;
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let lexical = self.ready.lexical_source();
        let mut selected = None;
        if let super::super::resolution_lexical::SelectedSemanticLookupOutcome::Found(sites) =
            lexical.lookup_semantic_sites(locator, cancellation, &session)?
            && let [site] = sites.as_slice()
            && let Some(evidence) =
                lexical.reference_local_path_evidence(site.semantic(), cancellation)?
            && evidence.local_bindings_certified()
            && let [identity] = evidence.local_definitions()
            && let SelectedNativeDefinitions::Ready(mut definitions) =
                project_native_definition_units(&self.ready, &[*identity], cancellation, &session)?
            && definitions.len() == 1
        {
            selected = definitions.pop();
        }
        let outcome =
            self.finish_native(selected, &ResolutionCompletion::Complete, cancellation)?;
        Ok(super::finish_bounded_operation(&session, outcome))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn resolve_native_assignment_value_bounded(
        &mut self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<NativeAssignmentValueOutcome>> {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        self.resolve_native_assignment_value_in_session(super::NativeReferenceQuery {
            context,
            locator,
            cancellation,
            context_metrics: &mut SelectedResolutionContextMetrics,
            session: &session,
            artifacts: None,
            language_demand: super::NativeLanguageDemand::None,
            selected_import_gap: None,
            query_result_slot: None,
            point_metrics: None,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn resolve_go_assignment_value_bounded(
        &mut self,
        prepared: super::GoPreparedImportContext,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<NativeAssignmentValueOutcome>> {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        self.resolve_native_assignment_value_in_session(super::NativeReferenceQuery {
            context: prepared.context,
            locator,
            cancellation,
            context_metrics: &mut SelectedResolutionContextMetrics,
            session: &session,
            artifacts: None,
            language_demand: super::NativeLanguageDemand::Go {
                demand: Box::new(prepared.demand),
                receiver_overlay: None,
            },
            selected_import_gap: None,
            query_result_slot: None,
            point_metrics: None,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    fn resolve_native_assignment_value_in_session(
        &mut self,
        query: super::NativeReferenceQuery<'_>,
    ) -> Result<BoundedResolution<NativeAssignmentValueOutcome>> {
        let slot = std::cell::Cell::new(None);
        assert!(query.query_result_slot.is_none());
        let session = query.session;
        let cancellation = query.cancellation;
        let outcome = self.resolve_reference_with_projection_and_setup(
            query,
            |operation, reference| {
                slot.set(Some(
                    operation.select_native_assignment_value_slot(reference)?,
                ));
                Ok(())
            },
            |ready, operation, _, answer| {
                let types = project_native_reference_types(
                    ready,
                    operation,
                    &answer,
                    cancellation,
                    session,
                )?;
                assignment_value_answer(
                    ready,
                    answer,
                    slot.get()
                        .expect("assignment query setup selected its slot"),
                    types,
                    cancellation,
                )
            },
        );
        finish_assignment_value_query(session, outcome)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn resolve_rust_assignment_value_bounded(
        &mut self,
        caller: &Path,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
    ) -> Result<BoundedResolution<NativeAssignmentValueOutcome>> {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let slot = std::cell::Cell::new(None);
        let outcome = self.resolve_rust_references_for_caller_with_setup(
            caller,
            &[locator],
            cancellation,
            &mut SelectedResolutionContextMetrics,
            &mut ResolutionBatchMetrics::default(),
            &session,
            RustDeclarationAccessKind::Caller,
            |operation, reference| {
                if slot.get().is_some() {
                    return Err(StoreError::new("assignment-value probe has ambiguous reference sites"));
                }
                slot.set(Some(operation.select_native_assignment_value_slot(reference)?));
                Ok(())
            },
            |operation, answer, ready, mounts, session, cancellation| {
                let types = match project_rust_reference_types(
                    operation, answer, ready, mounts, session, cancellation,
                )? {
                    SelectedResolutionOperationOutcome::Native(types) => types,
                    SelectedResolutionOperationOutcome::Unavailable(reason) => {
                        return Ok(SelectedResolutionOperationOutcome::Unavailable(reason));
                    }
                    SelectedResolutionOperationOutcome::Stale(reason) => {
                        return Ok(SelectedResolutionOperationOutcome::Stale(reason));
                    }
                    SelectedResolutionOperationOutcome::Cancelled(completion) => {
                        return Ok(SelectedResolutionOperationOutcome::Cancelled(completion));
                    }
                };
                let nominal = types.nominal_types.into_iter().map(|(identity, definition)| {
                    let definition = match definition {
                        SelectedRustSourceDefinition::Unit(unit, _) => SelectedNativeDefinition::Unit(unit),
                        SelectedRustSourceDefinition::Lexical(definition) => SelectedNativeDefinition::Lexical(definition),
                        SelectedRustSourceDefinition::UniverseEntry
                        | SelectedRustSourceDefinition::WithoutUnit { .. } => return Err(StoreError::new("assignment-value nominal type has no source projection")),
                    };
                    Ok((identity, definition))
                }).collect::<Result<Vec<_>>>()?;
                Ok(SelectedResolutionOperationOutcome::Native(assignment_value_answer(
                    ready,
                    answer.clone(),
                    slot.get().expect("assignment query setup selected its slot"),
                    SelectedNativeTypes::Ready {
                        nominal,
                        intrinsic: types.intrinsic_types,
                        external_owners: Vec::new(),
                    },
                    cancellation,
                )?))
            },
        ).and_then(|outcome| {
            Ok(match outcome.into_single() {
                SelectedRustCallerReferenceOutcome::UnsupportedCallerProfile => {
                    return Err(StoreError::new("assignment-value probe has no supported Rust caller profile"));
                }
                SelectedRustCallerReferenceOutcome::Operation(outcome) => match outcome {
                    SelectedResolutionOperationOutcome::Native(located) => {
                        SelectedResolutionOperationOutcome::Native(match located {
                            SelectedResolutionLocated::Missing(certificate) => SelectedResolutionLocated::Missing(certificate),
                            SelectedResolutionLocated::Found(mut answers) => {
                                if answers.len() != 1 {
                                    return Err(StoreError::new("assignment-value probe requires one exact Rust reference"));
                                }
                                SelectedResolutionLocated::Found(answers.remove(0).projection)
                            }
                        })
                    }
                    SelectedResolutionOperationOutcome::Unavailable(reason) => SelectedResolutionOperationOutcome::Unavailable(reason),
                    SelectedResolutionOperationOutcome::Stale(reason) => SelectedResolutionOperationOutcome::Stale(reason),
                    SelectedResolutionOperationOutcome::Cancelled(completion) => SelectedResolutionOperationOutcome::Cancelled(completion),
                },
            })
        });
        finish_assignment_value_query(&session, outcome)
    }

    #[doc(hidden)]
    pub fn resolve_native_type_site_bounded(
        mut self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
    ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>> {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        // Positioned references include their ordinary expression projections.
        // A declaration name instead selects its exact published value slot.
        let declaration = match self.declaration_value_site_for_missing_reference(
            locator,
            cancellation,
            &session,
        )? {
            SelectedTypeSite::Reference => None,
            SelectedTypeSite::Missing => {
                return Ok(session.finish(SelectedResolutionOperationOutcome::Native(
                    SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable),
                )));
            }
            SelectedTypeSite::Declaration(site) => Some(site),
            SelectedTypeSite::Incomplete(answer) => {
                let completion = answer.answer.completion().clone();
                let outcome = self.finish_native(
                    SelectedResolutionLocated::Found(*answer),
                    &completion,
                    cancellation,
                )?;
                return Ok(super::finish_bounded_operation(&session, outcome));
            }
            SelectedTypeSite::Cancelled => {
                return Ok(
                    session.finish(SelectedResolutionOperationOutcome::Cancelled(
                        cancelled_completion(),
                    )),
                );
            }
        };
        let (selected, query_result_slot) = match &declaration {
            Some((selected, slot)) => (selected, Some(*slot)),
            None => {
                return self.resolve_native_reference_types_bounded(
                    context,
                    locator,
                    budget,
                    cancellation,
                    context_metrics,
                );
            }
        };
        self.resolve_native_type_query_bounded(super::NativeReferenceQuery {
            context,
            locator: selected,
            cancellation,
            context_metrics,
            session: &session,
            artifacts: None,
            language_demand: super::NativeLanguageDemand::None,
            selected_import_gap: None,
            query_result_slot,
            point_metrics: None,
        })
    }

    /// A reference owns its expression projections; only a missing reference
    /// may select a declaration by its name range.
    fn declaration_value_site_for_missing_reference(
        &self,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedTypeSite> {
        let lexical = self.ready.lexical_source();
        match lexical.lookup_semantic_sites(locator, cancellation, session)? {
            super::super::resolution_lexical::SelectedSemanticLookupOutcome::Found(_) => {
                Ok(SelectedTypeSite::Reference)
            }
            super::super::resolution_lexical::SelectedSemanticLookupOutcome::Missing => {
                self.selected_declaration_value_site(locator, cancellation)
            }
            super::super::resolution_lexical::SelectedSemanticLookupOutcome::Cancelled => {
                Ok(SelectedTypeSite::Cancelled)
            }
        }
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn selected_declaration_value_site(
        &self,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<SelectedTypeSite> {
        let Some((start, end)) = locator.reference_range() else {
            return Ok(SelectedTypeSite::Reference);
        };
        let Some(mount) = self
            .mount_table()
            .mount_for_path(locator.storage_language(), locator.relative_path())?
        else {
            return Ok(SelectedTypeSite::Reference);
        };
        if cancellation.is_cancelled() {
            return Ok(SelectedTypeSite::Cancelled);
        }
        let rows = self
            .ready
            .inventory
            .connection()
            .prepare_cached(SELECTED_DECLARATION_VALUE_SITE)?
            .query_map(
                rusqlite::params![
                    mount.ordinal().get(),
                    i64::try_from(start).expect("source offsets fit SQLite integers"),
                    i64::try_from(end).expect("source offsets fit SQLite integers"),
                ],
                |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?)),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(
            match self.declaration_value_site_from_rows(
                locator,
                mount.ordinal(),
                &rows,
                cancellation,
            )? {
                SelectedTypeSite::Missing => SelectedTypeSite::Reference,
                selected => selected,
            },
        )
    }

    fn selected_declaration_value_site_for_definition(
        &self,
        locator: &SelectedSemanticLocator,
        definition: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedTypeSite> {
        let Some(mount) = self
            .mount_table()
            .mount_for_path(locator.storage_language(), locator.relative_path())?
        else {
            return Ok(SelectedTypeSite::Missing);
        };
        if cancellation.is_cancelled() {
            return Ok(SelectedTypeSite::Cancelled);
        }
        if definition.ordinal() != Some(mount.ordinal().get()) {
            return Err(StoreError::corrupt(format!(
                "declaration definition {definition:?} does not belong to selected mount {:?}",
                mount.ordinal()
            )));
        }
        let site = definition.local_key().ok_or_else(|| {
            StoreError::corrupt("declaration definition has no local source site")
        })?;
        let mut rows = Vec::new();
        let read = self.ready.typed_source().visit_declaration_type_pages_for_definitions(
            TypedFactRequest::new(&[definition]), cancellation,
            &mut FactPageVisitor::new(&mut |page: &[SelectedTypedRow<LoweredDeclarationTypeProperty>]| {
                for property in page {
                    if !session.scope_step() { return Ok(false); }
                    let property = property.row();
                    if property.definition() != definition {
                        return Err(StoreError::corrupt(format!(
                            "declaration type row {:?} answers a different definition than {definition:?}", property.definition()
                        )));
                    }
                    if property.slot().ordinal() != definition.ordinal() {
                        return Err(StoreError::corrupt(format!(
                            "declaration type slot {:?} has a different mount from definition {definition:?}", property.slot()
                        )));
                    }
                    if matches!(property.role(), DeclarationTypeRole::Value | DeclarationTypeRole::Parameter) {
                        let slot = property.slot().local_key().ok_or_else(|| StoreError::corrupt(
                            "declaration type slot has no local key",
                        ))?;
                        rows.push((site, slot));
                    }
                }
                Ok(true)
            }),
        )?;
        if read.is_cancelled() || cancellation.is_cancelled() {
            return Ok(SelectedTypeSite::Cancelled);
        }
        self.declaration_value_site_from_rows(locator, mount.ordinal(), &rows, cancellation)
    }

    fn declaration_value_site_from_rows(
        &self,
        locator: &SelectedSemanticLocator,
        ordinal: SelectedResolutionMountOrdinal,
        rows: &[(u32, u32)],
        cancellation: &CancellationToken,
    ) -> Result<SelectedTypeSite> {
        match rows {
            [] => Ok(SelectedTypeSite::Missing),
            [(site, slot)] => Ok(SelectedTypeSite::Declaration((
                SelectedSemanticLocator::new(
                    locator.storage_language(),
                    locator.relative_path(),
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(*site),
                    crate::analyzer::resolution::LoweredSemanticRole::Definition,
                ),
                SemanticId::local(ordinal.get(), *slot),
            ))),
            _ => {
                // Several case-local binders can share one source name range.
                // A range does not select one of their distinct static slots,
                // so the answer carries one named reason instead of choosing.
                // Only dense site/slot coordinates are in hand here. Their
                // numbering changes with unrelated producer edits; a count is
                // the exception to full-collection diagnostics until stable
                // per-candidate source evidence is available without new reads.
                let evidence = format!(
                    "declaration range names several case-local bindings; no single value anchor is selected: {locator:?}, {} candidate bindings",
                    rows.len()
                );
                let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                    b"bifrost-ambiguous-declaration-bindings:v1",
                );
                hash.field("evidence", evidence.as_bytes());
                let reason = self.ready.context_identities.named_semantic(
                    hash.finish(),
                    "ambiguous_declaration_bindings",
                    crate::analyzer::resolution::ReasonDeterminism::Unaudited,
                    &evidence,
                );
                let completion = ResolutionCompletion::incomplete([
                    crate::analyzer::resolution::ResolutionIncompleteReason::UnsupportedSemantic(
                        reason,
                    ),
                ]);
                let answer =
                    crate::analyzer::resolution::fact_resolution::incomplete_fact_resolution_answer(
                        None,
                        completion,
                        cancellation,
                    );
                Ok(SelectedTypeSite::Incomplete(Box::new(
                    SelectedNativeReferenceTypes {
                        answer,
                        value_types: SelectedNativeTypes::Ready {
                            nominal: Vec::new(),
                            intrinsic: Box::new([]),
                            external_owners: Vec::new(),
                        },
                        query_result_slot: None,
                        direct_target: None,
                        named_reasons: vec![("ambiguous_declaration_bindings", evidence)],
                        diagnostic_identities: Vec::new(),
                    },
                )))
            }
        }
    }

    fn point_query_result_slot_at(
        &self,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        Ok(
            match (locator.reference_range(), locator.call_argument_ordinal()) {
                (Some((start, end)), Some(ordinal)) => self.point_call_argument_slot_at(
                    locator.storage_language(),
                    locator.relative_path(),
                    start,
                    end,
                    ordinal,
                    cancellation,
                )?,
                (Some((start, end)), None)
                    if crate::analyzer::Language::from_config_label(locator.storage_language())
                        .and_then(super::super::store_language_support)
                        .is_some_and(|support| {
                            support.uses_point_expression_value_slot()
                                && (!support.call_result_requires_query_marker()
                                    || locator.is_call_result_query())
                        }) =>
                {
                    self.point_expression_value_slot_at(
                        locator.storage_language(),
                        locator.relative_path(),
                        start,
                        end,
                        cancellation,
                    )?
                }
                _ => None,
            },
        )
    }

    pub(crate) fn resolve_native_reference_types_bounded(
        mut self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
    ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>> {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        let query_result_slot = self.point_query_result_slot_at(locator, cancellation)?;
        if locator.call_argument_ordinal().is_some() && query_result_slot.is_none() {
            return Ok(if cancellation.is_cancelled() {
                BoundedResolution::Cancelled {
                    work: Default::default(),
                }
            } else {
                BoundedResolution::Complete {
                    value: SelectedResolutionOperationOutcome::Native(
                        SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable),
                    ),
                    work: Default::default(),
                }
            });
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let outcome = self.resolve_reference_with_projection(
            super::NativeReferenceQuery {
                context,
                locator,
                cancellation,
                context_metrics,
                session: &session,
                artifacts: None,
                language_demand: super::NativeLanguageDemand::None,
                selected_import_gap: None,
                query_result_slot,
                point_metrics: None,
            },
            |ready, operation, _, answer| {
                let types = project_native_reference_types(
                    ready,
                    operation,
                    &answer,
                    cancellation,
                    &session,
                )?;
                let named_reasons = super::deduplicated_named_reason_details(
                    ready,
                    answer.completion(),
                    cancellation,
                )?;
                let direct_target = selected_external_member_target(ready, &answer, cancellation)?;
                let diagnostic_identities = native_type_diagnostic_identities(
                    ready,
                    &answer,
                    &types,
                    locator.storage_language(),
                    cancellation,
                )?;
                Ok(SelectedNativeReferenceTypes {
                    answer,
                    value_types: types,
                    query_result_slot,
                    direct_target,
                    named_reasons,
                    diagnostic_identities,
                })
            },
        )?;
        Ok(super::finish_bounded_operation(&session, outcome))
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn resolve_native_reference_types_bounded_for_go_request(
        &mut self,
        prepared: super::GoPreparedImportContext,
        query_result_slot: Option<SemanticId>,
        selected_receiver_override: Option<
            crate::analyzer::resolution::SelectedReceiverSlotOverride,
        >,
        locator: &SelectedSemanticLocator,
        definition: Option<SemanticId>,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut crate::analyzer::resolution::ForwardCandidateArtifactCache,
        point_metrics: &mut crate::analyzer::resolution::ResolutionBatchMetrics,
    ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>> {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let selected = self.select_native_type_site(
            locator,
            definition,
            query_result_slot,
            cancellation,
            &session,
        )?;
        let (declaration, query_result_slot) = match selected {
            Ok(selected) => selected,
            Err(outcome) => return Ok(outcome),
        };
        let locator = declaration.as_ref().map_or(locator, |(locator, _)| locator);
        self.resolve_native_type_query_bounded(super::NativeReferenceQuery {
            context: prepared.context,
            locator,
            cancellation,
            context_metrics,
            session: &session,
            artifacts: Some(artifacts),
            language_demand: super::NativeLanguageDemand::Go {
                demand: Box::new(prepared.demand),
                receiver_overlay: selected_receiver_override,
            },
            selected_import_gap: None,
            query_result_slot,
            point_metrics: Some(point_metrics),
        })
    }

    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_native_reference_types_bounded_for_python_request(
        &mut self,
        environment: &super::super::python_unit_summaries::PythonSelectedEnvironment,
        locator: &SelectedSemanticLocator,
        definition: Option<SemanticId>,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut crate::analyzer::resolution::ForwardCandidateArtifactCache,
    ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>> {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let selected =
            self.select_native_type_site(locator, definition, None, cancellation, &session)?;
        let (declaration, query_result_slot) = match selected {
            Ok(selected) => selected,
            Err(outcome) => return Ok(outcome),
        };
        let locator = declaration.as_ref().map_or(locator, |(locator, _)| locator);
        let context = self.empty_contexts(&ResolutionCompletion::Complete)?;
        self.resolve_native_type_query_bounded(super::NativeReferenceQuery {
            context,
            locator,
            cancellation,
            context_metrics,
            session: &session,
            artifacts: Some(artifacts),
            language_demand: super::NativeLanguageDemand::Python { environment },
            selected_import_gap: None,
            query_result_slot,
            point_metrics: None,
        })
    }

    fn select_native_type_site(
        &mut self,
        locator: &SelectedSemanticLocator,
        definition: Option<SemanticId>,
        query_result_slot: Option<SemanticId>,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedTypeSiteQuery> {
        let selected = match definition {
            Some(definition) => self.selected_declaration_value_site_for_definition(
                locator,
                definition,
                cancellation,
                session,
            )?,
            None => {
                self.declaration_value_site_for_missing_reference(locator, cancellation, session)?
            }
        };
        let declaration = match selected {
            SelectedTypeSite::Reference => None,
            SelectedTypeSite::Missing => {
                return Ok(Err(session.finish(
                    SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable)),
                )));
            }
            SelectedTypeSite::Declaration(site) => Some(site),
            SelectedTypeSite::Incomplete(answer) => {
                let completion = answer.answer.completion().clone();
                let outcome = self.finish_native(
                    SelectedResolutionLocated::Found(*answer),
                    &completion,
                    cancellation,
                )?;
                return Ok(Err(super::finish_bounded_operation(session, outcome)));
            }
            SelectedTypeSite::Cancelled => {
                return Ok(Err(session.finish(
                    SelectedResolutionOperationOutcome::Cancelled(cancelled_completion()),
                )));
            }
        };
        let (selected_locator, query_result_slot) = match &declaration {
            Some((selected, slot)) => (selected, Some(*slot)),
            None => (locator, query_result_slot),
        };
        let query_result_slot = match query_result_slot {
            Some(slot) => Some(slot),
            None => self.point_query_result_slot_at(selected_locator, cancellation)?,
        };
        if selected_locator.call_argument_ordinal().is_some() && query_result_slot.is_none() {
            return Ok(Err(session.finish(
                SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Missing(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable)),
            )));
        }
        Ok(Ok((declaration, query_result_slot)))
    }

    fn resolve_native_type_query_bounded(
        &mut self,
        query: super::NativeReferenceQuery<'_>,
    ) -> Result<BoundedResolution<NativeReferenceTypesOutcome>> {
        let session = query.session;
        let cancellation = query.cancellation;
        let query_result_slot = query.query_result_slot;
        let storage_language = query.locator.storage_language();
        let outcome =
            self.resolve_reference_with_projection(query, |ready, operation, _, answer| {
                let types = project_native_reference_types(
                    ready,
                    operation,
                    &answer,
                    cancellation,
                    session,
                )?;
                let named_reasons = super::deduplicated_named_reason_details(
                    ready,
                    answer.completion(),
                    cancellation,
                )?;
                let direct_target = selected_external_member_target(ready, &answer, cancellation)?;
                let diagnostic_identities = native_type_diagnostic_identities(
                    ready,
                    &answer,
                    &types,
                    storage_language,
                    cancellation,
                )?;
                Ok(SelectedNativeReferenceTypes {
                    answer,
                    value_types: types,
                    query_result_slot,
                    direct_target,
                    named_reasons,
                    diagnostic_identities,
                })
            })?;
        Ok(super::finish_bounded_operation(session, outcome))
    }

    pub(crate) fn resolve_native_reference_units(
        mut self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
    ) -> Result<NativeReferenceUnitsOutcome> {
        self.resolve_native_reference_units_in_session(
            super::NativeReferenceQuery {
                context,
                locator,
                cancellation,
                context_metrics,
                session: &ResolutionSession::unbounded(),
                artifacts: None,
                language_demand: super::NativeLanguageDemand::None,
                selected_import_gap: None,
                query_result_slot: None,
                point_metrics: None,
            },
            None,
        )
    }

    #[doc(hidden)]
    pub fn resolve_native_reference_units_bounded(
        self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
    ) -> Result<BoundedResolution<NativeReferenceUnitsOutcome>> {
        self.resolve_native_reference_units_bounded_with_import_gap(
            context,
            locator,
            budget,
            cancellation,
            context_metrics,
            None,
        )
    }

    #[doc(hidden)]
    pub fn resolve_native_reference_units_bounded_with_import_gap(
        mut self,
        context: SelectedResolutionContextSet,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        selected_import_gap: Option<(SemanticId, SemanticId)>,
    ) -> Result<BoundedResolution<NativeReferenceUnitsOutcome>> {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let outcome = self.resolve_native_reference_units_in_session(
            super::NativeReferenceQuery {
                context,
                locator,
                cancellation,
                context_metrics,
                session: &session,
                artifacts: None,
                language_demand: super::NativeLanguageDemand::None,
                selected_import_gap,
                query_result_slot: None,
                point_metrics: None,
            },
            None,
        )?;
        Ok(super::finish_bounded_operation(&session, outcome))
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn resolve_native_reference_units_bounded_for_go_request(
        &mut self,
        prepared: super::GoPreparedImportContext,
        selected_receiver_override: Option<
            crate::analyzer::resolution::SelectedReceiverSlotOverride,
        >,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut crate::analyzer::resolution::ForwardCandidateArtifactCache,
        point_metrics: &mut crate::analyzer::resolution::ResolutionBatchMetrics,
    ) -> Result<BoundedResolution<NativeReferenceUnitsOutcome>> {
        self.resolve_native_reference_units_bounded_for_go_request_with_reader(
            prepared,
            selected_receiver_override,
            locator,
            budget,
            cancellation,
            context_metrics,
            artifacts,
            point_metrics,
            &mut |_, _| Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn resolve_native_reference_units_bounded_for_go_request_with_reader(
        &mut self,
        prepared: super::GoPreparedImportContext,
        selected_receiver_override: Option<
            crate::analyzer::resolution::SelectedReceiverSlotOverride,
        >,
        locator: &SelectedSemanticLocator,
        budget: ReceiverAnalysisBudget,
        cancellation: &CancellationToken,
        context_metrics: &mut SelectedResolutionContextMetrics,
        artifacts: &mut crate::analyzer::resolution::ForwardCandidateArtifactCache,
        point_metrics: &mut crate::analyzer::resolution::ResolutionBatchMetrics,
        selected_reader: &mut SelectedNativeReferenceReader<'_>,
    ) -> Result<BoundedResolution<NativeReferenceUnitsOutcome>> {
        if let Some(stale) = self.bounded_terminal_stale() {
            return Ok(stale);
        }
        let session = ResolutionSession::bounded(budget, Some(cancellation));
        let outcome = self.resolve_native_reference_units_in_session(
            super::NativeReferenceQuery {
                context: prepared.context,
                locator,
                cancellation,
                context_metrics,
                session: &session,
                artifacts: Some(artifacts),
                language_demand: super::NativeLanguageDemand::Go {
                    demand: Box::new(prepared.demand),
                    receiver_overlay: selected_receiver_override,
                },
                selected_import_gap: None,
                query_result_slot: None,
                point_metrics: Some(point_metrics),
            },
            Some(selected_reader),
        )?;
        Ok(super::finish_bounded_operation(&session, outcome))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn resolve_native_reference_units_in_session(
        &mut self,
        query: super::NativeReferenceQuery<'_>,
        mut selected_reader: Option<&mut SelectedNativeReferenceReader<'_>>,
    ) -> Result<NativeReferenceUnitsOutcome> {
        let super::NativeReferenceQuery {
            context,
            locator,
            cancellation,
            context_metrics,
            session,
            artifacts,
            language_demand,
            selected_import_gap,
            query_result_slot,
            point_metrics,
        } = query;
        self.resolve_reference_with_projection(
            super::NativeReferenceQuery {
                context,
                locator,
                cancellation,
                context_metrics,
                session,
                artifacts,
                language_demand,
                selected_import_gap,
                query_result_slot,
                point_metrics,
            },
            |ready, operation, reference, answer| {
                let argument_binding = operation.binding_after_argument_proof(&answer);
                let call_binding_reason_digests = operation.external_call_binding_reason_digests(&answer)?;
                let constructor_hierarchy_reason_digests = operation.constructor_hierarchy_reason_digests(&answer)?;
                let static_type_qualifier_reason_digests = operation.static_type_qualifier_reason_digests(&answer)?;
                let obscuring_name_reason_digests = operation.obscuring_name_reason_digests(&answer)?;
                let mut argument_reason_ids = Vec::new();
                if let Some(binding) = &argument_binding
                    && let crate::analyzer::resolution::ResolutionCompletion::Incomplete(reasons) = binding.completion()
                {
                    for reason in reasons.iter() {
                        if let crate::analyzer::resolution::ResolutionIncompleteReason::UnsupportedSemantic(reason)
                            | crate::analyzer::resolution::ResolutionIncompleteReason::OpenBoundary { semantic: reason, status: crate::analyzer::structural::BoundaryStatus::ExternalDeclaredUnindexed } = reason {
                            argument_reason_ids.push(*reason);
                        }
                    }
                }
                let argument_reason_digests = ready.argument_reason_digests_batch(operation, &argument_reason_ids)?;
                let named_reasons = native_reference_reason_details(ready, operation, reference, answer.binding().completion(), cancellation)?;
                let named_argument = resolve_named_argument_parameter(
                    ready,
                    operation,
                    reference,
                    cancellation,
                    session,
                )?;
                let applicability_targets = answer
                    .callable_candidate_applicability()
                    .iter()
                    .map(|candidate| candidate.target())
                    .collect::<Vec<_>>();
                let mut external_members = Vec::new();
                let external_source = ready.typed_source();
                for &target in answer.binding().targets() {
                    if let Some((owner, ordinal)) = ready.context_identities.external_member_identity(target) {
                        if !external_source.is_jvm_external_provider(&owner.provider_id) {
                            continue;
                        }
                        let (member_name, is_static, callable_parameter_count, declaration_is_abstract, is_intrinsic) = if let Some(members) = super::super::resolution_typed::external_owners::intrinsic_member_inventory_for_owner(ready.inventory.connection(), &owner, ready.jvm_inventory_generation()?)? {
                            (members[ordinal as usize].name.to_owned(), false, None, None, true)
                        } else {
                            let metadata = selected_jvm_external_member_metadata(ready.inventory.connection(), &owner, ordinal, ready.jvm_inventory_generation()?)?;
                            (metadata.member_name, metadata.is_static, metadata.callable_parameter_count, metadata.declaration_is_abstract, false)
                        };
                        external_members.push(ProjectedNativeExternalMember {
                            coordinate: crate::analyzer::resolution::ExternalMemberCoordinate::InventoryOrdinal(ordinal),
                            identity: crate::analyzer::resolution::ExternalMemberIdentity { owner: owner.clone(), ordinal },
                            member_name, is_static, callable_parameter_count, declaration_is_abstract, is_intrinsic,
                            declaring_language: ready.model_authority().and_then(|authority| authority.active_models()).and_then(|models| {
                                models.shards().iter().find(|shard| shard.inventory_provider_id() == owner.provider_id.as_ref())
                                    .and_then(|shard| Language::from_config_label(&shard.manifest.language))
                            }),
                            pack: ready.context_identities.is_jvm_package_member_target(target).then(|| {
                                let shards = ready.model_authority().and_then(|authority| authority.active_models()).expect("selected package member has an active pack").shards();
                                let shard = shards.iter().find(|shard| shard.inventory_provider_id() == owner.provider_id.as_ref()).expect("member provider is active");
                                (shard.manifest.pack_id.clone(), shard.manifest.version.clone())
                            }),
                        });
                    }
                }
                let model_targets = answer.model_member_selection().into_iter().flat_map(|selection| selection.candidates.iter().map(|member| member.target)).collect::<BTreeSet<_>>();
                let model_member_selection = answer.model_member_selection().and_then(|selection| project_native_model_member_selection(selection, cancellation));
                let source_targets = answer.binding().targets().iter().copied().filter(|target| !model_targets.contains(target)).collect::<Vec<_>>();
                let reference_language = ready
                    .lexical_source()
                    .semantic_language_of(reference, cancellation)?;
                let mut definitions = project_native_definition_units_with_language(
                    ready,
                    &source_targets,
                    reference_language,
                    cancellation,
                    session,
                )?;
                let predeclared_symbol =
                    project_predeclared_symbol(ready, locator.storage_language(), &answer, &mut definitions, cancellation)?;
                let selected_targets = answer
                    .binding()
                    .targets()
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>();
                let additional_applicability_targets = applicability_targets
                    .iter()
                    .copied()
                    .filter(|target| !selected_targets.contains(target))
                    .filter(|target| !model_targets.contains(target))
                    .collect::<Vec<_>>();
                let callable_applicability_candidates = match project_native_definition_units(
                    ready,
                    &additional_applicability_targets,
                    cancellation,
                    session,
                )? {
                    SelectedNativeDefinitions::Ready(rows) => rows
                        .into_iter()
                        .filter_map(|(identity, definition)| match definition {
                            SelectedNativeDefinition::Unit(unit) => Some((identity, unit)),
                            SelectedNativeDefinition::Lexical(_) | SelectedNativeDefinition::Intrinsic { .. } | SelectedNativeDefinition::ExternalOwner { .. } => None,
                        })
                        .collect(),
                    SelectedNativeDefinitions::Unavailable
                    | SelectedNativeDefinitions::Cancelled => Vec::new(),
                };
                let member_contexts = project_native_member_contexts(ready, &answer, cancellation)?;
                // A cancelled read keeps the binding's whole completion, which
                // can only withhold coverage.
                let call_applicability_reason = if crate::analyzer::resolution::resolution_diagnostics().native_rejection_projection_active() {
                    operation.call_applicability_reason_for_callee(reference)?.flatten()
                } else {
                    None
                };
                let trace_provenance = project_native_trace_provenance(ready, &answer, call_applicability_reason, &definitions, &callable_applicability_candidates, &member_contexts, cancellation)?;
                let declared_visibilities = project_native_declared_visibilities(
                    ready, &definitions, &callable_applicability_candidates, &member_contexts, &trace_provenance.visibility_units, cancellation,
                )?;
                let absent_member_owners = project_absent_member_owners(
                    ready,
                    answer.absent_member_owners(),
                    cancellation,
                    session,
                )?;
                let direct_target = selected_external_member_target(ready, &answer, cancellation)?;
                // Unit targets are already projected above. Only unresolved
                // identities need to consult source/content evidence again.
                #[cfg(any(test, feature = "test-support"))]
                record_native_completion_reason_ownership(ready, answer.binding().completion());
                let mut diagnostic_semantics = Vec::new();
                if answer.binding().targets().len() > 1 || matches!(answer.binding().completion(), ResolutionCompletion::Incomplete(reasons) if reasons.iter().any(|reason| matches!(reason, ResolutionIncompleteReason::InconsistentPrecedence(_)))) {
                    diagnostic_semantics.extend(answer.binding().targets().iter().copied());
                }
                diagnostic_semantics.extend(answer.callable_candidate_applicability().iter()
                    .filter(|candidate| candidate.verdict() == brokk_bifrost_core::analyzer::structural::callable::ApplicabilityVerdict::Inapplicable)
                    .map(|candidate| candidate.target()));
                if let ResolutionCompletion::Incomplete(reasons) = answer.binding().completion() {
                    diagnostic_semantics.extend(reasons.iter().filter_map(|reason| public_reason_details(reason).1));
                }
                diagnostic_semantics.sort_unstable();
                diagnostic_semantics.dedup();
                let diagnostic_identities = diagnostic_semantics.into_iter().map(|semantic| {
                    let unit = match &definitions {
                        SelectedNativeDefinitions::Ready(rows) => rows.iter().find_map(|(id, definition)| {
                            if *id != semantic { return None; }
                            match definition { SelectedNativeDefinition::Unit(unit) => Some(unit), _ => None }
                        }),
                        _ => None,
                    }.or_else(|| callable_applicability_candidates.iter().find_map(|(id, unit)| (*id == semantic).then_some(unit)));
                    let identity = if let Some(unit) = unit {
                        public_diagnostic_identity("semantic", Some(unit), None, None)
                    } else {
                        selected_public_diagnostic_identity(ready, semantic, cancellation, session)?
                    };
                    Ok((semantic, identity))
                }).collect::<Result<Vec<_>>>()?;
                // Only an answer with no target renders the import's boundary.
                let explicit_import_boundary = answer
                    .binding()
                    .targets()
                    .is_empty()
                    .then(|| ready.context_identities.java_explicit_import_boundary(reference))
                    .flatten();
                // The resolver already proved access, including JLS 6.6.2.1's
                // qualifier rule for a protected member, before it selected a
                // complete binding, so any accessible instance member qualifies.
                let java_inherited_external_member = operation.java_inherited_external_member(&answer)
                    .and_then(|(identity, implicit_interface)| {
                        let member = external_members.iter().find(|member| member.identity == identity && !member.is_static && !member.is_intrinsic)?;
                        Some(SelectedInheritedExternalMember {
                            identity,
                            member_name: member.member_name.clone(),
                            declaration_is_abstract: if implicit_interface { Some(true) } else { member.declaration_is_abstract },
                        })
                    });
                let selected = SelectedNativeReferenceUnits {
                    java_inherited_external_member,
                    java_qualified_super_proven: operation.proves_java_qualified_super(reference, &answer),
                    query_obligations: answer.query_obligations.clone(),
                    answer,
                    argument_binding,
                    argument_reason_digests,
                    call_binding_reason_digests,
                    constructor_hierarchy_reason_digests,
                    static_type_qualifier_reason_digests,
                    obscuring_name_reason_digests,
                    definitions,
                    external_members,
                    model_member_selection,
                    direct_target,
                    named_argument,
                    predeclared_symbol,
                    callable_applicability_candidates,
                    member_contexts,
                    trace_provenance,
                    declared_visibilities,
                    absent_member_owners,
                    named_reasons,
                    diagnostic_identities,
                    explicit_import_boundary,
                };
                if let Some(reader) = selected_reader.as_mut() {
                    reader(operation, &selected)?;
                }
                Ok(selected)
            },
        )
    }
}

fn selected_external_member_target(
    ready: &ReadySelectedResolution<'_, '_>,
    answer: &FactResolutionAnswer,
    cancellation: &CancellationToken,
) -> Result<Option<NativeExternalMemberTarget>> {
    if let [target] = answer.binding().targets()
        && let Some((owner, ordinal)) = ready.context_identities.external_member_identity(*target)
    {
        return Ok(Some(NativeExternalMemberTarget::Indexed(
            crate::analyzer::resolution::ExternalMemberIdentity { owner, ordinal },
        )));
    }
    let frontiers = answer
        .projected_frontiers()
        .iter()
        .flat_map(|state| state.unindexed_external())
        .collect::<BTreeSet<_>>();
    let mut frontiers = frontiers.into_iter();
    let Some(frontier) = frontiers.next() else {
        return Ok(None);
    };
    if frontiers.next().is_some() {
        return Ok(None);
    }
    let Some((fragment, lookup)) = frontier.member else {
        return Ok(None);
    };
    let SelectedLookupRecipeReadOutcome::Ready(recipes) =
        ready.lexical_source().lookup_semantic_recipes(
            &[SelectedLookupRecipeRequest {
                fragment,
                semantic: lookup,
            }],
            cancellation,
            None,
        )?
    else {
        return Ok(None);
    };
    let recipe = recipes.into_iter().next().flatten().ok_or_else(|| {
        StoreError::corrupt("unindexed external member has no structured lookup recipe")
    })?;
    Ok(Some(NativeExternalMemberTarget::Unindexed {
        provider_path: frontier.provider_path.clone(),
        provider_package_id: frontier.provider_package_id,
        member_name: recipe.spelling().to_owned(),
    }))
}

/// Project binding identity from a unique source member selected by the shared
/// access machinery. Only applicability obligations strictly after its owner in
/// a complete C3 order can be irrelevant to that identity.
pub(super) fn ordered_member_binding_completion(
    ready: &ReadySelectedResolution<'_, '_>,
    operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
    access: &super::member_access::MemberAccessResult,
    order: Option<crate::analyzer::resolution::HierarchyOrderOutcomeId>,
    root: SemanticId,
    lookup: SemanticId,
    cancellation: &CancellationToken,
) -> Result<ResolutionCompletion> {
    use crate::analyzer::resolution::{FactPageVisitor, SelectedTypedFactSource, TypedFactRequest};
    let [target] = access.targets.as_slice() else {
        return Ok(access.completion.clone());
    };
    let [(_, binding)] = access.evidence.bindings.as_slice() else {
        return Ok(access.completion.clone());
    };
    if matches!(binding, super::member_access::MemberBinding::Unknown)
        || target.target.completion != ResolutionCompletion::Complete
    {
        return Ok(access.completion.clone());
    }
    let Some(order) = order else {
        return Ok(access.completion.clone());
    };
    let mut owners = Vec::new();
    let read = ready
        .typed_source()
        .visit_member_owner_pages_for_definitions(
            TypedFactRequest::new(&[target.target.token]),
            cancellation,
            &mut FactPageVisitor::new(&mut |page| {
                for row in page {
                    owners.push(row.row().owner_definition());
                }
                Ok(true)
            }),
        )?;
    if !read.is_exhausted() || read.evidence() != &ResolutionCompletion::Complete {
        return Ok(access.completion.clone());
    }
    owners.sort_unstable();
    owners.dedup();
    let [owner] = owners.as_slice() else {
        return Ok(access.completion.clone());
    };
    operation.ordered_member_binding_completion(order, root, *owner, lookup, &access.completion)
}

pub(super) enum NamedParameter {
    Found(SemanticId),
    Absent,
    Open,
}

pub(super) trait NamedArgumentRules {
    fn resolve_callee(
        &mut self,
        operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        reference: SemanticId,
    ) -> Result<Option<FactResolutionAnswer>>;

    fn callable_completion<'a>(
        &self,
        answer: &'a FactResolutionAnswer,
    ) -> &'a ResolutionCompletion {
        answer.completion()
    }

    fn dispatch_is_proven(
        &self,
        answer: &FactResolutionAnswer,
        target: SemanticId,
    ) -> Result<bool> {
        let dispositions = answer.callable_receiver_dispositions();
        Ok(dispositions.iter().all(|disposition| {
            disposition.target() == target && disposition.disposition().gap().is_none()
        }) && (answer.callable_receiver_origin().is_none() || !dispositions.is_empty()))
    }

    fn parameter(
        &mut self,
        operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        callable: SemanticId,
        label: &str,
    ) -> Result<NamedParameter>;
}

struct NativeNamedArgumentRules;
impl NamedArgumentRules for NativeNamedArgumentRules {
    fn resolve_callee(
        &mut self,
        operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        reference: SemanticId,
    ) -> Result<Option<FactResolutionAnswer>> {
        operation.resolve_reference(reference).map(Some)
    }

    fn parameter(
        &mut self,
        operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        callable: SemanticId,
        label: &str,
    ) -> Result<NamedParameter> {
        Ok(operation
            .callable_parameter_for_label(callable, label)?
            .map_or(NamedParameter::Open, NamedParameter::Found))
    }
}

fn resolve_named_argument_parameter(
    ready: &ReadySelectedResolution<'_, '_>,
    operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
    reference: SemanticId,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<Option<SelectedNativeNamedArgument>> {
    resolve_named_argument_parameter_with_rules(
        ready,
        operation,
        reference,
        cancellation,
        session,
        &mut NativeNamedArgumentRules,
    )
}

pub(super) fn resolve_named_argument_parameter_with_rules(
    ready: &ReadySelectedResolution<'_, '_>,
    operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
    reference: SemanticId,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
    rules: &mut impl NamedArgumentRules,
) -> Result<Option<SelectedNativeNamedArgument>> {
    let label = match operation.named_argument_label_for_reference(reference)? {
        NamedArgumentLabelRead::Found(label) => label,
        NamedArgumentLabelRead::Missing => return Ok(None),
        NamedArgumentLabelRead::Cancelled => return Ok(None),
    };
    let Some(callee_reference) = label.callee_reference else {
        return Ok(Some(SelectedNativeNamedArgument::Incomplete(format!(
            "named-argument call {} has no selected call obligation",
            selected_public_diagnostic_identity(ready, label.call, cancellation, session)?
        ))));
    };
    if cancellation.is_cancelled() || !session.scope_step() {
        return Ok(None);
    }
    let Some(call_answer) = rules.resolve_callee(operation, callee_reference)? else {
        return Ok(None);
    };
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let binding = call_answer.binding();
    let [target] = binding.targets() else {
        return Ok(Some(SelectedNativeNamedArgument::Incomplete(format!(
            "named-argument call {} has no unique selected callable: targets={:?}, completion={}",
            selected_public_diagnostic_identity(ready, label.call, cancellation, session)?,
            binding
                .targets()
                .iter()
                .map(|target| selected_public_diagnostic_identity(
                    ready,
                    *target,
                    cancellation,
                    session
                ))
                .collect::<Result<Vec<_>>>()?,
            selected_public_completion_details(
                ready,
                call_answer.completion(),
                cancellation,
                session
            )?
        ))));
    };
    if binding.completion() != &ResolutionCompletion::Complete
        || rules.callable_completion(&call_answer) != &ResolutionCompletion::Complete
    {
        return Ok(Some(SelectedNativeNamedArgument::Incomplete(format!(
            "named-argument call {} has a selected callable {} but its resolution is incomplete: binding={}, resolution={}",
            selected_public_diagnostic_identity(ready, label.call, cancellation, session)?,
            selected_public_diagnostic_identity(ready, *target, cancellation, session)?,
            selected_public_completion_details(ready, binding.completion(), cancellation, session)?,
            selected_public_completion_details(
                ready,
                call_answer.completion(),
                cancellation,
                session
            )?
        ))));
    }
    let receiver_dispositions = call_answer.callable_receiver_dispositions();
    if !rules.dispatch_is_proven(&call_answer, *target)? {
        return Ok(Some(SelectedNativeNamedArgument::Incomplete(format!(
            "named-argument call {} lacks complete dispatch evidence for callable {}: receiver_dispositions={:?}",
            selected_public_diagnostic_identity(ready, label.call, cancellation, session)?,
            selected_public_diagnostic_identity(ready, *target, cancellation, session)?,
            receiver_dispositions
                .iter()
                .map(|value| (value.disposition().channels(), value.disposition().gap()))
                .collect::<Vec<_>>(),
        ))));
    }
    let parameter = match rules.parameter(operation, *target, &label.spelling)? {
        NamedParameter::Found(parameter) => parameter,
        absence => {
            let message = format!(
                "selected callable {} has no unique parameter named {:?}",
                selected_public_diagnostic_identity(ready, *target, cancellation, session)?,
                label.spelling
            );
            return Ok(Some(match absence {
                NamedParameter::Absent => SelectedNativeNamedArgument::Absent(message),
                NamedParameter::Open => SelectedNativeNamedArgument::Incomplete(message),
                NamedParameter::Found(_) => unreachable!(),
            }));
        }
    };
    if cancellation.is_cancelled() || !session.scope_step() {
        return Ok(None);
    }
    let SelectedNativeDefinitions::Ready(mut parameters) =
        project_native_definition_units(ready, &[parameter], cancellation, session)?
    else {
        return Ok(Some(SelectedNativeNamedArgument::Incomplete(format!(
            "selected parameter {} has no native source-unit projection",
            selected_public_diagnostic_identity(ready, parameter, cancellation, session)?
        ))));
    };
    let Some((projected_parameter, definition)) = parameters.pop() else {
        return Ok(Some(SelectedNativeNamedArgument::Incomplete(format!(
            "selected parameter {} has no native source-unit projection",
            selected_public_diagnostic_identity(ready, parameter, cancellation, session)?
        ))));
    };
    assert_eq!(projected_parameter, parameter);
    assert!(parameters.is_empty());
    Ok(Some(SelectedNativeNamedArgument::Resolved(
        parameter, definition,
    )))
}

fn project_native_reference_types(
    ready: &ReadySelectedResolution<'_, '_>,
    operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
    answer: &FactResolutionAnswer,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<SelectedNativeTypes> {
    let mut identities = BTreeSet::new();
    for frontier in answer.projected_frontiers() {
        for value in frontier.possible_values() {
            if !session.scope_step() {
                return Ok(SelectedNativeTypes::Cancelled);
            }
            identities.insert(value.ty().identity());
        }
    }
    for shape in answer.projected_type_shapes() {
        for node in shape.nodes() {
            if !session.scope_step() {
                return Ok(SelectedNativeTypes::Cancelled);
            }
            if !matches!(node.form(), FactProjectedTypeNodeForm::Alias(_)) {
                identities.insert(node.identity());
            }
        }
    }
    if let Some(identity) = answer.observed_type_identity() {
        if !session.scope_step() {
            return Ok(SelectedNativeTypes::Cancelled);
        }
        identities.insert(identity);
    }
    let identities = identities.into_iter().collect::<Vec<_>>();
    let Some(intrinsic) = operation.read_intrinsic_type_descriptors(&identities)? else {
        return Ok(SelectedNativeTypes::Cancelled);
    };
    let intrinsic_identities = intrinsic
        .iter()
        .map(|descriptor| descriptor.identity())
        .collect::<BTreeSet<_>>();
    let external_owners = identities
        .iter()
        .filter_map(|&identity| {
            ready
                .context_identities
                .external_owner_identity(identity)
                .map(|owner| (identity, owner))
        })
        .collect::<Vec<_>>();
    let external_identities = external_owners
        .iter()
        .map(|(identity, _)| *identity)
        .collect::<BTreeSet<_>>();
    let nominal = identities
        .into_iter()
        .filter(|identity| {
            !intrinsic_identities.contains(identity) && !external_identities.contains(identity)
        })
        .collect::<Vec<_>>();
    Ok(
        match project_native_definition_units(ready, &nominal, cancellation, session)? {
            SelectedNativeDefinitions::Ready(nominal) => SelectedNativeTypes::Ready {
                nominal,
                intrinsic,
                external_owners,
            },
            SelectedNativeDefinitions::Unavailable => SelectedNativeTypes::Unavailable,
            SelectedNativeDefinitions::Cancelled => SelectedNativeTypes::Cancelled,
        },
    )
}

/// The rows one batch read for its fragment-local definitions. A definition's
/// entries are removed when it is projected.
struct FragmentDefinitionRows {
    units: BTreeMap<
        (SelectedResolutionMountOrdinal, ResolutionLocalKey),
        Vec<super::super::HydratedCandidateRow>,
    >,
    lexical: BTreeMap<
        (SelectedResolutionMountOrdinal, ResolutionLocalKey),
        super::super::selected_definition::SelectedDeclarationDefinition,
    >,
}

/// Read the parser units and lexical declarations of every coordinate in one
/// batch. `None` when cancelled. Each read binds a page of coordinates as one
/// JSON array, so a batch costs one statement execution per page, not one
/// per definition.
fn read_fragment_definition_rows(
    ready: &ReadySelectedResolution<'_, '_>,
    coordinates: &[(SelectedResolutionMountOrdinal, ResolutionLocalKey)],
    cancellation: &CancellationToken,
) -> Result<Option<FragmentDefinitionRows>> {
    let SelectedDefinitionUnitReadOutcome::Ready(definition_rows) = ready
        .inventory
        .selected_definition_units(coordinates, cancellation)?
    else {
        return Ok(None);
    };
    let mut units = BTreeMap::new();
    for (mount, key, row) in definition_rows {
        assert!(
            units.insert((mount, key), vec![row]).is_none(),
            "one definition crosswalk has one parser unit"
        );
    }
    let declaration_candidates = coordinates
        .iter()
        .filter(|coordinate| !units.contains_key(coordinate))
        .copied()
        .collect::<Vec<_>>();
    let SelectedDefinitionUnitReadOutcome::Ready(declaration_rows) = ready
        .inventory
        .selected_declaration_unit_candidates(&declaration_candidates, cancellation)?
    else {
        return Ok(None);
    };
    for (mount, key, row) in declaration_rows {
        units.entry((mount, key)).or_default().push(row);
    }
    let missing = coordinates
        .iter()
        .filter(|coordinate| !units.contains_key(coordinate))
        .copied()
        .collect::<Vec<_>>();
    let SelectedLexicalDefinitionReadOutcome::Ready(rows) = ready
        .inventory
        .selected_lexical_definitions(&missing, cancellation)?
    else {
        return Ok(None);
    };
    let mut lexical = BTreeMap::new();
    for (mount, key, row) in rows {
        assert!(
            lexical.insert((mount, key), row).is_none(),
            "one source definition has one lexical declaration"
        );
    }
    Ok(Some(FragmentDefinitionRows { units, lexical }))
}

/// Project one fragment-local definition from its batch's rows. `None` when
/// the definition has no unique parser unit or lexical declaration, which the
/// caller reports as an unavailable definition.
fn project_fragment_definition(
    ready: &ReadySelectedResolution<'_, '_>,
    coordinate: (SelectedResolutionMountOrdinal, ResolutionLocalKey),
    rows: &mut FragmentDefinitionRows,
) -> Result<Option<SelectedNativeDefinition>> {
    let mount = SelectedMountTable::new(&ready.inventory).mount_by_ordinal(coordinate.0)?;
    let file = ProjectFile::new(ready.project.root(), mount.persisted_relative_path());
    let Some(unit_rows) = rows.units.remove(&coordinate) else {
        use super::super::selected_definition::SelectedDeclarationDefinition;
        return match rows.lexical.remove(&coordinate) {
            Some(SelectedDeclarationDefinition::Lexical(mut row)) => {
                row.source_file = Some(file);
                Ok(Some(SelectedNativeDefinition::Lexical(row)))
            }
            Some(SelectedDeclarationDefinition::Module(_)) => {
                let anchor = ready.definition_module_anchor(coordinate.0, &file)?;
                Ok(
                    super::super::linked_store_language_support(mount.semantic_language())
                        .expect("selected language has store support")
                        .selected_module_definition(ready.project, &file, anchor.as_ref())?
                        .map(SelectedNativeDefinition::Unit),
                )
            }
            Some(SelectedDeclarationDefinition::WithoutUnit(_)) | None => Ok(None),
        };
    };
    let mut selected_unit = None;
    for row in unit_rows {
        let Some(unit) = hydrate_fragment_unit(ready, coordinate.0, &file, &row)? else {
            continue;
        };
        if selected_unit
            .as_ref()
            .is_some_and(|selected| selected != &unit)
        {
            return Ok(None);
        }
        selected_unit = Some(unit);
    }
    Ok(selected_unit.map(SelectedNativeDefinition::Unit))
}

fn hydrate_fragment_unit(
    ready: &ReadySelectedResolution<'_, '_>,
    ordinal: SelectedResolutionMountOrdinal,
    file: &ProjectFile,
    row: &super::super::HydratedCandidateRow,
) -> Result<Option<CodeUnit>> {
    let persisted = row
        .fq
        .as_ref()
        .ok_or_else(|| StoreError::corrupt("source declaration lacks structured identity"))?;
    let prefix = match persisted.anchor {
        None => None,
        Some(PackageAnchor::OwnModule { pop: 0 }) => {
            let Some(prefix) = ready.definition_module_anchor(ordinal, file)? else {
                return Ok(None);
            };
            Some(prefix)
        }
        _ => {
            return Err(StoreError::corrupt(
                "source declaration has an unsupported package anchor",
            ));
        }
    };
    let (fq, package_segments) = super::super::hydrate_unit_fq_with_anchor(
        row.fq.as_ref(),
        &row.content_qualifier,
        file,
        |_, _, _| prefix,
    )?;
    let expected = CodeUnit::from_fq(
        file.clone(),
        row.kind,
        fq,
        package_segments,
        row.signature.clone(),
        row.flags.synthetic,
    );
    let unit = if let Some(analyzer) = ready.analyzer {
        analyzer.verified_declaration(&expected)
    } else {
        Some(expected)
    };
    Ok(unit)
}

impl ReadySelectedResolution<'_, '_> {
    fn argument_reason_digests_batch(
        &self,
        operation: &crate::analyzer::resolution::FactResolutionOperation<'_>,
        reasons: &[SemanticId],
    ) -> Result<Vec<(SemanticId, [u8; 32])>> {
        selected_argument_reason_digests_batch(&self.inventory, reasons, |reason| {
            operation.identity_content_digest(reason.into())
        })
    }

    pub(crate) fn definition_module_anchor(
        &self,
        ordinal: SelectedResolutionMountOrdinal,
        file: &ProjectFile,
    ) -> Result<Option<crate::analyzer::fq_name::FqName>> {
        if let Some(anchor) = self.definition_module_anchors.borrow().get(&ordinal) {
            return Ok(anchor.clone());
        }
        let mount = SelectedMountTable::new(&self.inventory).mount_by_ordinal(ordinal)?;
        let anchor = super::super::linked_store_language_support(mount.semantic_language())
            .expect("selected language has store support")
            .selected_definition_module_anchor(&self.inventory, ordinal, self.project, file)?;
        self.definition_module_anchors
            .borrow_mut()
            .insert(ordinal, anchor.clone());
        Ok(anchor)
    }
}

#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn selected_argument_reason_digests_batch(
    inventory: &SelectedResolutionMountInventory<'_>,
    reasons: &[SemanticId],
    mut identity_content_digest: impl FnMut(SemanticId) -> Result<[u8; 32]>,
) -> Result<Vec<(SemanticId, [u8; 32])>> {
    use crate::analyzer::resolution::{gap_reason_semantic_identity, mounted_identity_digest};
    use rusqlite::params;

    let authority =
        super::super::resolution_authority::SelectedResolutionAuthority::from_selection(inventory);
    let mut checked_mounts = crate::hash::HashSet::default();
    let mut interrupted_mounts = crate::hash::HashSet::default();
    let mut inputs = Vec::new();
    let mut mounts = Vec::new();
    for &reason in reasons {
        let (Some(ordinal), Some(local_key)) = (reason.ordinal(), reason.local_key()) else {
            mounts.push(None);
            continue;
        };
        if !super::super::resolution_stage::allocation::is_ordinary_key(local_key) {
            mounts.push(None);
            continue;
        }
        let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
        let mount = inventory.mount_record_by_ordinal(ordinal)?;
        if checked_mounts.insert(ordinal) {
            // A content lookup has its own finite cancellation token. The
            // selected authority memo avoids a second publication query
            // when this operation already checked the mount.
            let content_lookup = CancellationToken::new();
            if authority
                .ensure_authority(&mount, &content_lookup)?
                .is_none()
            {
                interrupted_mounts.insert(ordinal);
            }
        }
        if interrupted_mounts.contains(&ordinal) {
            mounts.push(None);
            continue;
        }
        inputs.push((mount.blob_id(), local_key));
        mounts.push(Some(mount.fragment_digest().as_bytes()));
    }
    let (catalog, gaps) = if inputs.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        let keys =
            serde_json::to_string(&inputs).map_err(|error| StoreError::new(error.to_string()))?;
        let content_lookup = CancellationToken::new();
        let batch = super::super::resolution::read_resolution_statement(
            inventory.connection(),
            &content_lookup,
            |conn| {
                let mut catalog = vec![None; inputs.len()];
                let mut gaps = vec![None; inputs.len()];
                let mut statement =
                    conn.prepare_cached(NATIVE_ARGUMENT_REASON_IDENTITY_DIGEST_SQL)?;
                let rows = statement.query_map(params![keys], |row| {
                    Ok((row.get::<_, usize>(0)?, row.get::<_, Option<[u8; 32]>>(1)?))
                })?;
                for row in rows {
                    let (index, digest) = row?;
                    catalog[index] = digest;
                }
                let mut statement = conn.prepare_cached(NATIVE_ARGUMENT_REASON_GAP_REASONS_SQL)?;
                let rows = statement.query_map(params![keys], |row| {
                    Ok((
                        row.get::<_, usize>(0)?,
                        row.get::<_, Option<u32>>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                    ))
                })?;
                for row in rows {
                    let (index, site, origin) = row?;
                    gaps[index] = site.zip(origin);
                }
                Ok(Some((catalog, gaps)))
            },
        )?;
        let Some(batch) = batch else {
            return reasons
                .iter()
                .copied()
                .map(|reason| Ok((reason, identity_content_digest(reason)?)))
                .collect();
        };
        batch
    };
    let mut next_input = 0;
    let mut result = Vec::with_capacity(reasons.len());
    for (&reason, mount) in reasons.iter().zip(mounts) {
        let digest = if let Some(mount) = mount {
            let index = next_input;
            next_input += 1;
            if let Some(identity) = catalog[index] {
                mounted_identity_digest(b"semantic", mount, identity)
            } else if let Some((site, origin)) = gaps[index] {
                let identity = gap_reason_semantic_identity(
                    ResolutionSiteId::new(site),
                    super::super::resolution_prepare::resolution_rows::gap_origin_from_code(
                        origin,
                    )?,
                );
                mounted_identity_digest(b"semantic", mount, identity.fragment_local_digest())
            } else {
                identity_content_digest(reason)?
            }
        } else {
            identity_content_digest(reason)?
        };
        result.push((reason, digest));
    }
    Ok(result)
}

#[cfg(test)]
mod argument_reason_digest_tests {
    use super::*;

    use brokk_bifrost_core::analyzer::memo_attribution::{CaptureIdentity, ReadChannels};
    use brokk_bifrost_core::analyzer::project_reads::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    type SourceReads = Arc<std::sync::Mutex<Vec<(ProjectFile, Option<git2::Oid>)>>>;
    struct SourceRecorder(SourceReads);
    impl brokk_bifrost_core::analyzer::internal_memo_partitions::DeferredMemoAttribution
        for SourceRecorder
    {
        fn capture_deferred(&self, _: &mut dyn FnMut()) -> ErasedCapturedReads {
            unimplemented!()
        }
    }
    impl ErasedReadAttribution for SourceRecorder {
        fn is_live(&self) -> bool {
            true
        }
        fn is_capturing(&self) -> bool {
            true
        }
        fn record(&self, _: &dyn Project, read: ProjectRead<'_>, _: ProjectReadReceipt) {
            if let ProjectRead::Content { file, blob } = read {
                self.0.lock().unwrap().push((file.clone(), blob));
            }
        }
        fn record_inventory(&self, _: &InventoryReadReceipt) {}
        fn capture_identity(&self) -> Option<CaptureIdentity> {
            None
        }
        fn record_unattributed(&self) {}
        fn capture(&self, _: &mut dyn FnMut()) -> ErasedCapturedReads {
            unimplemented!()
        }
        fn capture_authority(&self, _: &mut dyn FnMut()) -> ErasedCapturedReads {
            unimplemented!()
        }
        fn replay(&self, _: &[OpaqueReadReceipt], _: ReadChannels) {
            unimplemented!()
        }
    }
    impl SourceRecorder {
        fn changed_sources(&self, project: &dyn Project) -> Vec<ProjectFile> {
            let recorded = self.0.lock().unwrap().clone();
            brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                recorded
                    .into_iter()
                    .filter_map(|(file, before)| {
                        let after = project
                            .read_file_snapshot(&file)
                            .ok()
                            .map(|source| source.oid());
                        (before != after).then_some(file)
                    })
                    .collect()
            })
        }
    }
    struct CountingProject {
        inner: crate::analyzer::project::TestProject,
        reads: AtomicUsize,
        selected_source: Option<&'static str>,
        fail_reads: AtomicBool,
        permission_denied_reads: AtomicBool,
        checkpoint_on_read: AtomicBool,
        cancel_during_capture: AtomicBool,
        cancel_on_read: std::sync::Mutex<Option<CancellationToken>>,
    }
    impl Project for CountingProject {
        fn project_read_slot(
            &self,
        ) -> Option<&brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot> {
            self.inner.project_read_slot()
        }
        fn install_read_recorder(&self, capability: ReadCapability) -> bool {
            self.inner.install_read_recorder(capability)
        }
        fn root(&self) -> &std::path::Path {
            self.inner.root()
        }
        fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
            self.inner.analyzer_languages()
        }
        fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.all_files()
        }
        fn analyzable_files(
            &self,
            language: Language,
        ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
            self.inner.analyzable_files(language)
        }
        fn file_by_rel_path(&self, path: &std::path::Path) -> Option<ProjectFile> {
            self.inner.file_by_rel_path(path)
        }
        fn capture_source_overlays(
            &self,
        ) -> std::io::Result<Arc<brokk_bifrost_core::analyzer::project::PinnedSourceOverlayView>>
        {
            if self.cancel_during_capture.swap(false, Ordering::Relaxed)
                && let Some(cancellation) = self.cancel_on_read.lock().unwrap().take()
            {
                cancellation.cancel();
            }
            self.inner.capture_source_overlays()
        }
        fn read_file_snapshot(
            &self,
            file: &ProjectFile,
        ) -> std::io::Result<crate::analyzer::project::ProjectFileSnapshot> {
            self.inner
                .project_read_slot()
                .expect("TestProject has a read slot")
                .source(
                    self,
                    file,
                    || {
                        self.reads.fetch_add(1, Ordering::Relaxed);
                        if let Some(cancellation) = self.cancel_on_read.lock().unwrap().take() {
                            cancellation.cancel();
                        }
                        if self.checkpoint_on_read.swap(false, Ordering::Relaxed) {
                            let before =
                    super::super::selected_sql_trace::checkpoint_production_selected_sql_trace();
                            assert!(
                                before.statement_count() > 0,
                                "source read must follow actual diagnostic SQL"
                            );
                        }
                        if self.permission_denied_reads.load(Ordering::Relaxed) {
                            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
                        }
                        if self.fail_reads.load(Ordering::Relaxed) {
                            return Err(std::io::Error::other("diagnostic source read failed"));
                        }
                        match self.selected_source {
                            Some(source) => {
                                Ok(crate::analyzer::project::ProjectFileSnapshot::disk(
                                    source.as_bytes().to_vec(),
                                ))
                            }
                            None => self.inner.read_file_snapshot(file),
                        }
                    },
                    |snapshot| Some(snapshot.oid()),
                )
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "346d114fffc7: JVM reference diagnostic lost its project-backed source location"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "ab344ab8b489: Rust diagnostic identity fallback lost its project-backed source in revision images"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "cb3bb4cbd5e9: optional diagnostic read recorded a revision-image placeholder as a project read"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "fd5b25d8bb9f: standalone generated-item identity lost its project-backed location in revision images"
    )]
    fn jvm_reference_diagnostic_uses_selected_project_source() {
        for language in [
            Language::Java,
            Language::Kotlin,
            Language::Scala,
            Language::Rust,
        ] {
            let selected = if language == Language::Rust {
                "// selected revision\nstruct Target {}\nstruct Other {}\n"
            } else {
                "// selected revision\nclass Target {}\n"
            };
            let start = selected.find("Target").unwrap();
            let store = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
            let (store, workspace, snapshots) = super::super::super::resolution_selection::tests::qualifier_completion_gap_fixture_in_language(store, language);
            let oid = git2::Oid::hash_object(git2::ObjectType::Blob, selected.as_bytes()).unwrap();
            store.conn.execute_fixture(move |conn| {
                conn.execute("UPDATE blobs SET blob_oid=?1", [oid.to_string()]).unwrap();
                conn.execute("UPDATE workspace_file_versions SET blob_oid=?1", [oid.to_string()]).unwrap();
                conn.execute("INSERT INTO resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified) SELECT id,0,0,0,0,?1,?2,1 FROM blobs", [start as i64, (start + 6) as i64]).unwrap();
                if language == Language::Rust {
                    let blob: i64 = conn.query_row("SELECT id FROM blobs WHERE lang='rust'", [], |row| row.get(0)).unwrap();
                    let other = selected.find("Other").unwrap();
                    conn.execute("INSERT INTO resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified) VALUES(?1,1,0,0,0,?2,?3,1)", [blob, other as i64, (other + 5) as i64]).unwrap();
                    let origin = super::super::super::resolution_prepare::resolution_rows::gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::GeneratedItemSurface));
                    conn.execute("UPDATE resolution_gap_reasons SET origin=?1 WHERE blob_id=?2 AND reason=2", [origin, blob]).unwrap();
                    conn.execute("INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) VALUES(?1,3,1,?2)", [blob, origin]).unwrap();
                    let bytes = selected.len() as i64;
                    conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,1,?2,0,0,0,0,0,0,1,0,'building')", [blob, bytes]).unwrap();
                    conn.execute("INSERT INTO source_rust_module_manifests VALUES(0,?1,1,0,0,?2)", [blob, bytes]).unwrap();
                    conn.execute("INSERT INTO source_rust_module_scopes VALUES(?1,0,NULL,NULL,'',1,NULL)", [blob]).unwrap();
                    conn.execute("INSERT INTO source_rust_module_inventory VALUES(?1,0,0,NULL,'')", [blob]).unwrap();
                    conn.execute("INSERT INTO source_rust_item_manifests VALUES(?1,2,4,0,1,1,1)", [blob]).unwrap();
                    conn.execute("INSERT INTO source_rust_item_syntax VALUES(?1,0,0)", [blob]).unwrap();
                    conn.execute("INSERT INTO source_rust_item_contexts VALUES(?1,0,0,NULL,NULL,0,0,?2,0,NULL)", [blob, bytes]).unwrap();
                    conn.execute("INSERT INTO source_rust_impl_census_files VALUES(?1,1,0,0,1)", [blob]).unwrap();
                    conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [blob]).unwrap();
                }
            });
            let root = tempfile::tempdir().unwrap();
            let label = language.config_label();
            let file = ProjectFile::new(root.path(), format!("fixture.{label}"));
            // RevisionImageProject uses placeholders and serves selected Git
            // bytes from its Project reader. The checkout cannot supply them.
            std::fs::write(file.abs_path(), "").unwrap();
            let project = CountingProject {
                inner: crate::analyzer::project::TestProject::new(root.path(), language),
                reads: AtomicUsize::new(0),
                selected_source: Some(selected),
                fail_reads: AtomicBool::new(false),
                permission_denied_reads: AtomicBool::new(false),
                checkpoint_on_read: AtomicBool::new(false),
                cancel_during_capture: AtomicBool::new(false),
                cancel_on_read: std::sync::Mutex::new(None),
            };
            let cancellation = CancellationToken::new();
            let languages = [SelectedResolutionLanguage::new(label, language)];
            let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
                .open_selected_resolution_operation(
                    SelectedResolutionOperationInput::new(
                        &project,
                        &workspace,
                        &snapshots,
                        &languages,
                        &[],
                    ),
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("selected JVM diagnostic fixture opens");
            };
            if language == Language::Rust {
                let reads = Arc::new(std::sync::Mutex::new(Vec::new()));
                assert!(
                    project.install_read_recorder(ReadCapability::new(SourceRecorder(Arc::clone(
                        &reads
                    ))))
                );
                let semantic = SemanticId::local(0, 2);
                let site =
                    selected_public_diagnostic_site(&operation.ready, semantic, &cancellation)
                        .unwrap()
                        .unwrap();
                assert_eq!(site["spelling"], "Target");
                assert_eq!(
                    selected_public_diagnostic_identity(
                        &operation.ready,
                        semantic,
                        &cancellation,
                        &ResolutionSession::unbounded()
                    )
                    .unwrap(),
                    "fixture.rust:2:8"
                );
                let completion = super::super::rust_crate_context::generated_item_surface_boundary(
                    &operation.ready,
                    &[SemanticId::local(0, 2), SemanticId::local(0, 3)],
                )
                .unwrap();
                let named = super::super::named_reason_details(
                    &operation.ready,
                    &completion,
                    &cancellation,
                )
                .unwrap();
                let mut identities = named
                    .iter()
                    .map(|(_, evidence)| {
                        let value: serde_json::Value = serde_json::from_str(evidence).unwrap();
                        assert!(
                            value["evidence"][0]["declaration"].is_null(),
                            "decoration uses only the checkout placeholder"
                        );
                        value["evidence"][0]["semantic"]
                            .as_str()
                            .unwrap()
                            .to_owned()
                    })
                    .collect::<Vec<_>>();
                identities.sort_unstable();
                assert_eq!(identities, ["fixture.rust:2:8", "fixture.rust:3:8"]);
                assert_eq!(
                    named.len(),
                    2,
                    "located generated gaps remain distinct display evidence"
                );
                let before = reads.lock().unwrap().clone();
                assert!(
                    !before.is_empty(),
                    "the selected Project blob is a real recorded dependency"
                );
                let decoration = super::super::standalone_diagnostic_source_details_batch(
                    &operation.ready,
                    vec![Some(super::super::SelectedDiagnosticSiteRange {
                        file: file.clone(),
                        blob_oid: oid,
                        source_byte_bound: Some(selected.len() as u64),
                        start,
                        end: start + 6,
                    })],
                    &cancellation,
                )
                .unwrap();
                assert_eq!(
                    decoration,
                    vec![None],
                    "checkout placeholder is not the selected blob"
                );
                assert_eq!(
                    *reads.lock().unwrap(),
                    before,
                    "optional decoration cannot add or change project receipts"
                );
                assert!(
                    SourceRecorder(Arc::clone(&reads))
                        .changed_sources(&project)
                        .is_empty(),
                    "same revision image must verify unchanged after decoration"
                );
                let placeholder = git2::Oid::hash_object(git2::ObjectType::Blob, b"").unwrap();
                let poisoned = SourceRecorder(Arc::new(std::sync::Mutex::new(vec![(
                    file.clone(),
                    Some(placeholder),
                )])));
                assert_eq!(
                    poisoned.changed_sources(&project),
                    vec![file.clone()],
                    "verification control must detect the old placeholder receipt"
                );
                operation.ready.obligation_diagnostic_sources.clear();
                project
                    .permission_denied_reads
                    .store(true, Ordering::Relaxed);
                assert!(
                    selected_public_diagnostic_site(&operation.ready, semantic, &cancellation)
                        .unwrap_err()
                        .to_string()
                        .contains("denied")
                );
                continue;
            }
            let service =
                crate::analyzer::resolution::PreloadedFactResolutionService::from_lowered_fragments(
                    [],
                    [],
                );
            let mut fact_operation = crate::analyzer::resolution::FactResolutionOperation::new(
                &service,
                &service,
                &cancellation,
            );
            // A request-owned stop has no persisted named site. The existing
            // JVM reference wrapper must supply the selected reference site.
            let completion =
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]);
            let details = native_reference_reason_details(
                &operation.ready,
                &mut fact_operation,
                SemanticId::local(0, 0),
                &completion,
                &cancellation,
            )
            .unwrap();
            assert_eq!(details.len(), 1);
            let detail: serde_json::Value = serde_json::from_str(&details[0].1).unwrap();
            assert_eq!(detail["site"]["path"], format!("fixture.{label}"));
            assert_eq!(detail["site"]["spelling"], "Target");
            assert_eq!(detail["site"]["line"], 2);
            assert_eq!(detail["site"]["column"], 7);
            assert!(project.reads.load(Ordering::Relaxed) > 0);
            operation.ready.obligation_diagnostic_sources.clear();
            project
                .permission_denied_reads
                .store(true, Ordering::Relaxed);
            assert!(
                native_reference_reason_details(
                    &operation.ready,
                    &mut fact_operation,
                    SemanticId::local(0, 0),
                    &completion,
                    &cancellation
                )
                .unwrap_err()
                .to_string()
                .contains("denied")
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: distinct lowering gaps repeated site SQL and whole-file source projection"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic projection SQL regression"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: point diagnostic decoration ignored cancellation between files and treated NotADirectory as an answer failure"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: a selected diagnostic file replaced by a directory aborted the selected point answer"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: Windows directory replacement aborted point answers and cancellation decorated later caller answers"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: a failing optional source read hid cancellation, and binary replacement fixtures did not fail decoding"
    )]
    fn call_gap_sources_are_projected_once_per_batch_and_file() {
        let _read = super::super::OptionalDiagnosticTestReadGuard::new(|project, file| {
            project.read_file_snapshot(file)
        });
        assert!(
            brokk_bifrost_core::analyzer::project::decode_source_bytes(b"\xff\0binary".to_vec())
                .is_err(),
            "replacement fixture must fail decoding if identity validation is moved too late"
        );
        use super::super::selected_sql_trace::{
            begin_production_selected_sql_trace_on_connection,
            finish_production_selected_sql_trace_on_connection,
        };
        let (store, workspace, snapshots) =
            super::super::super::resolution_selection::tests::qualifier_completion_gap_fixture();
        let source = format!(
            "package example\n{}{}\n",
            "x ".repeat(8),
            "z".repeat(100_000)
        );
        let spelling_end = i64::try_from(source.len() - 1).unwrap();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
            .unwrap()
            .to_string();
        store.conn.execute_fixture(move |conn| {
            conn.execute("UPDATE blobs SET blob_oid=?1", [&oid]).unwrap();
            conn.execute("UPDATE workspace_file_versions SET blob_oid=?1", [&oid]).unwrap();
            conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
                SELECT workspace_id,lang,generation,'dependency.go',blob_oid,projection_digest,valid_from FROM workspace_file_versions", []).unwrap();
            conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from)
                SELECT workspace_id,lang,generation,'nested/fixture.go',blob_oid,projection_digest,valid_from FROM workspace_file_versions WHERE rel_path='fixture.go'", []).unwrap();
            for index in 0..8_i64 {
                conn.execute(
                    "INSERT INTO resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified)
                     SELECT id,?1,0,0,0,16+2*(7-?1),CASE WHEN ?1=0 THEN ?2 ELSE 17+2*(7-?1) END,1 FROM blobs", [index, spelling_end],
                ).unwrap();
                if index != 0 {
                    conn.execute("INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin)
                        SELECT id,2+?1,?1,0 FROM blobs", [index]).unwrap();
                }
            }
        });
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("fixture.go"), &source).unwrap();
        std::fs::create_dir(root.path().join("nested")).unwrap();
        std::fs::write(root.path().join("nested/fixture.go"), &source).unwrap();
        let project = CountingProject {
            inner: crate::analyzer::project::TestProject::new(root.path(), Language::Go),
            reads: AtomicUsize::new(0),
            selected_source: None,
            fail_reads: AtomicBool::new(false),
            permission_denied_reads: AtomicBool::new(false),
            checkpoint_on_read: AtomicBool::new(false),
            cancel_during_capture: AtomicBool::new(false),
            cancel_on_read: std::sync::Mutex::new(None),
        };
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("fixture opens")
        };
        let mut reasons = (2..10)
            .map(|key| SelectedCallReason {
                semantic: SemanticId::local(1, key),
                named: None,
                determinism: None,
                service: None,
            })
            .collect::<Vec<_>>();
        reasons.push(SelectedCallReason {
            semantic: SemanticId::local(0, 2),
            named: None,
            determinism: None,
            service: None,
        });
        let line_starts = brokk_bifrost_core::text_utils::compute_line_starts(&source);
        let sources = BTreeMap::from([(
            ProjectFile::new(root.path(), "fixture.go"),
            SelectedCallDiagnosticSource {
                blob_oid: git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                    .unwrap(),
                source: &source,
                line_starts: &line_starts,
            },
        )]);
        // The scan admitted only the small caller view. A subsequently large
        // dependency must not be read to decorate its inherited gap.
        let large_dependency = " ".repeat(2 * 1024 * 1024);
        std::fs::write(root.path().join("dependency.go"), &large_dependency).unwrap();
        let admitted_source_bytes = sources
            .values()
            .map(|view| view.source.len())
            .sum::<usize>();
        assert_eq!(admitted_source_bytes, source.len());
        assert!(large_dependency.len() > admitted_source_bytes);
        project.reads.store(0, Ordering::Relaxed);
        begin_production_selected_sql_trace_on_connection(operation.ready.inventory.connection());
        let reads = call_target_read_causes(&operation.ready, &reasons, &sources, &cancellation)
            .unwrap()
            .unwrap();
        let cost = finish_production_selected_sql_trace_on_connection(
            operation.ready.inventory.connection(),
        );
        assert_eq!(reads.len(), 9);
        assert_eq!(project.reads.load(Ordering::Relaxed), 0);
        let range_queries = cost
            .statements
            .iter()
            .filter(|sql| sql.contains("LEFT JOIN resolution_sites AS site"))
            .count();
        assert_eq!(range_queries, 1, "{cost:?}");
        let mut projected_lines = Vec::new();
        let mut projected_columns = Vec::new();
        for (semantic, read) in &reads {
            let brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceUnavailable(message) = read else { panic!("{read:?}") };
            let detail: serde_json::Value = serde_json::from_str(message).unwrap();
            if semantic.ordinal() == Some(0) {
                assert_eq!(detail["lowering"]["path"], "dependency.go");
                assert!(detail["lowering"]["site"].is_null());
            } else {
                projected_lines.push(detail["lowering"]["site"]["line"].as_u64().unwrap());
                projected_columns.push(detail["lowering"]["site"]["column"].as_u64().unwrap());
                if semantic.local_key() == Some(2) {
                    assert!(detail["lowering"]["site"]["spelling"].is_null());
                    assert_eq!(
                        detail["lowering"]["site"]["spelling_omitted_bytes"],
                        100_002
                    );
                    assert!(
                        message.len()
                            < brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES
                    );
                    let copies = vec![read.clone(); 64];
                    let retained_bytes: usize = copies.iter().map(|read| {
                        let brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceUnavailable(detail) = read else { panic!("typed cause retained") };
                        detail.len()
                    }).sum();
                    assert!(
                        retained_bytes
                            < 64 * brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES
                    );
                } else {
                    assert_eq!(detail["lowering"]["site"]["spelling"], "x");
                }
            }
        }
        projected_lines.sort_unstable();
        assert_eq!(projected_lines, vec![2; 8]);
        projected_columns.sort_unstable();
        assert_eq!(
            projected_columns,
            (0..8).map(|index| 1 + 2 * index).collect::<Vec<_>>()
        );
        struct CancelAtFirstSource<'a> {
            view: &'a BTreeMap<ProjectFile, SelectedCallDiagnosticSource<'a>>,
            cancellation: &'a CancellationToken,
            requested: std::cell::RefCell<Vec<ProjectFile>>,
        }
        impl SelectedCallDiagnosticSources for CancelAtFirstSource<'_> {
            fn source(&self, file: &ProjectFile) -> Option<SelectedCallDiagnosticSource<'_>> {
                self.requested.borrow_mut().push(file.clone());
                self.cancellation.cancel();
                self.view.source(file)
            }
        }
        let cancelled = CancellationToken::new();
        let cancelling_sources = CancelAtFirstSource {
            view: &sources,
            cancellation: &cancelled,
            requested: std::cell::RefCell::default(),
        };
        assert!(
            call_target_read_causes(&operation.ready, &reasons, &cancelling_sources, &cancelled)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            *cancelling_sources.requested.borrow(),
            [ProjectFile::new(root.path(), "dependency.go")]
        );
        assert_eq!(project.reads.load(Ordering::Relaxed), 0);
        // Standalone point diagnostics own their source I/O. A changed OID
        // can withhold decoration; a real I/O failure must stay operational.
        // Force a fresh authoritative read for the injected live-source state.
        operation.ready.obligation_diagnostic_sources.clear();
        assert!(
            super::super::obligation_site_details(&operation.ready, 1, 1, &cancellation)
                .unwrap()
                .is_some()
        );
        std::fs::rename(
            root.path().join("fixture.go"),
            root.path().join("renamed.go"),
        )
        .unwrap();
        // Force a fresh authoritative read for the injected live-source state.
        operation.ready.obligation_diagnostic_sources.clear();
        assert!(
            super::super::obligation_site_details(&operation.ready, 1, 1, &cancellation)
                .unwrap()
                .is_none()
        );
        let after_missing =
            call_target_read_causes(&operation.ready, &reasons, &sources, &cancellation)
                .unwrap()
                .unwrap();
        assert_eq!(
            format!("{after_missing:?}"),
            format!("{reads:?}"),
            "already-admitted causes survive a missing live file"
        );
        std::fs::rename(
            root.path().join("renamed.go"),
            root.path().join("fixture.go"),
        )
        .unwrap();
        // Force a fresh authoritative read for the injected live-source state.
        operation.ready.obligation_diagnostic_sources.clear();
        assert!(
            super::super::obligation_site_details(&operation.ready, 2, 1, &cancellation)
                .unwrap()
                .is_some()
        );
        std::fs::remove_file(root.path().join("nested/fixture.go")).unwrap();
        std::fs::remove_dir(root.path().join("nested")).unwrap();
        std::fs::write(root.path().join("nested"), "directory replaced by file").unwrap();
        let not_directory = project
            .read_source_snapshot(&ProjectFile::new(root.path(), "nested/fixture.go"))
            .unwrap_err();
        // Windows has reported both NotFound and NotADirectory for this
        // fixture (#15907). obligation_site_details treats both as a missing
        // source through is_removed_path_error.
        let kind = not_directory.kind();
        assert!(
            kind == std::io::ErrorKind::NotADirectory
                || (cfg!(windows) && kind == std::io::ErrorKind::NotFound),
            "reading below a regular file should report a removed path, got {kind:?}"
        );
        // Force a fresh authoritative read for the injected live-source state.
        operation.ready.obligation_diagnostic_sources.clear();
        assert!(
            super::super::obligation_site_details(&operation.ready, 2, 1, &cancellation)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            operation
                .ready
                .finish(
                    "selected answer",
                    &ResolutionCompletion::Complete,
                    &cancellation
                )
                .unwrap(),
            SelectedResolutionOperationOutcome::Native("selected answer")
        ));
        std::fs::remove_file(root.path().join("fixture.go")).unwrap();
        std::fs::create_dir(root.path().join("fixture.go")).unwrap();
        let directory_error = project
            .read_file_snapshot(&ProjectFile::new(root.path(), "fixture.go"))
            .unwrap_err();
        assert!(matches!(
            directory_error.kind(),
            std::io::ErrorKind::IsADirectory
                | std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::Unsupported
        ));
        // Exercise the real OS directory-read error (Unsupported on Unix) before
        // injecting Windows' PermissionDenied error.
        operation.ready.obligation_diagnostic_sources.clear();
        assert!(
            super::super::obligation_site_details(&operation.ready, 1, 1, &cancellation)
                .unwrap()
                .is_none()
        );
        // Exercise Windows' directory-read error on every test platform.
        project
            .permission_denied_reads
            .store(true, Ordering::Relaxed);
        // Force a fresh authoritative read for the injected live-source state.
        operation.ready.obligation_diagnostic_sources.clear();
        assert!(
            super::super::obligation_site_details(&operation.ready, 1, 1, &cancellation)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            operation
                .ready
                .finish(
                    "selected answer",
                    &ResolutionCompletion::Complete,
                    &cancellation
                )
                .unwrap(),
            SelectedResolutionOperationOutcome::Native("selected answer")
        ));
        std::fs::remove_dir(root.path().join("fixture.go")).unwrap();
        std::fs::write(root.path().join("fixture.go"), "changed source").unwrap();
        let denied = super::super::obligation_site_details(&operation.ready, 1, 1, &cancellation)
            .unwrap_err();
        assert!(denied.to_string().contains("denied"), "{denied}");
        project
            .permission_denied_reads
            .store(false, Ordering::Relaxed);
        // Force a fresh authoritative read for the injected live-source state.
        operation.ready.obligation_diagnostic_sources.clear();
        assert!(
            super::super::obligation_site_details(&operation.ready, 1, 1, &cancellation)
                .unwrap()
                .is_none()
        );
        for replacement in [
            b"replaced\0binary".as_slice(),
            b"\xff\xfeinvalid UTF-8".as_slice(),
            b"\xff\0binary".as_slice(),
        ] {
            std::fs::write(root.path().join("fixture.go"), replacement).unwrap();
            operation.ready.obligation_diagnostic_sources.clear();
            let selected_source = project.read_source(&ProjectFile::new(root.path(), "fixture.go"));
            let details =
                super::super::obligation_site_details(&operation.ready, 1, 1, &cancellation);
            match selected_source {
                Ok(_) => assert!(details.unwrap().is_none()),
                Err(error) => assert!(
                    details
                        .unwrap_err()
                        .to_string()
                        .contains(&error.to_string())
                ),
            }
            assert!(matches!(
                operation
                    .ready
                    .finish(
                        "selected answer",
                        &ResolutionCompletion::Complete,
                        &cancellation
                    )
                    .unwrap(),
                SelectedResolutionOperationOutcome::Native("selected answer")
            ));
        }
        std::fs::remove_file(root.path().join("fixture.go")).unwrap();
        // Force a fresh authoritative read for the injected live-source state.
        operation.ready.obligation_diagnostic_sources.clear();
        assert!(
            super::super::obligation_site_details(&operation.ready, 1, 1, &cancellation)
                .unwrap()
                .is_none()
        );
        project.fail_reads.store(true, Ordering::Relaxed);
        let error = super::super::obligation_site_details(&operation.ready, 1, 1, &cancellation)
            .unwrap_err();
        assert!(
            error.to_string().contains("diagnostic source read failed"),
            "{error}"
        );
        project.fail_reads.store(false, Ordering::Relaxed);
        for fail_reads in [false, true] {
            project.fail_reads.store(fail_reads, Ordering::Relaxed);
            project.reads.store(0, Ordering::Relaxed);
            let point_cancellation = CancellationToken::new();
            *project.cancel_on_read.lock().unwrap() = Some(point_cancellation.clone());
            let ranges = ["dependency.go", "fixture.go"].map(|path| {
                Some(super::super::SelectedDiagnosticSiteRange {
                    source_byte_bound: Some(100_020),
                    file: ProjectFile::new(root.path(), path),
                    blob_oid: sources.values().next().unwrap().blob_oid,
                    start: 0,
                    end: 1,
                })
            });
            let provisional = super::super::standalone_diagnostic_source_details_batch(
                &operation.ready,
                ranges.into(),
                &point_cancellation,
            )
            .unwrap();
            assert!(point_cancellation.is_cancelled());
            assert_eq!(
                project.reads.load(Ordering::Relaxed),
                1,
                "point cancellation stops later file reads"
            );
            assert!(matches!(
                operation
                    .ready
                    .finish(
                        provisional,
                        &ResolutionCompletion::Complete,
                        &point_cancellation
                    )
                    .unwrap(),
                SelectedResolutionOperationOutcome::Cancelled(_)
            ));
        }
        project.fail_reads.store(false, Ordering::Relaxed);
        // The caller lifecycle must stop before invoking another decorator,
        // even when that decorator has fallback SQL after its named reads.
        let caller_cancellation = CancellationToken::new();
        let session = ResolutionSession::unbounded();
        let metrics = SelectedResolutionContextMetrics;
        let decorated = Arc::new(AtomicUsize::new(0));
        let answers = (0..3)
            .map(|_| SelectedRustReferenceAnswer::new(
                vec![], vec![], vec![], vec![], None, vec![], Default::default(),
                FactResolutionAnswer::from_selected_summary_binding(
                    crate::analyzer::resolution::FactReferenceSiteMetadata::new(
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(1),
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::TypeOrValue,
                        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::TypeReference,
                        0, 1, false, Some(None), None,
                    ),
                    vec![], ResolutionCompletion::Complete,
                ),
                vec![], vec![], vec![], vec![], Arc::clone(&decorated),
            ))
            .collect();
        fn setup(
            _: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
            _: SemanticId,
        ) -> Result<()> {
            unreachable!("finish does not prepare facts")
        }
        fn project_answer(
            _: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
            _: &FactResolutionAnswer,
            _: &ReadySelectedResolution<'_, '_>,
            _: SelectedMountTable<'_, '_>,
            _: &ResolutionSession,
            _: &CancellationToken,
        ) -> Result<SelectedResolutionOperationOutcome<Arc<AtomicUsize>>> {
            unreachable!("finish does not resolve facts")
        }
        let mut lifecycle = super::super::RustReverseLifecycle {
            selected: &mut operation,
            caller: std::path::Path::new("fixture.go"),
            access: super::super::RustDeclarationAccessKind::Caller,
            cancellation: &caller_cancellation,
            session: &session,
            context_metrics: &metrics,
            setup,
            project: project_answer,
            decorate: |_,
                       answer: &mut SelectedRustReferenceAnswer<Arc<AtomicUsize>>,
                       cancellation,
                       _| {
                answer.projection.fetch_add(1, Ordering::Relaxed);
                cancellation.cancel();
                Ok(())
            },
            marker: std::marker::PhantomData,
        };
        let locator = SelectedSemanticLocator::new(
            "go",
            "fixture.go",
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(1),
            crate::analyzer::resolution::LoweredSemanticRole::Reference,
        );
        let outcome = reverse::ReverseLifecycle::finish(
            &mut lifecycle,
            vec![reverse::ReverseSessionReport::Found {
                locator,
                meanings: vec![(SemanticId::local(1, 1), answers)],
            }],
        )
        .unwrap();
        assert_eq!(decorated.load(Ordering::Relaxed), 1);
        assert!(matches!(
            outcome,
            reverse::ReverseBatch::Cancelled {
                stage: reverse::ReverseCancellationStage::Projection,
                ..
            }
        ));
        eprintln!(
            "8 admitted distinct gaps plus 1 unadmitted dependency: range queries={range_queries}, optional source I/O=0; cancellation stops before second source"
        );
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: optional point decoration blocked on a producer replaced by a FIFO"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: optional point decoration allocated entire oversized replacement files"
    )]
    fn optional_point_source_rejects_fifo_and_preserves_overlays_and_read_recording() {
        let (send, receive) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let store = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
            let (store, workspace, snapshots) = super::super::super::resolution_selection::tests::qualifier_completion_gap_fixture_in_language(store, Language::Rust);
            let root = tempfile::tempdir().unwrap();
            let text = "pub fn item() {}\n";
            let file = ProjectFile::new(root.path(), "fixture.rust");
            std::fs::write(file.abs_path(), text).unwrap();
            let oid = git2::Oid::hash_object(git2::ObjectType::Blob, text.as_bytes()).unwrap();
            store.conn.execute_fixture(move |conn| {
                conn.execute("UPDATE blobs SET blob_oid=?1 WHERE lang='rust'", [oid.to_string()]).unwrap();
                conn.execute("UPDATE workspace_file_versions SET blob_oid=?1", [oid.to_string()]).unwrap();
                conn.execute("INSERT INTO resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified) SELECT id,77,0,0,0,0,3,1 FROM blobs WHERE lang='rust'", []).unwrap();
                let blob: i64 = conn.query_row("SELECT id FROM blobs WHERE lang='rust'", [], |row| row.get(0)).unwrap();
                let bytes = i64::try_from(text.len()).unwrap();
                conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,1,?2,0,0,0,0,0,0,1,0,'building')", [blob, bytes]).unwrap();
                conn.execute("INSERT INTO source_rust_module_manifests VALUES(0,?1,1,0,0,?2)", [blob, bytes]).unwrap();
                conn.execute("INSERT INTO source_rust_module_scopes VALUES(?1,0,NULL,NULL,'',1,NULL)", [blob]).unwrap();
                conn.execute("INSERT INTO source_rust_module_inventory VALUES(?1,0,0,NULL,'')", [blob]).unwrap();
                conn.execute("INSERT INTO source_rust_item_manifests VALUES(?1,2,4,0,1,1,1)", [blob]).unwrap();
                conn.execute("INSERT INTO source_rust_item_syntax VALUES(?1,0,0)", [blob]).unwrap();
                conn.execute("INSERT INTO source_rust_item_contexts VALUES(?1,0,0,NULL,NULL,0,0,?2,0,NULL)", [blob, bytes]).unwrap();
                conn.execute("INSERT INTO source_rust_impl_census_files VALUES(?1,1,0,0,1)", [blob]).unwrap();
                conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [blob]).unwrap();
            });
            let project = Arc::new(crate::analyzer::project::TestProject::new(
                root.path(),
                Language::Rust,
            ));
            let reads = Arc::new(std::sync::Mutex::new(Vec::new()));
            let capability = ReadCapability::new(SourceRecorder(Arc::clone(&reads)));
            assert!(project.install_read_recorder(capability.clone()));
            let cancellation = CancellationToken::new();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let opened = store
                .open_selected_resolution_operation(
                    SelectedResolutionOperationInput::new(
                        project.as_ref(),
                        &workspace,
                        &snapshots,
                        &languages,
                        &[],
                    ),
                    &cancellation,
                )
                .unwrap();
            let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = opened else {
                panic!("selected FIFO fixture opens: {opened:?}")
            };
            let range = || {
                vec![Some(super::super::SelectedDiagnosticSiteRange {
                    source_byte_bound: Some(text.len() as u64),
                    file: file.clone(),
                    blob_oid: oid,
                    start: 0,
                    end: 7,
                })]
            };
            reads.lock().unwrap().clear();
            let regular = super::super::standalone_diagnostic_source_details_batch(
                &operation.ready,
                range(),
                &cancellation,
            )
            .unwrap();
            assert!(regular[0].is_some());
            assert!(
                reads.lock().unwrap().is_empty(),
                "optional disk decoration must not record project inputs"
            );
            let blob = operation
                .ready
                .inventory
                .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(0))
                .unwrap()
                .blob_id();
            let completion = super::super::rust_crate_context::unlowered_export_declaration(
                &operation.ready.context_identities,
                blob,
                "fixture.rust",
                77,
            );
            let located =
                super::super::named_reason_details(&operation.ready, &completion, &cancellation)
                    .unwrap();
            assert_eq!(located.len(), 1);
            let located: serde_json::Value = serde_json::from_str(&located[0].1).unwrap();
            assert_eq!(
                located["evidence"][0]["declaration"]["path"],
                "fixture.rust"
            );
            operation.ready.optional_diagnostic_sources.clear();
            // Sparse replacement is far larger than the selected source. No
            // replacement bytes may be allocated/read for optional decoration.
            std::fs::OpenOptions::new()
                .write(true)
                .open(file.abs_path())
                .unwrap()
                .set_len(64 * 1024 * 1024)
                .unwrap();
            super::super::OPTIONAL_DIAGNOSTIC_BYTES_READ.with(|count| count.set(0));
            let oversized =
                super::super::named_reason_details(&operation.ready, &completion, &cancellation)
                    .unwrap();
            let oversized_detail: serde_json::Value =
                serde_json::from_str(&oversized[0].1).unwrap();
            assert!(oversized_detail["evidence"][0]["declaration"].is_null());
            let bytes_read =
                super::super::OPTIONAL_DIAGNOSTIC_BYTES_READ.with(std::cell::Cell::get);
            assert_eq!(
                bytes_read, 0,
                "oversized fd must be rejected before any read"
            );
            assert!(bytes_read <= text.len() as u64);
            assert!(
                matches!(operation.ready.finish(("selected answer", oversized), &completion, &cancellation).unwrap(), SelectedResolutionOperationOutcome::Native(("selected answer", diagnostics)) if diagnostics.len() == 1)
            );
            std::fs::remove_file(file.abs_path()).unwrap();
            let status = std::process::Command::new("mkfifo")
                .arg(file.abs_path())
                .status()
                .unwrap();
            assert!(status.success());
            operation.ready.optional_diagnostic_sources.clear();
            let absent = super::super::standalone_diagnostic_source_details_batch(
                &operation.ready,
                range(),
                &cancellation,
            )
            .unwrap();
            assert_eq!(
                absent,
                vec![None],
                "no writer exists; FIFO decoration must be refused without opening a blocking reader"
            );
            let unlocated =
                super::super::named_reason_details(&operation.ready, &completion, &cancellation)
                    .unwrap();
            assert_eq!(unlocated.len(), 1);
            assert_eq!(unlocated[0].0, "UnloweredExportedDeclaration");
            let detail: serde_json::Value = serde_json::from_str(&unlocated[0].1).unwrap();
            assert!(detail["evidence"][0]["declaration"].is_null());
            assert_eq!(
                detail["evidence"][0]["reason"],
                "UnloweredExportedDeclaration"
            );
            assert!(
                matches!(operation.ready.finish(("selected answer", unlocated), &completion, &cancellation).unwrap(), SelectedResolutionOperationOutcome::Native(("selected answer", diagnostics)) if diagnostics.len() == 1)
            );
            let overlay =
                brokk_bifrost_core::analyzer::project::OverlayProject::new(project.clone());
            assert!(overlay.set(file.abs_path(), text.to_owned()));
            assert!(overlay.install_read_recorder(capability));
            reads.lock().unwrap().clear();
            let snapshot = super::super::read_optional_diagnostic_snapshot(
                &overlay,
                &overlay.capture_source_overlays().unwrap(),
                &file,
                text.len() as u64,
            )
            .unwrap()
            .unwrap();
            assert_eq!(snapshot.oid(), oid);
            assert_eq!(
                snapshot.decode().unwrap().source(),
                text,
                "the pinned overlay wins over the FIFO on disk"
            );
            assert!(
                reads.lock().unwrap().is_empty(),
                "optional overlay decoration must not record project inputs"
            );
            send.send(()).unwrap();
        });
        let result = receive.recv_timeout(std::time::Duration::from_secs(10));
        assert!(
            !matches!(result, Err(std::sync::mpsc::RecvTimeoutError::Timeout)),
            "optional diagnostic source blocked on a FIFO without a writer"
        );
        worker.join().expect("FIFO worker panicked");
        result.expect("FIFO worker completed");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: diagnostic paths confused Windows separators with literal Unix backslashes"
    )]
    fn call_gap_source_paths_preserve_platform_filename_components() {
        let source = "x";
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
        for path in ["src/nested/file.rs", r"src\nested\file.rs"] {
            let site = super::super::SelectedDiagnosticSiteRange {
                source_byte_bound: Some(source.len() as u64),
                file: ProjectFile::new(std::env::current_dir().unwrap(), path),
                blob_oid: oid,
                start: 0,
                end: 1,
            };
            let detail = super::super::obligation_source_site_details(
                &site,
                SelectedCallDiagnosticSource {
                    blob_oid: oid,
                    source,
                    line_starts: &[0],
                },
                (1, 1),
            )
            .unwrap()
            .unwrap();
            let expected = if cfg!(windows) {
                "src/nested/file.rs"
            } else {
                path
            };
            assert_eq!(detail["path"], expected);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: lowering diagnostics exposed parser IDs and rendered stale source sites"
    )]
    fn call_gap_causes_project_source_sites_instead_of_parser_ids() {
        let mut messages = Vec::new();
        for site in [0, 101] {
            let (store, workspace, snapshots) =
                super::super::super::resolution_selection::tests::qualifier_completion_gap_fixture(
                );
            let oid =
                git2::Oid::hash_object(git2::ObjectType::Blob, b"package example\nvar x int\n")
                    .unwrap()
                    .to_string();
            store.conn.execute_fixture(move |conn| {
                conn.execute("UPDATE blobs SET blob_oid=?1", [&oid]).unwrap();
                conn.execute("UPDATE workspace_file_versions SET blob_oid=?1", [&oid]).unwrap();
                conn.execute("UPDATE resolution_gap_reasons SET site=?1", [site]).unwrap();
                conn.execute(
                    "INSERT INTO resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified)
                     SELECT id,?1,0,0,0,16,17,1 FROM blobs", [site],
                ).unwrap();
            });
            let root = tempfile::tempdir().unwrap();
            std::fs::write(
                root.path().join("fixture.go"),
                "package example\nvar x int\n",
            )
            .unwrap();
            let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
            let cancellation = CancellationToken::new();
            let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
            let SelectedResolutionOperationOpenOutcome::Ready(operation) = store
                .open_selected_resolution_operation(
                    SelectedResolutionOperationInput::new(
                        &project,
                        &workspace,
                        &snapshots,
                        &languages,
                        &[],
                    ),
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("fixture opens")
            };
            let reason = SelectedCallReason {
                semantic: SemanticId::local(0, 2),
                named: None,
                determinism: None,
                service: None,
            };
            let source = crate::analyzer::project::ProjectSourceSnapshot::disk(
                "package example\nvar x int\n",
            );
            let line_starts = brokk_bifrost_core::text_utils::compute_line_starts(source.source());
            let sources = BTreeMap::from([(
                ProjectFile::new(root.path(), "fixture.go"),
                SelectedCallDiagnosticSource {
                    blob_oid: source.oid(),
                    source: source.source(),
                    line_starts: &line_starts,
                },
            )]);
            let reads = call_target_read_causes(
                &operation.ready,
                std::slice::from_ref(&reason),
                &sources,
                &cancellation,
            )
            .unwrap()
            .unwrap();
            let [(.., brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceUnavailable(message))] = reads.as_slice()
                else { panic!("{reads:?}") };
            assert_eq!(
                message.as_ref(),
                feature_invariant_reason_json(message.to_string()),
                "outer and nested evidence keys must be feature-independent"
            );
            let detail: serde_json::Value = serde_json::from_str(message).unwrap();
            assert_eq!(
                detail["lowering"]["site"],
                serde_json::json!({
                    "path": "fixture.go", "line": 2, "column": 1, "spelling": "v",
                })
            );
            messages.push(message.clone());
            for replacement in [Some("package example\nxar x int\n"), Some("x\n"), None] {
                let file = root.path().join("fixture.go");
                match replacement {
                    Some(source) => std::fs::write(&file, source).unwrap(),
                    None => std::fs::remove_file(&file).unwrap(),
                }
                let reads = call_target_read_causes(
                    &operation.ready,
                    std::slice::from_ref(&reason),
                    &sources,
                    &cancellation,
                )
                .unwrap()
                .unwrap();
                let [(.., brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceUnavailable(message))] = reads.as_slice()
                    else { panic!("the original typed gap must survive: {reads:?}") };
                let changed: serde_json::Value = serde_json::from_str(message).unwrap();
                assert_eq!(
                    changed["lowering"]["site"], detail["lowering"]["site"],
                    "the admitted selected snapshot survives live edits/deletion"
                );
                assert_eq!(changed["lowering"]["origin"], detail["lowering"]["origin"]);
            }
        }
        assert_eq!(messages[0], messages[1]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: public named declaration evidence leaked parser-local identities across store histories"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic source projection regression uses the selected fixture reader"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: located generated gaps lost their portable semantic identities during deferred rendering"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: unlowered export reasons omitted producer blob provenance and lost available source locations"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: cancelled point source decoration continued fallback identity SQL across remaining semantics"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: optional named source PermissionDenied erased selected historical point answers"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "579937304684: repeated optional Rust diagnostics rebuilt the complete overlay view"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "ab344ab8b489: named Rust point locators reread and reindexed the same producer source"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "8a13a4de8bfa: optional point-source memo bypassed owner retention and indexed before admission"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "367f076c6c1f: reported Rust cause count changed with diagnostic decoration availability"
    )]
    fn named_call_declaration_evidence_is_independent_of_parser_and_store_ids() {
        let _read = super::super::OptionalDiagnosticTestReadGuard::new(|project, file| {
            project.read_file_snapshot(file)
        });
        assert!(
            brokk_bifrost_core::analyzer::project::decode_source_bytes(b"\xff\0binary".to_vec())
                .is_err(),
            "replacement fixture must fail decoding if identity validation is moved too late"
        );
        let text = "#[cxx::bridge]\npub mod Missing {}\nalpha!();\n";
        let prior_text = "// prior\n#[cxx::bridge]\npub mod Earlier {}\nbeta!();\n";
        let prior_oid =
            git2::Oid::hash_object(git2::ObjectType::Blob, prior_text.as_bytes()).unwrap();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, text.as_bytes()).unwrap();
        let mut outputs = Vec::new();
        let mut export_digests = Vec::new();
        for site in [7_i64, 7007] {
            let store = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
            if site == 7007 {
                store.conn.execute_fixture(|conn| {
                    conn.execute("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1000,'0000000000000000000000000000000000000002','shift_test',0)", []).unwrap();
                });
            }
            let (store, workspace, snapshots) = super::super::super::resolution_selection::tests::qualifier_completion_gap_fixture_in_language(store, Language::Rust);
            store.conn.execute_fixture(move |conn| {
                let blob: i64 = conn.query_row("SELECT id FROM blobs WHERE lang='rust'", [], |row| row.get(0)).unwrap();
                conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,1,?2,0,0,0,0,0,0,1,0,'building')", [blob, i64::try_from(text.len()).unwrap()]).unwrap();
                conn.execute("INSERT INTO source_rust_module_manifests VALUES(0,?1,1,0,0,?2)", [blob, i64::try_from(text.len()).unwrap()]).unwrap();
                conn.execute("INSERT INTO source_rust_module_scopes VALUES(?1,0,NULL,NULL,'',1,NULL)", [blob]).unwrap();
                conn.execute("INSERT INTO source_rust_module_inventory VALUES(?1,0,0,NULL,'')", [blob]).unwrap();
                conn.execute("INSERT INTO source_rust_item_manifests VALUES(?1,2,4,0,1,1,1)", [blob]).unwrap();
                conn.execute("INSERT INTO source_rust_item_syntax VALUES(?1,0,0)", [blob]).unwrap();
                conn.execute("INSERT INTO source_rust_item_contexts VALUES(?1,0,0,NULL,NULL,0,0,?2,0,NULL)", [blob, i64::try_from(text.len()).unwrap()]).unwrap();
                conn.execute("INSERT INTO source_rust_impl_census_files VALUES(?1,1,0,0,1)", [blob]).unwrap();
                // Independent parser arenas: neither declaration nor occurrence
                // IDs coincide with the lowering site, or stay fixed across stores.
                let declaration = site + 101;
                let occurrence = site + 202;
                conn.execute("INSERT INTO source_declarations(blob_id,declaration_id,occurrence_id,name_occurrence_id,start_byte,end_byte,start_line,end_line,name_start_byte,name_end_byte,name_start_line,name_end_line,provenance) VALUES(?1,?2,?3,?3,15,33,2,2,23,30,2,2,0)", [blob, declaration, occurrence]).unwrap();
                conn.execute("INSERT INTO source_rust_declaration_properties(blob_id,declaration_id,visibility,cfg_condition,generated_surface,nearest_declaration_boundary,declaration_kind,macro_exported,trait_impl_member,has_impl_or_trait_ancestor) VALUES(?1,?2,'public','',1,0,4,0,0,0)", [blob, declaration]).unwrap();
                conn.execute("INSERT INTO source_rust_module_declarations(blob_id,declaration_id,module_name,macro_use,test_gated,body_occurrence_id,body_start_byte,body_end_byte,body_provenance) VALUES(?1,?2,'Missing',0,0,?2,31,33,0)", [blob, declaration]).unwrap();
                conn.execute("INSERT INTO source_rust_macro_invocations VALUES(0,?1,?2,'alpha',34,42)", [blob, site + 303]).unwrap();
                conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [blob]).unwrap();

                conn.execute("UPDATE blobs SET blob_oid=?1 WHERE lang='rust'", [oid.to_string()]).unwrap();
                conn.execute("UPDATE workspace_file_versions SET blob_oid=?1", [oid.to_string()]).unwrap();
                conn.execute("INSERT INTO resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified) SELECT id,?1,0,0,0,23,30,1 FROM blobs WHERE lang='rust'", [site]).unwrap();
                let origin = super::super::super::resolution_prepare::resolution_rows::gap_origin_code(crate::analyzer::resolution::LoweringGapOrigin::Extracted(brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind::GeneratedItemSurface));
                assert_eq!(conn.execute("UPDATE resolution_gap_reasons SET site=?1,origin=?2 WHERE blob_id=?3 AND reason=2", [site, origin, blob]).unwrap(), 1);
                conn.execute("INSERT INTO resolution_sites(blob_id,site,role,namespace,site_kind,start_byte,end_byte,unqualified) VALUES(?1,?2,0,0,0,34,42,1)", [blob, site+404]).unwrap();
                conn.execute("INSERT INTO resolution_gap_reasons(blob_id,reason,site,origin) VALUES(?1,3,?2,?3)", [blob, site+404, origin]).unwrap();
                // A persisted producer from the same path before an overlay:
                // the parser IDs are reused for different names and ranges.
                conn.execute("INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'rust',0)", [prior_oid.to_string()]).unwrap();
                let prior: i64 = conn.query_row("SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust'", [prior_oid.to_string()], |row| row.get(0)).unwrap();
                conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(?1,'rust',0,'',0,0,0,0,0,0,0,0,1)", [prior]).unwrap();
                conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(?1,1,?2,0,1,0,0,0,0,1,0,'building')", [prior, i64::try_from(prior_text.len()).unwrap()]).unwrap();
                conn.execute("INSERT INTO source_rust_module_manifests VALUES(0,?1,1,0,0,?2)", [prior, i64::try_from(prior_text.len()).unwrap()]).unwrap();
                conn.execute("INSERT INTO source_rust_module_scopes VALUES(?1,0,NULL,NULL,'',1,NULL)", [prior]).unwrap();
                conn.execute("INSERT INTO source_rust_module_inventory VALUES(?1,0,0,NULL,'')", [prior]).unwrap();
                conn.execute("INSERT INTO source_declarations(blob_id,declaration_id,occurrence_id,name_occurrence_id,start_byte,end_byte,start_line,end_line,name_start_byte,name_end_byte,name_start_line,name_end_line,provenance) VALUES(?1,?2,?3,?3,24,42,3,3,32,39,3,3,0)", [prior, declaration, occurrence]).unwrap();
                conn.execute("INSERT INTO source_rust_macro_invocations VALUES(0,?1,?2,'beta',43,50)", [prior, site + 303]).unwrap();
                conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1", [prior]).unwrap();
            });
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join("fixture.rust"), text).unwrap();
            let project = CountingProject {
                inner: crate::analyzer::project::TestProject::new(root.path(), Language::Rust),
                reads: AtomicUsize::new(0),
                selected_source: None,
                fail_reads: AtomicBool::new(false),
                permission_denied_reads: AtomicBool::new(false),
                checkpoint_on_read: AtomicBool::new(false),
                cancel_during_capture: AtomicBool::new(false),
                cancel_on_read: std::sync::Mutex::new(None),
            };
            let cancellation = CancellationToken::new();
            let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
            let opened = store
                .open_selected_resolution_operation(
                    SelectedResolutionOperationInput::new(
                        &project,
                        &workspace,
                        &snapshots,
                        &languages,
                        &[],
                    ),
                    &cancellation,
                )
                .unwrap();
            let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = opened else {
                panic!("selected fixture opens: {opened:?}")
            };
            super::super::OPTIONAL_DIAGNOSTIC_OVERLAY_CAPTURES.with(|count| count.set(0));
            assert!(
                super::super::standalone_diagnostic_source_details_batch(
                    &operation.ready,
                    vec![],
                    &cancellation
                )
                .unwrap()
                .is_empty()
            );
            assert_eq!(
                super::super::OPTIONAL_DIAGNOSTIC_OVERLAY_CAPTURES.with(std::cell::Cell::get),
                0,
                "clean answers must not capture overlays"
            );
            let producer_blob = operation
                .ready
                .inventory
                .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(0))
                .unwrap()
                .blob_id();
            let locator_reasons = [site, site + 404].map(|site| {
                super::super::rust_crate_context::unlowered_export_declaration(
                    &operation.ready.context_identities,
                    producer_blob,
                    "fixture.rust",
                    u32::try_from(site).unwrap(),
                )
            });
            let capture_cancellation = CancellationToken::new();
            project.reads.store(0, Ordering::Relaxed);
            project.cancel_during_capture.store(true, Ordering::Relaxed);
            *project.cancel_on_read.lock().unwrap() = Some(capture_cancellation.clone());
            let cancelled_site = super::super::named_reason_details(
                &operation.ready,
                &locator_reasons[0],
                &capture_cancellation,
            )
            .unwrap();
            assert!(capture_cancellation.is_cancelled());

            assert_eq!(
                project.reads.load(Ordering::Relaxed),
                0,
                "cancellation during capture must stop before source I/O"
            );
            assert!(matches!(
                operation
                    .ready
                    .finish(
                        cancelled_site,
                        &ResolutionCompletion::Complete,
                        &capture_cancellation
                    )
                    .unwrap(),
                SelectedResolutionOperationOutcome::Cancelled(_)
            ));
            project.reads.store(0, Ordering::Relaxed);
            for completion in &locator_reasons {
                assert_eq!(
                    super::super::named_reason_details(&operation.ready, completion, &cancellation)
                        .unwrap()
                        .len(),
                    1
                );
            }
            assert_eq!(
                project.reads.load(Ordering::Relaxed),
                1,
                "two point locators share the selected producer source and line index"
            );
            assert_eq!(
                super::super::OPTIONAL_DIAGNOSTIC_OVERLAY_CAPTURES.with(std::cell::Cell::get),
                1
            );
            let exports = locator_reasons[0].combine(&locator_reasons[1]);
            let located_exports = super::super::decorate_named_reason_facts(
                &operation.ready,
                super::super::named_reason_facts(&operation.ready, &exports).unwrap(),
                &cancellation,
            )
            .unwrap();
            assert!(
                located_exports.0[0].identity != located_exports.0[1].identity,
                "distinct export sites have distinct canonical selected-context semantics"
            );
            let located_details = super::super::SelectedNamedReasons::deduplicated_details([
                &located_exports,
                &located_exports,
            ]);
            assert_eq!(
                located_details.len(),
                2,
                "two source causes, repeated observation once"
            );
            assert_ne!(
                located_details[0], located_details[1],
                "admitted source sites differ"
            );
            let mut reversed = located_exports.clone();
            reversed.0.reverse();
            assert_eq!(
                serde_json::to_vec(&located_details).unwrap(),
                serde_json::to_vec(&super::super::SelectedNamedReasons::deduplicated_details([
                    &reversed,
                    &located_exports
                ]))
                .unwrap(),
                "public bytes cannot depend on private identity order"
            );
            // A refused owner budget retains nothing and allocates no index.
            // Another locator may retry; refusal never installs a warm entry.
            operation.ready.optional_diagnostic_sources =
                super::super::OptionalDiagnosticSources::new(
                    &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(0),
                );
            super::super::OPTIONAL_DIAGNOSTIC_INDEX_ALLOCATIONS.with(|count| count.set(0));
            project.reads.store(0, Ordering::Relaxed);
            for completion in &locator_reasons {
                let details =
                    super::super::named_reason_details(&operation.ready, completion, &cancellation)
                        .unwrap();
                let detail: serde_json::Value = serde_json::from_str(&details[0].1).unwrap();
                assert!(detail["evidence"][0]["declaration"].is_null());
                assert!(matches!(
                    operation
                        .ready
                        .finish(details, completion, &cancellation)
                        .unwrap(),
                    SelectedResolutionOperationOutcome::Native(_)
                ));
            }
            assert_eq!(project.reads.load(Ordering::Relaxed), 2);
            let refused_exports = super::super::decorate_named_reason_facts(
                &operation.ready,
                super::super::named_reason_facts(&operation.ready, &exports).unwrap(),
                &cancellation,
            )
            .unwrap();
            assert!(
                refused_exports.0[0].identity != refused_exports.0[1].identity,
                "budget refusal cannot change distinct canonical source identities"
            );
            let refused_details = super::super::SelectedNamedReasons::deduplicated_details([
                &refused_exports,
                &refused_exports,
            ]);
            assert_eq!(
                refused_details.len(),
                2,
                "refused decoration must not merge distinct source causes"
            );
            assert_eq!(
                refused_details[0], refused_details[1],
                "omitted source decoration makes the display equal"
            );
            let mut reversed = refused_exports.clone();
            reversed.0.reverse();
            assert_eq!(
                serde_json::to_vec(&refused_details).unwrap(),
                serde_json::to_vec(&super::super::SelectedNamedReasons::deduplicated_details([
                    &reversed,
                    &refused_exports
                ]))
                .unwrap(),
                "equal kept public records are byte-identical in either input order"
            );
            assert_eq!(
                super::super::OPTIONAL_DIAGNOSTIC_INDEX_ALLOCATIONS.with(std::cell::Cell::get),
                0
            );
            operation.ready.optional_diagnostic_sources =
                super::super::OptionalDiagnosticSources::new(
                    operation.ready.store.retention_budget(),
                );
            // Pin the same canonical parser site for this comparison, while
            // the rendering half also shifts the fixture's parser IDs.
            let ids = SelectedContextIdentities::default();
            let blob = operation
                .ready
                .inventory
                .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(0))
                .unwrap()
                .blob_id();
            let canonical = super::super::rust_crate_context::unlowered_export_declaration(
                &ids,
                blob,
                "fixture.rust",
                7,
            );
            let ResolutionCompletion::Incomplete(reasons) = canonical else {
                unreachable!()
            };
            let mut reasons = reasons.iter();
            let Some(ResolutionIncompleteReason::UnsupportedSemantic(semantic)) = reasons.next()
            else {
                panic!("one export reason")
            };
            assert!(reasons.next().is_none());
            let number = crate::analyzer::resolution::ResolutionIdentityDigestKey::from(*semantic)
                .context_number()
                .unwrap();
            let digest = ids.content_digest(number).unwrap();
            let mut old = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"bifrost-rust-unlowered-export:v1",
            );
            old.field("evidence", serde_json::json!({"evidence":[{"reason":"UnloweredExportedDeclaration", "rel_path":"fixture.rust", "declaration_site":7}]}).to_string().as_bytes());
            assert_eq!(
                digest,
                old.finish(),
                "private source recipes must preserve the prior canonical key"
            );
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&ids.named_reason(*semantic).unwrap().1)
                    .unwrap()["evidence"][0]["member_blob"],
                blob
            );
            export_digests.push((blob, digest));
            let completions = [
                super::super::rust_crate_context::generated_surface_prefix_boundary(
                    operation.ready.inventory.connection(),
                    &operation.ready.context_identities,
                    &[],
                    Some(0),
                    Some("Missing"),
                    &[],
                )
                .unwrap(),
                super::super::rust_crate_context::generated_item_surface_boundary(
                    &operation.ready,
                    &[SemanticId::local(0, 2)],
                )
                .unwrap(),
                super::super::rust_crate_context::unlowered_export_declaration(
                    &operation.ready.context_identities,
                    operation
                        .ready
                        .inventory
                        .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(0))
                        .unwrap()
                        .blob_id(),
                    "fixture.rust",
                    u32::try_from(site).unwrap(),
                ),
            ];
            for completion in completions {
                let ResolutionCompletion::Incomplete(reasons) = completion else {
                    panic!("producer declares a gap")
                };
                let mut reasons = reasons.iter();
                let Some(ResolutionIncompleteReason::UnsupportedSemantic(semantic)) =
                    reasons.next()
                else {
                    panic!("one named cause")
                };
                assert!(reasons.next().is_none());
                let reason = SelectedCallReason {
                    semantic: *semantic,
                    named: operation.ready.context_identities.named_reason(*semantic),
                    determinism: operation
                        .ready
                        .context_identities
                        .named_reason_determinism(*semantic),
                    service: None,
                };
                let lines = brokk_bifrost_core::text_utils::compute_line_starts(text);
                let sources = BTreeMap::from([(
                    ProjectFile::new(root.path(), "fixture.rust"),
                    SelectedCallDiagnosticSource {
                        blob_oid: oid,
                        source: text,
                        line_starts: &lines,
                    },
                )]);
                let render = |sources: &dyn SelectedCallDiagnosticSources| {
                    let before_reads = project.reads.load(Ordering::Relaxed);
                    let reads = call_target_read_causes(
                        &operation.ready,
                        std::slice::from_ref(&reason),
                        sources,
                        &cancellation,
                    )
                    .unwrap()
                    .unwrap();
                    assert_eq!(
                        project.reads.load(Ordering::Relaxed),
                        before_reads,
                        "call decoration performs no source I/O"
                    );
                    let [(_, brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceUnavailable(message))] = reads.as_slice() else { panic!("unaudited cause unchanged: {reads:?}") };
                    message.to_string()
                };
                if reason.named.as_ref().unwrap().0 == "GeneratedItemSurface" {
                    let current_blob = operation
                        .ready
                        .inventory
                        .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(0))
                        .unwrap()
                        .blob_id();
                    let prior_blob: i64 = operation
                        .ready
                        .inventory
                        .connection()
                        .query_row(
                            "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust'",
                            [prior_oid.to_string()],
                            |row| row.get(0),
                        )
                        .unwrap();
                    let render_raw = |value: serde_json::Value| {
                        let raw = value.to_string();
                        let output = super::super::public_rust_call_evidence(
                            &operation.ready,
                            &[&raw],
                            &sources,
                            &cancellation,
                        )
                        .unwrap()
                        .unwrap();
                        assert!(!output[0].contains("member_blob"), "{}", output[0]);
                        let standalone = super::super::public_rust_evidence(
                            &operation.ready,
                            &[&raw],
                            &cancellation,
                        )
                        .unwrap();
                        assert_eq!(
                            standalone, output,
                            "matching standalone and admitted sources share one renderer"
                        );
                        serde_json::from_str::<serde_json::Value>(&output[0]).unwrap()
                    };
                    for (private, id, public, expected) in [
                        (
                            "declaration_id",
                            site + 101,
                            "declaration",
                            serde_json::json!({"path":"fixture.rust","line":2,"column":9,"spelling":"Missing"}),
                        ),
                        (
                            "declaration_site",
                            site,
                            "declaration",
                            serde_json::json!({"path":"fixture.rust","line":2,"column":9,"spelling":"Missing"}),
                        ),
                        (
                            "invocation_occurrence",
                            site + 303,
                            "invocation",
                            serde_json::json!({"path":"fixture.rust","line":3,"column":1,"spelling":"alpha!()"}),
                        ),
                    ] {
                        let mut record = serde_json::json!({"reason":"GeneratedItemSurface", "rel_path":"fixture.rust", "member_blob":current_blob});
                        record[private] = serde_json::json!(id);
                        let matched = render_raw(serde_json::json!({"evidence":[record.clone()]}));
                        assert_eq!(matched["evidence"][0][public], expected);
                        if public == "declaration" {
                            assert_eq!(matched["evidence"][0]["semantic"], "fixture.rust:2:9");
                        }
                        record["member_blob"] = serde_json::json!(prior_blob);
                        let stale = render_raw(serde_json::json!({"evidence":[record.clone()]}));
                        assert!(
                            stale["evidence"][0][public].is_null(),
                            "stale {private} must not bind the overlay's reused ID: {stale}"
                        );
                        assert!(stale["evidence"][0]["member_path"].is_null());
                        assert_eq!(stale["evidence"][0]["reason"], "GeneratedItemSurface");
                        if public == "declaration" {
                            assert_eq!(stale["evidence"][0]["semantic"], "GeneratedItemSurface");
                        }
                        record.as_object_mut().unwrap().remove("member_blob");
                        let unbound = render_raw(serde_json::json!({"evidence":[record.clone()]}));
                        assert!(
                            unbound["evidence"][0][public].is_null(),
                            "path alone cannot bind {private}: {unbound}"
                        );
                        record["member_blob"] = serde_json::json!(current_blob);
                        record.as_object_mut().unwrap().remove("rel_path");
                        let member_path = render_raw(serde_json::json!({"evidence":[record]}));
                        assert_eq!(member_path["evidence"][0]["member_path"], "fixture.rust");
                        assert_eq!(member_path["evidence"][0][public], expected);
                    }
                    // Removing a JSON object field can reorder its nested values
                    // under preserve_order; provenance must follow keys, not slots.
                    let current = serde_json::json!({"reason":"GeneratedItemSurface", "rel_path":"fixture.rust", "member_blob":current_blob, "declaration_id":site+101});
                    let mut prior = current.clone();
                    prior["member_blob"] = serde_json::json!(prior_blob);
                    let mut nested = serde_json::Map::new();
                    nested.insert("member_blob".into(), serde_json::json!(current_blob));
                    nested.insert("middle".into(), current.clone());
                    nested.insert("tail".into(), prior.clone());
                    let nested = render_raw(nested.into());
                    assert_eq!(nested["middle"]["declaration"]["spelling"], "Missing");
                    assert!(nested["tail"]["declaration"].is_null());
                    let mut path_only = serde_json::Map::new();
                    path_only.insert("rel_path".into(), serde_json::json!("fixture.rust"));
                    path_only.insert("declaration_id".into(), serde_json::json!(site + 101));
                    path_only.insert("middle".into(), current);
                    path_only.insert("tail".into(), prior);
                    let distinct = render_raw(serde_json::json!({"evidence": [
                        {"reason":"GeneratedItemSurface", "semantic":"GeneratedItemSurface", "rel_path":"fixture.rust", "member_blob":current_blob, "declaration_site":site},
                        {"reason":"GeneratedItemSurface", "semantic":"GeneratedItemSurface", "rel_path":"fixture.rust", "member_blob":current_blob, "declaration_site":site+404}
                    ]}));
                    assert_eq!(distinct["evidence"][0]["semantic"], "fixture.rust:2:9");
                    assert_eq!(distinct["evidence"][1]["semantic"], "fixture.rust:3:1");
                    let path_only = render_raw(path_only.into());
                    assert!(path_only["declaration"].is_null());
                    assert_eq!(path_only["middle"]["declaration"]["spelling"], "Missing");
                    assert!(path_only["tail"]["declaration"].is_null());
                }
                let first = render(&sources);
                assert!(
                    !first.contains("declaration_site")
                        && !first.contains("invocation_occurrence")
                        && !first.contains("member_blob")
                        && !first.contains("declaration_id"),
                    "{first}"
                );
                let outer: serde_json::Value = serde_json::from_str(&first).unwrap();
                let named: serde_json::Value =
                    serde_json::from_str(outer["evidence"].as_str().unwrap()).unwrap();
                assert_eq!(
                    named["evidence"][0]["declaration"],
                    serde_json::json!({"path":"fixture.rust", "line":2, "column":9, "spelling":"Missing"})
                );
                assert_eq!(
                    first,
                    render(&sources),
                    "repeat on the same selected source"
                );
                outputs.push(first);
                let legacy = super::super::public_rust_evidence(
                    &operation.ready,
                    &[reason.named.as_ref().unwrap().1.as_ref()],
                    &cancellation,
                )
                .unwrap()
                .pop()
                .unwrap();
                assert!(!legacy.contains("declaration_site") && !legacy.contains("declaration_id"));
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&legacy).unwrap()["evidence"][0]["declaration"],
                    named["evidence"][0]["declaration"]
                );
                let unadmitted = render(&BTreeMap::new());
                assert!(
                    !unadmitted.contains("fixture.rust:2:"),
                    "unadmitted eager coordinates: {unadmitted}"
                );
                let outer: serde_json::Value = serde_json::from_str(&unadmitted).unwrap();
                let named: serde_json::Value =
                    serde_json::from_str(outer["evidence"].as_str().unwrap()).unwrap();
                assert!(named["evidence"][0]["declaration"].is_null());
                assert_eq!(
                    named["evidence"][0]["reason"],
                    reason.named.as_ref().unwrap().0
                );
                assert!(!unadmitted.contains("declaration_site"));
                assert!(!unadmitted.contains("declaration_id"));
            }
            // Several distinct generated-item gaps are one diagnostic batch:
            // one selected snapshot read per distinct file, without text dedup.
            operation.ready.optional_diagnostic_sources.clear();
            operation.ready.obligation_diagnostic_sources.clear();
            project.reads.store(0, Ordering::Relaxed);
            let multiple = super::super::rust_crate_context::generated_item_surface_boundary(
                &operation.ready,
                &[SemanticId::local(0, 2), SemanticId::local(0, 3)],
            )
            .unwrap();
            assert_eq!(
                project.reads.load(Ordering::Relaxed),
                0,
                "factory must not read source eagerly"
            );
            let details =
                super::super::named_reason_details(&operation.ready, &multiple, &cancellation)
                    .unwrap();
            assert_eq!(details.len(), 2);
            assert_eq!(
                project.reads.load(Ordering::Relaxed),
                2,
                "one shared authoritative identity read plus one optional decoration read"
            );
            assert_eq!(
                super::super::named_reason_details(&operation.ready, &multiple, &cancellation)
                    .unwrap(),
                details,
            );
            assert_eq!(
                project.reads.load(Ordering::Relaxed),
                2,
                "repeated sites reuse both selected source snapshots within this request"
            );
            let mut lines = details.iter().map(|(_, detail)| serde_json::from_str::<serde_json::Value>(detail).unwrap()["evidence"][0]["declaration"]["line"].as_u64().unwrap()).collect::<Vec<_>>();
            lines.sort_unstable();
            assert_eq!(lines, [2, 3]);
            // Cancel in either named-source decoration or the first fallback
            // identity's source read. Nothing may query the remaining keys.
            for named in [true, false] {
                operation.ready.optional_diagnostic_sources.clear();
                operation.ready.obligation_diagnostic_sources.clear();
                let cancellation = CancellationToken::new();
                let named_reasons = if named {
                    super::super::named_reason_facts(&operation.ready, &multiple)
                        .unwrap()
                        .named
                } else {
                    Default::default()
                };
                let mut answer = SelectedRustReferenceAnswer::new(
                    vec![], vec![], vec![], vec![], None, vec![], named_reasons,
                    FactResolutionAnswer::from_selected_summary_binding(
                        crate::analyzer::resolution::FactReferenceSiteMetadata::new(
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId::new(1),
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::TypeOrValue,
                            brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::TypeReference,
                            0, 1, false, Some(None), None,
                        ),
                        vec![], ResolutionCompletion::Complete,
                    ),
                    vec![], vec![], vec![], vec![], (),
                );
                answer.generated_surface_gaps = std::iter::once(SemanticId::local(0, 3))
                    .chain((1000..1032).map(|key| SemanticId::local(0, key)))
                    .collect();
                project.reads.store(0, Ordering::Relaxed);
                *project.cancel_on_read.lock().unwrap() = Some(cancellation.clone());
                project.checkpoint_on_read.store(true, Ordering::Relaxed);
                super::super::selected_sql_trace::begin_production_selected_sql_trace_on_connection(
                    operation.ready.inventory.connection(),
                );
                super::super::decorate_rust_point_reference_answer(
                    &operation.ready,
                    &mut answer,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
                let after = super::super::selected_sql_trace::finish_production_selected_sql_trace_on_connection(operation.ready.inventory.connection());
                assert!(
                    cancellation.is_cancelled(),
                    "fixture must cancel during source I/O (named={named})"
                );
                assert_eq!(project.reads.load(Ordering::Relaxed), 1);
                assert_eq!(
                    after.statement_count(),
                    0,
                    "cancelled point decoration must issue no later SQL (named={named}): {:?}",
                    after.statements
                );
                assert!(matches!(
                    operation
                        .ready
                        .finish(answer, &ResolutionCompletion::Complete, &cancellation)
                        .unwrap(),
                    SelectedResolutionOperationOutcome::Cancelled(_)
                ));
            }
            operation.ready.optional_diagnostic_sources.clear();
            operation.ready.obligation_diagnostic_sources.clear();
            let multiple = locator_reasons[0].combine(&locator_reasons[1]);
            let before = multiple.clone();
            std::fs::rename(
                root.path().join("fixture.rust"),
                root.path().join("renamed.rust"),
            )
            .unwrap();
            project.reads.store(0, Ordering::Relaxed);
            let missing =
                super::super::named_reason_details(&operation.ready, &multiple, &cancellation)
                    .unwrap();
            assert_eq!(
                missing.len(),
                2,
                "distinct producers survive equal missing-source prose"
            );
            assert_eq!(missing[0], missing[1]);
            assert_eq!(project.reads.load(Ordering::Relaxed), 1);
            assert_eq!(
                multiple, before,
                "decoration cannot change selected completion"
            );
            assert_eq!(
                super::super::OPTIONAL_DIAGNOSTIC_OVERLAY_CAPTURES.with(std::cell::Cell::get),
                1,
                "named batches and singleton fallbacks share the request capture"
            );
            std::fs::rename(
                root.path().join("renamed.rust"),
                root.path().join("fixture.rust"),
            )
            .unwrap();
            std::fs::write(root.path().join("fixture.rust"), "different selected text").unwrap();
            operation.ready.optional_diagnostic_sources.clear();
            operation.ready.obligation_diagnostic_sources.clear();
            let mismatched =
                super::super::named_reason_details(&operation.ready, &multiple, &cancellation)
                    .unwrap();
            assert_eq!(
                mismatched, missing,
                "OID mismatch preserves the same typed gaps"
            );
            for replacement in [
                b"replaced\0binary".as_slice(),
                b"\xff\xfeinvalid UTF-8".as_slice(),
                b"\xff\0binary".as_slice(),
            ] {
                operation.ready.optional_diagnostic_sources.clear();
                operation.ready.obligation_diagnostic_sources.clear();
                std::fs::write(root.path().join("fixture.rust"), replacement).unwrap();
                assert_eq!(
                    super::super::named_reason_details(&operation.ready, &multiple, &cancellation)
                        .unwrap(),
                    missing,
                    "binary replacement preserves typed producer gaps"
                );
            }
            std::fs::remove_file(root.path().join("fixture.rust")).unwrap();
            assert_eq!(
                super::super::named_reason_details(&operation.ready, &multiple, &cancellation)
                    .unwrap(),
                missing
            );
            // A selected historical answer remains available even when its
            // optional live decoration is unreadable or the provider fails.
            for permission_denied in [true, false] {
                project
                    .permission_denied_reads
                    .store(permission_denied, Ordering::Relaxed);
                project
                    .fail_reads
                    .store(!permission_denied, Ordering::Relaxed);
                operation.ready.optional_diagnostic_sources.clear();
                operation.ready.obligation_diagnostic_sources.clear();
                let unlocated =
                    super::super::named_reason_details(&operation.ready, &multiple, &cancellation)
                        .unwrap();
                assert_eq!(unlocated, missing);
                assert!(
                    matches!(operation.ready.finish(("selected historical answer", unlocated), &multiple, &cancellation).unwrap(), SelectedResolutionOperationOutcome::Native(("selected historical answer", diagnostics)) if diagnostics.len() == 2)
                );
            }
        }
        assert_ne!(
            export_digests[0].0, export_digests[1].0,
            "store histories must allocate distinct blob rows"
        );
        assert_eq!(
            export_digests[0].1, export_digests[1].1,
            "identical path/site reasons have identical canonical digests across stores"
        );
        assert_eq!(
            outputs[..outputs.len() / 2],
            outputs[outputs.len() / 2..],
            "same source with shifted parser and store IDs"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: cancelled named call evidence still projected every remaining producer"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic cancellation SQL regression"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: standalone named evidence executed batched source-range joins after cancellation"
    )]
    fn cancelled_named_call_evidence_stops_remaining_producer_reads() {
        use super::super::selected_sql_trace::{
            begin_production_selected_sql_trace_on_connection,
            finish_production_selected_sql_trace_on_connection,
        };
        let (store, workspace, snapshots) =
            super::super::super::resolution_selection::tests::qualifier_completion_gap_fixture();
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("fixture.go"),
            "package example\nvar x int\n",
        )
        .unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let cancellation = CancellationToken::new();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &cancellation,
            )
            .unwrap()
        else {
            panic!("published fixture opens")
        };
        let blob = operation
            .ready
            .inventory
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(0))
            .unwrap()
            .blob_id();
        let text =
            serde_json::json!({"evidence":[{"member_blob":blob, "reason":"producer fixture", "rel_path":"fixture.go", "declaration_id":17}]})
                .to_string();
        let evidence = vec![text.as_str(); 32];
        let sources = BTreeMap::new();
        assert_eq!(
            super::super::public_rust_call_evidence(
                &operation.ready,
                &evidence,
                &sources,
                &cancellation
            )
            .unwrap()
            .unwrap()
            .len(),
            evidence.len()
        );
        begin_production_selected_sql_trace_on_connection(operation.ready.inventory.connection());
        let cancelled = CancellationToken::cancel_after_checks_for_test(16);
        let result = super::super::public_rust_call_evidence(
            &operation.ready,
            &evidence,
            &sources,
            &cancelled,
        )
        .unwrap();
        let cost = finish_production_selected_sql_trace_on_connection(
            operation.ready.inventory.connection(),
        );
        let reads = cost
            .statements
            .iter()
            .filter(|sql| sql.contains("min(persisted_relative_path)"))
            .count();
        assert!(
            result.is_none(),
            "cancelled projection cannot publish selected evidence"
        );
        assert!(cancelled.cancel_after_checks_tripped_for_test());
        assert!(
            reads > 0 && reads < evidence.len(),
            "cancel during projection stops later producer reads: {reads}, {cost:?}"
        );
        // Pre-cancelled requests and cancellation during named collection must
        // never reach the standalone batched source-range joins.
        for during_collection in [false, true] {
            let token = if during_collection {
                CancellationToken::cancel_after_checks_for_test(16)
            } else {
                let token = CancellationToken::new();
                token.cancel();
                token
            };
            begin_production_selected_sql_trace_on_connection(
                operation.ready.inventory.connection(),
            );
            let provisional =
                super::super::public_rust_evidence(&operation.ready, &evidence, &token).unwrap();
            let cost = finish_production_selected_sql_trace_on_connection(
                operation.ready.inventory.connection(),
            );
            assert!(provisional.is_empty());
            assert!(
                !cost
                    .statements
                    .iter()
                    .any(|sql| sql.contains("JOIN source_rust_macro_invocations AS invocation")),
                "cancelled standalone projection must not run range joins: {cost:?}"
            );
            if during_collection {
                assert!(token.cancel_after_checks_tripped_for_test());
            }
            assert!(matches!(
                operation
                    .ready
                    .finish(provisional, &ResolutionCompletion::Complete, &token)
                    .unwrap(),
                SelectedResolutionOperationOutcome::Cancelled(_)
            ));
        }
    }

    #[test]
    fn batched_reason_digests_check_mount_before_catalog_or_gap_rows() {
        let (store, workspace, snapshots) =
            super::super::super::resolution_selection::tests::qualifier_completion_gap_fixture();
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let cancellation = CancellationToken::new();
        let open = || {
            let SelectedResolutionMountInventoryOutcome::Ready(selection) = store
                .open_selected_resolution_mount_inventory(
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                    &cancellation,
                )
                .unwrap()
            else {
                panic!("published fixture must open a selected inventory");
            };
            selection
        };

        let catalog = SemanticId::local(0, 0);
        let gap = SemanticId::local(0, 2);
        let missing = SemanticId::local(0, 1);
        let staged = SemanticId::local(0, 1 << 31);
        let selection = open();
        let mount = selection
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(0))
            .unwrap();
        let mut fallbacks = Vec::new();
        let ordered = [catalog, gap, catalog, missing, staged, gap];
        let actual = selected_argument_reason_digests_batch(&selection, &ordered, |reason| {
            fallbacks.push(reason);
            Ok([9; 32])
        })
        .unwrap();
        let mounted = mount.fragment_digest().as_bytes();
        let expected_catalog =
            crate::analyzer::resolution::mounted_identity_digest(b"semantic", mounted, [1; 32]);
        let gap_identity = crate::analyzer::resolution::gap_reason_semantic_identity(
            ResolutionSiteId::new(0),
            super::super::super::resolution_prepare::resolution_rows::gap_origin_from_code(0)
                .expect("in-vocabulary gap origin code"),
        );
        let expected_gap = crate::analyzer::resolution::mounted_identity_digest(
            b"semantic",
            mounted,
            gap_identity.fragment_local_digest(),
        );
        assert_eq!(
            actual,
            [
                (catalog, expected_catalog),
                (gap, expected_gap),
                (catalog, expected_catalog),
                (missing, [9; 32]),
                (staged, [9; 32]),
                (gap, expected_gap),
            ]
        );
        assert_eq!(fallbacks, [missing, staged]);
        drop(selection);

        let stale_selection = open();
        let blob_id = stale_selection
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(0))
            .unwrap()
            .blob_id();
        store.conn.execute_fixture(move |conn| {
            assert_eq!(
                conn.execute(
                    "UPDATE resolution_fragment_interiors SET producer_epoch='stale' WHERE blob_id=?1",
                    [blob_id],
                )
                .unwrap(),
                1
            );
        });
        let failure =
            selected_argument_reason_digests_batch(&stale_selection, &[catalog, gap], |_| {
                panic!("published rows must not fall back when their mount is stale")
            })
            .unwrap_err();
        assert!(failure.is_stale_resolution(), "{failure:?}");
    }
}

/// Canonical Python declaration placement from the selected file publication.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub fn python_definition_module_anchor(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
    ordinal: SelectedResolutionMountOrdinal,
    file: &ProjectFile,
) -> Result<Option<crate::analyzer::fq_name::FqName>> {
    let name: Option<String> = selection
        .connection()
        .prepare_cached(
            "SELECT anchors.package_name FROM temp.selected_resolution_mounts mounts
         JOIN main.workspace_file_anchor_rows anchors USING(file_version_id)
         WHERE mounts.mount_ordinal=?1 AND anchors.anchor_kind='own_module'
           AND anchors.anchor_pop=0",
        )?
        .query_row([ordinal.get()], |row| row.get(0))
        .optional()?;
    name.map(|name| {
        let components =
            brokk_bifrost_python::declarations::python_module_components_from_name(file, &name)
                .ok_or_else(|| {
                    StoreError::corrupt(
                        "published Python module is not a suffix of its mounted path",
                    )
                })?;
        Ok(crate::analyzer::fq_name::FqName::from_package_components(
            &components,
        ))
    })
    .transpose()
}

/// Go package placement authority for a selected definition's OwnModule anchor.
#[doc(hidden)]
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub fn go_definition_module_anchor(
    selection: &super::super::resolution_selection::SelectedResolutionMountInventory<'_>,
    ordinal: SelectedResolutionMountOrdinal,
) -> Result<Option<crate::analyzer::fq_name::FqName>> {
    let record = selection.mount_record_by_ordinal(ordinal)?;
    let Some(version) =
        super::go_context::go_placement_file_version(selection.connection(), &record)?
    else {
        // An unsaved replacement whose membership inputs changed has no selected
        // placement; its predecessor is not proof.
        return Ok(None);
    };
    let package: Option<String> = selection
        .connection()
        .prepare_cached(GO_DEFINITION_PACKAGE_ANCHOR)?
        .query_row([version], |row| row.get(0))
        .optional()?;
    Ok(package.map(|package| brokk_bifrost_go::declarations::go_package_fq(&package)))
}

/// Project an intrinsic semantic identity without inventing a source declaration.
fn project_intrinsic_definition(
    ready: &ReadySelectedResolution<'_, '_>,
    definition: SemanticId,
    cancellation: &CancellationToken,
) -> Result<Option<SelectedNativeDefinition>> {
    // The JVM authority rule decides every JVM owner before this point, so a
    // JVM owner reaches the intrinsic projection only from provider
    // `jvm-intrinsic`. Other languages' owners keep their own projection.
    if ready.context_identities.external_owner_language(definition)
        == Some(crate::analyzer::resolution::ExternalOwnerLanguage::Jvm)
        && let Some(owner) = ready.context_identities.external_owner_identity(definition)
    {
        assert_eq!(
            owner.provider_id.as_ref(),
            "jvm-intrinsic",
            "external owner projected as intrinsic: {owner:?}"
        );
    }
    if let Some(entry) = crate::analyzer::resolution::universe_entry_for_identity(
        &ready.lexical_source(),
        definition,
        cancellation,
    )? {
        // These are language rules in the fixed table: Go keeps predeclared
        // detection and Scala keeps its existing external-boundary projection.
        return Ok(entry.definition_tier.map(|tier| {
            assert!(
                !entry.identity_spelling.is_empty(),
                "intrinsic universe entry has no canonical name"
            );
            SelectedNativeDefinition::Intrinsic {
                canonical_name: entry.identity_spelling.to_owned(),
                tier: Some(tier),
            }
        }));
    }
    use crate::analyzer::resolution::{
        SelectedTypedFactSource, TypedFactPageVisitor, TypedFactRequest,
    };
    let mut result = None;
    let outcome = ready
        .typed_source()
        .visit_intrinsic_type_descriptor_pages_for_type_identities(
            TypedFactRequest::new(std::slice::from_ref(&definition)),
            cancellation,
            &mut TypedFactPageVisitor::new(&mut |page| {
                for selected in page {
                    let row = selected.row();
                    assert_eq!(row.identity(), definition);
                    assert!(!row.spelling().is_empty());
                    let projected = SelectedNativeDefinition::Intrinsic {
                        canonical_name: row.spelling().to_owned(),
                        tier: None,
                    };
                    assert!(
                        result
                            .as_ref()
                            .is_none_or(|existing| existing == &projected)
                    );
                    result = Some(projected);
                }
                Ok(true)
            }),
        )?;
    if !outcome.is_exhausted() {
        return Ok(None);
    }
    Ok(result)
}

fn native_type_diagnostic_identities(
    ready: &ReadySelectedResolution<'_, '_>,
    answer: &FactResolutionAnswer,
    types: &SelectedNativeTypes,
    storage_language: &str,
    cancellation: &CancellationToken,
) -> Result<Vec<(SemanticId, String)>> {
    let SelectedNativeTypes::Ready {
        nominal,
        intrinsic,
        external_owners,
    } = types
    else {
        return Ok(Vec::new());
    };
    let mut semantics = Vec::new();
    let mut collect_reasons = |completion: &ResolutionCompletion| {
        if let ResolutionCompletion::Incomplete(reasons) = completion {
            semantics.extend(
                reasons
                    .iter()
                    .filter_map(|reason| public_reason_details(reason).1),
            );
        }
    };
    collect_reasons(answer.completion());
    for frontier in answer.projected_frontiers() {
        collect_reasons(frontier.completion());
    }
    let alternatives = answer
        .projected_frontiers()
        .iter()
        .flat_map(|frontier| {
            frontier
                .possible_values()
                .iter()
                .map(|value| (value.ty().identity(), value.ty().indirection()))
        })
        .collect::<BTreeSet<_>>();
    let may_be_ambiguous = alternatives.len() > 1 || answer.projected_frontiers().len() > 1;
    for frontier in answer.projected_frontiers() {
        if may_be_ambiguous {
            semantics.push(frontier.slot());
        }
        for value in frontier.possible_values() {
            let identity = value.ty().identity();
            let known = nominal.iter().any(|(id, definition)| {
                *id == identity && !matches!(definition, SelectedNativeDefinition::Lexical(_))
            }) || intrinsic
                .iter()
                .any(|descriptor| descriptor.identity() == identity)
                || external_owners.iter().any(|(id, _)| *id == identity);
            if may_be_ambiguous
                || !known
                || (storage_language != "go" && value.ty().indirection() != 0)
            {
                semantics.push(identity);
            }
        }
    }
    for projection in answer.projections() {
        if !answer
            .projected_frontiers()
            .iter()
            .any(|frontier| frontier.slot() == projection.output_slot())
        {
            semantics.push(projection.output_slot());
        }
    }
    for shape in answer.projected_type_shapes() {
        if !shape.supported() {
            semantics.push(shape.output_slot());
        }
    }
    semantics.sort_unstable();
    semantics.dedup();
    let session = ResolutionSession::unbounded();
    semantics
        .into_iter()
        .map(|semantic| {
            let unit = nominal
                .iter()
                .find_map(|(id, definition)| match definition {
                    SelectedNativeDefinition::Unit(unit) if *id == semantic => Some(unit),
                    _ => None,
                });
            let identity = if let Some(unit) = unit {
                public_diagnostic_identity("semantic", Some(unit), None, None)
            } else {
                selected_public_diagnostic_identity(ready, semantic, cancellation, &session)?
            };
            Ok((semantic, identity))
        })
        .collect()
}

/// Project a semantic's available evidence into a portable public identity.
/// Numeric semantic aliases are deliberately never an input to this policy.
#[doc(hidden)]
pub fn public_diagnostic_identity(
    kind: &str,
    declaration: Option<&CodeUnit>,
    shared_digest: Option<&[u8; 32]>,
    site: Option<&serde_json::Value>,
) -> String {
    if let Some(unit) = declaration {
        return unit.declaration_id().to_string();
    }
    if let Some(digest) = shared_digest {
        return format!(
            "shared:{}",
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
    }
    if let Some(site) = site
        && let (Some(path), Some(line), Some(column)) = (
            site.get("path").and_then(|v| v.as_str()),
            site.get("line"),
            site.get("column"),
        )
    {
        return format!("{path}:{line}:{column}");
    }
    kind.to_owned()
}

/// Keep alternative multiplicity while ordering by public evidence.
#[doc(hidden)]
pub fn public_diagnostic_targets(
    targets: &[SemanticId],
    project: impl Fn(SemanticId) -> String,
) -> Vec<String> {
    let mut projected = targets
        .iter()
        .map(|target| project(*target))
        .collect::<Vec<_>>();
    projected.sort_unstable();
    projected
}

/// The public structure of one incomplete reason, without Debug aliases.
#[doc(hidden)]
pub fn public_reason_details(
    reason: &ResolutionIncompleteReason,
) -> (&'static str, Option<SemanticId>) {
    match *reason {
        // An outward consumer may describe an evidence completion that already
        // carries the gap's origin.
        ResolutionIncompleteReason::StoredGap { semantic: id, .. }
        | ResolutionIncompleteReason::UnsupportedSemantic(id)
        | ResolutionIncompleteReason::ReceiverSubclassObligation(id) => {
            ("UnsupportedSemantic", Some(id))
        }
        ResolutionIncompleteReason::OpenBoundary { semantic, .. } => {
            ("OpenBoundary", Some(semantic))
        }
        ResolutionIncompleteReason::CyclicPrefixDependency(id) => {
            ("CyclicPrefixDependency", Some(id))
        }
        ResolutionIncompleteReason::InconsistentPrecedence(id) => {
            ("InconsistentPrecedence", Some(id))
        }
        ResolutionIncompleteReason::ReceiverBudgetExhausted(id) => {
            ("ReceiverBudgetExhausted", Some(id))
        }
        ResolutionIncompleteReason::TimeBudgetExceeded(id) => ("TimeBudgetExceeded", Some(id)),
        ResolutionIncompleteReason::Cancelled => ("Cancelled", None),
        ResolutionIncompleteReason::CyclicExpansion(_) => ("CyclicExpansion", None),
        ResolutionIncompleteReason::UnmountedFile { .. } => ("UnmountedFile", None),
        ResolutionIncompleteReason::OverlayFrontierUnknown(id) => {
            ("OverlayFrontierUnknown", Some(id))
        }
        ResolutionIncompleteReason::InactiveCfgTarget(id) => ("InactiveCfgTarget", Some(id)),
        ResolutionIncompleteReason::Unclassified(id) => ("Unclassified", Some(id)),
    }
}

#[doc(hidden)]
pub fn public_completion_details(
    completion: &ResolutionCompletion,
    project: impl Fn(SemanticId) -> String,
) -> String {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return "Complete".to_owned();
    };
    let mut details = reasons
        .iter()
        .map(|reason| {
            let (kind, semantic) = public_reason_details(reason);
            let mut fields = vec![kind.to_owned()];
            if let Some(semantic) = semantic {
                fields.push(project(semantic));
            }
            if let ResolutionIncompleteReason::OpenBoundary { status, .. } = reason {
                fields.push(status.label().to_owned());
            }
            fields.join(": ")
        })
        .collect::<Vec<_>>();
    details.sort_unstable();
    format!("Incomplete [{}]", details.join(", "))
}

fn selected_public_completion_details(
    ready: &ReadySelectedResolution<'_, '_>,
    completion: &ResolutionCompletion,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<String> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Ok("Complete".to_owned());
    };
    let projected = reasons
        .iter()
        .filter_map(|reason| public_reason_details(reason).1)
        .map(|semantic| {
            Ok((
                semantic,
                selected_public_diagnostic_identity(ready, semantic, cancellation, session)?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    Ok(public_completion_details(completion, |semantic| {
        projected[&semantic].clone()
    }))
}

/// Locate the source evidence of a semantic through the native row relations.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn selected_public_diagnostic_site_key(
    ready: &ReadySelectedResolution<'_, '_>,
    semantic: SemanticId,
) -> Result<Option<(u32, i64)>> {
    let (Some(ordinal), Some(key)) = (semantic.ordinal(), semantic.local_key()) else {
        return Ok(None);
    };
    let mount = ready
        .inventory
        .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    let memo_key = (mount.blob_id(), key);
    let cached = ready
        .public_diagnostic_sites
        .borrow()
        .get(&memo_key)
        .copied();
    let site = if let Some(site) = cached {
        site
    } else {
        let site = ready.inventory.connection().prepare_cached(
        "SELECT source_site AS site, 0 AS priority FROM resolution_semantic_sites WHERE blob_id=?1 AND semantic_key=?2
         UNION ALL SELECT site, 1 FROM resolution_gap_reasons WHERE blob_id=?1 AND reason=?2
         UNION ALL SELECT site, 2 FROM resolution_definition_property_gaps WHERE blob_id=?1 AND reason=?2
         ORDER BY priority, site LIMIT 1"
        )?.query_row(rusqlite::params![mount.blob_id(), key], |row| row.get::<_, i64>(0)).optional()?;
        ready
            .public_diagnostic_sites
            .borrow_mut()
            .insert_bounded(memo_key, site);
        site
    };
    Ok(site.map(|site| (ordinal, site)))
}

pub(super) fn selected_public_diagnostic_site(
    ready: &ReadySelectedResolution<'_, '_>,
    semantic: SemanticId,
    cancellation: &CancellationToken,
) -> Result<Option<serde_json::Value>> {
    match selected_public_diagnostic_site_key(ready, semantic)? {
        Some((ordinal, site)) => obligation_site_details(ready, ordinal, site, cancellation),
        None => Ok(None),
    }
}

/// Resolve evidence for one query only. No identity lookup survives its answer.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn selected_public_diagnostic_identity(
    ready: &ReadySelectedResolution<'_, '_>,
    semantic: SemanticId,
    cancellation: &CancellationToken,
    _session: &ResolutionSession,
) -> Result<String> {
    use crate::analyzer::resolution::SharedNameInterner;
    if cancellation.is_cancelled() {
        return Ok("semantic".to_owned());
    }
    // Only mounted declarations can project to source CodeUnits. Runtime
    // reason aliases have no source authority; do not ask the resolver to
    // invent one while rendering a diagnostic.
    let declaration = if let (Some(ordinal), Some(key)) = (semantic.ordinal(), semantic.local_key())
    {
        let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
        let coordinate = (ordinal, ResolutionLocalKey::new(i64::from(key)));
        let mounts = SelectedMountTable::new(&ready.inventory);
        let mount = mounts.mount_by_ordinal(ordinal)?;
        // A reason operand can be an unregistered local obligation, rather
        // than a declaration. Read the source crosswalk without requiring
        // declaration authority from the resolver just to explain it.
        if let Some(mut rows) = read_fragment_definition_rows(ready, &[coordinate], cancellation)? {
            if mount.semantic_language() == Language::Rust {
                match rows.units.remove(&coordinate) {
                    Some(rows) => {
                        let mut units = rows
                            .iter()
                            .map(|row| RustMountUnits::new(ready, &mount)?.unit(row))
                            .collect::<Result<Vec<_>>>()?;
                        units.sort_unstable();
                        units.dedup();
                        (units.len() == 1).then(|| units.remove(0))
                    }
                    None => None,
                }
            } else {
                match project_fragment_definition(ready, coordinate, &mut rows)? {
                    Some(SelectedNativeDefinition::Unit(unit)) => Some(unit),
                    _ => None,
                }
            }
        } else {
            None
        }
    } else {
        None
    };
    if cancellation.is_cancelled() {
        return Ok("semantic".to_owned());
    }
    if let Some(unit) = declaration.as_ref() {
        return Ok(public_diagnostic_identity(
            "semantic",
            Some(unit),
            None,
            None,
        ));
    }
    let digest = if let Some(name) = semantic.shared_name_id() {
        match ready.shared_names().digest_for_id(name) {
            Some(digest) => Some(digest),
            None if name.is_interned() => ready
                .inventory
                .connection()
                .prepare_cached(
                    "SELECT identity_digest FROM main.resolution_identities WHERE id=?1",
                )?
                .query_row([i64::from(name.get())], |row| row.get::<_, [u8; 32]>(0))
                .optional()?,
            None => None,
        }
    } else {
        None
    };
    let site = selected_public_diagnostic_site(ready, semantic, cancellation)?;
    Ok(public_diagnostic_identity(
        "semantic",
        None,
        digest.as_ref(),
        site.as_ref(),
    ))
}

fn native_reference_reason_details(
    ready: &ReadySelectedResolution<'_, '_>,
    operation: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
    reference: SemanticId,
    completion: &ResolutionCompletion,
    cancellation: &CancellationToken,
) -> Result<Vec<(&'static str, String)>> {
    let Some(ordinal) = reference.ordinal() else {
        return super::deduplicated_named_reason_details(ready, completion, cancellation);
    };
    let mount = SelectedMountTable::new(&ready.inventory)
        .mount_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
    if !matches!(
        mount.semantic_language(),
        Language::Java | Language::Kotlin | Language::Scala
    ) {
        return super::deduplicated_named_reason_details(ready, completion, cancellation);
    }
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Ok(Vec::new());
    };
    let site = obligation_site_details(
        ready,
        ordinal,
        i64::from(
            reference
                .local_key()
                .expect("a mounted reference has a local key"),
        ),
        cancellation,
    )?;
    let mut details = Vec::new();
    for reason in reasons.iter() {
        let mut named = named_reason_details(
            ready,
            &ResolutionCompletion::incomplete([*reason]),
            cancellation,
        )?;
        if named.is_empty() {
            let (kind, semantic) = public_reason_details(reason);
            let session = ResolutionSession::unbounded();
            let mut evidence = kind.to_owned();
            if let Some(semantic) = semantic {
                let identity =
                    selected_public_diagnostic_identity(ready, semantic, cancellation, &session)?;
                if identity != "semantic" {
                    evidence = format!("{kind}: {identity}");
                }
                if let Some((operation_name, semantics)) =
                    operation.service_reason_details(semantic)
                {
                    let mut operands = Vec::with_capacity(semantics.len());
                    for anchor in semantics {
                        let source_site = match (anchor.ordinal(), anchor.local_key()) {
                            (Some(ordinal), Some(key)) => obligation_site_details(
                                ready,
                                ordinal,
                                i64::from(key),
                                cancellation,
                            )?,
                            _ => None,
                        };
                        let descriptor = operation.read_intrinsic_type_descriptors(&[anchor])?;
                        operands.push(serde_json::json!({
                            "identity": selected_public_diagnostic_identity(ready, anchor, cancellation, &session)?,
                            "site": source_site,
                            "intrinsic_types": descriptor.map(|values| values.iter().map(|value| value.spelling().to_owned()).collect::<Vec<_>>()),
                        }));
                    }
                    evidence =
                        serde_json::json!({"operation": operation_name, "operands": operands})
                            .to_string();
                } else if let Some(descriptors) =
                    operation.read_intrinsic_type_descriptors(&[semantic])?
                    && !descriptors.is_empty()
                {
                    evidence = serde_json::json!({"identity": identity, "intrinsic_types": descriptors.iter().map(|value| value.spelling()).collect::<Vec<_>>()}).to_string();
                }
            }
            // The message below embeds this evidence as a string, so sorting
            // the outer message cannot reach its keys (#6112).
            named.push((kind, feature_invariant_reason_json(evidence)));
        }
        for (kind, evidence) in named {
            // Named provider reasons retain their complete evidence. The query
            // site also anchors context-owned obligations with no persisted site.
            let message = match serde_json::from_str::<serde_json::Value>(&evidence) {
                Ok(value) if value.get("site").is_some() => evidence,
                // The outer sort cannot reach JSON nested as a string, so sort
                // it before nesting (#6112).
                _ => serde_json::json!({
                    "kind": kind,
                    "site": site,
                    "semantic": feature_invariant_reason_json(evidence),
                })
                .to_string(),
            };
            details.push((kind, feature_invariant_reason_json(message)));
        }
    }
    details.sort_unstable();
    // Do not deduplicate: each retained obligation must remain represented.
    Ok(details)
}

#[doc(hidden)]
pub fn project_native_definition_units(
    ready: &ReadySelectedResolution<'_, '_>,
    definitions: &[SemanticId],
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<SelectedNativeDefinitions> {
    project_native_definition_units_with_language(ready, definitions, None, cancellation, session)
}

fn project_native_definition_units_with_language(
    ready: &ReadySelectedResolution<'_, '_>,
    definitions: &[SemanticId],
    reference_language: Option<Language>,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<SelectedNativeDefinitions> {
    let lexical = ready.lexical_source();
    let mut coordinates = Vec::with_capacity(definitions.len());
    let mut source_definitions = Vec::with_capacity(definitions.len());
    let mut projected = Vec::with_capacity(definitions.len());
    for &definition in definitions {
        if ready
            .context_identities
            .external_member_identity(definition)
            .is_some()
        {
            continue;
        }
        if cancellation.is_cancelled() || !session.scope_step() {
            return Ok(SelectedNativeDefinitions::Cancelled);
        }
        // Only JVM owners take the JVM authority rule; another language's owner
        // keeps its existing projection below.
        if ready.context_identities.external_owner_language(definition)
            == Some(crate::analyzer::resolution::ExternalOwnerLanguage::Jvm)
            && let Some(owner) = ready.context_identities.external_owner_identity(definition)
        {
            let indexed = owner.provider_id.as_ref() != "jvm-intrinsic"
                && ready
                    .typed_source()
                    .external_owner_type_is_indexed(&owner)?;
            let nominal = crate::analyzer::resolution::fact_resolution::demand_scheduler::jvm_external_nominal_authority(
                &owner.provider_id,
                indexed,
            );
            let authority =
                external_owner_definition_authority(&owner, reference_language, nominal);
            if authority != ExternalOwnerDefinitionAuthority::OtherIntrinsicOwner {
                projected.push((
                    definition,
                    SelectedNativeDefinition::ExternalOwner { owner, authority },
                ));
                continue;
            }
        }
        let Some(provenance) = lexical.semantic_provenance(definition, cancellation)? else {
            return Ok(SelectedNativeDefinitions::Cancelled);
        };
        match provenance {
            SelectedSemanticProvenance::FragmentLocal(provenance) => {
                source_definitions.push(definition);
                coordinates.push((provenance.mount().ordinal(), provenance.local_key()));
            }
            _ => {
                let Some(intrinsic) =
                    project_intrinsic_definition(ready, definition, cancellation)?
                else {
                    return Ok(if cancellation.is_cancelled() {
                        SelectedNativeDefinitions::Cancelled
                    } else {
                        SelectedNativeDefinitions::Unavailable
                    });
                };
                projected.push((definition, intrinsic));
            }
        }
    }
    match project_source_definition_coordinates(
        ready,
        &source_definitions,
        &coordinates,
        cancellation,
        session,
    )? {
        SelectedNativeDefinitions::Ready(source) => {
            projected.extend(source);
            Ok(SelectedNativeDefinitions::Ready(projected))
        }
        stopped => Ok(stopped),
    }
}

/// The reverse candidate reader constructed these IDs from complete selected
/// rows, so their mount/local-key coordinates already have source authority.
/// Do not rediscover that provenance once per candidate.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
pub(super) fn project_hydrated_source_definition_units(
    ready: &ReadySelectedResolution<'_, '_>,
    definitions: &[SemanticId],
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<SelectedNativeDefinitions> {
    let coordinates = definitions
        .iter()
        .map(|definition| {
            (
                SelectedResolutionMountOrdinal::new(
                    definition
                        .ordinal()
                        .expect("hydrated source definition has a mount"),
                ),
                ResolutionLocalKey::new(i64::from(
                    definition
                        .local_key()
                        .expect("hydrated source definition has a local key"),
                )),
            )
        })
        .collect::<Vec<_>>();
    let mounts = coordinates
        .iter()
        .map(|(mount, _)| *mount)
        .collect::<Vec<_>>();
    ready
        .inventory
        .requested_mount_rows()
        .prefetch_ordinals(ready.inventory.connection(), &mounts)?;
    project_source_definition_coordinates(ready, definitions, &coordinates, cancellation, session)
}

fn project_source_definition_coordinates(
    ready: &ReadySelectedResolution<'_, '_>,
    source_definitions: &[SemanticId],
    coordinates: &[(SelectedResolutionMountOrdinal, ResolutionLocalKey)],
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<SelectedNativeDefinitions> {
    let mut projected = Vec::with_capacity(source_definitions.len());
    let Some(mut rows) = read_fragment_definition_rows(ready, coordinates, cancellation)? else {
        return Ok(SelectedNativeDefinitions::Cancelled);
    };
    for (&definition, coordinate) in source_definitions.iter().zip(coordinates.iter().copied()) {
        if cancellation.is_cancelled() || !session.scope_step() {
            return Ok(SelectedNativeDefinitions::Cancelled);
        }
        // Non-structural intrinsic identities are shared. A fragment-local
        // declaration with no source projection is not a source-free intrinsic.
        let Some(unit) = project_fragment_definition(ready, coordinate, &mut rows)? else {
            return Ok(if cancellation.is_cancelled() {
                SelectedNativeDefinitions::Cancelled
            } else {
                SelectedNativeDefinitions::Unavailable
            });
        };
        projected.push((definition, unit));
    }
    if cancellation.is_cancelled() {
        Ok(SelectedNativeDefinitions::Cancelled)
    } else {
        Ok(SelectedNativeDefinitions::Ready(projected))
    }
}

/// The declarations of the owner types an absent-member fact names, or none
/// when any owner has no parser-unit projection.
pub(super) fn project_absent_member_owners(
    ready: &ReadySelectedResolution<'_, '_>,
    owners: &[SemanticId],
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<Vec<CodeUnit>> {
    if owners.is_empty() {
        return Ok(Vec::new());
    }
    let SelectedNativeDefinitions::Ready(rows) =
        project_native_definition_units(ready, owners, cancellation, session)?
    else {
        return Ok(Vec::new());
    };
    let mut units = rows
        .into_iter()
        .filter_map(|(_, definition)| match definition {
            SelectedNativeDefinition::Unit(unit) => Some(unit),
            SelectedNativeDefinition::Lexical(_)
            | SelectedNativeDefinition::Intrinsic { .. }
            | SelectedNativeDefinition::ExternalOwner { .. } => None,
        })
        .collect::<Vec<_>>();
    if units.len() != owners.len() {
        return Ok(Vec::new());
    }
    units.sort_unstable();
    Ok(units)
}

/// Project every definition in one batch, with no all-or-nothing outcome: a
/// definition with no source or intrinsic projection has `None`, while the
/// others retain their available projections. `None` overall when cancelled.
///
/// A source-free boundary for diagnostic identities. Runtime aliases and
/// reference-site recipes never leave the selected operation through this API.
#[derive(Debug, Clone)]
pub enum SelectedDiagnosticIdentity {
    Declaration(CodeUnit),
    Lexical {
        canonical_name: String,
        source_file: Option<ProjectFile>,
    },
    Named {
        canonical_name: String,
    },
    Unavailable,
}

/// Borrowed selected source for optional diagnostic decoration. The call scan
/// supplies only sources it already admitted; the renderer performs no I/O.
#[derive(Clone, Copy)]
#[doc(hidden)]
pub struct SelectedCallDiagnosticSource<'a> {
    pub blob_oid: git2::Oid,
    pub source: &'a str,
    pub line_starts: &'a [usize],
}

#[doc(hidden)]
pub trait SelectedCallDiagnosticSources {
    fn source(&self, file: &ProjectFile) -> Option<SelectedCallDiagnosticSource<'_>>;
}

impl SelectedCallDiagnosticSources for BTreeMap<ProjectFile, SelectedCallDiagnosticSource<'_>> {
    fn source(&self, file: &ProjectFile) -> Option<SelectedCallDiagnosticSource<'_>> {
        self.get(file).copied()
    }
}

/// Plain producer records captured before the originating fact operation drops.
/// No reader, session, grant or capability crosses this boundary.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct SelectedCallReason {
    semantic: SemanticId,
    named: Option<(&'static str, std::sync::Arc<str>)>,
    determinism: Option<crate::analyzer::resolution::ReasonDeterminism>,
    service: Option<(String, Vec<SemanticId>)>,
}

impl SelectedCallReason {
    /// Operation-local producer identity; never rendered or persisted here.
    pub fn semantic(&self) -> SemanticId {
        self.semantic
    }

    pub(super) fn translate(
        mut self,
        translation: &impl crate::analyzer::resolution::ResolutionIdentityTranslation,
    ) -> Self {
        self.semantic = translation.semantic(self.semantic);
        if let Some((_, operands)) = &mut self.service {
            for operand in operands {
                *operand = translation.semantic(*operand);
            }
        }
        self
    }
}

/// Capture only existing memory metadata. Ordinary native point/usage queries
/// pay no diagnostic SQL or projection; call diagnostics demand that later.
pub(super) fn capture_call_target_reasons(
    ready: &ReadySelectedResolution<'_, '_>,
    operation: &crate::analyzer::resolution::FactResolutionOperation<'_>,
    completion: &ResolutionCompletion,
) -> Vec<SelectedCallReason> {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return Vec::new();
    };
    let mut semantics = reasons
        .iter()
        .filter_map(|reason| match reason {
            ResolutionIncompleteReason::Cancelled
            | ResolutionIncompleteReason::ReceiverBudgetExhausted(_)
            | ResolutionIncompleteReason::TimeBudgetExceeded(_) => None,
            _ => public_reason_details(reason).1,
        })
        .collect::<Vec<_>>();
    semantics.sort_unstable();
    semantics.dedup();
    semantics
        .into_iter()
        .map(|semantic| SelectedCallReason {
            semantic,
            named: ready.context_identities.named_reason(semantic),
            determinism: ready.context_identities.named_reason_determinism(semantic),
            service: operation.service_reason_details(semantic),
        })
        .collect()
}

/// Demand portable diagnostic metadata inside the existing selected operation.
/// This never resolves a reference or changes its completion/work allowance.
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: selected diagnostic metadata read"
)]
pub(super) fn call_target_read_causes(
    ready: &ReadySelectedResolution<'_, '_>,
    reasons: &[SelectedCallReason],
    sources: &dyn SelectedCallDiagnosticSources,
    cancellation: &CancellationToken,
) -> Result<
    Option<
        Vec<(
            SemanticId,
            brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete,
        )>,
    >,
> {
    use crate::analyzer::resolution::ReasonDeterminism;
    use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
    // A producer reason can be shared by many answers in the incoming batch.
    let reasons = reasons
        .iter()
        .map(|reason| (reason.semantic, reason))
        .collect::<BTreeMap<_, _>>()
        .into_values()
        .collect::<Vec<_>>();
    let mut service_reasons = BTreeMap::new();
    let mut operands = Vec::new();
    let mut inputs = Vec::new();
    let mut mounted = Vec::new();
    for &reason in &reasons {
        let semantic = reason.semantic;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if let Some((name, anchors)) = &reason.service {
            operands.extend(anchors.iter().copied());
            service_reasons.insert(semantic, (name, anchors));
        }
        if let (Some(ordinal), Some(key)) = (semantic.ordinal(), semantic.local_key())
            && super::super::resolution_stage::allocation::is_ordinary_key(key)
        {
            let mount = ready
                .inventory
                .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
            inputs.push((mount.blob_id(), key));
            mounted.push((semantic, mount.persisted_relative_path().to_owned()));
        }
    }
    operands.sort_unstable();
    operands.dedup();
    let Some(identities) = diagnostic_definition_units(ready, &operands, cancellation)? else {
        return Ok(None);
    };
    let operands = operands
        .into_iter()
        .zip(identities)
        .map(|(semantic, identity)| {
            let name = match identity {
                SelectedDiagnosticIdentity::Declaration(unit) => unit.fq_name().to_owned(),
                SelectedDiagnosticIdentity::Lexical { canonical_name, .. }
                | SelectedDiagnosticIdentity::Named { canonical_name } => canonical_name,
                SelectedDiagnosticIdentity::Unavailable => "unavailable".to_owned(),
            };
            (semantic, name)
        })
        .collect::<BTreeMap<_, _>>();
    let mut origins = BTreeMap::new();
    let mut transfers = BTreeMap::new();
    if !inputs.is_empty() {
        let keys =
            serde_json::to_string(&inputs).map_err(|error| StoreError::new(error.to_string()))?;
        let Some((rows, rules)) = super::super::resolution::read_resolution_statement(
            ready.inventory.connection(),
            cancellation,
            |conn| {
                let mut statement = conn.prepare_cached(NATIVE_ARGUMENT_REASON_GAP_REASONS_SQL)?;
                let rows = statement
                    .query_map(rusqlite::params![keys], |row| {
                        Ok((
                            row.get::<_, usize>(0)?,
                            row.get::<_, Option<i64>>(1)?,
                            row.get::<_, Option<i64>>(2)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut statement = conn.prepare_cached(
                    "SELECT CAST(input.key AS INTEGER), transfer.kind, transfer.indirection_delta, transfer.reference_indirection_delta
                     FROM json_each(?1) AS input
                     JOIN main.resolution_type_transfers AS transfer
                       ON transfer.blob_id=CAST(input.value->>0 AS INTEGER)
                      AND transfer.rule=CAST(input.value->>1 AS INTEGER)
                     ORDER BY CAST(input.key AS INTEGER)"
                )?;
                let rules = statement
                    .query_map(rusqlite::params![keys], |row| {
                        Ok((
                            row.get::<_, usize>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(Some((rows, rules)))
            },
        )?
        else {
            return Ok(None);
        };
        for (index, kind, delta, reference_delta) in rules {
            let (semantic, path) = &mounted[index];
            let kind = super::super::resolution_prepare::resolution_rows::from_code(
                brokk_bifrost_core::analyzer::resolution_facts::ALL_RESOLUTION_TYPE_TRANSFER_KINDS,
                kind,
                "type transfer kind",
            )?;
            transfers.insert(*semantic, serde_json::json!({"path": path, "kind": format!("{kind:?}"), "indirection_delta": delta, "reference_indirection_delta": reference_delta}));
        }
        let gaps = rows
            .into_iter()
            .filter_map(|(index, site, origin)| {
                site.zip(origin).map(|(site, origin)| (index, site, origin))
            })
            .collect::<Vec<_>>();
        let sites = gaps
            .iter()
            .map(|&(index, site, _)| {
                (
                    mounted[index]
                        .0
                        .ordinal()
                        .expect("mounted reason has an ordinal"),
                    site,
                )
            })
            .collect::<Vec<_>>();
        let Some(source_sites) =
            obligation_site_details_batch(ready, &sites, sources, cancellation)?
        else {
            return Ok(None);
        };
        for ((index, _, origin), source_site) in gaps.into_iter().zip(source_sites) {
            let (semantic, path) = &mounted[index];
            let kind =
                super::super::resolution_prepare::resolution_rows::gap_origin_from_code(origin)?
                    .kind()
                    .label();
            origins.insert(
                *semantic,
                serde_json::json!({"path": path, "site": source_site, "origin": kind}),
            );
        }
    }
    let named = reasons
        .iter()
        .filter_map(|reason| {
            reason
                .named
                .as_ref()
                .map(|(_, evidence)| (reason.semantic, evidence.as_ref()))
        })
        .collect::<Vec<_>>();
    let Some(evidence) = super::public_rust_call_evidence(
        ready,
        &named
            .iter()
            .map(|(_, evidence)| *evidence)
            .collect::<Vec<_>>(),
        sources,
        cancellation,
    )?
    else {
        return Ok(None);
    };
    let mut public_named = named
        .into_iter()
        .map(|(semantic, _)| semantic)
        .zip(evidence)
        .collect::<BTreeMap<_, _>>();
    let mut reads = Vec::new();
    for &reason in &reasons {
        let semantic = reason.semantic;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        // The issuer alone declares whether every deciding input is recorded.
        // Missing/request/unaudited declarations stay operational, regardless of
        // the label or how often a reproduction gives the same result.
        let named = &reason.named;
        let mut detail = serde_json::Map::new();
        if let Some((name, _)) = named {
            detail.insert("producer".into(), serde_json::json!(name));
            detail.insert(
                "evidence".into(),
                // Project store blob keys through the one public-evidence owner;
                // `reason.named` keeps the raw evidence for identity and joins.
                serde_json::json!(feature_invariant_reason_json(
                    public_named
                        .remove(&semantic)
                        .expect("each named producer has projected evidence")
                )),
            );
        }
        if let Some((name, anchors)) = service_reasons.get(&semantic) {
            detail.insert("operation".into(), serde_json::json!(name));
            detail.insert(
                "operands".into(),
                serde_json::json!(
                    anchors
                        .iter()
                        .map(|anchor| &operands[anchor])
                        .collect::<Vec<_>>()
                ),
            );
        }
        if let Some(origin) = origins.remove(&semantic) {
            detail.insert("lowering".into(), origin);
        }
        if let Some(transfer) = transfers.remove(&semantic) {
            detail.insert("type_transfer".into(), transfer);
        }
        if detail.is_empty() {
            continue;
        }
        let determinism = reason.determinism;
        let read = match determinism {
            Some(ReasonDeterminism::Snapshot { inputs }) if named.is_some() => {
                detail.insert("snapshot_inputs".into(), serde_json::json!(inputs));
                QueryReadIncomplete::SemanticEvidenceGap(
                    feature_invariant_reason_json(serde_json::Value::Object(detail).to_string())
                        .into(),
                )
            }
            Some(ReasonDeterminism::Snapshot { .. })
            | Some(ReasonDeterminism::Unaudited)
            | None => {
                detail.insert("determinism".into(), serde_json::json!("unaudited"));
                QueryReadIncomplete::SemanticEvidenceUnavailable(
                    feature_invariant_reason_json(serde_json::Value::Object(detail).to_string())
                        .into(),
                )
            }
            Some(ReasonDeterminism::Request { cause }) => {
                detail.insert("request_cause".into(), serde_json::json!(cause));
                QueryReadIncomplete::SemanticEvidenceUnavailable(
                    feature_invariant_reason_json(serde_json::Value::Object(detail).to_string())
                        .into(),
                )
            }
        };
        reads.push((semantic, read));
    }
    Ok(Some(reads))
}

/// Missing declaration provenance is a per-item gap for diagnostic evidence,
/// unlike a resolver's definition query, where it stops authoritative binding.
/// Every projectable item shares one batched declaration crosswalk read.
pub(super) fn diagnostic_definition_units(
    ready: &ReadySelectedResolution<'_, '_>,
    definitions: &[SemanticId],
    cancellation: &CancellationToken,
) -> Result<Option<Vec<SelectedDiagnosticIdentity>>> {
    let mut result = definitions
        .iter()
        .map(|_| SelectedDiagnosticIdentity::Unavailable)
        .collect::<Vec<_>>();
    // Reason operands can be runtime aliases with no selected authority. Read
    // the declaration crosswalk, as selected_public_diagnostic_identity does,
    // rather than requiring resolver provenance merely to explain a gap.
    let mut pending = Vec::new();
    for (index, &definition) in definitions.iter().enumerate() {
        if let Some(owner) = ready.context_identities.external_owner_identity(definition) {
            result[index] = SelectedDiagnosticIdentity::Named {
                canonical_name: owner.owner_fqn.to_string(),
            };
        } else if let Some((kind, _)) = ready.context_identities.named_reason(definition) {
            // A context-owned reason operand keeps its portable kind (for
            // example UnsupportedMacroGeneratedModule). Its evidence text can
            // carry paths and other detail, so it stays out of the identity.
            result[index] = SelectedDiagnosticIdentity::Named {
                canonical_name: kind.to_owned(),
            };
        } else if let (Some(ordinal), Some(key)) = (definition.ordinal(), definition.local_key()) {
            let coordinate = (
                SelectedResolutionMountOrdinal::new(ordinal),
                ResolutionLocalKey::new(i64::from(key)),
            );
            pending.push((index, coordinate));
        }
    }
    let mut coordinates = pending
        .iter()
        .map(|(_, coordinate)| *coordinate)
        .collect::<Vec<_>>();
    coordinates.sort_unstable();
    coordinates.dedup();
    let Some(mut rows) = read_fragment_definition_rows(ready, &coordinates, cancellation)? else {
        return Ok(None);
    };
    let mounts = SelectedMountTable::new(&ready.inventory);
    let mut projected = BTreeMap::new();
    for coordinate in coordinates {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let mount = mounts.mount_by_ordinal(coordinate.0)?;
        let identity = match rows.units.get(&coordinate) {
            Some(unit_rows) if mount.semantic_language() == Language::Rust => {
                let mut units = unit_rows
                    .iter()
                    .map(|row| RustMountUnits::new(ready, &mount)?.unit(row))
                    .collect::<Result<Vec<_>>>()?;
                units.sort_unstable();
                units.dedup();
                if units.len() == 1 {
                    SelectedDiagnosticIdentity::Declaration(units.remove(0))
                } else {
                    SelectedDiagnosticIdentity::Unavailable
                }
            }
            // A definition without a parser unit can still be a lexical
            // declaration; dropping it would give distinct targets one fact.
            _ => match project_fragment_definition(ready, coordinate, &mut rows)? {
                Some(SelectedNativeDefinition::Unit(unit)) => {
                    SelectedDiagnosticIdentity::Declaration(unit)
                }
                Some(SelectedNativeDefinition::Lexical(definition)) => {
                    SelectedDiagnosticIdentity::Lexical {
                        canonical_name: definition.identifier,
                        source_file: definition.source_file,
                    }
                }
                Some(
                    SelectedNativeDefinition::Intrinsic { .. }
                    | SelectedNativeDefinition::ExternalOwner { .. },
                ) => unreachable!("a fragment-local coordinate projects a unit or lexical item"),
                None => SelectedDiagnosticIdentity::Unavailable,
            },
        };
        projected.insert(coordinate, identity);
    }
    for (index, coordinate) in pending {
        result[index] = projected[&coordinate].clone();
    }
    Ok(Some(result))
}

/// Each entry is what [`project_native_definition_units`] returns for that
/// definition alone, so a caller that needs per-definition outcomes does not
/// have to call it once per definition.
/// Each definition with its projection, or `None` when it has none.
pub(super) type EachDefinitionProjection = Vec<(SemanticId, Option<SelectedNativeDefinition>)>;

pub(super) fn project_native_definition_units_each(
    ready: &ReadySelectedResolution<'_, '_>,
    definitions: &[SemanticId],
    cancellation: &CancellationToken,
) -> Result<Option<EachDefinitionProjection>> {
    let lexical = ready.lexical_source();
    let mut entries = Vec::with_capacity(definitions.len());
    for &definition in definitions {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let Some(provenance) = lexical.semantic_provenance(definition, cancellation)? else {
            return Ok(None);
        };
        let coordinate = match provenance {
            SelectedSemanticProvenance::FragmentLocal(provenance) => {
                Some((provenance.mount().ordinal(), provenance.local_key()))
            }
            // A shared name or generated declaration is not a parser unit.
            _ => None,
        };
        entries.push((definition, coordinate));
    }
    let coordinates = entries
        .iter()
        .filter_map(|(_, coordinate)| *coordinate)
        .collect::<Vec<_>>();
    let Some(mut rows) = read_fragment_definition_rows(ready, &coordinates, cancellation)? else {
        return Ok(None);
    };
    let mut projected = Vec::with_capacity(entries.len());
    for (definition, coordinate) in entries {
        let unit = match coordinate {
            Some(coordinate) => project_fragment_definition(ready, coordinate, &mut rows)?,
            None => project_intrinsic_definition(ready, definition, cancellation)?,
        };
        projected.push((definition, unit));
    }
    if cancellation.is_cancelled() {
        Ok(None)
    } else {
        Ok(Some(projected))
    }
}

pub(super) fn project_native_member_contexts(
    ready: &ReadySelectedResolution<'_, '_>,
    answer: &FactResolutionAnswer,
    cancellation: &CancellationToken,
) -> Result<Vec<ProjectedNativeMemberContext>> {
    if !crate::analyzer::resolution::resolution_diagnostics().recording() {
        return Ok(Vec::new());
    }
    let member_owners = answer.member_owners();
    let member_rejections = answer.member_rejections();
    let verdict_of = |target: SemanticId| {
        answer
            .callable_candidate_applicability()
            .iter()
            .find(|candidate| candidate.target() == target)
            .map_or(
                brokk_bifrost_core::analyzer::structural::callable::ApplicabilityVerdict::Unknown,
                |candidate| candidate.verdict(),
            )
    };
    if member_owners.is_empty() && member_rejections.is_empty() {
        return Ok(Vec::new());
    }
    let identities = member_owners
        .iter()
        .flat_map(|member| {
            std::iter::once(member.target()).chain(member.owner_path().iter().copied())
        })
        .chain(member_rejections.iter().flat_map(|rejection| {
            std::iter::once(rejection.owner().target())
                .chain(rejection.owner().owner_path().iter().copied())
        }))
        .filter(|identity| {
            ready.context_identities.external_owner_language(*identity)
                != Some(crate::analyzer::resolution::ExternalOwnerLanguage::Go)
                && !answer.model_member_selection().is_some_and(|selection| {
                    selection
                        .candidates
                        .iter()
                        .any(|member| member.target == *identity)
                })
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let metadata_session = ResolutionSession::unbounded();
    let SelectedNativeDefinitions::Ready(rows) =
        project_native_definition_units(ready, &identities, cancellation, &metadata_session)?
    else {
        return Ok(Vec::new());
    };
    let units = rows
        .into_iter()
        .filter_map(|(identity, definition)| match definition {
            SelectedNativeDefinition::Unit(unit) => Some((identity, unit)),
            SelectedNativeDefinition::Lexical(_)
            | SelectedNativeDefinition::Intrinsic { .. }
            | SelectedNativeDefinition::ExternalOwner { .. } => None,
        })
        .collect::<BTreeMap<_, _>>();
    let mut contexts = Vec::with_capacity(member_owners.len() + member_rejections.len());
    for member in member_owners {
        let Some(target) = units.get(&member.target()).cloned() else {
            continue;
        };
        let Some(owner_path) = member
            .owner_path()
            .iter()
            .map(|identity| units.get(identity).cloned())
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        contexts.push(ProjectedNativeMemberContext {
            target_identity: member.target(),
            target,
            owner_path,
            route_kind: member.route_kind(),
            go_interface_owner: member.go_interface_owner(),
            selected: answer
                .binding()
                .targets()
                .binary_search(&member.target())
                .is_ok(),
            rejection: None,
            applicability: verdict_of(member.target()),
        });
    }
    for rejection in member_rejections {
        let owner = rejection.owner();
        let Some(target) = units.get(&owner.target()).cloned() else {
            continue;
        };
        let Some(owner_path) = owner
            .owner_path()
            .iter()
            .map(|identity| units.get(identity).cloned())
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        contexts.push(ProjectedNativeMemberContext {
            target_identity: owner.target(),
            target,
            owner_path,
            route_kind: owner.route_kind(),
            go_interface_owner: owner.go_interface_owner(),
            selected: false,
            rejection: Some(rejection.reason()),
            applicability: verdict_of(owner.target()),
        });
    }
    Ok(contexts)
}

/// Selected declaration properties for this query's projected candidates only.
fn project_native_declared_visibilities(
    ready: &ReadySelectedResolution<'_, '_>,
    definitions: &SelectedNativeDefinitions,
    callable_candidates: &[(SemanticId, CodeUnit)],
    member_contexts: &[ProjectedNativeMemberContext],
    visibility_units: &[(SemanticId, CodeUnit)],
    cancellation: &CancellationToken,
) -> Result<Vec<(CodeUnit, crate::analyzer::structural::DeclaredVisibility)>> {
    use crate::analyzer::resolution::{
        SelectedTypedFactSource, TypedFactPageVisitor, TypedFactRequest,
    };
    if !crate::analyzer::resolution::resolution_diagnostics().recording() {
        return Ok(Vec::new());
    }
    let mut units = BTreeMap::new();
    if let SelectedNativeDefinitions::Ready(rows) = definitions {
        for (identity, definition) in rows {
            if let SelectedNativeDefinition::Unit(unit) = definition {
                units.insert(*identity, unit);
            }
        }
    }
    units.extend(
        callable_candidates
            .iter()
            .map(|(identity, unit)| (*identity, unit)),
    );
    units.extend(
        member_contexts
            .iter()
            .map(|context| (context.target_identity, &context.target)),
    );
    units.extend(
        visibility_units
            .iter()
            .map(|(identity, unit)| (*identity, unit)),
    );
    let identities = units.keys().copied().collect::<Vec<_>>();
    let mut result = Vec::new();
    let typed = ready.typed_source();
    for chunk in identities.chunks(crate::analyzer::resolution::MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
        let outcome = typed.visit_declaration_visibility_pages_for_definitions(
            TypedFactRequest::new(chunk),
            cancellation,
            &mut TypedFactPageVisitor::new(&mut |page| {
                for row in page {
                    let property = row.row();
                    if let Some(unit) = units.get(&property.definition()) {
                        result.push(((*unit).clone(), property.visibility()));
                    }
                }
                Ok(true)
            }),
        )?;
        if outcome.is_cancelled() {
            return Ok(Vec::new());
        }
    }
    Ok(result)
}

/// Query-owned projection of the selection's actual routes and outcomes.
#[derive(Default)]
#[doc(hidden)]
#[cfg_attr(any(test, feature = "test-support"), derive(Debug))]
pub struct ProjectedNativeTraceProvenance {
    #[doc(hidden)]
    pub rows: Vec<crate::analyzer::resolution::trace_vocabulary::TraceCandidate>,
    #[doc(hidden)]
    pub rejection_coverage: bool,
    pub(crate) visibility_units: Vec<(SemanticId, CodeUnit)>,
}

fn project_native_trace_provenance(
    ready: &ReadySelectedResolution<'_, '_>,
    answer: &FactResolutionAnswer,
    call_applicability_reason: Option<SemanticId>,
    definitions: &SelectedNativeDefinitions,
    callable_candidates: &[(SemanticId, CodeUnit)],
    member_contexts: &[ProjectedNativeMemberContext],
    cancellation: &CancellationToken,
) -> Result<ProjectedNativeTraceProvenance> {
    use crate::analyzer::resolution::trace_vocabulary::TraceCandidate;
    use crate::analyzer::resolution::trace_vocabulary::TraceCandidateRef;
    use crate::analyzer::structural::{CandidateOutcome, PrecedenceTier};
    if !crate::analyzer::resolution::resolution_diagnostics().native_rejection_projection_active() {
        return Ok(ProjectedNativeTraceProvenance::default());
    }
    use brokk_bifrost_core::analyzer::structural::callable::ApplicabilityVerdict;
    let binding = answer.binding();
    // An inapplicable or less specific candidate is refused by the call, not
    // by its lookup; both keep their row as a callable rejection.
    let refused_by_call = |verdict: ApplicabilityVerdict| {
        matches!(
            verdict,
            ApplicabilityVerdict::Inapplicable | ApplicabilityVerdict::LessSpecific
        )
    };
    let outcome_of = |witness: &crate::analyzer::resolution::ResolutionWitness| {
        let recorded = witness.candidate_outcome();
        match recorded {
            Some(CandidateOutcome::Rejected(_)) => recorded,
            _ if binding.targets().contains(&witness.target()) => Some(CandidateOutcome::Selected),
            _ if answer
                .callable_candidate_applicability()
                .iter()
                .any(|candidate| {
                    candidate.target() == witness.target() && refused_by_call(candidate.verdict())
                }) =>
            {
                Some(CandidateOutcome::Rejected(
                    crate::analyzer::structural::RejectionReason::CallableApplicabilityDeferred,
                ))
            }
            _ => None,
        }
    };

    // The call's own applicability obligation stays open while the verdicts
    // do not prove one unique winner (an ambiguity, an undecided candidate).
    // That is a fact about the selection, which the rows report; it is not a
    // candidate the lookup failed to enumerate.
    let enumerated_completion = call_applicability_reason.map_or_else(
        || binding.completion().clone(),
        |reason| {
            crate::analyzer::resolution::completion_without_unsupported_semantic(
                binding.completion(),
                reason,
            )
        },
    );
    let mut covered =
        !binding.witnesses().is_empty() && enumerated_completion == ResolutionCompletion::Complete;
    let mut identities = binding
        .witnesses()
        .iter()
        .filter_map(|witness| {
            let provenance = witness.native_provenance()?;
            let outcome = outcome_of(witness)?;
            let import_loser = matches!(
                outcome,
                CandidateOutcome::Rejected(
                    crate::analyzer::structural::RejectionReason::ShadowedByNearer
                )
            ) && matches!(
                provenance.tier,
                Some(PrecedenceTier::ExplicitImport | PrecedenceTier::WildcardImport)
            );
            (!import_loser).then_some(witness.target())
        })
        .collect::<Vec<_>>();
    identities.sort_unstable();
    identities.dedup();
    let mut units = BTreeMap::new();
    if let SelectedNativeDefinitions::Ready(selected) = definitions {
        units.extend(
            selected
                .iter()
                .map(|(identity, definition)| (*identity, definition)),
        );
    }
    identities.retain(|identity| !units.contains_key(identity));
    let additional = match project_native_definition_units(
        ready,
        &identities,
        cancellation,
        &ResolutionSession::unbounded(),
    )? {
        SelectedNativeDefinitions::Ready(projected) => projected,
        SelectedNativeDefinitions::Unavailable | SelectedNativeDefinitions::Cancelled => {
            covered = false;
            Vec::new()
        }
    };
    units.extend(
        additional
            .iter()
            .map(|(identity, definition)| (*identity, definition)),
    );
    let mut rows = Vec::new();
    // The public definition outcome carries at most one lexical definition.
    // Its existing ambiguity diagnostic reports an unrepresentable selection;
    // the trace must retain partial coverage rather than inventing a winner.
    let selected_lexical_count = match definitions {
        SelectedNativeDefinitions::Ready(rows) => rows
            .iter()
            .filter(|(_, definition)| matches!(definition, SelectedNativeDefinition::Lexical(_)))
            .count(),
        _ => 0,
    };
    let mut seen_imports = std::collections::HashSet::new();
    let mut projected_import_groups = std::collections::HashSet::new();
    for witness in binding.witnesses() {
        if cancellation.is_cancelled() {
            return Ok(ProjectedNativeTraceProvenance::default());
        }
        let Some(provenance) = witness.native_provenance() else {
            covered = false;
            continue;
        };
        covered &= provenance.rejection_coverage;
        let outcome = outcome_of(witness);
        match outcome {
            Some(CandidateOutcome::Selected) if binding.targets().contains(&witness.target()) => {
                let candidate = match units.get(&witness.target()) {
                    Some(SelectedNativeDefinition::Unit(unit)) => {
                        TraceCandidateRef::Unit(unit.clone())
                    }
                    Some(SelectedNativeDefinition::Lexical(lexical))
                        if selected_lexical_count == 1 =>
                    {
                        TraceCandidateRef::Lexical(lexical.clone())
                    }
                    Some(SelectedNativeDefinition::Intrinsic { canonical_name, .. }) => {
                        TraceCandidateRef::Intrinsic {
                            name: canonical_name.clone(),
                        }
                    }
                    Some(SelectedNativeDefinition::Lexical(_)) => {
                        covered = false;
                        continue;
                    }
                    Some(SelectedNativeDefinition::ExternalOwner { .. }) => {
                        covered = false;
                        continue;
                    }
                    None => {
                        covered = false;
                        continue;
                    }
                };
                let tier = provenance
                    .tier
                    .or_else(|| match units.get(&witness.target()) {
                        Some(SelectedNativeDefinition::Intrinsic { tier, .. }) => *tier,
                        _ => None,
                    });
                rows.push(TraceCandidate::selected(candidate, tier));
            }
            Some(CandidateOutcome::Rejected(reason)) => {
                if reason == crate::analyzer::structural::RejectionReason::ShadowedByNearer
                    && matches!(
                        provenance.tier,
                        Some(PrecedenceTier::ExplicitImport | PrecedenceTier::WildcardImport)
                    )
                {
                    if let Some((token, route)) = provenance.import_route.as_deref() {
                        if seen_imports.insert((*token, provenance.tier)) {
                            if let Some(candidate) =
                                project_native_import_binder(ready, *token, route, cancellation)?
                            {
                                rows.push(TraceCandidate::rejected(
                                    candidate,
                                    provenance.tier,
                                    reason,
                                ));
                            } else {
                                covered = false;
                            }
                        }
                    } else {
                        covered = false;
                    }
                } else {
                    let candidate = match units.get(&witness.target()) {
                        Some(SelectedNativeDefinition::Unit(unit)) => {
                            TraceCandidateRef::Unit(unit.clone())
                        }
                        Some(SelectedNativeDefinition::Lexical(lexical)) => {
                            TraceCandidateRef::Lexical(lexical.clone())
                        }
                        Some(SelectedNativeDefinition::Intrinsic { canonical_name, .. }) => {
                            TraceCandidateRef::Intrinsic {
                                name: canonical_name.clone(),
                            }
                        }
                        Some(SelectedNativeDefinition::ExternalOwner { .. }) => {
                            covered = false;
                            continue;
                        }
                        None => {
                            covered = false;
                            continue;
                        }
                    };
                    rows.push(TraceCandidate::rejected(candidate, provenance.tier, reason));
                }
            }
            _ => {
                covered = false;
            }
        }
        if projected_import_groups.insert(std::sync::Arc::as_ptr(&provenance.defeated_imports)) {
            for (token, tier, route) in provenance.defeated_imports.iter() {
                if seen_imports.insert((*token, Some(*tier))) {
                    if let Some(candidate) =
                        project_native_import_binder(ready, *token, route, cancellation)?
                    {
                        rows.push(TraceCandidate::rejected(
                            candidate,
                            Some(*tier),
                            crate::analyzer::structural::RejectionReason::ShadowedByNearer,
                        ));
                    } else {
                        covered = false;
                    }
                }
            }
        }
    }
    // Universe fallback has no parser route or source witness. Preserve the
    // actual binding and its table-owned tier without claiming rejected-route
    // coverage that the fallback did not retain.
    if let SelectedNativeDefinitions::Ready(selected) = definitions {
        for (identity, definition) in selected {
            if binding.targets().contains(identity)
                && let SelectedNativeDefinition::Intrinsic {
                    canonical_name,
                    tier,
                } = definition
                && !rows.iter().any(|row| {
                    row.is_selected()
                        && matches!(&row.candidate,
                    TraceCandidateRef::Intrinsic { name } if name == canonical_name)
                })
            {
                covered = false;
                rows.push(TraceCandidate::selected(
                    TraceCandidateRef::Intrinsic {
                        name: canonical_name.clone(),
                    },
                    *tier,
                ));
            }
        }
    }
    // Applicability is a later native selection stage. Every computed loser
    // needs either its actual witness outcome or the shared applicability row.
    //
    // A later phase may have erased the whole lookup group that supplied a
    // loser, so its callable verdict alone cannot prove route coverage. The
    // applicability filters drop a refused candidate's witness, so its route
    // was read when the check received it; the group survived when every
    // selected target was classified by that same check.
    let selection_classified = binding.targets().iter().all(|target| {
        answer
            .callable_candidate_applicability()
            .iter()
            .any(|candidate| candidate.target() == *target)
    });
    covered &= answer
        .callable_candidate_applicability()
        .iter()
        .all(|candidate| {
            if binding.targets().contains(&candidate.target()) {
                return true;
            }
            let witnessed = binding.witnesses().iter().any(|witness| {
                witness.target() == candidate.target() && witness.native_provenance().is_some()
            });
            if !witnessed && !(candidate.traced_route() && selection_classified) {
                return false;
            }
            let Some((_, unit)) = callable_candidates
                .iter()
                .find(|(target, _)| *target == candidate.target())
            else {
                return false;
            };
            refused_by_call(candidate.verdict())
                || rows.iter().any(|row| {
                    !row.is_selected()
                        && matches!(&row.candidate, TraceCandidateRef::Unit(found) if found == unit)
                })
        });
    covered &= answer.member_rejections().len()
        == member_contexts
            .iter()
            .filter(|context| context.rejection.is_some())
            .count();
    // A projected trace may never claim coverage for an unprojected selection.
    if let SelectedNativeDefinitions::Ready(selected) = definitions {
        covered &= selected.iter().all(|(_, definition)| {
            rows.iter().any(|row| {
                row.is_selected()
                    && match (definition, &row.candidate) {
                        (SelectedNativeDefinition::Unit(left), TraceCandidateRef::Unit(right)) => {
                            left == right
                        }
                        (
                            SelectedNativeDefinition::Lexical(left),
                            TraceCandidateRef::Lexical(right),
                        ) => left == right,
                        (
                            SelectedNativeDefinition::Intrinsic { canonical_name, .. },
                            TraceCandidateRef::Intrinsic { name },
                        ) => canonical_name == name,
                        _ => false,
                    }
            })
        });
    } else {
        covered = false;
    }
    if !covered {
        crate::profiling::note_with(|| {
            format!(
                "resolution::native_trace_partial binding={binding:?} callable={:?} member_contexts={member_contexts:?}",
                answer.callable_candidate_applicability(),
            )
        });
    }
    let visibility_units = units
        .into_iter()
        .filter_map(|(identity, definition)| match definition {
            SelectedNativeDefinition::Unit(unit) => Some((identity, unit.clone())),
            SelectedNativeDefinition::Lexical(_)
            | SelectedNativeDefinition::Intrinsic { .. }
            | SelectedNativeDefinition::ExternalOwner { .. } => None,
        })
        .collect();
    Ok(ProjectedNativeTraceProvenance {
        rows,
        rejection_coverage: covered,
        visibility_units,
    })
}

/// The exact source token establishes a binder. Recipes provide its structured
/// target segments; neither its target declaration nor a facts-arena node is guessed.
#[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
fn project_native_import_binder(
    ready: &ReadySelectedResolution<'_, '_>,
    token: SemanticId,
    route: &[SemanticId],
    cancellation: &CancellationToken,
) -> Result<Option<crate::analyzer::resolution::trace_vocabulary::TraceCandidateRef>> {
    use crate::analyzer::resolution::trace_vocabulary::{TraceCandidateRef, WILDCARD_ROUTE_NAME};
    let lexical = ready.lexical_source();
    let Some(SelectedSemanticProvenance::FragmentLocal(provenance)) =
        lexical.semantic_provenance(token, cancellation)?
    else {
        return Ok(None);
    };
    let ordinal = provenance.mount().ordinal();
    let record = ready.inventory.mount_record_by_ordinal(ordinal)?;
    let Some(import) =
        super::imports::selected_import_route(&ready.inventory, record.blob_id(), ordinal, token)?
    else {
        return Ok(None);
    };
    let mut segments = Vec::with_capacity(route.len());
    for page in route.chunks(crate::analyzer::resolution::MAX_SOURCE_ROWS_PER_BATCH) {
        let requests = page
            .iter()
            .map(|&semantic| SelectedLookupRecipeRequest {
                fragment: provenance.mount().fragment(),
                semantic,
            })
            .collect::<Vec<_>>();
        let SelectedLookupRecipeReadOutcome::Ready(recipes) =
            lexical.lookup_semantic_recipes(&requests, cancellation, None)?
        else {
            return Ok(None);
        };
        for recipe in recipes {
            let Some(recipe) = recipe else {
                return Ok(None);
            };
            segments.push(recipe.spelling().to_owned());
        }
    }
    let Some(demand) = segments.pop() else {
        return Ok(None);
    };
    let wildcard = matches!(
        import.kind,
        SelectedImportRouteKind::TypeOnDemand
            | SelectedImportRouteKind::StaticOnDemand
            | SelectedImportRouteKind::Star
    );
    let name = if wildcard {
        WILDCARD_ROUTE_NAME.to_owned()
    } else {
        let selector = super::imports::selected_import_selector(
            ready.inventory.connection(),
            record.blob_id(),
            token,
        )?;
        // JVM named selectors may rename the source member. Without their
        // structured selector row the bound demand is not its target name.
        if import.kind == SelectedImportRouteKind::Named && selector.is_none() {
            return Ok(None);
        }
        let source_name = selector
            .as_ref()
            .and_then(|selector| selector.source_name.clone())
            .unwrap_or_else(|| demand.clone());
        segments.push(source_name);
        selector
            .and_then(|selector| selector.local_name)
            .unwrap_or(demand)
    };
    let mount = SelectedMountTable::new(&ready.inventory).mount_by_ordinal(ordinal)?;
    Ok(Some(TraceCandidateRef::ImportBinder {
        file: ProjectFile::new(ready.project.root(), mount.persisted_relative_path()),
        node: None,
        name,
        target_segments: segments,
    }))
}

impl SelectedResolutionOperation<'_, '_> {
    /// Map only the identities returned by the current hierarchy request.
    pub fn selected_hierarchy_definition_units(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<SelectedNativeDefinitions> {
        native_units::project_native_definition_units(
            &self.ready,
            definitions,
            cancellation,
            session,
        )
    }
}

/// One mount's selected definition crosswalk: the identity of every source
/// unit the mount's hierarchy definitions project to. Immutable once built.
#[doc(hidden)]
pub struct HierarchyCrosswalk {
    /// The scope steps the projection took. The building session paid them as
    /// it built; every other resolution session pays them once, so a
    /// budget-limited answer does not depend on which question came first.
    scope_steps: usize,
    units: HashMap<CodeUnit, SemanticId>,
    /// Units projected from more than one definition. Locating one is a
    /// store invariant violation, reported as it is found.
    duplicates: HashMap<CodeUnit, Vec<SemanticId>>,
}

impl HierarchyCrosswalk {
    fn new(projected: Vec<(SemanticId, SelectedNativeDefinition)>, scope_steps: usize) -> Self {
        let mut units = HashMap::default();
        let mut duplicates: HashMap<CodeUnit, Vec<SemanticId>> = HashMap::default();
        for (id, definition) in projected {
            let SelectedNativeDefinition::Unit(unit) = definition else {
                continue;
            };
            if let Some(ids) = duplicates.get_mut(&unit) {
                ids.push(id);
            } else if let Some(first) = units.remove(&unit) {
                duplicates.insert(unit, vec![first, id]);
            } else {
                units.insert(unit, id);
            }
        }
        Self {
            scope_steps,
            units,
            duplicates,
        }
    }

    fn locate(&self, target: &CodeUnit) -> Result<LocatedSemantic> {
        if let Some(found) = self.duplicates.get(target) {
            return Err(StoreError::new(format!(
                "selected JVM unit has several definition identities: {target:?}, {found:?}"
            )));
        }
        // Source units can be class-shaped without hierarchy semantics, as
        // with Python's PEP 695 type aliases.
        Ok(self
            .units
            .get(target)
            .map_or(LocatedSemantic::Missing, |id| LocatedSemantic::Found(*id)))
    }

    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        let entry = std::mem::size_of::<(CodeUnit, SemanticId)>();
        std::mem::size_of::<Self>()
            + self.units.capacity() * entry
            + self
                .units
                .keys()
                .map(RetainedBytes::retained_bytes)
                .sum::<usize>()
            + self
                .duplicates
                .iter()
                .map(|(unit, ids)| {
                    std::mem::size_of::<(CodeUnit, Vec<SemanticId>)>()
                        + unit.retained_bytes()
                        + ids.capacity() * std::mem::size_of::<SemanticId>()
                })
                .sum::<usize>()
    }
}

/// The crosswalks one operation has located units in, by mount ordinal and
/// staged read epoch.
pub(super) type OperationHierarchyCrosswalks = std::cell::RefCell<HeldHierarchyCrosswalks>;

/// Every crosswalk the retention budget admitted, plus at most one it
/// refused: the most recent. A walk that visits a file's classes together
/// keeps reusing that file's crosswalk under memory pressure, and uncharged
/// memory stays bounded by one mount.
#[derive(Default)]
pub(super) struct HeldHierarchyCrosswalks {
    held: HashMap<(u32, (u64, u64)), OperationHierarchyCrosswalk>,
    unretained: Option<(u32, (u64, u64))>,
}

/// A crosswalk an operation holds, with the sessions that have paid for it.
pub(super) struct OperationHierarchyCrosswalk {
    crosswalk: Arc<dyn HeldHierarchyCrosswalk>,
    paid_sessions: Vec<u64>,
}

/// A crosswalk together with whatever keeps its memory charged while it is
/// held: a shared crosswalk stays charged to the request's budget until its
/// last holder drops, even after the request memo evicts or retires it.
#[doc(hidden)]
pub trait HeldHierarchyCrosswalk: Send + Sync {
    fn crosswalk(&self) -> &HierarchyCrosswalk;
    /// Whether an operation may reuse it now: only a build whose receipt can
    /// be replayed into the current capture. Asked at every reuse.
    fn reusable(&self) -> bool;
    /// Whether the retention budget charges it, so an operation may keep it
    /// until it closes. An operation keeps at most one it does not.
    fn holdable(&self) -> bool;
    /// Record the reads of the build that made it in the current capture.
    fn replay(&self);
}

/// A bare build. Without a receipt to replay it is never reused: an
/// operation without a share builds once per lookup.
impl HeldHierarchyCrosswalk for HierarchyCrosswalk {
    fn crosswalk(&self) -> &HierarchyCrosswalk {
        self
    }
    fn reusable(&self) -> bool {
        false
    }
    fn holdable(&self) -> bool {
        false
    }
    fn replay(&self) {}
}

/// How one mount's crosswalk build ended. Only `Ready` is ever shared.
#[doc(hidden)]
#[derive(Clone)]
pub enum HierarchyCrosswalkBuild {
    Ready(Arc<dyn HeldHierarchyCrosswalk>),
    Cancelled,
    /// A definition of the mount projects to no unique unit or declaration.
    Unavailable,
}

/// Everything one mount's crosswalk build reads, within one outer request.
/// The routing digest covers the selection inputs (languages and revisions,
/// overlay masks, explicit content mounts); the inventory fingerprint covers
/// every selected mount record (blob OID, file version, projection and
/// publication identity), so it fixes the blob whose immutable crosswalk rows
/// are read and the module anchors the units hydrate with. The fingerprint
/// leaves placement ordinals out, and the projected identities carry the
/// ordinal, so the key also names the mount's file at that ordinal. The scope
/// identity fixes the mounts the request may bind into. Units are verified
/// against the analyzer's declarations only when analyzer services are
/// attached, and those declarations are those of one analysis generation.
/// Overlay-staged operations are excluded by the caller: only an operation at
/// staged read epoch (0, 0) shares a build.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HierarchyCrosswalkKey {
    routing: [u8; 32],
    inventory: [u8; 32],
    scope: [u8; 32],
    mount: u32,
    storage_language: String,
    persisted_relative_path: String,
    verified_with_analyzer: bool,
    analysis_generation: u64,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for HierarchyCrosswalkKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.storage_language.capacity()
            + self.persisted_relative_path.capacity()
    }
}

/// Crosswalks shared by every selected operation of one outer request. The
/// analysis layer owns it in the request's memo registry: a hit there replays
/// the reads of the build that published it, and only a complete build is
/// published.
#[doc(hidden)]
pub trait HierarchyCrosswalkShare: Send + Sync {
    /// Restore or build the crosswalk of `key`. Without a key the build is
    /// private to the operation: its receipt is kept, nothing is published.
    fn crosswalk(
        &self,
        key: Option<HierarchyCrosswalkKey>,
        build: &mut dyn FnMut() -> Result<HierarchyCrosswalkBuild>,
    ) -> Result<HierarchyCrosswalkBuild>;
}

impl SelectedResolutionOperation<'_, '_> {
    /// Locate a source unit through the selected definition crosswalk. A unit's
    /// declaration extent is not its identifier span, so it is not a locator.
    /// Each mount's crosswalk is built once per operation, and once per outer
    /// request when the operation shares its request's crosswalks.
    pub fn selected_hierarchy_definition(
        &self,
        target: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<LocatedSemantic> {
        let language = brokk_bifrost_core::analyzer::common::language_for_file(target.source());
        let path = crate::path_utils::rel_path_string(target.source());
        let Some(mount) = self
            .mount_table()
            .mount_for_path(language.config_label(), &path)?
        else {
            return Ok(LocatedSemantic::Missing);
        };
        let ordinal = mount.ordinal().get();
        let epoch = self.ready.inventory.staged_read_epoch();
        let held = self
            .hierarchy_crosswalks
            .borrow()
            .held
            .get(&(ordinal, epoch))
            .filter(|held| held.crosswalk.reusable())
            .map(|held| {
                (
                    Arc::clone(&held.crosswalk),
                    held.paid_sessions.contains(&session.id()),
                )
            });
        let share = self.captured_input.hierarchy_crosswalks.as_deref();
        let (crosswalk, paid) = match held {
            Some((crosswalk, paid)) => {
                // Another capture of this operation may be asking: its ledger
                // records the build's reads as a fresh build here would.
                crosswalk.replay();
                (crosswalk, paid)
            }
            None => {
                let mut built_here = false;
                let built = {
                    let mut build = || {
                        built_here = true;
                        self.build_hierarchy_crosswalk(&mount, cancellation, session)
                    };
                    match share {
                        Some(share) => share.crosswalk(
                            (epoch == (0, 0)).then(|| HierarchyCrosswalkKey {
                                routing: self.ready.inventory.routing_digest(),
                                inventory: self.ready.inventory.fingerprint(),
                                scope: self.ready.inventory.scope_identity(),
                                mount: ordinal,
                                storage_language: mount.storage_language.clone(),
                                persisted_relative_path: mount.persisted_relative_path.clone(),
                                verified_with_analyzer: self.ready.analyzer.is_some(),
                                analysis_generation: self.ready.analysis_generation,
                            }),
                            &mut build,
                        )?,
                        None => build()?,
                    }
                };
                match built {
                    HierarchyCrosswalkBuild::Ready(crosswalk) if !crosswalk.reusable() => {
                        (crosswalk, built_here)
                    }
                    HierarchyCrosswalkBuild::Ready(crosswalk) => {
                        let key = (ordinal, epoch);
                        let mut held = self.hierarchy_crosswalks.borrow_mut();
                        // Sessions that paid for a replaced crosswalk of this
                        // mount have paid for its projection.
                        let mut paid_sessions = held
                            .held
                            .remove(&key)
                            .map(|replaced| replaced.paid_sessions)
                            .unwrap_or_default();
                        if built_here
                            && session.charges_scope_steps()
                            && !paid_sessions.contains(&session.id())
                        {
                            paid_sessions.push(session.id());
                        }
                        let paid = built_here || paid_sessions.contains(&session.id());
                        if crosswalk.holdable() {
                            if held.unretained == Some(key) {
                                held.unretained = None;
                            }
                        } else if let Some(previous) = held.unretained.replace(key)
                            && previous != key
                        {
                            held.held.remove(&previous);
                        }
                        held.held.insert(
                            key,
                            OperationHierarchyCrosswalk {
                                crosswalk: Arc::clone(&crosswalk),
                                paid_sessions,
                            },
                        );
                        drop(held);
                        (crosswalk, paid)
                    }
                    HierarchyCrosswalkBuild::Cancelled => return Ok(LocatedSemantic::Cancelled),
                    HierarchyCrosswalkBuild::Unavailable => return Ok(LocatedSemantic::Missing),
                }
            }
        };
        // A session whose steps charge nothing has nothing to pay and is not
        // recorded, so per-call unbounded sessions leave no bookkeeping.
        if !paid && session.charges_scope_steps() {
            // Pay for a projection another session made as building it on
            // this session would have, one checked step at a time.
            if !(0..crosswalk.crosswalk().scope_steps)
                .all(|_| !cancellation.is_cancelled() && session.scope_step())
            {
                return Ok(LocatedSemantic::Cancelled);
            }
            if let Some(held) = self
                .hierarchy_crosswalks
                .borrow_mut()
                .held
                .get_mut(&(ordinal, epoch))
            {
                held.paid_sessions.push(session.id());
            }
        }
        // A projection checks cancellation and its session's stop at every
        // definition; an answer from a crosswalk this session already paid
        // for honors both before it is returned.
        if cancellation.is_cancelled()
            || (crosswalk.crosswalk().scope_steps > 0 && !session.observe_cancellation())
        {
            return Ok(LocatedSemantic::Cancelled);
        }
        crosswalk.crosswalk().locate(target)
    }

    fn build_hierarchy_crosswalk(
        &self,
        mount: &SelectedResolutionOperationMount,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<HierarchyCrosswalkBuild> {
        #[cfg(any(test, feature = "test-support"))]
        HIERARCHY_CROSSWALK_BUILDS.with(|builds| builds.set(builds.get() + 1));
        let super::super::selected_definition::SelectedDefinitionSemanticReadOutcome::Ready(rows) =
            self.ready
                .inventory
                .hierarchy_definition_semantics_for_mount(mount.ordinal(), cancellation)?
        else {
            return Ok(HierarchyCrosswalkBuild::Cancelled);
        };
        let mut definitions = rows
            .iter()
            .map(|(key, _)| {
                let key = u32::try_from(key.get()).map_err(|_| {
                    StoreError::new(format!("selected definition key does not fit u32: {key:?}"))
                })?;
                Ok(SemanticId::local(mount.ordinal().get(), key))
            })
            .collect::<Result<Vec<_>>>()?;
        definitions.sort_unstable();
        definitions.dedup();
        // The projection reads its session only through scope_step.
        let steps_before = session.scope_step_calls();
        Ok(
            match self.selected_hierarchy_definition_units(&definitions, cancellation, session)? {
                SelectedNativeDefinitions::Ready(units) => HierarchyCrosswalkBuild::Ready(
                    Arc::new(HierarchyCrosswalk::new(
                        units,
                        session.scope_step_calls() - steps_before,
                    )) as Arc<dyn HeldHierarchyCrosswalk>,
                ),
                SelectedNativeDefinitions::Cancelled => HierarchyCrosswalkBuild::Cancelled,
                SelectedNativeDefinitions::Unavailable => HierarchyCrosswalkBuild::Unavailable,
            },
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static HIERARCHY_CROSSWALK_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Mount crosswalks this thread has built, shared or not.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn hierarchy_crosswalk_builds_for_test() -> usize {
    HIERARCHY_CROSSWALK_BUILDS.with(std::cell::Cell::get)
}

impl super::super::resolution_typed::SelectedNominalKindProvider
    for ReadySelectedResolution<'_, '_>
{
    fn refuse_reuse(&self) {
        if let Some(analyzer) = self.analyzer {
            analyzer.refuse_read_reuse();
        }
    }

    fn records_class_like_staticness(&self, language: Language) -> bool {
        language == Language::CSharp
    }

    fn class_like_metadata(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<
        Option<Vec<crate::analyzer::resolution::fact_source::SelectedDeclarationClassLikeMetadata>>,
    > {
        use crate::analyzer::resolution::fact_source::{
            SelectedClassLikeMetadataPart as Part, SelectedDeclarationClassLikeMetadata as Row,
        };
        let lexical = self.lexical_source();
        let mut sources = Vec::new();
        for &definition in definitions {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let Some(SelectedSemanticProvenance::FragmentLocal(local)) =
                lexical.semantic_provenance(definition, cancellation)?
            else {
                if let Some(analyzer) = self.analyzer {
                    analyzer.refuse_read_reuse();
                }
                continue;
            };
            let ordinal = local.mount().ordinal();
            let record = self.inventory.mount_record_by_ordinal(ordinal)?;
            let language = record.semantic_language();
            if !self.records_class_like_staticness(language) {
                continue;
            }
            sources.push((definition, (ordinal, local.local_key())));
        }
        let Some(metadata) = self.selected_source_declaration_metadata(sources, cancellation)?
        else {
            return Ok(None);
        };
        let mut result = Vec::with_capacity(metadata.len());
        for (definition, selected) in metadata {
            let (metadata_complete, parts) = match selected {
                SelectedSourceMetadata::Recorded { metadata, .. } => (
                    true,
                    metadata
                        .iter()
                        .map(|value| {
                            let kind = value.class_like_kind();
                            Part {
                                kind,
                                is_static: kind.map(|_| value.class_like_is_static()),
                            }
                        })
                        .collect(),
                ),
                SelectedSourceMetadata::Missing | SelectedSourceMetadata::Unavailable => {
                    (false, Vec::new())
                }
            };
            result.push(Row {
                definition,
                metadata_complete,
                staticness_recorded: true,
                parts,
            });
        }
        Ok((!cancellation.is_cancelled()).then_some(result))
    }

    fn target_kinds(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<
        Option<
            Vec<(
                SemanticId,
                crate::analyzer::resolution::NominalParentTargetKind,
            )>,
        >,
    > {
        use crate::analyzer::resolution::NominalParentTargetKind as Kind;
        use crate::analyzer::semantic_model::SemanticModelSymbolKind;
        use brokk_bifrost_core::analyzer::model::ClassLikeKind;

        let lexical = self.lexical_source();
        let mut result = Vec::with_capacity(definitions.len());
        let mut sources = Vec::new();
        for &definition in definitions {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if let Some(symbol) = self.context_identities.model_member_identity(definition) {
                // The accessor records Models even when this declaration is
                // missing; reading the captured field directly would bypass it.
                let Some(authority) = self.model_authority() else {
                    if let Some(analyzer) = self.analyzer {
                        analyzer.refuse_read_reuse();
                    }
                    result.push((definition, Kind::Incomplete));
                    continue;
                };
                let Some(active) = authority.active_models() else {
                    if let Some(analyzer) = self.analyzer {
                        analyzer.refuse_read_reuse();
                    }
                    result.push((definition, Kind::Incomplete));
                    continue;
                };
                let kind = if let Some(declaration) =
                    python_models::declaration(&*authority, &active, &symbol, cancellation)?
                {
                    if declaration.declaration.provenance.ambiguous {
                        Kind::Ambiguous
                    } else if declaration.declaration.provenance.completeness
                        != crate::analyzer::semantic_model::SemanticModelCompleteness::Complete
                    {
                        Kind::Incomplete
                    } else {
                        match declaration.declaration.kind {
                            SemanticModelSymbolKind::Class | SemanticModelSymbolKind::Record => {
                                Kind::Class
                            }
                            SemanticModelSymbolKind::Interface => Kind::Interface,
                            SemanticModelSymbolKind::Struct => Kind::Struct,
                            SemanticModelSymbolKind::Enum => Kind::Enum,
                            SemanticModelSymbolKind::TypeAlias => Kind::Incomplete,
                            SemanticModelSymbolKind::Annotation
                            | SemanticModelSymbolKind::Delegate
                            | SemanticModelSymbolKind::Trait
                            | SemanticModelSymbolKind::Union
                            | SemanticModelSymbolKind::Module
                            | SemanticModelSymbolKind::Constructor
                            | SemanticModelSymbolKind::Method
                            | SemanticModelSymbolKind::Function
                            | SemanticModelSymbolKind::Field
                            | SemanticModelSymbolKind::Property
                            | SemanticModelSymbolKind::Constant
                            | SemanticModelSymbolKind::Static
                            | SemanticModelSymbolKind::Macro
                            | SemanticModelSymbolKind::Event => Kind::NonBase,
                        }
                    }
                } else {
                    Kind::Missing
                };
                result.push((definition, kind));
                continue;
            }
            let Some(provenance) = lexical.semantic_provenance(definition, cancellation)? else {
                return Ok(None);
            };
            match provenance {
                SelectedSemanticProvenance::FragmentLocal(local) => {
                    sources.push((definition, (local.mount().ordinal(), local.local_key())));
                }
                SelectedSemanticProvenance::Shared(_) | SelectedSemanticProvenance::Stage(_) => {
                    if let Some(analyzer) = self.analyzer {
                        analyzer.refuse_read_reuse();
                    }
                    result.push((definition, Kind::Missing));
                }
            }
        }
        let Some(metadata) = self.selected_source_declaration_metadata(sources, cancellation)?
        else {
            return Ok(None);
        };
        for (definition, metadata) in metadata {
            let kind = match metadata {
                SelectedSourceMetadata::Missing => Kind::Missing,
                SelectedSourceMetadata::Unavailable => Kind::Incomplete,
                SelectedSourceMetadata::Recorded { metadata, .. } => {
                    let mut kinds = metadata.iter().filter_map(|value| value.class_like_kind());
                    match kinds.next() {
                        None => Kind::Missing,
                        Some(first) if kinds.any(|kind| kind != first) => Kind::Ambiguous,
                        Some(ClassLikeKind::Class) => Kind::Class,
                        Some(ClassLikeKind::Interface) => Kind::Interface,
                        Some(ClassLikeKind::Struct) => Kind::Struct,
                        Some(ClassLikeKind::Enum) => Kind::Enum,
                    }
                }
            };
            result.push((definition, kind));
        }
        Ok((!cancellation.is_cancelled()).then_some(result))
    }
    fn method_attributes(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> Result<
        Option<
            Vec<(
                SemanticId,
                crate::analyzer::resolution::SelectedDeclarationMethodAttributes,
            )>,
        >,
    > {
        use crate::analyzer::resolution::SelectedDeclarationMethodAttributes as Attributes;
        use crate::analyzer::semantic_model::{
            SemanticModelCompleteness, SemanticModelSymbolKind, Visibility,
        };
        let lexical = self.lexical_source();
        let mut result = Vec::with_capacity(definitions.len());
        let mut sources = Vec::new();
        for &definition in definitions {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            if let Some(symbol) = self.context_identities.model_member_identity(definition) {
                // The accessor records Models on hits and misses. Never use
                // captured model fields as a replacement for that receipt.
                let attributes = if let (Some(_), Some(authority)) =
                    (self.analyzer, self.model_authority())
                    && let Some(active) = authority.active_models()
                    && let Some(selected) =
                        python_models::declaration(&*authority, &active, &symbol, cancellation)?
                    && !selected.declaration.provenance.ambiguous
                    && selected.declaration.provenance.completeness
                        == SemanticModelCompleteness::Complete
                {
                    Attributes {
                        is_method: Some(
                            selected.declaration.kind == SemanticModelSymbolKind::Method,
                        ),
                        is_static: Some(selected.declaration.is_static),
                        is_public: Some(selected.declaration.visibility == Visibility::Public),
                    }
                } else {
                    if let Some(analyzer) = self.analyzer {
                        analyzer.refuse_read_reuse();
                    }
                    Attributes::default()
                };
                result.push((definition, attributes));
                continue;
            }
            let Some(provenance) = lexical.semantic_provenance(definition, cancellation)? else {
                return Ok(None);
            };
            match provenance {
                SelectedSemanticProvenance::FragmentLocal(local) => {
                    sources.push((definition, (local.mount().ordinal(), local.local_key())))
                }
                SelectedSemanticProvenance::Shared(_) | SelectedSemanticProvenance::Stage(_) => {
                    if let Some(analyzer) = self.analyzer {
                        analyzer.refuse_read_reuse();
                    }
                    result.push((definition, Attributes::default()));
                }
            }
        }
        let Some(metadata) = self.selected_source_declaration_metadata(sources, cancellation)?
        else {
            return Ok(None);
        };
        for (definition, selected) in metadata {
            let attributes = match selected {
                SelectedSourceMetadata::Missing | SelectedSourceMetadata::Unavailable => {
                    Attributes::default()
                }
                SelectedSourceMetadata::Recorded { unit, metadata } => {
                    source_method_attributes(&unit, &metadata)
                }
            };
            result.push((definition, attributes));
        }
        Ok((!cancellation.is_cancelled()).then_some(result))
    }
}

/// Query-local canonical source answer shared by kind and member admission.
enum SelectedSourceMetadata {
    Missing,
    Unavailable,
    Recorded {
        unit: CodeUnit,
        metadata: Vec<brokk_bifrost_core::analyzer::model::SignatureMetadata>,
    },
}

/// A function-valued CodeUnit is not necessarily a type member. Structured
/// owner kinds are included in declaration_id, and therefore in the FULL
/// signature metadata receipt that authorizes this selected question.
fn source_method_attributes(
    unit: &CodeUnit,
    metadata: &[brokk_bifrost_core::analyzer::model::SignatureMetadata],
) -> crate::analyzer::resolution::SelectedDeclarationMethodAttributes {
    use crate::analyzer::resolution::SelectedDeclarationMethodAttributes as Attributes;
    use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
    Attributes {
        is_method: if unit.is_function() && unit.owner_is_type_scope() {
            consistent_recorded_attribute(metadata.iter().map(|value| {
                value
                    .callable_modifiers_recorded()
                    .then_some(!value.callable_is_constructor())
            }))
        } else {
            Some(false)
        },
        is_static: consistent_recorded_attribute(metadata.iter().map(|value| {
            value
                .callable_modifiers_recorded()
                .then_some(value.callable_is_static())
        })),
        is_public: consistent_recorded_attribute(metadata.iter().map(|value| {
            value
                .callable_modifiers_recorded()
                .then(|| value.callable_declared_visibility())
                .flatten()
                .filter(|visibility| *visibility != DeclaredVisibility::Unknown)
                .map(|visibility| visibility == DeclaredVisibility::Public)
        })),
    }
}

fn consistent_recorded_attribute<T: Copy + Eq>(
    mut values: impl Iterator<Item = Option<T>>,
) -> Option<T> {
    let first = values.next()??;
    values.all(|value| value == Some(first)).then_some(first)
}

impl ReadySelectedResolution<'_, '_> {
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn selected_source_declaration_metadata(
        &self,
        sources: Vec<(
            SemanticId,
            (SelectedResolutionMountOrdinal, ResolutionLocalKey),
        )>,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<(SemanticId, SelectedSourceMetadata)>>> {
        let mut result = Vec::with_capacity(sources.len());
        let coordinates = sources
            .iter()
            .map(|(_, coordinate)| *coordinate)
            .collect::<Vec<_>>();
        let Some(mut rows) = read_fragment_definition_rows(self, &coordinates, cancellation)?
        else {
            return Ok(None);
        };
        let mut selected = Vec::new();
        for (definition, coordinate) in sources {
            let keys = rows
                .units
                .get(&coordinate)
                .into_iter()
                .flatten()
                .map(|row| row.unit_key)
                .collect::<HashSet<_>>();
            let projected = project_fragment_definition(self, coordinate, &mut rows)?;
            let (Some(SelectedNativeDefinition::Unit(unit)), Some(&unit_key)) =
                (projected, keys.iter().next().filter(|_| keys.len() == 1))
            else {
                // No canonical declaration question can honestly be recorded
                // for an unavailable or ambiguous unit. Refuse outer reuse.
                if let Some(analyzer) = self.analyzer {
                    analyzer.refuse_read_reuse();
                }
                result.push((definition, SelectedSourceMetadata::Missing));
                continue;
            };
            let mount = self.inventory.mount_record_by_ordinal(coordinate.0)?;
            selected.push((definition, unit, mount.blob_id(), unit_key));
        }
        for selected in selected.chunks(MAX_TYPED_FACT_REQUESTS_PER_BATCH) {
            let requests = super::super::resolution::json_pair_array(
                selected.iter().map(|(_, _, blob, key)| (*blob, *key)),
            );
            let columns = super::super::signature_metadata_projection_columns_sql("metadata");
            let sql = format!(
                "SELECT CAST(request.key AS INTEGER), {columns}
                 FROM json_each(?1) AS request
                 CROSS JOIN main.unit_signature_metadata_values AS metadata
                   ON metadata.blob_id=json_extract(request.value,'$[0]')
                  AND metadata.unit_key=json_extract(request.value,'$[1]')
                 ORDER BY CAST(request.key AS INTEGER), metadata.ordinal"
            );
            let mut metadata: Vec<
                Option<Vec<brokk_bifrost_core::analyzer::model::SignatureMetadata>>,
            > = vec![Some(Vec::new()); selected.len()];
            {
                let mut statement = self.inventory.connection().prepare_cached(&sql)?;
                let available_column = statement.column_count() - 1;
                let mut query = statement.query([&requests])?;
                while let Some(row) = query.next()? {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    let index = row.get::<_, usize>(0)?;
                    if row.get::<_, Option<bool>>(available_column)? != Some(true) {
                        metadata[index] = None;
                    } else if let Some(values) = &mut metadata[index] {
                        values.push(super::super::signature_metadata_projection_from_row(
                            row, 1,
                        )?);
                    }
                }
            }
            // Statements and query guards are gone before borrowed recording.
            // The recorder hashes the FULL ordered canonical vector, never a
            // synthetic vector containing only the class-like kind.
            for ((definition, unit, _, _), metadata) in selected.iter().zip(metadata) {
                let (Some(analyzer), Some(metadata)) = (self.analyzer, metadata) else {
                    if let Some(analyzer) = self.analyzer {
                        analyzer.refuse_read_reuse();
                    }
                    result.push((*definition, SelectedSourceMetadata::Unavailable));
                    continue;
                };
                analyzer.record_selected_signature_metadata(unit, Some(&metadata));
                result.push((
                    *definition,
                    SelectedSourceMetadata::Recorded {
                        unit: unit.clone(),
                        metadata,
                    },
                ));
            }
        }
        Ok((!cancellation.is_cancelled()).then_some(result))
    }
}

#[cfg(test)]
mod method_attribute_authority_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#7314: exported package functions were certified as public instance methods")]
    fn selected_method_authority_requires_a_structural_type_owner() {
        let source = "package api\ntype T struct{}\nfunc Exported(){}\nfunc (T) Method(){}\n";
        let tree = brokk_bifrost_go::parse::parse_go(source).unwrap();
        let root = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(root.path(), "api.go");
        let parsed =
            brokk_bifrost_go::declarations::try_parse_go_file(&file, source, &tree).unwrap();
        for (name, is_method) in [("Exported", false), ("Method", true)] {
            let (unit, metadata) = parsed
                .signature_metadata
                .iter()
                .find(|(unit, _)| unit.identifier() == name)
                .expect("actual Go callable metadata");
            assert!(
                metadata
                    .iter()
                    .all(|value| value.callable_modifiers_recorded()
                        && !value.callable_is_static()
                        && !value.callable_is_constructor())
            );
            let attributes = source_method_attributes(unit, metadata);
            assert_eq!(
                attributes,
                crate::analyzer::resolution::SelectedDeclarationMethodAttributes {
                    is_method: Some(is_method),
                    is_static: Some(false),
                    is_public: Some(true),
                },
                "{unit:?}: {metadata:?}"
            );
        }
    }
}

// These accessors use selected rows and registry identities, never source ASTs.
impl ReadySelectedResolution<'_, '_> {
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn recorded_operator_inventory(
        &self,
        kind: crate::analyzer::read_ledger::LookupKind,
        name: &str,
        cancellation: &CancellationToken,
    ) -> Result<Option<crate::analyzer::store::rust_inventory::RustInventoryRows>> {
        use crate::analyzer::read_ledger::LookupQuestion;
        use crate::analyzer::store::rust_inventory::{
            RustInventoryReadinessMemo, rust_inventory_answer_on_connection,
        };
        let Some(analyzer) = self
            .rust_macro_invocation_services
            .as_deref()
            .or(self.analyzer)
        else {
            return Ok(None);
        };
        let question = LookupQuestion::Name {
            language: Some(Language::Rust),
            name: name.into(),
        };
        let Some(answer) = rust_inventory_answer_on_connection(
            self.inventory.connection(),
            &self.snapshots,
            kind,
            &question,
            cancellation,
            usize::MAX,
            &RustInventoryReadinessMemo::default(),
        )?
        else {
            return Ok(None);
        };
        if !analyzer.record_selected_rust_inventory(kind, question, answer.digest)
            || !answer.incomplete.is_empty()
        {
            return Ok(None);
        }
        Ok(Some(answer.rows))
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn selected_operator_files_for_blob(&self, oid: git2::Oid) -> Result<Vec<ProjectFile>> {
        self.inventory
            .connection()
            .prepare_cached(
                "SELECT mount.persisted_relative_path FROM main.blobs AS blob
             JOIN temp.selected_resolution_mounts AS mount ON mount.blob_id=blob.id
             WHERE blob.blob_oid=?1 AND blob.lang='rust' AND mount.storage_language='rust'
             ORDER BY mount.persisted_relative_path",
            )?
            .query_map([oid.to_string()], |row| row.get::<_, String>(0))?
            .map(|row| {
                row.map(|path| ProjectFile::new(self.project.root(), path))
                    .map_err(Into::into)
            })
            .collect()
    }
}

impl ReadySelectedResolution<'_, '_> {
    fn binary_nominal_unit(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<brokk_bifrost_core::analyzer::model::CodeUnit>> {
        let Some(SelectedSemanticProvenance::FragmentLocal(provenance)) = self
            .lexical_source()
            .semantic_provenance(identity, cancellation)?
        else {
            return Ok(None);
        };
        let coordinate = (provenance.mount().ordinal(), provenance.local_key());
        let Some(mut rows) = read_fragment_definition_rows(self, &[coordinate], cancellation)?
        else {
            return Ok(None);
        };
        let Some(unit_rows) = rows.units.remove(&coordinate) else {
            return Ok(None);
        };
        let mount = SelectedMountTable::new(&self.inventory).mount_by_ordinal(coordinate.0)?;
        if mount.semantic_language() != Language::Rust {
            return Ok(None);
        }
        let units = super::RustMountUnits::new(self, &mount)?;
        let mut selected = None;
        for row in unit_rows {
            let unit = units.unit(&row)?;
            if selected.as_ref().is_some_and(|previous| previous != &unit) {
                return Ok(None);
            }
            selected = Some(unit);
        }
        let Some(unit) = selected else {
            return Ok(None);
        };
        if let Some(analyzer) = self.analyzer {
            analyzer.record_source_read(unit.source());
        }
        Ok(Some(unit))
    }
}

impl super::super::language_support::SelectedTypeHeadSource for ReadySelectedResolution<'_, '_> {
    fn record_selected_derivation(
        &self,
        kind: crate::analyzer::semantic::derivation::DerivationKindId,
        question: &crate::analyzer::semantic::derivation::DerivationQuestion,
    ) {
        if let Some(services) = self
            .rust_macro_invocation_services
            .as_deref()
            .or(self.analyzer)
        {
            services.record_selected_derivation(&self.inventory, kind, question);
        } else if let Some(reuse) = self.read_reuse {
            reuse.refuse_read_reuse();
        }
    }

    fn nominal_head_identity(
        &self,
        head: super::super::language_support::SelectedNominalHead<'_>,
    ) -> Result<
        super::super::language_support::SelectedTypeEvaluationRead<
            super::super::language_support::SelectedNominalHeadDeclaration,
        >,
    > {
        use super::super::language_support::{
            SelectedNominalHead, SelectedTypeEvaluationRead as Read,
            SelectedTypeEvaluationUnavailable as Stop,
        };
        let SelectedNominalHead::Declaration(identity) = head else {
            return Ok(Read::Unavailable(Stop::IdentityUnavailable));
        };
        Ok(
            match self.binary_nominal_unit(identity, &CancellationToken::default())? {
                Some(unit) => Read::Available(
                    super::super::language_support::SelectedNominalHeadDeclaration {
                        identity: unit.declaration_id(),
                        rust_declaration_kind: super::rust_crate_rows::selected_declaration_kind(
                            self,
                            identity,
                            &CancellationToken::default(),
                        )?,
                        declaration: unit,
                    },
                ),
                None => Read::Unavailable(Stop::IdentityUnavailable),
            },
        )
    }
    fn operator_candidate_files(
        &self,
        trait_name: &str,
        cancellation: &CancellationToken,
    ) -> Result<
        super::super::language_support::SelectedTypeProofRead<
            super::super::language_support::SelectedOperatorCandidates,
        >,
    > {
        use super::super::language_support::SelectedTypeProofRead;
        use crate::analyzer::read_ledger::LookupKind;
        use crate::analyzer::store::rust_inventory::RustInventoryRows;
        let unavailable = || Ok(SelectedTypeProofRead::Unavailable);
        let mut spellings = HashSet::default();
        let mut pending = vec![trait_name.to_owned()];
        while let Some(spelling) = pending.pop() {
            if cancellation.is_cancelled() {
                return unavailable();
            }
            if !spellings.insert(spelling.clone()) {
                continue;
            }
            let Some(RustInventoryRows::Imports(blobs)) = self.recorded_operator_inventory(
                LookupKind::RustModuleImportCandidateInventory,
                &spelling,
                cancellation,
            )?
            else {
                return unavailable();
            };
            for blob in blobs {
                let files = self.selected_operator_files_for_blob(blob)?;
                if files.is_empty() {
                    return unavailable();
                }
                for file in files {
                    let Some((_, imports)) =
                        self.selected_rust_import_infos(&file, None, cancellation)?
                    else {
                        return unavailable();
                    };
                    if let Some(analyzer) = self.analyzer {
                        analyzer.record_source_read(&file);
                    }
                    for import in imports {
                        if import.path.as_ref().and_then(|path| path.segments.last())
                            == Some(&spelling)
                            && let Some(alias) = import.alias
                        {
                            pending.push(alias);
                        }
                    }
                }
            }
        }
        let mut files = HashSet::default();
        for spelling in &spellings {
            let Some(RustInventoryRows::Occurrences(rows)) = self.recorded_operator_inventory(
                LookupKind::RustIdentifierOccurrenceInventory,
                spelling,
                cancellation,
            )?
            else {
                return unavailable();
            };
            if rows.iter().any(|(_, mask)| {
                mask & brokk_bifrost_core::analyzer::rust_facts::RUST_OCCURRENCE_MACRO != 0
            }) {
                return unavailable();
            }
            let Some(RustInventoryRows::Unresolved(rows)) = self.recorded_operator_inventory(
                LookupKind::RustUnresolvedTraitImplInventory,
                spelling,
                cancellation,
            )?
            else {
                return unavailable();
            };
            for (_, path, _) in rows {
                // The immutable summary's blob is a recipe input, not current
                // declaration authority after a body-only edit. Parse only the
                // operation's current selected mount for that placed path.
                if !self.recorded_read().ordinary_rust_path_present(&path)? {
                    return unavailable();
                }
                files.insert(ProjectFile::new(self.project.root(), path));
            }
        }
        Ok(SelectedTypeProofRead::Available(
            super::super::language_support::SelectedOperatorCandidates {
                files: files.into_iter().collect(),
                spellings: spellings.into_iter().collect(),
            },
        ))
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn standard_type_root(
        &self,
        file: &ProjectFile,
        name: &str,
    ) -> Result<super::super::language_support::SelectedTypeProofRead<bool>> {
        use super::super::language_support::SelectedTypeProofRead;
        use super::rust_crate_rows::RustAbsoluteRoot;
        // External paths also describe unindexed dependencies. A dependency
        // named std/core is not the language's sysroot merely by spelling.
        // Keep absolute_root as the sole route resolver and verify its external
        // answer against the selected dependency authority before classifying
        // an operator's standard trait identity.
        let external_dependency = self.inventory.connection().prepare_cached(
            "SELECT 1 FROM temp.selected_rust_unit_summaries AS unit
 JOIN main.resolution_unit_summary_members AS member USING(summary_id)
 JOIN main.rust_unit_summary_dependency_names AS name USING(summary_id)
 JOIN main.resolution_unit_summary_dependencies AS dependency
   ON dependency.summary_id=name.summary_id AND dependency.dependency_ordinal=name.dependency_ordinal
 WHERE member.rel_path=?1 AND name.extern_name=?2 AND dependency.boundary<>'standard'
 LIMIT 1",
        )?.exists(rusqlite::params![selected_path_key(file.rel_path()), name])?;
        if external_dependency {
            return Ok(SelectedTypeProofRead::Unavailable);
        }
        let cancellation = CancellationToken::default();
        Ok(
            match self.rust_absolute_root(file, name, ResolutionNamespace::Type, &cancellation)? {
                RustAbsoluteRoot::External(path) | RustAbsoluteRoot::Standard(path)
                    if path.as_slice() == [name] =>
                {
                    SelectedTypeProofRead::Available(true)
                }
                _ => SelectedTypeProofRead::Unavailable,
            },
        )
    }
    fn type_reference(
        &self,
        file: &ProjectFile,
        range: std::ops::Range<usize>,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        let locator = SelectedSemanticLocator::for_reference_range_in_namespace(
            "rust",
            selected_path_key(file.rel_path()),
            range.start,
            range.end,
            ResolutionNamespace::Type,
        );
        Ok(
            match self.lookup_locators_in_session(
                &self.lexical_source(),
                &locator,
                cancellation,
                &ResolutionSession::unbounded(),
            )? {
                LocatedSemantics::Found(references) => match references.as_slice() {
                    [reference] => Some(*reference),
                    _ => None,
                },
                LocatedSemantics::Missing | LocatedSemantics::Cancelled => None,
            },
        )
    }
    fn named_reason(&self, semantic: SemanticId) -> Option<(&'static str, std::sync::Arc<str>)> {
        self.context_identities.named_reason(semantic)
    }
    fn external_type_import_routes(
        &self,
        semantic: SemanticId,
    ) -> crate::analyzer::store::language_support::SelectedExternalTypeRoutes {
        self.context_identities
            .external_type_import_routes(semantic)
    }
    fn cached_external_type_import_paths(&self, semantic: SemanticId) -> Vec<Vec<String>> {
        self.context_identities.external_type_import_paths(semantic)
    }
    fn external_type_import_path(&mut self, semantic: SemanticId) -> Result<Option<Vec<String>>> {
        let routes = self
            .context_identities
            .external_type_import_routes(semantic);
        if routes.coverage
            == crate::analyzer::store::language_support::SelectedExternalRouteCoverage::Incomplete
        {
            return Ok(None);
        }
        Ok(match routes.paths.as_slice() {
            [path] => Some(path.clone()),
            _ => None,
        })
    }
    fn slot_file(&self, slot: SemanticId) -> Result<Option<ProjectFile>> {
        let Some(ordinal) = slot.ordinal() else {
            return Ok(None);
        };
        let mount = SelectedMountTable::new(&self.inventory)
            .mount_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
        Ok(Some(ProjectFile::new(
            self.project.root(),
            mount.persisted_relative_path(),
        )))
    }
    fn selected_owner(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<Option<super::super::language_support::SelectedTypeOwner>> {
        use super::super::language_support::SelectedTypeOwner;
        let typed = self.typed_source();
        if identity.shared_name_id().is_some() {
            let digest = self.identity_content_digest(identity.into(), cancellation)?;
            if let Some(entry) = crate::analyzer::resolution::universe::entry_for_digest(digest) {
                return Ok(Some(SelectedTypeOwner::Intrinsic(entry)));
            }
        }
        if let Some(symbol) = self.context_identities.model_member_identity(identity) {
            return Ok(Some(SelectedTypeOwner::Model(symbol)));
        }
        use crate::analyzer::resolution::SelectedTypedFactSource;
        let routes = self
            .context_identities
            .external_type_import_routes(identity);
        // Independent universe/model identities above do not consume this path
        // authority. A partial path read must not escape through either fallback.
        if routes.coverage
            == crate::analyzer::store::language_support::SelectedExternalRouteCoverage::Incomplete
        {
            return Ok(None);
        }
        match routes.paths.as_slice() {
            [path] if !path.is_empty() => {
                return Ok(Some(SelectedTypeOwner::ExternalPath(path.clone())));
            }
            [] | [_] => {}
            _ => return Ok(None),
        }
        if let Some(path) = typed.rust_external_type_import_path(identity, cancellation)?
            && !path.is_empty()
        {
            return Ok(Some(SelectedTypeOwner::ExternalPath(path)));
        }
        let Some(unit) = self.binary_nominal_unit(identity, cancellation)? else {
            return Ok(None);
        };
        // #12237: generic and mutable-reference structure must be selected
        // explicitly before the binary bridge can admit those operands.
        let mut generic = false;
        let outcome = typed.visit_generic_formal_pages_for_owners(
            crate::analyzer::resolution::fact_source::TypedFactRequest::new(&[identity]),
            cancellation,
            &mut crate::analyzer::resolution::fact_source::TypedFactPageVisitor::new(&mut |rows| {
                generic |= !rows.is_empty();
                Ok(true)
            }),
        )?;
        if generic
            || !outcome.is_exhausted()
            || outcome.evidence() != &ResolutionCompletion::Complete
        {
            return Ok(None);
        }
        if let Some(analyzer) = self.analyzer {
            analyzer.record_source_read(unit.source());
        }
        Ok(Some(SelectedTypeOwner::Source(unit)))
    }
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn intern_owner(
        &self,
        owner: &super::super::language_support::SelectedTypeOwner,
        cancellation: &CancellationToken,
    ) -> Result<Option<SemanticId>> {
        use super::super::language_support::SelectedTypeOwner;
        match owner {
            SelectedTypeOwner::Intrinsic(entry) => {
                let names = self
                    .inventory
                    .shared_name_table()
                    .interner(self.inventory.connection());
                Ok(Some(SemanticId::shared_name(names.intern(
                    crate::analyzer::resolution::universe::identity_digest(*entry),
                ))))
            }
            SelectedTypeOwner::Model(symbol) => {
                let names = self
                    .inventory
                    .shared_name_table()
                    .interner(self.inventory.connection());
                Ok(Some(
                    self.context_identities
                        .model_member_semantic(symbol, &names),
                ))
            }
            SelectedTypeOwner::Source(unit) => {
                let path = brokk_bifrost_core::path_utils::rel_path_string(unit.source());
                let Some(ordinal) = self.inventory.mount_ordinal_for_path("rust", &path)? else {
                    return Ok(None);
                };
                let super::super::selected_definition::SelectedDefinitionSemanticReadOutcome::Ready(
                    rows,
                ) = self
                    .inventory
                    .selected_definition_semantics_for_mount(ordinal, cancellation)?
                else {
                    return Ok(None);
                };
                let mount = SelectedMountTable::new(&self.inventory).mount_by_ordinal(ordinal)?;
                let units = super::RustMountUnits::new(self, &mount)?;
                let mut selected = None;
                for (key, row) in rows {
                    if units.unit(&row)? == *unit {
                        if selected.is_some() {
                            return Ok(None);
                        }
                        selected = Some(SemanticId::local(
                            ordinal.get(),
                            u32::try_from(key.get()).expect("catalog key fits u32"),
                        ));
                    }
                }
                Ok(selected)
            }
            SelectedTypeOwner::ExternalPath(_) => Ok(None),
        }
    }
}

impl ReadySelectedResolution<'_, '_> {
    pub(super) fn rust_model_selected_read(
        &self,
    ) -> Option<super::super::selected_read::SelectedRead<'_>> {
        let services = self
            .rust_macro_invocation_services
            .as_deref()
            .or(self.analyzer)?;
        Some(super::super::selected_read::SelectedRead::new(
            self, services,
        ))
    }
}

#[cfg(test)]
mod external_route_owner_coverage_tests {
    use super::*;
    use crate::analyzer::resolution::SharedNameId;
    use crate::analyzer::resolution::selected_context::ExternalTypeRouteOwner;
    use crate::analyzer::store::language_support::{
        SelectedExternalRouteCoverage as Coverage, SelectedTypeHeadSource, SelectedTypeOwner,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#14063: selected owner certified one cached path despite incomplete route coverage")]
    fn partial_singleton_cannot_certify_selected_owner_or_single_path() {
        let (store, workspace, snapshots) =
            crate::analyzer::store::resolution_selection::tests::qualifier_completion_gap_fixture();
        let root = tempfile::tempdir().unwrap();
        let project = crate::analyzer::project::TestProject::new(root.path(), Language::Go);
        let languages = [SelectedResolutionLanguage::new("go", Language::Go)];
        let cancellation = CancellationToken::new();
        let opened = store
            .open_selected_resolution_operation(
                SelectedResolutionOperationInput::new(
                    &project,
                    &workspace,
                    &snapshots,
                    &languages,
                    &[],
                ),
                &cancellation,
            )
            .unwrap();
        let SelectedResolutionOperationOpenOutcome::Ready(mut operation) = opened else {
            panic!("admitted fixture must open: {opened:?}");
        };
        // Inject Rust route evidence into the shared reader's admitted mount.
        // The real Rust caller test exercises publication and the typed fallback.
        let boundary = SemanticId::local(0, 0);
        let owner = ExternalTypeRouteOwner::new(
            SemanticId::shared_name(SharedNameId::interned(1)),
            boundary,
        );
        let path = vec!["std".to_owned(), "boxed".to_owned(), "Box".to_owned()];
        operation
            .ready
            .context_identities
            .record_rust_external_type_route(owner, [path.clone()], Coverage::KnownComplete);
        assert!(
            matches!(SelectedTypeHeadSource::selected_owner(&operation.ready, boundary, &cancellation).unwrap(),
            Some(SelectedTypeOwner::ExternalPath(actual)) if actual == path)
        );
        operation
            .ready
            .context_identities
            .record_rust_external_type_route(owner, Vec::new(), Coverage::Incomplete);
        assert!(
            SelectedTypeHeadSource::selected_owner(&operation.ready, boundary, &cancellation)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            SelectedTypeHeadSource::external_type_import_path(&mut operation.ready, boundary)
                .unwrap(),
            None
        );
        operation
            .ready
            .context_identities
            .record_rust_external_type_route(owner, [path], Coverage::KnownComplete);
        assert!(
            SelectedTypeHeadSource::selected_owner(&operation.ready, boundary, &cancellation)
                .unwrap()
                .is_none(),
            "a later successful placement must not replace a known partial read"
        );
    }
}
