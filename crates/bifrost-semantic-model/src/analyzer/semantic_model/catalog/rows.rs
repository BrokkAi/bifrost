//! Shard-local semantic rows and connection-local active-set views.

use crate::analyzer::semantic_model::{CompiledPackManifest, CompiledShard, Locator};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::{CatalogError, SessionSemanticCatalog};

pub const SEMANTIC_ROWS_INDEX_VERSION: i64 = 4;

/// Payload-projected tables that can contribute composed-search fill rows.
/// Keep this registry beside the declaration projection below. The fill read
/// observation test checks it against SQLite's actual prepared statements.
pub const SEARCH_FILL_TABLES: &[&str] = &[
    "catalog_declaration_types",
    "catalog_declaration_names",
    "catalog_declaration_members",
    "catalog_member_aliases",
    "catalog_declaration_relations",
    "catalog_collection_flows",
    "catalog_conditional_type_refinements",
    "catalog_deferred_yields",
    "catalog_callable_value_facts",
    "catalog_callable_value_coverage",
];

/// Conservative table-level relevance; all these rows are projections of the
/// CompiledShard payload covered by artifact::semantic_digest.
pub fn search_fill_relevance_statement() -> String {
    let predicates = SEARCH_FILL_TABLES.iter().map(|table| {
        if matches!(*table, "catalog_callable_value_facts" | "catalog_callable_value_coverage") {
            format!("EXISTS(SELECT 1 FROM active_{table} f JOIN (SELECT 'durable' AS source_db,shard_key,manifest_digest,shard_id FROM main.catalog_semantic_rows_indexed_shards UNION ALL SELECT 'session',shard_key,manifest_digest,shard_id FROM session.catalog_semantic_rows_indexed_shards) s ON s.source_db=f.source_db AND s.manifest_digest=f.manifest_digest AND s.shard_id=f.shard_id WHERE s.source_db=:source_db AND s.shard_key=:shard_key)")
        } else {
            format!("EXISTS(SELECT 1 FROM active_{table} WHERE source_db=:source_db AND shard_key=:shard_key)")
        }
    }).collect::<Vec<_>>();
    format!("SELECT ({}) AS relevant", predicates.join(" OR "))
}

/// Payload families recorded beside their child rows. Optional companions
/// distinguish absent from present-empty; declaration vectors such as forwards
/// publish presence only when nonempty. The schema boundary test pins the CHECK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticPayloadFamily {
    CallableValues,
    CollectionFlows,
    ConditionalTypeRefinements,
    DeferredYields,
    TypeForwards,
}

impl SemanticPayloadFamily {
    pub const ALL: [Self; 5] = [
        Self::CallableValues,
        Self::CollectionFlows,
        Self::ConditionalTypeRefinements,
        Self::DeferredYields,
        Self::TypeForwards,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CallableValues => "callable_values",
            Self::CollectionFlows => "collection_flows",
            Self::ConditionalTypeRefinements => "conditional_type_refinements",
            Self::DeferredYields => "deferred_yields",
            Self::TypeForwards => "type_forwards",
        }
    }

    pub fn is_present(self, shard: &CompiledShard) -> bool {
        match self {
            Self::CallableValues => shard.callable_values().is_some(),
            Self::CollectionFlows => shard.collection_flows().is_some(),
            Self::ConditionalTypeRefinements => shard.conditional_type_refinements().is_some(),
            Self::DeferredYields => shard.deferred_yields().is_some(),
            Self::TypeForwards => {
                matches!(shard.payload(), crate::analyzer::semantic_model::CompiledPayload::DeclarationFacts { type_forwards, .. } if !type_forwards.is_empty())
            }
        }
    }
}

/// One reader connection serves one immutable active set. Integer keys never
/// leave their source schema before the joins that establish record identity.
pub fn attach_session_rows(
    connection: &Connection,
    session: &SessionSemanticCatalog,
) -> Result<(), CatalogError> {
    connection
        .execute(
            "ATTACH DATABASE ?1 AS session",
            [session.path.to_string_lossy().as_ref()],
        )
        .map_err(|error| CatalogError::sqlite("attach session semantic catalog", error))?;
    connection
        .execute_batch(
            "CREATE TEMP TABLE
                         active_shards( shard_key INTEGER NOT NULL, source_db TEXT
                         NOT NULL CHECK(source_db IN ('durable', 'session' )),
                         PRIMARY KEY(source_db, shard_key) ) STRICT;",
        )
        .map_err(|error| CatalogError::sqlite("create active shard membership", error))?;
    // Membership is decided at activation, after pack verification. A pack
    // quarantined mid-session keeps serving this active set, like decoded
    // shards. Rechecking pack state per row also traverses the manifest BLOB
    // overflow chain to reach its late state column.
    for table in [
        "catalog_semantic_rows_indexed_shards",
        "catalog_semantic_payload_families",
        "catalog_assembly_identities",
        "catalog_type_forwards",
        "catalog_declaration_types",
        "catalog_declaration_members",
        "catalog_declaration_names",
        "catalog_member_aliases",
        "catalog_declaration_relations",
        "catalog_generator_rules",
        "catalog_procedure_summaries",
        "catalog_lock_acquire_indexed_shards",
        "catalog_lock_acquire_members",
        "catalog_collection_flows",
        "catalog_conditional_type_refinements",
        "catalog_deferred_yields",
        "catalog_runtime_value_payloads",
        "catalog_runtime_exposures",
        "catalog_runtime_behaviors",
        "catalog_runtime_contract_payloads",
        "catalog_callable_value_facts",
        "catalog_callable_value_coverage",
        "catalog_anonymous_callable_identities",
        "catalog_anonymous_callable_identity_anchors",
        "catalog_anonymous_callable_signature_shapes",
    ] {
        let legacy = table.starts_with("catalog_callable_")
            || table.starts_with("catalog_anonymous_")
            || matches!(
                table,
                "catalog_assembly_identities" | "catalog_type_forwards"
            );
        let mut branches = Vec::new();
        for (schema, source) in [("main", "durable"), ("session", "session")] {
            let join = if legacy {
                "s.manifest_digest=r.manifest_digest AND s.shard_id=r.shard_id"
            } else {
                "s.shard_key=r.shard_key"
            };
            let identity = if legacy {
                String::new()
            } else {
                "s.manifest_digest,s.shard_id,".to_owned()
            };
            let record_join = match table {
                "catalog_declaration_names" => format!(
                    "JOIN {schema}.catalog_declaration_types owner
                     ON owner.record_key=r.record_key
                     AND owner.shard_key=r.shard_key"
                ),
                "catalog_member_aliases" => format!(
                    "JOIN {schema}.catalog_declaration_members owner
                     ON owner.record_key=r.member_key
                     AND owner.shard_key=r.shard_key"
                ),
                _ => String::new(),
            };
            let visibility = if table == "catalog_declaration_types" {
                " AND substr(r.record_id,1,1) <> char(1)"
            } else {
                ""
            };
            branches.push(format!(
                "SELECT '{source}' AS
                         source_db, {identity}r.* FROM {schema}.{table} r JOIN
                         {schema}.catalog_semantic_rows_indexed_shards s ON {join}
                         JOIN temp.active_shards a ON a.shard_key=s.shard_key AND
                         a.source_db='{source}'
                         {record_join} WHERE s.index_version=4 {visibility}"
            ));
        }
        connection
            .execute_batch(&format!(
                "CREATE TEMP VIEW active_{table} AS {}",
                branches.join(" UNION ALL ")
            ))
            .map_err(|error| CatalogError::sqlite("create active semantic row view", error))?;
    }
    // This view is deliberately absent from every ordinary declaration view.
    // Callers must bind both physical shard coordinates and provider identity.
    connection.execute_batch(r#"CREATE TEMP VIEW active_jvm_hierarchy_payloads AS
        SELECT 'durable' AS source_db,r.shard_key,r.record_id,r.record_json
        FROM main.catalog_declaration_types r INDEXED BY catalog_declaration_types_id JOIN temp.active_shards a
          ON a.source_db='durable' AND a.shard_key=r.shard_key
        JOIN main.catalog_semantic_rows_indexed_shards s ON s.shard_key=r.shard_key
        WHERE s.index_version=4 AND substr(r.record_id,1,1)=char(1)
        UNION ALL
        SELECT 'session',r.shard_key,r.record_id,r.record_json
        FROM session.catalog_declaration_types r INDEXED BY catalog_declaration_types_id JOIN temp.active_shards a
          ON a.source_db='session' AND a.shard_key=r.shard_key
        JOIN session.catalog_semantic_rows_indexed_shards s ON s.shard_key=r.shard_key
        WHERE s.index_version=4 AND substr(r.record_id,1,1)=char(1);"#)
        .map_err(|error| CatalogError::sqlite("create private hierarchy view", error))?;
    connection
        .execute_batch(
            "CREATE TEMP VIEW active_catalog_packs AS
            SELECT DISTINCT source_db,manifest_digest,'verified' AS state
            FROM active_catalog_semantic_rows_indexed_shards",
        )
        .map_err(|error| CatalogError::sqlite("create active pack view", error))?;
    for table in [
        "catalog_pack_shards",
        "catalog_selectors",
        "catalog_exact_go_source_sets",
        "catalog_exact_go_source_files",
        "catalog_exact_go_packages",
        "catalog_exact_go_package_files",
    ] {
        // Session metadata intentionally carries only the columns its readers
        // need. Project the common contract rather than UNIONing table shapes.
        let projection = match table {
            "catalog_pack_shards" => "r.manifest_digest,r.shard_id",
            "catalog_selectors" => "r.manifest_digest,r.shard_id,r.artifact_sha256",
            _ => "r.*",
        };
        let shard_predicate = if matches!(table, "catalog_pack_shards" | "catalog_selectors") {
            "AND s.shard_id=r.shard_id"
        } else {
            ""
        };
        let mut branches = Vec::new();
        for (schema, source) in [("main", "durable"), ("session", "session")] {
            branches.push(format!(
                "SELECT '{source}' AS
                         source_db, {projection} FROM {schema}.{table} r WHERE
                         EXISTS(SELECT 1 FROM
                         {schema}.catalog_semantic_rows_indexed_shards s JOIN
                         temp.active_shards a ON a.shard_key=s.shard_key AND
                         a.source_db='{source}'
                         WHERE s.manifest_digest=r.manifest_digest AND
                         s.index_version=4 {shard_predicate})"
            ));
        }
        connection
            .execute_batch(&format!(
                "CREATE TEMP VIEW active_{table} AS {}",
                branches.join(" UNION ALL ")
            ))
            .map_err(|error| CatalogError::sqlite("create active source view", error))?;
    }
    Ok(())
}

/// Fill the additive lock projection for a previously published shard.
/// The marker and every member commit together with the caller's transaction.
/// A failed optional projection is rolled back and leaves its marker absent;
/// cancellation and failures to roll back propagate to the caller.
pub fn ensure_lock_acquire_members(
    transaction: &Transaction<'_>,
    manifest: &CompiledPackManifest,
    shard: &CompiledShard,
) -> Result<bool, CatalogError> {
    // Only procedure-summary shards can contribute lock acquisitions. Avoid
    // even opening a savepoint for every other payload family.
    if shard.payload().procedure_summaries().is_none() {
        return Ok(false);
    }
    let interrupted = |error: &rusqlite::Error| {
        error.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted)
    };
    // An unavailable savepoint has made no changes to the required work.
    if let Err(error) = transaction.execute_batch("SAVEPOINT lock_acquire_projection") {
        return if interrupted(&error) {
            Err(CatalogError::Cancelled)
        } else {
            Ok(false)
        };
    }
    let rollback_projection = || -> Result<(), CatalogError> {
        transaction
            .execute_batch("ROLLBACK TO lock_acquire_projection")
            .map_err(|error| CatalogError::sqlite("roll back lock-acquire projection", error))?;
        // If release is refused after rollback, the surrounding COMMIT or
        // ROLLBACK closes the empty savepoint along with the transaction.
        let _ = transaction.execute_batch("RELEASE lock_acquire_projection");
        Ok(())
    };
    match write_lock_acquire_members(transaction, manifest, shard) {
        Ok(written) => match transaction.execute_batch("RELEASE lock_acquire_projection") {
            Ok(()) => Ok(written),
            Err(error) => {
                rollback_projection()?;
                if interrupted(&error) {
                    Err(CatalogError::Cancelled)
                } else {
                    Ok(false)
                }
            }
        },
        Err(error) => {
            rollback_projection()?;
            match error {
                CatalogError::Cancelled => Err(CatalogError::Cancelled),
                CatalogError::Sqlite { ref source, .. } if interrupted(source) => {
                    Err(CatalogError::Cancelled)
                }
                _ => Ok(false),
            }
        }
    }
}

fn write_lock_acquire_members(
    transaction: &Transaction<'_>,
    manifest: &CompiledPackManifest,
    shard: &CompiledShard,
) -> Result<bool, CatalogError> {
    use crate::analyzer::semantic_model::CompiledConcurrencyEffect;
    use brokk_bifrost_core::analyzer::model::semantic_pack_realm;
    use brokk_bifrost_semantic_api::analyzer::semantic::dispatch_identity::authored_procedure_target_identity_for_pack;
    let (shard_key, covered): (i64, bool) = transaction.query_row(
        "SELECT s.shard_key, EXISTS(SELECT 1 FROM catalog_lock_acquire_indexed_shards l WHERE l.shard_key=s.shard_key) FROM catalog_semantic_rows_indexed_shards s WHERE s.manifest_digest=?1 AND s.shard_id=?2 AND s.index_version=4",
        params![manifest.content_sha256, shard.shard_id()], |row| Ok((row.get(0)?, row.get(1)?)),
    ).map_err(|error| CatalogError::sqlite("find lock-acquire shard", error))?;
    if covered {
        return Ok(false);
    }
    let summaries = shard.payload().procedure_summaries().unwrap_or_default();
    let locks = summaries
        .iter()
        .filter(|summary| {
            summary
                .concurrency_effects
                .iter()
                .any(|effect| matches!(effect, CompiledConcurrencyEffect::LockAcquire { .. }))
        })
        .collect::<Vec<_>>();
    // Invalid identities are rare. They remain open and may cost one shard
    // decode per activation until the source model is corrected.
    if locks.iter().any(|summary| {
        authored_procedure_target_identity_for_pack(
            &manifest.language,
            manifest.schema_version,
            &summary.target.path,
            &summary.target.symbol,
        )
        .is_none()
    }) {
        return Ok(false);
    }
    transaction
        .execute(
            "INSERT INTO catalog_lock_acquire_indexed_shards(shard_key,index_version) VALUES(?1,1)",
            [shard_key],
        )
        .map_err(|error| CatalogError::sqlite("publish lock-acquire shard marker", error))?;
    for summary in locks {
        let (owner, member) = authored_procedure_target_identity_for_pack(
            &manifest.language,
            manifest.schema_version,
            &summary.target.path,
            &summary.target.symbol,
        )
        .expect("identity checked above");
        let count = transaction.execute("INSERT INTO catalog_lock_acquire_members(record_key,shard_key,language,owner_fqn,member,has_receiver) SELECT record_key,shard_key,?3,?4,?5,?6 FROM catalog_procedure_summaries WHERE shard_key=?1 AND record_id=?2", params![shard_key, summary.id, semantic_pack_realm(&manifest.language), owner.as_ref(), member, summary.target.has_receiver])
            .map_err(|error| CatalogError::sqlite("backfill lock-acquire member", error))?;
        if count != 1 {
            return Err(CatalogError::Integrity(
                "missing lock-acquire summary row".to_owned(),
            ));
        }
    }
    Ok(true)
}

/// Resolve the selected shard's database-local key before adding membership.
/// The old reader preferred a durable publication when both copies exist.
#[cfg(any(test, feature = "test-support"))]
pub fn select_active_shard(
    connection: &Connection,
    manifest: &str,
    shard: &str,
) -> Result<bool, CatalogError> {
    if select_active_shard_source(connection, manifest, shard, "durable")?.is_some() {
        return Ok(true);
    }
    select_active_shard_source(connection, manifest, shard, "session").map(|key| key.is_some())
}

/// Publish one complete source shard. All facts and the completeness marker
/// commit together; no query decodes or reconstructs an installed-pack index.
pub fn publish_semantic_rows(
    transaction: &Transaction<'_>,
    manifest: &CompiledPackManifest,
    shard: &CompiledShard,
) -> Result<bool, CatalogError> {
    if manifest.schema_version
        >= crate::analyzer::semantic_model::model::HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION
    {
        return Err(CatalogError::Integrity(
            "schema 48 publication requires validated pack-private IDs".to_owned(),
        ));
    }
    publish_semantic_rows_with_hidden_ids(
        transaction,
        manifest,
        shard,
        &crate::analyzer::semantic_model::model::HiddenOwnerSet::default(),
    )
}

/// Publish one shard with the verified manifest's complete private ID set.
pub fn publish_semantic_rows_with_hidden_ids(
    transaction: &Transaction<'_>,
    manifest: &CompiledPackManifest,
    shard: &CompiledShard,
    pack_hidden_ids: &crate::analyzer::semantic_model::model::HiddenOwnerSet,
) -> Result<bool, CatalogError> {
    publish_semantic_rows_with_hidden_ids_and_lock_outcome(
        transaction,
        manifest,
        shard,
        pack_hidden_ids,
    )
    .map(|(semantic_published, _)| semantic_published)
}

/// Return whether semantic rows and lock coverage respectively were published.
pub fn publish_semantic_rows_with_hidden_ids_and_lock_outcome(
    transaction: &Transaction<'_>,
    manifest: &CompiledPackManifest,
    shard: &CompiledShard,
    pack_hidden_ids: &crate::analyzer::semantic_model::model::HiddenOwnerSet,
) -> Result<(bool, bool), CatalogError> {
    use super::json_text;
    use crate::analyzer::semantic_model::model::{RuleTrigger, TypeKind};
    use crate::analyzer::semantic_model::overlay::{
        project_hierarchy_relation, relation_kind_label, terminal_name,
    };
    use crate::analyzer::semantic_model::runtime::procedure_summary_minimum_actual_count;
    use brokk_bifrost_core::analyzer::model::semantic_pack_realm;
    use brokk_bifrost_semantic_api::analyzer::semantic::dispatch_identity::authored_procedure_target_identity_for_pack;
    use std::collections::HashSet;

    // Immutable content is already complete. Keep its database-local key stable
    // while active-set reader connections hold membership in that generation.
    let indexed: bool = transaction
        .query_row(
            "SELECT EXISTS(SELECT 1
                         FROM catalog_semantic_rows_indexed_shards WHERE
                         manifest_digest=?1 AND shard_id=?2 AND index_version=4)",
            params![manifest.content_sha256, shard.shard_id()],
            |row| row.get(0),
        )
        .map_err(|error| CatalogError::sqlite("check semantic shard publication", error))?;
    if indexed {
        let lock_published = ensure_lock_acquire_members(transaction, manifest, shard)?;
        return Ok((false, lock_published));
    }
    transaction
        .execute(
            "INSERT INTO
                         catalog_semantic_rows_indexed_shards(manifest_digest,
                         shard_id, index_version) VALUES(?1, ?2, 4)",
            params![manifest.content_sha256, shard.shard_id()],
        )
        .map_err(|error| CatalogError::sqlite("publish semantic shard marker", error))?;
    let shard_key = transaction.last_insert_rowid();
    for family in SemanticPayloadFamily::ALL {
        if family.is_present(shard) {
            transaction.execute(
                "INSERT INTO catalog_semantic_payload_families(shard_key, family) VALUES(?1, ?2)",
                params![shard_key, family.as_str()],
            ).map_err(|error| CatalogError::sqlite("publish semantic payload family", error))?;
        }
    }
    if let crate::analyzer::semantic_model::CompiledPayload::DeclarationFacts {
        assembly_identity,
        type_forwards,
        ..
    } = shard.payload()
    {
        if let Some(identity) = assembly_identity {
            transaction.execute("INSERT INTO catalog_assembly_identities(manifest_digest,shard_id,name,version,culture,public_key_token) VALUES(?1,?2,?3,?4,?5,?6)",
                params![manifest.content_sha256,shard.shard_id(),identity.name,identity.version,identity.culture,identity.public_key_token])
                .map_err(|error| CatalogError::sqlite("publish assembly identity",error))?;
        }
        let ordinals: std::collections::HashMap<_, _> = type_forwards
            .iter()
            .enumerate()
            .map(|(ordinal, forward)| (forward.name.as_str(), ordinal as i64))
            .collect();
        for (ordinal, forward) in type_forwards.iter().enumerate() {
            let outer = forward.outer.as_ref().map(|name| ordinals[name.as_str()]);
            transaction.execute("INSERT INTO catalog_type_forwards(manifest_digest,shard_id,ordinal,name,namespace,outer_ordinal,target_name,target_version,target_culture,target_public_key_token) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![manifest.content_sha256,shard.shard_id(),ordinal as i64,forward.name,forward.namespace,outer,forward.target.name,forward.target.version,forward.target.culture,forward.target.public_key_token])
                .map_err(|error| CatalogError::sqlite("publish type forward",error))?;
        }
    }
    if let Some((types, members, relations)) = shard.payload().declaration_facts() {
        // A reserved control-character prefix cannot occur in validated IDs.
        // Each private row holds only one owner and its own declared members;
        // the existing record-id index bounds retrieval to that owner.
        let hidden_ids: HashSet<_> = types
            .iter()
            .filter(|fact| fact.jvm_hierarchy_only.is_some())
            .map(|fact| fact.id.as_str())
            .collect();
        let hidden_relation_ids: HashSet<_> = hidden_ids
            .iter()
            .copied()
            .chain(
                members
                    .iter()
                    .filter(|member| hidden_ids.contains(member.owner.as_str()))
                    .map(|member| member.id.as_str()),
            )
            .chain(
                types
                    .iter()
                    .filter(|owner| hidden_ids.contains(owner.id.as_str()))
                    .flat_map(|owner| {
                        owner.jvm_inventory.iter().flat_map(|inventory| {
                            inventory
                                .additional_members
                                .iter()
                                .map(|member| member.id.as_str())
                        })
                    }),
            )
            .collect();
        let mut hidden_members = std::collections::HashMap::<&str, Vec<_>>::new();
        for member in members {
            if hidden_ids.contains(member.owner.as_str()) {
                hidden_members
                    .entry(member.owner.as_str())
                    .or_default()
                    .push(member);
            }
        }
        for fact in types
            .iter()
            .filter(|fact| hidden_ids.contains(fact.id.as_str()))
        {
            let members = hidden_members.remove(fact.id.as_str()).unwrap_or_default();
            let payload = serde_json::json!({"type_kind": "class", "__jvm_hierarchy_payload": {
                "type": fact, "members": members
            }})
            .to_string();
            transaction.execute(
                "INSERT INTO catalog_declaration_types(shard_key,record_id,record_json) VALUES(?1,?2,?3)",
                params![shard_key, format!("\u{1}{}", fact.id), payload],
            ).map_err(|error| CatalogError::sqlite("publish private hierarchy payload", error))?;
        }
        for original in types {
            if hidden_ids.contains(original.id.as_str()) {
                continue;
            }
            let mut projected = None;
            if manifest.schema_version >= crate::analyzer::semantic_model::model::HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION {
                let mut public = original.as_ref().clone();
                if crate::analyzer::semantic_model::model::redact_hidden_type_fact(&mut public, pack_hidden_ids) {
                    let payload = serde_json::json!({"type_kind": "class", "__jvm_hierarchy_payload": {
                        "type": original, "members": []
                    }}).to_string();
                    transaction.execute(
                        "INSERT INTO catalog_declaration_types(shard_key,record_id,record_json) VALUES(?1,?2,?3)",
                        params![shard_key, format!("\u{1}{}", original.id), payload],
                    ).map_err(|error| CatalogError::sqlite("publish private hierarchy owner", error))?;
                    projected = Some(public);
                }
            }
            let fact = projected.as_ref().unwrap_or(original.as_ref());
            let path = match &fact.locator {
                Locator::Source { path, .. } => Some(path.as_str()),
                _ => None,
            };
            let json = json_text(fact, "type record")?;
            transaction
                .prepare_cached(
                    "INSERT INTO
                         catalog_declaration_types(shard_key, record_id,
                         authored_path, record_json) VALUES(?1, ?2, ?3, ?4)",
                )
                .and_then(|mut statement| {
                    statement.execute(params![shard_key, fact.id, path, json])
                })
                .map_err(|error| CatalogError::sqlite("publish type record", error))?;
            let key = transaction.last_insert_rowid();
            let mut seen = HashSet::new();
            for name in std::iter::once(fact.name.as_str())
                .chain(fact.aliases.iter().map(String::as_str))
                .chain(std::iter::once(terminal_name(&fact.name)))
            {
                if !seen.insert(name) {
                    continue;
                }
                let identity = name == fact.name || fact.aliases.iter().any(|alias| alias == name);
                transaction
                    .prepare_cached(
                        "INSERT INTO
                         catalog_declaration_names(shard_key, record_key, name,
                         language, namespace, identity_name) VALUES(?1, ?2, ?3, ?4,
                         ?5, ?6)",
                    )
                    .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                    .execute(params![
                        shard_key,
                        key,
                        name,
                        manifest.language,
                        if fact.type_kind == TypeKind::Module {
                            "module"
                        } else {
                            "type"
                        },
                        identity
                    ])
                    .map_err(|error| CatalogError::sqlite("publish type name", error))?;
            }
            for hierarchy in &fact.hierarchy {
                let edge = project_hierarchy_relation(&fact.id, hierarchy);
                transaction
                    .prepare_cached(
                        "INSERT INTO
                         catalog_declaration_relations(shard_key, origin,
                         record_id, from_id, to_id, relation_kind,
                         declaration_ordinal) VALUES(?1, 'type_hierarchy' , ?2, ?3,
                         ?4, ?5, ?6)",
                    )
                    .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                    .execute(params![
                        shard_key,
                        edge.id,
                        edge.from,
                        edge.to,
                        edge.kind,
                        edge.declaration_ordinal
                    ])
                    .map_err(|error| CatalogError::sqlite("publish hierarchy edge", error))?;
            }
        }
        for fact in members {
            if hidden_ids.contains(fact.owner.as_str()) {
                continue;
            }
            let path = match &fact.locator {
                Locator::Source { path, .. } => Some(path.as_str()),
                _ => None,
            };
            transaction
                .prepare_cached(
                    "INSERT INTO
                         catalog_declaration_members(shard_key, record_id,
                         owner_id, name, language, authored_path, record_json)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                .execute(params![
                    shard_key,
                    fact.id,
                    fact.owner,
                    fact.name,
                    manifest.language,
                    path,
                    json_text(fact, "member record")?
                ])
                .map_err(|error| CatalogError::sqlite("publish member record", error))?;
            let key = transaction.last_insert_rowid();
            for alias in &fact.aliases {
                transaction
                    .prepare_cached(
                        "INSERT INTO
                         catalog_member_aliases(shard_key, member_key, alias)
                         VALUES(?1, ?2, ?3)",
                    )
                    .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                    .execute(params![shard_key, key, alias])
                    .map_err(|error| CatalogError::sqlite("publish member alias", error))?;
            }
        }
        for fact in relations {
            if hidden_relation_ids.contains(fact.from.as_str())
                || hidden_relation_ids.contains(fact.to.as_str())
                || pack_hidden_ids.contains(&fact.from)
                || pack_hidden_ids.contains(&fact.to)
            {
                continue;
            }
            transaction
                .prepare_cached(
                    "INSERT INTO
                         catalog_declaration_relations(shard_key, origin,
                         record_id, from_id, to_id, relation_kind) VALUES(?1,
                         'relation_fact' , ?2, ?3, ?4, ?5)",
                )
                .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                .execute(params![
                    shard_key,
                    fact.id,
                    fact.from,
                    fact.to,
                    relation_kind_label(fact.relation_kind)
                ])
                .map_err(|error| CatalogError::sqlite("publish relation fact", error))?;
        }
    }
    if let Some(rules) = shard.payload().generator_rules() {
        for rule in rules {
            let (family, key, member) = match &rule.trigger {
                RuleTrigger::LanguageConstruct { construct } => {
                    ("language-construct", construct, None)
                }
                RuleTrigger::Annotation { name } => ("annotation", name, None),
                RuleTrigger::AnnotatedField { annotation, .. } => ("annotation", annotation, None),
                RuleTrigger::MacroInvocation { name } => ("macro", name, None),
                RuleTrigger::GeneratorInvocation { name } => ("generator", name, None),
                RuleTrigger::ResolvedOwner { owner } => ("owner", owner, None),
                RuleTrigger::ResolvedCall { owner, name } => ("call", owner, Some(name)),
            };
            transaction
                .prepare_cached(
                    "INSERT INTO
                         catalog_generator_rules(shard_key, record_id,
                         trigger_family, trigger_key, call_member, record_json)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                .execute(params![
                    shard_key,
                    rule.id,
                    family,
                    key,
                    member,
                    json_text(rule, "generator rule")?
                ])
                .map_err(|error| CatalogError::sqlite("publish generator rule", error))?;
        }
    }
    if let Some(summaries) = shard.payload().procedure_summaries() {
        for summary in summaries {
            let target = &summary.target;
            // Schemas below 49 retain their original row derivation. Earlier
            // engines could not ingest schema 49, so its new derivation has no
            // older indexed generation to replace.
            let identity = authored_procedure_target_identity_for_pack(
                &manifest.language,
                manifest.schema_version,
                &target.path,
                &target.symbol,
            );
            let owner = identity.as_ref().map(|(owner, _)| owner.as_ref());
            let member = identity.as_ref().map(|(_, member)| *member);
            let minimum = if target.variadic {
                procedure_summary_minimum_actual_count(target)
            } else {
                target.parameter_count
            };
            let optional = target
                .formals
                .iter()
                .any(|formal| formal.optional)
                .then(|| {
                    u32::try_from(
                        target
                            .formals
                            .iter()
                            .filter(|formal| !formal.optional)
                            .count(),
                    )
                    .expect("validated formal count fits u32")
                });
            transaction
                .prepare_cached(
                    "INSERT INTO
                         catalog_procedure_summaries(shard_key, language,
                         target_path, target_symbol, owner_fqn, member,
                         has_receiver, declared_arity, variadic,
                         minimum_actual_count, optional_minimum, record_json)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                )
                .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                .execute(params![
                    shard_key,
                    semantic_pack_realm(&manifest.language),
                    target.path,
                    target.symbol,
                    owner,
                    member,
                    target.has_receiver,
                    target.parameter_count,
                    target.variadic,
                    minimum,
                    optional,
                    json_text(summary, "procedure summary")?
                ])
                .map_err(|error| CatalogError::sqlite("publish procedure summary", error))?;
        }
    }
    let lock_published = ensure_lock_acquire_members(transaction, manifest, shard)?;
    if let Some(payload) = shard.collection_flows() {
        for fact in &payload.flows {
            transaction
                .prepare_cached(
                    "INSERT INTO
                         catalog_collection_flows(shard_key, callable, record_json)
                         VALUES(?1, ?2, ?3)",
                )
                .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                .execute(params![
                    shard_key,
                    fact.callable,
                    json_text(fact, "collection flow")?
                ])
                .map_err(|error| CatalogError::sqlite("publish collection flow", error))?;
        }
    }
    if let Some(payload) = shard.conditional_type_refinements() {
        for fact in &payload.refinements {
            transaction
                .prepare_cached(
                    "INSERT INTO
                         catalog_conditional_type_refinements(shard_key, callable,
                         record_json) VALUES(?1, ?2, ?3)",
                )
                .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                .execute(params![
                    shard_key,
                    fact.payload.callable,
                    json_text(fact, "conditional type refinement")?
                ])
                .map_err(|error| {
                    CatalogError::sqlite("publish conditional type refinement", error)
                })?;
        }
    }
    if let Some(payload) = shard.deferred_yields() {
        for fact in &payload.yields {
            transaction
                .prepare_cached(
                    "INSERT INTO
                         catalog_deferred_yields(shard_key, factory, resume,
                         handle_type, record_json) VALUES(?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                .execute(params![
                    shard_key,
                    fact.factory,
                    fact.resume,
                    fact.handle_type,
                    json_text(fact, "deferred yield")?
                ])
                .map_err(|error| CatalogError::sqlite("publish deferred yield", error))?;
        }
    }
    if let Some(payload) = shard.runtime_values() {
        transaction
            .prepare_cached(
                "INSERT INTO
                         catalog_runtime_value_payloads(shard_key, record_json)
                         VALUES(?1, ?2)",
            )
            .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
            .execute(params![shard_key, json_text(payload, "runtime values")?])
            .map_err(|error| CatalogError::sqlite("publish runtime values", error))?;
        let key = transaction.last_insert_rowid();
        for (ordinal, exposure) in payload.exposures.iter().enumerate() {
            transaction
                .prepare_cached(
                    "INSERT INTO
                         catalog_runtime_exposures(shard_key, payload_key,
                         exposure_ordinal, exposure_id, binding_name) VALUES(?1,
                         ?2, ?3, ?4, ?5)",
                )
                .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                .execute(params![
                    shard_key,
                    key,
                    i64::try_from(ordinal).expect("validated exposure count fits i64"),
                    exposure.exposure_id,
                    exposure.binding_name
                ])
                .map_err(|error| CatalogError::sqlite("publish runtime exposure", error))?;
        }
        for (ordinal, behavior) in payload.behaviors.iter().enumerate() {
            transaction
                .prepare_cached(
                    "INSERT INTO
                         catalog_runtime_behaviors(shard_key, payload_key,
                         behavior_ordinal, exposure_id, container_member)
                         VALUES(?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
                .execute(params![
                    shard_key,
                    key,
                    i64::try_from(ordinal).expect("validated behavior count fits i64"),
                    behavior.exposure_id,
                    behavior.container_member
                ])
                .map_err(|error| CatalogError::sqlite("publish runtime behavior", error))?;
        }
    }
    if let Some(payload) = shard.runtime_contracts() {
        transaction
            .prepare_cached(
                "INSERT INTO
                         catalog_runtime_contract_payloads(shard_key, record_json)
                         VALUES(?1, ?2)",
            )
            .map_err(|error| CatalogError::sqlite("prepare semantic record", error))?
            .execute(params![shard_key, json_text(payload, "runtime contracts")?])
            .map_err(|error| CatalogError::sqlite("publish runtime contracts", error))?;
    }
    super::publish_callable_value_rows(
        transaction,
        &manifest.content_sha256,
        shard.shard_id(),
        shard.callable_values(),
    )?;
    Ok((true, lock_published))
}

/// Select a shard from its actual publishing schema; no catalog fallback.
pub fn select_active_shard_source(
    connection: &Connection,
    manifest: &str,
    shard: &str,
    source: &str,
) -> Result<Option<i64>, CatalogError> {
    assert!(matches!(source, "durable" | "session"));
    let schema = if source == "durable" {
        "main"
    } else {
        "session"
    };
    let selected = connection
        .query_row(
            &format!(
                "INSERT OR REPLACE INTO
                         temp.active_shards(shard_key, source_db) SELECT s.shard_key,
                         ?3 FROM {schema}.catalog_semantic_rows_indexed_shards s
                         JOIN {schema}.catalog_packs p ON p.manifest_digest=s.manifest_digest
                         WHERE s.manifest_digest=?1 AND s.shard_id=?2 AND
                         s.index_version=4 AND p.state='verified' RETURNING shard_key"
            ),
            params![manifest, shard, source],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| CatalogError::sqlite("select active source shard", error))?;
    #[cfg(debug_assertions)]
    if selected.is_some() {
        let verified: bool = connection
            .query_row(
                &format!(
                    "SELECT state='verified' FROM {schema}.catalog_packs WHERE manifest_digest=?1"
                ),
                [manifest],
                |row| row.get(0),
            )
            .map_err(|error| CatalogError::sqlite("assert selected pack verification", error))?;
        debug_assert!(
            verified,
            "active membership requires verified pack {source}:{manifest}"
        );
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic_model::catalog::open_session_semantic_catalog;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#18114: folded PHP type lookup must seek the catalog name index")]
    fn folded_type_statement_seeks_name_index() {
        let durable = open_session_semantic_catalog().unwrap();
        let session = open_session_semantic_catalog().unwrap();
        attach_session_rows(&durable.connection, &session).unwrap();
        let sql = super::super::statements::TYPE_SPELLINGS_FOLDED;
        let mut statement = durable
            .connection
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        let plan = statement
            .query_map(
                rusqlite::named_params! { ":name": "pdo", ":language": "php" },
                |row| row.get::<_, String>(3),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            plan.iter().any(
                |line| line.contains("catalog_declaration_names_ascii_folded")
                    && line.contains("SEARCH")
            ),
            "{plan:?}"
        );
    }
    use rusqlite::OpenFlags;

    fn seed(connection: &Connection, manifest: &str, id: &str) -> i64 {
        connection
            .execute(
                "INSERT OR IGNORE INTO catalog_packs(manifest_digest, state)
                 VALUES(?1, 'verified')",
                [manifest],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO
                         catalog_pack_shards(manifest_digest, shard_id) VALUES(?1,
                         ?2)",
                params![manifest, id],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO
                         catalog_semantic_rows_indexed_shards(manifest_digest,
                         shard_id, index_version) VALUES(?1, ?2, 4)",
                params![manifest, id],
            )
            .unwrap();
        let shard = connection.last_insert_rowid();
        connection
            .execute(
                "INSERT INTO
                         catalog_declaration_types(shard_key, record_id,
                         record_json) VALUES(?1, ?2, ?3)",
                params![shard, id, r#"{"type_kind":"trait"}"#],
            )
            .unwrap();
        let record = connection.last_insert_rowid();
        connection
            .execute(
                "INSERT INTO
                         catalog_declaration_names(shard_key, record_key, name,
                         language, namespace, identity_name) VALUES(?1, ?2, ?3,
                         'rust' , 'type' , 1)",
                params![shard, record, id],
            )
            .unwrap();
        shard
    }

    #[test]
    #[hardwon("#9559: request-owned search read each candidate's rows by point lookups")]
    fn search_owner_qualification_batches_bound_cold_sql_work() {
        use crate::analyzer::semantic_model::catalog::statements::SEARCH_OWNER_QUALIFICATIONS;
        for (count, requested) in [(64, 64), (2048, 2048), (2048, 1), (2048, 0)] {
            let durable = open_session_semantic_catalog().unwrap();
            let session = open_session_semantic_catalog().unwrap();
            let manifest = "1".repeat(64);
            for catalog in [&durable, &session] {
                let shard = seed(&catalog.connection, &manifest, "seed");
                catalog.connection.execute(
                    "WITH RECURSIVE ids(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM ids WHERE i+1<?1)
                     INSERT INTO catalog_declaration_types(shard_key,record_id,record_json)
                     SELECT ?2,'id'||i,json_object('type_kind','class','name','Type'||i,'guard',NULL)
                     FROM ids", params![count, shard],
                ).unwrap();
                catalog
                    .connection
                    .execute(
                        "INSERT INTO catalog_declaration_names
                     SELECT shard_key,record_key,record_id,'java','type',1
                     FROM catalog_declaration_types WHERE record_id<>'seed'",
                        [],
                    )
                    .unwrap();
            }
            attach_session_rows(&durable.connection, &session).unwrap();
            for source in ["durable", "session"] {
                select_active_shard_source(&durable.connection, &manifest, "seed", source)
                    .unwrap()
                    .unwrap();
            }
            let ids = serde_json::to_string(
                &(0..requested).map(|i| format!("id{i}")).collect::<Vec<_>>(),
            )
            .unwrap();
            // First execution on a fresh reader at each inventory size. Measure
            // VM work as well as returned rows: one statement can still contain
            // a quadratic nested scan through the compound active views.
            let mut query = durable
                .connection
                .prepare(SEARCH_OWNER_QUALIFICATIONS)
                .unwrap();
            let rows = query
                .query_map(rusqlite::named_params! { ":ids": ids }, |row| {
                    row.get::<_, String>("record_id")
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(rows.len(), 2 * requested as usize);
            let steps = query.get_status(rusqlite::StatementStatus::VmStep);
            assert!(
                steps < requested * 600 + 10_000,
                "{requested} requested of {count} owners: {steps} VM steps"
            );
        }
    }

    #[test]
    fn lock_family_seeks_full_shard_prefix_as_active_shards_grow() {
        let mut measured_steps = Vec::new();
        for size in [1, 8, 64] {
            let durable = open_session_semantic_catalog().unwrap();
            let session = open_session_semantic_catalog().unwrap();
            for i in 0..size {
                let manifest = format!("{i:064x}");
                let shard = seed(&durable.connection, &manifest, "s");
                durable
                    .connection
                    .execute(
                        "INSERT INTO catalog_lock_acquire_indexed_shards VALUES(?1,1)",
                        [shard],
                    )
                    .unwrap();
                durable.connection.execute("INSERT INTO catalog_procedure_summaries(shard_key,language,target_path,target_symbol,has_receiver,declared_arity,variadic,minimum_actual_count,record_json) VALUES(?1,'rust','file.rs','T.lock',1,0,0,0,?2)", params![shard, format!(r#"{{"id":"{i}"}}"#)]).unwrap();
                let record = durable.connection.last_insert_rowid();
                durable.connection.execute("INSERT INTO catalog_lock_acquire_members VALUES(?1,?2,'rust','T','lock',1)", params![record, shard]).unwrap();
            }
            attach_session_rows(&durable.connection, &session).unwrap();
            for i in 0..size {
                let manifest = format!("{i:064x}");
                select_active_shard_source(&durable.connection, &manifest, "s", "durable")
                    .unwrap()
                    .unwrap();
            }
            let sql = super::super::statements::LOCK_ACQUIRE_FAMILIES;
            let mut explain = durable
                .connection
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let bindings = rusqlite::named_params! { ":source": "durable", ":shard": 1_i64, ":realm": "rust", ":member": "lock", ":receiver": true };
            let plan = explain
                .query_map(bindings, |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(plan.iter().filter(|line| line.contains("catalog_lock_acquire_members_shard_family (shard_key=? AND language=? AND member=? AND has_receiver=?)")).count(), 2, "{plan:?}");
            let mut question = durable.connection.prepare(sql).unwrap();
            let rows = question
                .query_map(bindings, |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(rows, ["T"]);
            let steps = question.get_status(rusqlite::StatementStatus::VmStep);
            measured_steps.push(steps);
            assert!(steps <= 50, "{size} active shards: {steps} VM steps");
        }
        eprintln!("lock family VM steps for 1/8/64 active shards: {measured_steps:?}");
    }

    #[test]
    fn lock_members_view_filters_inactive_and_includes_session() {
        let durable = open_session_semantic_catalog().unwrap();
        let session = open_session_semantic_catalog().unwrap();
        let a = "1".repeat(64);
        let b = "2".repeat(64);
        let c = "3".repeat(64);
        for (connection, manifest, name) in [
            (&durable.connection, &a, "durable"),
            (&session.connection, &b, "session"),
            (&durable.connection, &c, "inactive"),
        ] {
            let shard = seed(connection, manifest, name);
            connection
                .execute(
                    "INSERT INTO catalog_lock_acquire_indexed_shards VALUES(?1,1)",
                    [shard],
                )
                .unwrap();
            connection.execute("INSERT INTO catalog_procedure_summaries(shard_key,language,target_path,target_symbol,has_receiver,declared_arity,variadic,minimum_actual_count,record_json) VALUES(?1,'rust','file.rs','T.lock',1,0,0,0,?2)", params![shard, format!(r#"{{"id":"{name}"}}"#)]).unwrap();
            let record = connection.last_insert_rowid();
            connection
                .execute(
                    "INSERT INTO catalog_lock_acquire_members VALUES(?1,?2,'rust',?3,'lock',1)",
                    params![record, shard, name],
                )
                .unwrap();
        }
        attach_session_rows(&durable.connection, &session).unwrap();
        select_active_shard_source(&durable.connection, &a, "durable", "durable")
            .unwrap()
            .unwrap();
        select_active_shard_source(&durable.connection, &b, "session", "session")
            .unwrap()
            .unwrap();
        let mut query = durable.connection.prepare("SELECT source_db,owner_fqn FROM active_catalog_lock_acquire_members ORDER BY source_db").unwrap();
        let rows = query
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            [
                ("durable".into(), "durable".into()),
                ("session".into(), "session".into())
            ]
        );
        assert_eq!(
            durable
                .connection
                .query_row(
                    "SELECT count(*) FROM active_catalog_lock_acquire_indexed_shards",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
        let mut question = durable
            .connection
            .prepare(super::super::statements::LOCK_ACQUIRE_FAMILIES)
            .unwrap();
        for (source, shard, expected) in [
            ("durable", 1_i64, Some("durable")),
            ("session", 1_i64, Some("session")),
            ("durable", 2_i64, None),
        ] {
            let owners = question.query_map(rusqlite::named_params! { ":source": source, ":shard": shard, ":realm": "rust", ":member": "lock", ":receiver": true }, |row| row.get::<_, String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            assert_eq!(
                owners,
                expected.into_iter().map(str::to_owned).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    #[hardwon(
        "#6685: per-row pack verification changed already selected membership after quarantine"
    )]
    fn activation_checks_verification_once_for_both_sources() {
        let durable = open_session_semantic_catalog().unwrap();
        let session = open_session_semantic_catalog().unwrap();
        // Session catalogs only publish verified rows. Permit the negative
        // fixture state to exercise the identical membership SQL in both schemas.
        durable
            .connection
            .execute_batch("PRAGMA ignore_check_constraints=ON")
            .unwrap();
        let manifest = "1".repeat(64);
        seed(&durable.connection, &manifest, "s");
        seed(&session.connection, &manifest, "s");
        attach_session_rows(&durable.connection, &session).unwrap();
        for (source, schema) in [("durable", "main"), ("session", "session")] {
            durable
                .connection
                .execute_batch(&format!(
                    "UPDATE {schema}.catalog_packs SET state='quarantined'"
                ))
                .unwrap();
            assert!(
                select_active_shard_source(&durable.connection, &manifest, "s", source)
                    .unwrap()
                    .is_none()
            );
            durable
                .connection
                .execute_batch(&format!(
                    "UPDATE {schema}.catalog_packs SET state='verified'"
                ))
                .unwrap();
            assert!(
                select_active_shard_source(&durable.connection, &manifest, "s", source)
                    .unwrap()
                    .is_some()
            );
            durable
                .connection
                .execute_batch(&format!(
                    "UPDATE {schema}.catalog_packs SET state='quarantined'"
                ))
                .unwrap();
        }
        assert_eq!(
            durable
                .connection
                .query_row(
                    "SELECT count(*) FROM active_catalog_declaration_types",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
        assert_eq!(
            durable
                .connection
                .query_row(
                    "SELECT count(*) FROM active_catalog_packs WHERE state='verified'",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
        assert_eq!(
            durable
                .connection
                .query_row(
                    "SELECT count(*) FROM active_catalog_pack_shards",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
    }

    #[test]
    fn migration_25_invalidates_old_publications_and_requires_exact_presence() {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch("PRAGMA foreign_keys=ON;
            CREATE TABLE catalog_packs(manifest_digest TEXT PRIMARY KEY,state TEXT);
            CREATE TABLE catalog_pack_shards(manifest_digest TEXT,shard_id TEXT,PRIMARY KEY(manifest_digest,shard_id));").unwrap();
        connection
            .execute_batch(super::super::db::CALLABLE_VALUE_ROWS_SQL)
            .unwrap();
        connection
            .execute_batch(super::super::db::SEMANTIC_ROWS_SQL)
            .unwrap();
        connection.execute_batch(r#"INSERT INTO catalog_packs VALUES('pack','verified');
            INSERT INTO catalog_pack_shards VALUES('pack','s');
            INSERT INTO catalog_semantic_rows_indexed_shards VALUES(1,'pack','s',2);
            INSERT INTO catalog_declaration_types(shard_key,record_id,record_json) VALUES(1,'type','{"type_kind":"trait"}');
            INSERT INTO catalog_procedure_summaries(shard_key,language,target_path,target_symbol,has_receiver,declared_arity,variadic,minimum_actual_count,record_json)
            VALUES(1,'rust','p','f',0,0,0,0,'{"id":"old"}');"#).unwrap();
        assert_eq!(
            connection
                .query_row(
                    "SELECT count(*) FROM catalog_procedure_summaries",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        connection
            .execute_batch(super::super::db::SEMANTIC_ROW_QUESTIONS_SQL)
            .unwrap();
        for table in [
            "catalog_semantic_rows_indexed_shards",
            "catalog_declaration_types",
            "catalog_procedure_summaries",
        ] {
            assert_eq!(
                connection
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                0,
                "{table}"
            );
        }
        assert!(
            connection
                .execute(
                    "INSERT INTO catalog_semantic_rows_indexed_shards VALUES(1,'pack','s',3,2)",
                    []
                )
                .is_err()
        );
        assert!(
            connection
                .execute(
                    "INSERT INTO catalog_semantic_rows_indexed_shards VALUES(1,'pack','s',2,0)",
                    []
                )
                .is_err()
        );
        assert!(connection.execute("INSERT INTO catalog_semantic_rows_indexed_shards(shard_key,manifest_digest,shard_id,index_version) VALUES(1,'pack','s',3)",[]).is_err());
        connection
            .execute(
                "INSERT INTO catalog_semantic_rows_indexed_shards VALUES(1,'pack','s',3,1)",
                [],
            )
            .unwrap();
        connection.execute(r#"INSERT INTO catalog_procedure_summaries(shard_key,language,target_path,target_symbol,has_receiver,declared_arity,variadic,minimum_actual_count,record_json) VALUES(1,'rust','p','f',0,0,0,0,'{"id":"new"}')"#,[]).unwrap();
        assert_eq!(connection.query_row("SELECT record_id FROM catalog_procedure_summaries WHERE shard_key=1 AND record_id='new'",[],|row|row.get::<_,String>(0)).unwrap(),"new");
        assert_eq!(connection.query_row("SELECT hidden FROM pragma_table_xinfo('catalog_procedure_summaries') WHERE name='record_id'",[],|row|row.get::<_,i64>(0)).unwrap(),2,"record ID must be virtual");
        assert_eq!(
            connection
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
    }

    #[test]
    fn every_semantic_row_family_has_valid_json_and_cascading_foreign_keys() {
        let catalog = open_session_semantic_catalog().unwrap();
        let connection = &catalog.connection;
        let manifest = "3".repeat(64);
        let shard = seed(connection, &manifest, "schema-boundary");
        // Exercise empty-in-the-real-pack companion families too. This checks
        // schema ownership and cleanup, independently of the Rust publisher.
        connection
            .execute_batch(&format!(
                r#"INSERT INTO catalog_semantic_payload_families(shard_key, family)
                         VALUES({shard}, 'callable_values'); INSERT INTO
                         catalog_declaration_members(shard_key, record_id,
                         owner_id, name, language, record_json) VALUES({shard}, 'm'
                         , 't' , 'f' , 'rust' , '{{}}' ); INSERT INTO
                         catalog_member_aliases(shard_key, member_key, alias)
                         VALUES({shard}, 1, 'alias' ); INSERT INTO
                         catalog_declaration_relations(shard_key, origin,
                         record_id, from_id, to_id, relation_kind) VALUES({shard},
                         'relation_fact' , 'r' , 't' , 'u' , 'extends' ); INSERT
                         INTO catalog_generator_rules(shard_key, record_id,
                         trigger_family, trigger_key, record_json) VALUES({shard},
                         'rule' , 'annotation' , 'a' , '{{}}' ); INSERT INTO
                         catalog_procedure_summaries(shard_key, language,
                         target_path, target_symbol, has_receiver, declared_arity,
                         variadic, minimum_actual_count, record_json)
                         VALUES({shard}, 'rust' , 'p' , 'f' , 0, 0, 0, 0, '{{}}' );
                         INSERT INTO catalog_lock_acquire_indexed_shards VALUES({shard}, 1);
                         INSERT INTO catalog_lock_acquire_members VALUES(1, {shard}, 'rust', 'T', 'f', 0);
                         INSERT INTO catalog_collection_flows(shard_key, callable,
                         record_json) VALUES({shard}, 'm' , '{{}}' ); INSERT INTO
                         catalog_conditional_type_refinements(shard_key, callable,
                         record_json) VALUES({shard}, 'm' , '{{}}' ); INSERT INTO
                         catalog_deferred_yields(shard_key, factory, resume,
                         handle_type, record_json) VALUES({shard}, 'm' , 'r' , 't'
                         , '{{}}' ); INSERT INTO
                         catalog_runtime_value_payloads(shard_key, record_json)
                         VALUES({shard}, '{{}}' ); INSERT INTO
                         catalog_runtime_exposures(shard_key, payload_key,
                         exposure_ordinal, exposure_id, binding_name)
                         VALUES({shard}, 1, 0, 'e' , 'binding' ); INSERT INTO
                         catalog_runtime_behaviors(shard_key, payload_key,
                         behavior_ordinal, exposure_id, container_member)
                         VALUES({shard}, 1, 0, 'e' , 'get' ); INSERT INTO
                         catalog_runtime_contract_payloads(shard_key, record_json)
                         VALUES({shard}, '{{}}' );
                         INSERT INTO catalog_assembly_identities VALUES('{manifest}','schema-boundary','Fixture.Defining','2.0.0.0',NULL,NULL);
                         INSERT INTO catalog_type_forwards VALUES('{manifest}','schema-boundary',0,'Fixture.Visible','Fixture',NULL,'Fixture.Defining','1.0.0.0',NULL,NULL);"#
            ))
            .unwrap();
        let tables = connection
            .prepare(
                "SELECT name FROM
                         sqlite_schema WHERE type='table' AND name NOT IN
                         ('catalog_packs', 'catalog_pack_shards' )",
            )
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let families = tables
            .into_iter()
            .filter(|table| {
                connection
                    .prepare(&format!("SELECT shard_key FROM {table} LIMIT 0"))
                    .is_ok()
                    || matches!(
                        table.as_str(),
                        "catalog_assembly_identities" | "catalog_type_forwards"
                    )
            })
            .collect::<Vec<_>>();
        assert_eq!(families.len(), 20);
        for table in &families {
            // Deleting one parent must probe each child through a leading key,
            // rather than scanning a pack-sized family once per parent.
            let ids = connection
                .prepare(&format!(
                    "SELECT DISTINCT id FROM pragma_foreign_key_list('{table}')"
                ))
                .unwrap()
                .query_map([], |row| row.get::<_, i64>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            for id in ids {
                let columns = connection
                    .prepare(&format!(
                        "SELECT \"from\" FROM
                         pragma_foreign_key_list('{table}') WHERE id=?1 ORDER BY
                         seq"
                    ))
                    .unwrap()
                    .query_map([id], |row| row.get::<_, String>(0))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                let predicates = columns
                    .iter()
                    .map(|column| format!("{column}=NULL"))
                    .collect::<Vec<_>>()
                    .join(" AND ");
                let plan = connection
                    .prepare(&format!(
                        "EXPLAIN QUERY PLAN SELECT 1 FROM {table} WHERE {predicates}"
                    ))
                    .unwrap()
                    .query_map([], |row| row.get::<_, String>(3))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert!(
                    plan.iter()
                        .all(|line| !line.contains("SCAN ") && !line.contains("AUTOMATIC")),
                    "{table} {columns:?}: {plan:?}"
                );
            }
        }
        for table in &families {
            let count: i64 = connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 1, "{table}: path must run before asserting cascade");
            if connection
                .prepare(&format!("SELECT record_json FROM {table} LIMIT 0"))
                .is_ok()
            {
                assert!(
                    connection
                        .execute(&format!("UPDATE {table} SET record_json='[]'"), [])
                        .is_err(),
                    "{table}"
                );
            }
        }
        assert_eq!(
            connection
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
        connection
            .execute(
                "DELETE FROM catalog_semantic_rows_indexed_shards WHERE shard_key=?1",
                [shard],
            )
            .unwrap();
        for table in &families {
            assert_eq!(
                connection
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                0,
                "{table}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#6685: macOS temp paths hold a /var symlink that NOFOLLOW readers rejected")]
    fn session_rows_attach_to_a_nofollow_reader_through_a_symlinked_temp_root() {
        use crate::analyzer::semantic_model::catalog::open_session_semantic_catalog_in;

        let parent = tempfile::tempdir().unwrap();
        let real = parent.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let linked = parent.path().join("linked");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        let durable = open_session_semantic_catalog().unwrap();
        let session = open_session_semantic_catalog_in(&linked).unwrap();
        assert!(
            session
                .path
                .starts_with(std::fs::canonicalize(&real).unwrap())
        );
        // Production readers open the durable catalog with these flags, and an
        // attached database inherits SQLITE_OPEN_NOFOLLOW.
        let reader = Connection::open_with_flags(
            &durable.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        attach_session_rows(&reader, &session).unwrap();
        let session_manifest = "3".repeat(64);
        seed(&session.connection, &session_manifest, "linked-session");
        assert!(select_active_shard(&reader, &session_manifest, "linked-session").unwrap());
    }

    #[test]
    fn private_hierarchy_payload_is_only_in_scoped_view() {
        let durable = open_session_semantic_catalog().unwrap();
        let session = open_session_semantic_catalog().unwrap();
        let manifest = "a".repeat(64);
        let shard = seed(&durable.connection, &manifest, "visible");
        durable.connection.execute(
            "INSERT INTO catalog_declaration_types(shard_key,record_id,record_json) VALUES(?1,char(1)||'hidden',?2)",
            params![shard, r#"{"type_kind":"class","__jvm_hierarchy_payload":{"type":{"id":"hidden","name":"p.Hidden"},"members":[{"id":"hidden.method","owner":"hidden"}]}}"#],
        ).unwrap();
        let reader =
            Connection::open_with_flags(&durable.path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        attach_session_rows(&reader, &session).unwrap();
        assert!(select_active_shard(&reader, &manifest, "visible").unwrap());
        let visible: i64 = reader
            .query_row(
                "SELECT count(*) FROM active_catalog_declaration_types",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(visible, 1);
        let hidden: String = reader.query_row(
            "SELECT json_extract(record_json,'$.__jvm_hierarchy_payload.type.id') FROM active_jvm_hierarchy_payloads WHERE source_db='durable' AND shard_key=?1",
            [shard], |row| row.get(0),
        ).unwrap();
        assert_eq!(hidden, "hidden");
        let hidden_id: i64 = reader
            .query_row(
                "SELECT count(*) FROM active_catalog_declaration_types WHERE record_id='hidden'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(hidden_id, 0);
        let plan: Vec<String> = reader.prepare(
            "EXPLAIN QUERY PLAN SELECT record_json FROM active_jvm_hierarchy_payloads WHERE source_db='durable' AND shard_key=?1 AND record_id=char(1)||?2"
        ).unwrap().query_map(params![shard, "hidden"], |row| row.get(3)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert!(
            plan.iter().any(|line| line
                .contains("SEARCH r USING INDEX catalog_declaration_types_id")
                && line.contains("record_id=?")),
            "{plan:?}"
        );
    }

    #[test]
    #[hardwon("#6685: attach a session WAL before its first pack registration")]
    fn active_views_isolate_inactive_shards_and_database_local_keys() {
        let durable = open_session_semantic_catalog().unwrap();
        let session = open_session_semantic_catalog().unwrap();
        let main_manifest = "1".repeat(64);
        let session_manifest = "2".repeat(64);
        seed(&durable.connection, &main_manifest, "active-main");
        seed(&durable.connection, &main_manifest, "inactive-main");
        let reader =
            Connection::open_with_flags(&durable.path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        attach_session_rows(&reader, &session).unwrap();
        assert!(select_active_shard(&reader, &main_manifest, "active-main").unwrap());
        // Attach before the first session registration. Schema initialization
        // creates a WAL database, but there have been no session pack writes.
        assert_eq!(
            reader
                .query_row("PRAGMA session.journal_mode", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        assert_eq!(
            reader
                .query_row(
                    "SELECT count(*) FROM active_catalog_declaration_types",
                    [],
                    |row| { row.get::<_, i64>(0) }
                )
                .unwrap(),
            1
        );
        seed(&session.connection, &session_manifest, "active-session");
        assert!(select_active_shard(&reader, &session_manifest, "active-session").unwrap());
        let rows = reader
            .prepare(
                "SELECT source_db, name,
                         record_id FROM active_catalog_declaration_names JOIN
                         active_catalog_declaration_types USING(source_db,
                         shard_key, record_key) ORDER BY source_db",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                ("durable".into(), "active-main".into(), "active-main".into()),
                (
                    "session".into(),
                    "active-session".into(),
                    "active-session".into()
                )
            ]
        );
        // Both databases start at record/shard key 1. Each branch joined its
        // own schema before UNION, and the indexed inactive row is invisible.
        assert_eq!(
            reader
                .query_row(
                    "SELECT count(*) FROM active_catalog_declaration_types",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
        assert_eq!(
            reader
                .query_row(
                    "SELECT count(*) FROM main.catalog_declaration_types",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            2
        );
    }
}

#[cfg(test)]
mod payload_family_tests {
    use super::*;

    #[test]
    fn payload_family_check_matches_publisher_vocabulary() {
        let catalog = super::super::open_session_semantic_catalog().unwrap();
        let sql: String = catalog.connection.query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='catalog_semantic_payload_families'",
            [], |row| row.get(0)).unwrap();
        // This table's only quoted SQL values are its family CHECK literals.
        let schema = sql
            .split('\'')
            .skip(1)
            .step_by(2)
            .collect::<std::collections::BTreeSet<_>>();
        let publisher = SemanticPayloadFamily::ALL
            .into_iter()
            .map(SemanticPayloadFamily::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(schema, publisher);
    }

    #[test]
    fn migration_26_invalidates_publications_and_preserves_summary_id_index() {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch("PRAGMA foreign_keys=ON;
            CREATE TABLE catalog_packs(manifest_digest TEXT PRIMARY KEY,state TEXT);
            CREATE TABLE catalog_pack_shards(manifest_digest TEXT,shard_id TEXT,PRIMARY KEY(manifest_digest,shard_id));").unwrap();
        for sql in [
            super::super::db::CALLABLE_VALUE_ROWS_SQL,
            super::super::db::SEMANTIC_ROWS_SQL,
            super::super::db::SEMANTIC_ROW_QUESTIONS_SQL,
        ] {
            connection.execute_batch(sql).unwrap();
        }
        connection
            .execute_batch(
                r#"INSERT INTO catalog_packs VALUES('pack','verified');
            INSERT INTO catalog_pack_shards VALUES('pack','s');
            INSERT INTO catalog_semantic_rows_indexed_shards VALUES(1,'pack','s',3,1);
            INSERT INTO catalog_declaration_types(shard_key,record_id,record_json)
                VALUES(1,'type','{"type_kind":"trait"}');
            INSERT INTO catalog_procedure_summaries(shard_key,language,target_path,target_symbol,
                has_receiver,declared_arity,variadic,minimum_actual_count,record_json)
                VALUES(1,'rust','p','f',0,0,0,0,'{"id":"old"}');"#,
            )
            .unwrap();
        connection
            .execute_batch(super::super::db::SEMANTIC_PAYLOAD_FAMILIES_SQL)
            .unwrap();
        for table in [
            "catalog_semantic_rows_indexed_shards",
            "catalog_declaration_types",
            "catalog_procedure_summaries",
            "catalog_semantic_payload_families",
        ] {
            assert_eq!(
                connection
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                0,
                "{table}"
            );
        }
        assert!(
            connection
                .execute(
                    "INSERT INTO catalog_semantic_rows_indexed_shards VALUES(1,'pack','s',3)",
                    []
                )
                .is_err()
        );
        connection
            .execute(
                "INSERT INTO catalog_semantic_rows_indexed_shards VALUES(1,'pack','s',4)",
                [],
            )
            .unwrap();
        for family in SemanticPayloadFamily::ALL
            .into_iter()
            .filter(|family| *family != SemanticPayloadFamily::TypeForwards)
        {
            connection
                .execute(
                    "INSERT INTO catalog_semantic_payload_families VALUES(1,?1)",
                    [family.as_str()],
                )
                .unwrap();
        }
        assert!(
            connection
                .execute(
                    "INSERT INTO catalog_semantic_payload_families VALUES(1,'future_family')",
                    []
                )
                .is_err()
        );
        assert_eq!(
            connection
                .query_row(
                    "SELECT count(*) FROM catalog_semantic_payload_families",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            4
        );
        assert_eq!(connection.query_row("SELECT count(*) FROM sqlite_master WHERE type='index' AND name='catalog_procedure_summaries_record_id'", [],
            |row| row.get::<_, i64>(0)).unwrap(), 1);
        connection
            .execute("DELETE FROM catalog_semantic_rows_indexed_shards", [])
            .unwrap();
        assert_eq!(
            connection
                .query_row(
                    "SELECT count(*) FROM catalog_semantic_payload_families",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            connection
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
            0
        );
    }
}
