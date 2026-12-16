//! Durable, content-selected inventories for independently enumerated JVM owners.

pub use brokk_bifrost_store_api::jvm_external_inventory::JvmExternalInventoryWrite;

use super::jvm_external_publication::{
    NON_EXHAUSTIVE_RECEIPT, jvm_external_projection_identity, jvm_external_provider_id,
};
use super::{AnalyzerStore, Result, StoreError};
#[cfg(any(test, feature = "test-support"))]
use crate::analyzer::semantic_model::TypeRef;
use crate::analyzer::semantic_model::{
    ActiveSemanticModelShard, Completeness, MemberFact, PayloadKind, ResolvedActiveSemanticModels,
    TypeFact,
};
use crate::analyzer::store::model_catalog::CatalogRowReaderStoreExt;
use crate::hash::HashMap;
use brokk_bifrost_store_api::model_catalog::CatalogValue as Value;
use rusqlite::params;

pub use brokk_bifrost_resolution::jvm_external_inventory::*;

type JvmPackNames = HashMap<String, String>;
type JvmPackNameMemo = HashMap<String, Option<JvmPackNames>>;

impl AnalyzerStore {
    /// Publish one activation pass, sharing pack-wide names only after a
    /// missing-owner check establishes that a provider needs writing.
    #[doc(hidden)]
    pub fn publish_jvm_external_owner_inventories_from_activation(
        &self,
        active: &ResolvedActiveSemanticModels,
    ) -> Result<()> {
        self.publish_jvm_external_owner_inventories_from_activation_with_cancellation(
            active,
            &brokk_bifrost_core::CancellationToken::new(),
        )
    }

    /// Publish activation inventory while honoring the request's cancellation.
    #[doc(hidden)]
    pub fn publish_jvm_external_owner_inventories_from_activation_with_cancellation(
        &self,
        active: &ResolvedActiveSemanticModels,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<()> {
        let mut names_by_pack = HashMap::default();
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("JVM publication cancelled"));
        }
        for shard in &active.shards {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("JVM publication cancelled"));
            }
            self.publish_jvm_external_owner_inventory_with_memo(
                shard,
                active,
                &mut names_by_pack,
                cancellation,
            )?;
        }
        Ok(())
    }

    /// Publication handles one activation-owned declaration shard. The temporary
    /// owner join and insert bindings die with this writer transaction; only
    /// relational inventory rows survive it.
    #[doc(hidden)]
    pub fn publish_jvm_external_owner_inventory_from_activation(
        &self,
        shard: &ActiveSemanticModelShard,
        active: &ResolvedActiveSemanticModels,
    ) -> Result<()> {
        self.publish_jvm_external_owner_inventory_with_memo(
            shard,
            active,
            &mut HashMap::default(),
            &brokk_bifrost_core::CancellationToken::new(),
        )
    }

    fn publish_jvm_external_owner_inventory_with_memo(
        &self,
        shard: &ActiveSemanticModelShard,
        active: &ResolvedActiveSemanticModels,
        names_by_pack: &mut JvmPackNameMemo,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<()> {
        if shard.request_owned() || shard.descriptor.payload_kind != PayloadKind::DeclarationFacts {
            return Ok(());
        }
        if super::resolution_operation::nominal_rules::nominal_package_rules_for_storage(
            &shard.manifest.language,
        )
        .is_none()
        {
            return Ok(());
        }
        let complete = effective_jvm_completeness(shard) == Completeness::Complete;
        let mut declaration_shards = shard
            .manifest
            .shards
            .iter()
            .filter(|descriptor| descriptor.payload_kind == PayloadKind::DeclarationFacts);
        let sole_descriptor = declaration_shards
            .next()
            .is_some_and(|descriptor| descriptor.shard_id == shard.descriptor.shard_id)
            && declaration_shards.next().is_none();
        let may_seal = complete
            && shard.source_kind
                == crate::analyzer::semantic_model::CatalogPackSourceKind::WorkspaceProduced
            && sole_descriptor;
        let provider = jvm_external_provider_id(&shard.manifest.semantic_sha256);
        let source_identity = format!("workspace-produced:{}", shard.manifest.content_sha256);
        if may_seal && self.jvm_external_seal_or_receipt(&provider, NON_EXHAUSTIVE_RECEIPT)? {
            return Ok(());
        }
        let row_types;
        let row_members;
        let mut private_types = Vec::new();
        let mut private_members = Vec::new();
        let (types, members) = if let Some(decoded) = &shard.decoded {
            let (types, members, _) = decoded
                .payload()
                .declaration_facts()
                .expect("declaration descriptor has declaration payload");
            (types, members)
        } else {
            if shard.row_store.is_none() || active.activation_reader().is_none() {
                return Err(StoreError::new(format!(
                    "JVM declaration shard {} has neither decoded facts nor activation rows",
                    shard.descriptor.shard_id
                )));
            }
            use super::model_catalog::CatalogRowReader;
            use crate::analyzer::semantic_model::CatalogShardDatabase;
            let identity = shard.row_store.expect("row backing checked");
            let source = match identity.database {
                CatalogShardDatabase::Durable => "durable",
                CatalogShardDatabase::Session => "session",
            };
            let reader = active
                .activation_reader()
                .expect("activation reader checked");
            let names: Vec<String> = (reader as &dyn CatalogRowReader).scalar_question(
                "SELECT json_extract(record_json, '$.name') FROM active_catalog_declaration_types WHERE source_db=:source_db AND shard_key=:shard_key AND json_extract(record_json, '$.guard') IS NULL AND json_extract(record_json, '$.jvm_hierarchy_only') IS NULL",
                brokk_bifrost_store_api::catalog_params! { ":source_db": source, ":shard_key": identity.shard_key },
                |row| row.get(0),
            ).map_err(|error| StoreError::new(format!("JVM inventory owner names unavailable: {error}")))?;
            if !may_seal
                && !self
                    .jvm_inventory_owners_missing(&provider, names.iter().map(String::as_str))?
            {
                return Ok(());
            }
            if may_seal {
                #[derive(serde::Deserialize)]
                struct HierarchyRow {
                    __jvm_hierarchy_payload: HierarchyPayload,
                }
                #[derive(serde::Deserialize)]
                struct HierarchyPayload {
                    r#type: TypeFact,
                    members: Vec<MemberFact>,
                }
                let payloads: Vec<String> = (reader as &dyn CatalogRowReader).scalar_question(
                    "SELECT record_json FROM active_jvm_hierarchy_payloads WHERE source_db=:source_db AND shard_key=:shard_key ORDER BY record_id",
                    brokk_bifrost_store_api::catalog_params! { ":source_db": source, ":shard_key": identity.shard_key },
                    |row| row.get(0),
                ).map_err(|error| StoreError::new(format!("JVM private hierarchy unavailable: {error}")))?;
                for payload in payloads {
                    let payload: HierarchyRow =
                        serde_json::from_str(&payload).map_err(|error| {
                            StoreError::new(format!("invalid JVM private hierarchy: {error}"))
                        })?;
                    private_types.push(payload.__jvm_hierarchy_payload.r#type);
                    private_members.extend(payload.__jvm_hierarchy_payload.members);
                }
            }
            row_types = activation_inventory_records::<TypeFact>(active, shard,
                "SELECT * FROM active_catalog_declaration_types WHERE source_db=:source_db AND shard_key=:shard_key ORDER BY record_key")
                .map_err(|error| StoreError::new(format!("JVM inventory types unavailable: {error:?}")))?;
            row_members = activation_inventory_records::<MemberFact>(active, shard,
                "SELECT * FROM active_catalog_declaration_members WHERE source_db=:source_db AND shard_key=:shard_key ORDER BY record_key")
                .map_err(|error| StoreError::new(format!("JVM inventory members unavailable: {error:?}")))?;
            (row_types.as_slice(), row_members.as_slice())
        };
        // A decoded workspace shard can be supplied before activation's
        // public projection. Its own payload is not a privacy boundary: a
        // hidden owner may live in another shard of the same manifest. Use
        // the verified manifest-wide set already held by decoded metadata,
        // never inflate inactive shards while publishing an owner.
        let privacy = if shard.decoded.is_some() && shard.manifest.schema_version >= crate::analyzer::semantic_model::model::HIDDEN_ANCESTOR_HIERARCHY_MIN_SCHEMA_VERSION {
            Some(shard.hidden_ids.as_ref().ok_or_else(|| {
                StoreError::new("decoded JVM declaration shard has no verified privacy set")
            })?)
        } else {
            None
        };
        let enumerated_types = types
            .iter()
            .map(AsRef::as_ref)
            .map(|owner| {
                let Some(hidden) = privacy else {
                    return std::borrow::Cow::Borrowed(owner);
                };
                let affected = owner
                    .hierarchy
                    .iter()
                    .chain(
                        owner
                            .jvm_inventory
                            .iter()
                            .flat_map(|inventory| &inventory.supertypes),
                    )
                    .any(|edge| {
                        crate::analyzer::semantic_model::model::hierarchy_target_is_hidden(
                            &edge.target,
                            hidden,
                        )
                    })
                    || owner.jvm_inventory.as_ref().is_some_and(|inventory| {
                        inventory
                            .nested_types
                            .iter()
                            .any(|nested| hidden.fqns.contains(&nested.owner_fqn))
                    });
                if !affected {
                    return std::borrow::Cow::Borrowed(owner);
                }
                let mut public = owner.clone();
                crate::analyzer::semantic_model::model::redact_hidden_type_fact(
                    &mut public,
                    hidden,
                );
                std::borrow::Cow::Owned(public)
            })
            .collect::<Vec<_>>();
        // Check durable membership before copying any member payload. A cache
        // hit must not rematerialize the decoded declaration pack per request.
        if !may_seal
            && !self.jvm_inventory_owners_missing(
                &provider,
                enumerated_types
                    .iter()
                    .filter(|owner| jvm_external_owner_is_projectable(owner))
                    .map(|owner| owner.name.as_ref()),
            )?
        {
            return Ok(());
        }
        // Read every indexed declaration shard of this pack, including ones
        // excluded by selectors. Never persist an incomplete projection when
        // the entire pack is not available: a later activation can retry.
        let digest = &shard.manifest.semantic_sha256;
        let names = match names_by_pack.entry(digest.clone()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(jvm_pack_declaration_names(shard, active)?)
            }
        };
        let Some(catalog_names) = names.as_ref() else {
            return Ok(());
        };
        if may_seal {
            let private_ids: std::collections::HashSet<_> = private_types
                .iter()
                .map(|owner| owner.id.as_str())
                .collect();
            let projection = jvm_external_projection(
                digest.clone(),
                source_identity,
                enumerated_types.iter().map(AsRef::as_ref).chain(
                    types
                        .iter()
                        .map(AsRef::as_ref)
                        .filter(|owner| {
                            owner.jvm_hierarchy_only.is_some()
                                && !private_ids.contains(owner.id.as_str())
                        })
                        .chain(
                            private_types
                                .iter()
                                .filter(|owner| owner.jvm_hierarchy_only.is_some()),
                        ),
                ),
                members
                    .iter()
                    .map(AsRef::as_ref)
                    .filter(|member| privacy.is_none_or(|hidden| !hidden.contains(&member.owner))),
                true,
                catalog_names,
            )?;
            let cancellation = cancellation.clone();
            return match self.publish_jvm_external_projection(
                || Ok(Some(projection)),
                move || cancellation.is_cancelled(),
            )? {
                super::jvm_external_publication::JvmExternalPublication::Available
                | super::jvm_external_publication::JvmExternalPublication::Uncertified => Ok(()),
                result @ (super::jvm_external_publication::JvmExternalPublication::Unavailable
                | super::jvm_external_publication::JvmExternalPublication::Conflict) => {
                    Err(StoreError::new(format!(
                        "workspace JVM inventory publication {result:?} for {digest}"
                    )))
                }
            };
        }
        match self.publish_jvm_external_inventory_facts_with_catalog(
            shard.manifest.semantic_sha256.clone(),
            enumerated_types.iter().map(AsRef::as_ref),
            members
                .iter()
                .map(AsRef::as_ref)
                .filter(|member| privacy.is_none_or(|hidden| !hidden.contains(&member.owner))),
            cancellation,
            catalog_names,
        )? {
            JvmExternalInventoryWrite::Written | JvmExternalInventoryWrite::AlreadyPresent => {
                Ok(())
            }
            JvmExternalInventoryWrite::Sealed => Err(StoreError::new(format!(
                "activation JVM inventory unavailable for sealed provider {}",
                shard.manifest.semantic_sha256
            ))),
        }
    }

    fn jvm_inventory_owners_missing<'a>(
        &self,
        provider_id: &str,
        names: impl Iterator<Item = &'a str>,
    ) -> Result<bool> {
        let requested_owners = json_value(&names.collect::<Vec<_>>())?;
        let checked_provider = provider_id.to_owned();
        self.conn.execute(move |conn| {
            jvm_inventory_owners_missing_conn(conn, &checked_provider, &requested_owners)
        })
    }

    #[doc(hidden)]
    pub fn publish_jvm_external_inventory_facts<'a>(
        &self,
        provider_id: String,
        types: impl IntoIterator<Item = &'a crate::analyzer::semantic_model::TypeFact>,
        members: impl IntoIterator<Item = &'a MemberFact>,
        _complete: bool,
    ) -> Result<JvmExternalInventoryWrite> {
        self.publish_jvm_external_inventory_facts_with_catalog(
            provider_id,
            types,
            members,
            &brokk_bifrost_core::CancellationToken::new(),
            &HashMap::default(),
        )
    }

    /// Same-shard publication with the pack-wide visible declaration names the
    /// projection needs to keep cross-shard `Declared` parent edges.
    fn publish_jvm_external_inventory_facts_with_catalog<'a>(
        &self,
        provider_id: String,
        types: impl IntoIterator<Item = &'a crate::analyzer::semantic_model::TypeFact>,
        members: impl IntoIterator<Item = &'a MemberFact>,
        cancellation: &brokk_bifrost_core::CancellationToken,
        catalog_names: &HashMap<String, String>,
    ) -> Result<JvmExternalInventoryWrite> {
        // This provider is synthesized by the JVM intrinsic inventory and
        // must never acquire durable rows: operation-local owner-index reads
        // rely on its absence throughout the operation.
        assert_ne!(
            provider_id, "jvm-intrinsic",
            "intrinsic JVM provider cannot publish external inventory rows"
        );
        let semantic_sha256 = provider_id;
        let provider_id = jvm_external_provider_id(&semantic_sha256);
        let types = types.into_iter().collect::<Vec<_>>();
        let enumerated_types = types
            .iter()
            .copied()
            .filter(|owner| jvm_external_owner_is_projectable(owner))
            .collect::<Vec<_>>();
        if enumerated_types.is_empty() {
            return Ok(JvmExternalInventoryWrite::AlreadyPresent);
        }
        // Check durable membership before copying any member payload. A cache
        // hit must not rematerialize the decoded declaration pack per request.
        if !self.jvm_inventory_owners_missing(
            &provider_id,
            enumerated_types.iter().map(|owner| owner.name.as_str()),
        )? {
            return Ok(JvmExternalInventoryWrite::AlreadyPresent);
        }
        let members = members.into_iter().collect::<Vec<_>>();
        let projection = if catalog_names.is_empty() {
            jvm_external_projection(
                semantic_sha256.clone(),
                String::new(),
                types,
                members,
                false,
                catalog_names,
            )?
        } else {
            jvm_external_projection_for_pack(
                semantic_sha256.clone(),
                String::new(),
                types,
                members,
                false,
                catalog_names,
            )?
        };
        let own_clock = super::jvm_external_publication::own_jvm_inventory_publication_clock(self);
        let cancellation = cancellation.clone();
        self.conn.execute(move |conn| {
            let transaction = super::jvm_external_publication::JvmExternalPublicationTransaction::begin(conn, own_clock)?;
            if cancellation.is_cancelled() { return Err(StoreError::cancelled("JVM publication cancelled")); }
            transaction.prepare_cached("INSERT INTO jvm_external_provider_publications(provider_id,semantic_sha256,source_identity,projection_identity,publication_state) VALUES(?1,?2,'',?3,'uncertified') ON CONFLICT(provider_id) DO NOTHING")?.execute(params![provider_id, semantic_sha256, jvm_external_projection_identity()])?;
            // A sealed provider's inventory is immutable. Decide under the
            // writer lock, after the unlocked membership probe above: owners
            // published since then make this a cache hit, not a refusal.
            let sealed: bool = transaction
                .prepare_cached("SELECT publication_state='sealed' FROM jvm_external_provider_publications WHERE provider_id=?1")?
                .query_row(params![provider_id], |row| row.get(0))?;
            if sealed {
                let requested_owners = json_value(
                    &projection.owners.iter().map(|owner| {
                        let Value::Text(name) = &owner[1] else { unreachable!("projected owner name is text") };
                        name.as_str()
                    }).collect::<Vec<_>>(),
                )?;
                return Ok(if jvm_inventory_owners_missing_conn(&transaction, &provider_id, &requested_owners)? {
                    JvmExternalInventoryWrite::Sealed
                } else {
                    JvmExternalInventoryWrite::AlreadyPresent
                });
            }
            // A marked projection is immutable to the legacy merging writer.
            let marked: bool = transaction.prepare_cached("SELECT source_identity <> '' FROM jvm_external_provider_publications WHERE provider_id=?1")?.query_row([&provider_id], |row| row.get(0))?;
            if marked { return Ok(JvmExternalInventoryWrite::Sealed); }
            // The provider publication is `uncertified` here (inserted above
            // or already present and not sealed), so these rows are children
            // of an unsealed parent.
            let owner = super::sealed_families::Scope::new(&transaction, super::sealed_families::Owner::JvmExternalInventory);
            let mut members_by_name = HashMap::<&str, Vec<&[Value]>>::default();
            for member in &projection.members {
                let Value::Text(name) = &member[1] else { unreachable!("projected owner name is text") };
                members_by_name.entry(name).or_default().push(member);
            }
            let mut supertypes_by_name = HashMap::<&str, Vec<&[Value]>>::default();
            for parent in &projection.supertypes {
                let Value::Text(name) = &parent[1] else { unreachable!("projected owner name is text") };
                supertypes_by_name.entry(name).or_default().push(parent);
            }
            let mut owner_insert = transaction.prepare_cached("INSERT OR IGNORE INTO jvm_external_owners(provider_id,owner_fqn,callables_complete,values_complete,types_complete,supertypes_complete,type_parameters_jsonb) VALUES(?1,?2,?3,?4,?5,?6,jsonb(?7))")?;
            let mut member_insert = transaction.prepare_cached("INSERT INTO jvm_external_owner_members(provider_id,owner_fqn,ordinal,member_name,member_kind,visibility,is_static,signature_present,callable_family_complete,non_overridable,parameters_jsonb,return_type_jsonb,is_abstract,type_parameters_jsonb) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,jsonb(?11),jsonb(?12),?13,jsonb(?14))")?;
            let mut supertype_insert = transaction.prepare_cached("INSERT INTO jvm_external_owner_supertypes(provider_id,owner_fqn,supertype_fqn,ordinal,type_arguments_jsonb) VALUES(?1,?2,?3,?4,jsonb(?5))")?;
            for owner in &projection.owners {
                if cancellation.is_cancelled() { return Err(StoreError::cancelled("JVM publication cancelled")); }
                match owner_insert.execute(rusqlite::params_from_iter((owner).iter().map(crate::analyzer::store::model_catalog::catalog_sql_value))) {
                    Ok(0) => continue,
                    Ok(_) => {},
                    Err(rusqlite::Error::SqliteFailure(error, _))
                        if error.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER => {
                            return Ok(JvmExternalInventoryWrite::Sealed);
                        }
                    Err(error) => return Err(error.into()),
                }
                let Value::Text(name) = &owner[1] else { unreachable!("projected owner name is text") };
                for member in members_by_name.get(name.as_str()).into_iter().flatten() {
                    if cancellation.is_cancelled() { return Err(StoreError::cancelled("JVM publication cancelled")); }
                    member_insert.execute(rusqlite::params_from_iter((*member).iter().map(crate::analyzer::store::model_catalog::catalog_sql_value)))?;
                }
                for parent in supertypes_by_name.get(name.as_str()).into_iter().flatten() {
                    if cancellation.is_cancelled() { return Err(StoreError::cancelled("JVM publication cancelled")); }
                    supertype_insert.execute(rusqlite::params_from_iter((*parent).iter().map(crate::analyzer::store::model_catalog::catalog_sql_value)))?;
                }
            }
            if cancellation.is_cancelled() { return Err(StoreError::cancelled("JVM publication cancelled")); }
            drop(owner_insert);
            drop(member_insert);
            drop(supertype_insert);
            owner.end();
            transaction.commit()?;
            Ok(JvmExternalInventoryWrite::Written)
        })
    }
}

fn jvm_pack_declaration_names(
    shard: &ActiveSemanticModelShard,
    active: &ResolvedActiveSemanticModels,
) -> Result<Option<JvmPackNames>> {
    use super::model_catalog::CatalogRowReader;
    use crate::analyzer::semantic_model::CatalogShardDatabase;

    let rows = if let (Some(identity), Some(reader)) = (shard.row_store, active.activation_reader())
    {
        let source = match identity.database {
            CatalogShardDatabase::Durable => "durable",
            CatalogShardDatabase::Session => "session",
        };
        (reader as &dyn CatalogRowReader)
            .scalar_question(
                crate::analyzer::semantic_model::catalog::statements::CATALOG_PACK_TYPE_NAMES,
                brokk_bifrost_store_api::catalog_params! {
                    ":source_db": source,
                    ":manifest_digest": shard.manifest.content_sha256.as_str(),
                },
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|error| {
                StoreError::new(format!("JVM pack declaration names unavailable: {error}"))
            })?
    } else {
        // Standalone decoded fixtures can only supply all pack names when the
        // whole manifest's declaration payload is already present.
        let mut rows = Vec::new();
        for other in &active.shards {
            if other.manifest.semantic_sha256 != shard.manifest.semantic_sha256 {
                continue;
            }
            let Some(decoded) = &other.decoded else {
                continue;
            };
            let Some((types, _, _)) = decoded.payload().declaration_facts() else {
                continue;
            };
            rows.push((other.descriptor.shard_id.clone(), None, None));
            rows.extend(
                types
                    .iter()
                    .filter(|fact| jvm_external_owner_is_projectable(fact))
                    .map(|fact| {
                        (
                            other.descriptor.shard_id.clone(),
                            Some(fact.id.clone()),
                            Some(fact.name.clone()),
                        )
                    }),
            );
        }
        rows
    };
    complete_jvm_pack_declaration_names(&shard.manifest, rows)
        .map_err(|error| StoreError::new(format!("JVM pack declaration names invalid: {error}")))
}

/// Whether any requested owner lacks durable inventory rows for the provider.
fn jvm_inventory_owners_missing_conn(
    conn: &rusqlite::Connection,
    provider_id: &str,
    requested_owners: &str,
) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(
                SELECT 1 FROM json_each(?2) requested
                LEFT JOIN jvm_external_owners inventory
                  ON inventory.provider_id=?1 AND inventory.owner_fqn=requested.value
                WHERE inventory.owner_fqn IS NULL
            )",
        )?
        .query_row(params![provider_id, requested_owners], |row| row.get(0))?)
}

fn activation_inventory_records<
    T: serde::de::DeserializeOwned + super::active_models::ActivatedFact,
>(
    active: &ResolvedActiveSemanticModels,
    shard: &ActiveSemanticModelShard,
    statement: &str,
) -> Result<Vec<std::sync::Arc<T>>> {
    use super::model_catalog::CatalogRowReader;
    use crate::analyzer::semantic_model::CatalogShardDatabase;
    let identity = shard.row_store.expect("inventory row backing checked");
    let source = match identity.database {
        CatalogShardDatabase::Durable => "durable",
        CatalogShardDatabase::Session => "session",
    };
    let reader = active
        .activation_reader()
        .expect("inventory activation reader checked");
    (reader as &dyn CatalogRowReader)
        .raw_records(
            statement,
            brokk_bifrost_store_api::catalog_params! { ":source_db": source, ":shard_key": identity.shard_key },
            &active.shards,
        )
        .map(|records| records.into_iter().map(|record| record.record).collect())
        .map_err(|error| {
            StoreError::new(format!(
                "JVM inventory declaration rows unavailable: {error}"
            ))
        })
}

impl AnalyzerStore {
    /// Read the full structured result of the exact selected declaration.
    /// Overload selection belongs to the caller; this point lookup never
    /// chooses a member by name or treats a summary as a declaration.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn selected_external_member_return_type(
        &self,
        member: &crate::analyzer::resolution::ExternalMemberIdentity,
    ) -> Result<Option<TypeRef>> {
        use rusqlite::OptionalExtension;
        let provider = member.owner.provider_id.to_string();
        let owner = member.owner.owner_fqn.to_string();
        let ordinal = member.ordinal;
        self.conn.execute(move |connection| {
            let encoded: Option<Option<String>> = connection
                .query_row(
                    super::resolution_operation::nominal_rules::jvm_external_owner_relations()
                        .member_return_type,
                    params![provider, owner, ordinal],
                    |row| row.get(0),
                )
                .optional()?;
            encoded
                .flatten()
                .map(|value| {
                    serde_json::from_str(&value).map_err(|error| StoreError::new(error.to_string()))
                })
                .transpose()
        })
    }
}

#[cfg(test)]
mod reserved_provider_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#21486: legacy unsealed JVM inventory publication committed and returned Ok after cancellation"
    )]
    fn cancelled_legacy_final_shard_rolls_back() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let types: Vec<TypeFact> = serde_json::from_value(serde_json::json!([{
            "id":"owner", "name":"example.Owner", "type_kind":"class", "visibility":"public",
            "locator":{"kind":"artifact", "path":"Owner.class", "symbol":"owner"}
        }]))
        .unwrap();
        let members: Vec<MemberFact> = serde_json::from_value(serde_json::json!([{
            "id":"member", "owner":"owner", "name":"run", "member_kind":"method", "visibility":"public",
            "locator":{"kind":"artifact", "path":"Owner.class", "symbol":"run"}
        }])).unwrap();
        let cancellation = brokk_bifrost_core::CancellationToken::cancel_after_checks_for_test(4);
        let before = store.jvm_external_inventory_generation().unwrap();
        let error = store
            .publish_jvm_external_inventory_facts_with_catalog(
                "legacy-final-shard".into(),
                types.iter(),
                members.iter(),
                &cancellation,
                &HashMap::default(),
            )
            .unwrap_err();
        assert!(error.is_cancelled());
        assert!(cancellation.cancel_after_checks_tripped_for_test());
        assert_eq!(store.jvm_external_inventory_generation().unwrap(), before);
        store
            .conn
            .execute(|conn| -> Result<()> {
                for table in [
                    "jvm_external_provider_publications",
                    "jvm_external_owners",
                    "jvm_external_owner_members",
                    "jvm_external_owner_supertypes",
                ] {
                    let count: i64 =
                        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                            row.get(0)
                        })?;
                    assert_eq!(count, 0, "partial {table}");
                }
                Ok(())
            })
            .unwrap();
    }

    #[test]
    #[hardwon(
        "#17104: a hidden parent withdrew owner-local callable coverage instead of only hierarchy coverage"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "inspect published test inventory"
    )]
    fn hidden_parent_keeps_declared_coverage_and_opens_hierarchy_coverage() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let types: Vec<TypeFact> = serde_json::from_value(serde_json::json!([
            {"id":"owner", "name":"example.Owner", "type_kind":"class", "visibility":"public",
             "jvm_inventory":{"callables_complete":true,"values_complete":true,"types_complete":true,
                "supertypes_complete":true,"supertypes":[{"hierarchy_kind":"extends","target":{"kind":"declared","id":"hidden"}}],
                "nested_types":[],"additional_members":[]},
             "locator":{"kind":"artifact","path":"Owner.class","symbol":"owner"}},
            {"id":"hidden", "name":"example.Hidden", "type_kind":"class", "visibility":"private",
             "jvm_hierarchy_only":{"module":null,"package":"example","enclosing":[],"declaration":"hidden"},
             "locator":{"kind":"artifact","path":"Hidden.class","symbol":"hidden"}}
        ])).unwrap();
        let members: Vec<MemberFact> = serde_json::from_value(serde_json::json!([
            {"id":"ctor", "owner":"owner", "name":"<init>", "member_kind":"constructor", "visibility":"public",
             "locator":{"kind":"artifact","path":"Owner.class","symbol":"<init>"}}
        ])).unwrap();
        // The projection itself still preserves the independently complete
        // declared surface when only a parent is hidden.
        let projected = jvm_external_projection(
            "test-hidden".into(),
            "source".into(),
            types.iter(),
            members.iter(),
            true,
            &HashMap::default(),
        )
        .unwrap();
        assert_eq!(projected.owners[0][2], Value::Integer(1));
        assert_eq!(projected.owners[0][5], Value::Integer(0));
        assert_eq!(
            store
                .publish_jvm_external_inventory_facts("test-hidden".into(), &types, &members, true)
                .unwrap(),
            JvmExternalInventoryWrite::Written
        );
        let connection = store.read_conn().unwrap();
        let coverage: (bool, bool) = connection.query_row(
            "SELECT callables_complete,supertypes_complete FROM jvm_external_owners WHERE provider_id=?1 AND owner_fqn='example.Owner'",
            [jvm_external_provider_id("test-hidden")], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert_eq!(
            coverage,
            (false, false),
            "uncertified legacy rows cannot certify coverage"
        );
        let count: usize = connection.query_row(
            "SELECT count(*) FROM jvm_external_owner_members WHERE provider_id=?1 AND owner_fqn='example.Owner' AND member_kind='constructor'",
            [jvm_external_provider_id("test-hidden")], |row| row.get(0),
        ).unwrap();
        assert_eq!(count, 1);

        // Legacy decoded facts are never a source certificate, in either
        // activation order or after reopening the same database.
        let root = tempfile::tempdir().unwrap();
        for (index, order) in [[true, false], [false, true]].into_iter().enumerate() {
            let path = root.path().join(format!("legacy-{index}.sqlite"));
            for _ in 0..2 {
                let store = AnalyzerStore::open_persistent(&path).unwrap();
                for complete in order {
                    let digest = if complete {
                        "legacy-complete"
                    } else {
                        "legacy-partial"
                    };
                    store
                        .publish_jvm_external_inventory_facts(
                            digest.into(),
                            &types,
                            &members,
                            complete,
                        )
                        .unwrap();
                    let conn = store.read_conn().unwrap();
                    let row: (i64, i64) = conn.query_row(
                        "SELECT callables_complete, (SELECT count(*) FROM jvm_external_owner_members WHERE provider_id=?1) FROM jvm_external_owners WHERE provider_id=?1 AND owner_fqn='example.Owner'",
                        [jvm_external_provider_id(digest)], |row| Ok((row.get(0)?, row.get(1)?)),
                    ).unwrap();
                    assert_eq!(row, (0, 1));
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#12445: a projection token replayed old answer rows and the owner-existence shortcut"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn jvm_external_token_changes_answer_reads_and_inventory_shortcut() {
        use super::super::jvm_external_publication::{
            jvm_external_projection_identity_before_last_token,
            jvm_external_provider_id_for_identity,
        };
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let previous_identity = jvm_external_projection_identity_before_last_token();
        assert_ne!(previous_identity, jvm_external_projection_identity());
        let old_provider = jvm_external_provider_id_for_identity("artifact", &previous_identity);
        let current_provider = jvm_external_provider_id("artifact");
        assert_ne!(old_provider, current_provider);
        let types: Vec<TypeFact> = serde_json::from_value(serde_json::json!([
            {"id":"owner","name":"example.Owner","type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"fixture.jar","symbol":"owner"}}
        ])).unwrap();
        let members: Vec<MemberFact> = serde_json::from_value(serde_json::json!([
            {"id":"member","owner":"owner","name":"run","member_kind":"method","visibility":"public","locator":{"kind":"artifact","path":"fixture.jar","symbol":"run"}}
        ])).unwrap();
        let mut old_projection = jvm_external_projection(
            "artifact".into(),
            String::new(),
            &types,
            &members,
            true,
            &HashMap::default(),
        )
        .unwrap();
        for rows in [
            &mut old_projection.owners,
            &mut old_projection.members,
            &mut old_projection.supertypes,
        ] {
            for row in rows {
                row[0] = Value::Text(old_provider.clone());
            }
        }
        let old_id = old_provider.clone();
        store.conn.execute_fixture(move |conn| -> Result<()> {
            conn.execute("INSERT INTO jvm_external_provider_publications(provider_id,semantic_sha256,source_identity,projection_identity,publication_state) VALUES(?1,'artifact','old-binary',?2,'uncertified')", params![old_id, previous_identity])?;
            for row in old_projection.owners {
                conn.execute("INSERT INTO jvm_external_owners VALUES(?1,?2,?3,?4,?5,?6,jsonb(?7))", rusqlite::params_from_iter((row).iter().map(crate::analyzer::store::model_catalog::catalog_sql_value)))?;
            }
            for row in old_projection.members {
                conn.execute("INSERT INTO jvm_external_owner_members VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,jsonb(?11),jsonb(?12),?13,jsonb(?14))", rusqlite::params_from_iter((row).iter().map(crate::analyzer::store::model_catalog::catalog_sql_value)))?;
            }
            Ok(())
        }).unwrap();
        let answer = |provider: &str| {
            let conn = store.read_conn().unwrap();
            let relations =
                super::super::resolution_operation::nominal_rules::jvm_external_owner_relations();
            let selected = serde_json::to_string(&[provider]).unwrap();
            let mut query = conn.prepare(relations.member_by_definition).unwrap();
            let member = query
                .query_map(params![provider, "example.Owner", 0, selected], |row| {
                    (0..6)
                        .map(|column| {
                            row.get::<_, rusqlite::types::Value>(column)
                                .map(crate::analyzer::store::model_catalog::catalog_value)
                        })
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let mut query = conn.prepare(relations.members).unwrap();
            let members = query
                .query_map(
                    params![provider, "example.Owner", -1, 10, selected],
                    |row| {
                        (0..6)
                            .map(|column| {
                                row.get::<_, rusqlite::types::Value>(column)
                                    .map(crate::analyzer::store::model_catalog::catalog_value)
                            })
                            .collect::<rusqlite::Result<Vec<_>>>()
                    },
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let mut query = conn.prepare(relations.owner_scopes).unwrap();
            let scopes = query
                .query_map(
                    params![provider, "example.Owner", -1, 10, selected],
                    |row| {
                        (0..5)
                            .map(|column| {
                                row.get::<_, rusqlite::types::Value>(column)
                                    .map(crate::analyzer::store::model_catalog::catalog_value)
                            })
                            .collect::<rusqlite::Result<Vec<_>>>()
                    },
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let indexed: bool = conn
                .query_row(
                    relations.owner_indexed,
                    params![provider, "example.Owner"],
                    |row| row.get(0),
                )
                .unwrap();
            (member, members, scopes, indexed)
        };
        let old_answer = answer(&old_provider);
        assert_eq!(old_answer.0.len(), 1);
        assert_eq!(old_answer.1.len(), 1);
        assert_eq!(old_answer.2.len(), 1);
        assert!(old_answer.3);
        assert_eq!(
            answer(&current_provider),
            (Vec::new(), Vec::new(), Vec::new(), false)
        );
        assert!(
            !store
                .jvm_inventory_owners_missing(&old_provider, std::iter::once("example.Owner"))
                .unwrap()
        );
        assert!(
            store
                .jvm_inventory_owners_missing(&current_provider, std::iter::once("example.Owner"))
                .unwrap()
        );
        assert_eq!(
            store
                .publish_jvm_external_inventory_facts("artifact".into(), &types, &members, true)
                .unwrap(),
            JvmExternalInventoryWrite::Written
        );
        assert!(
            !store
                .jvm_inventory_owners_missing(&current_provider, std::iter::once("example.Owner"))
                .unwrap()
        );
        assert_eq!(answer(&current_provider), old_answer);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn projected_type_parameter_bounds_preserve_unknown() {
        let legacy: crate::analyzer::semantic_model::Signature =
            serde_json::from_str(r#"{"type_parameters":["T"]}"#).unwrap();
        assert!(legacy.bounds.is_none());
        assert_eq!(
            unknown_type_parameters(&legacy.type_parameters).unwrap(),
            r#"[{"name":"T","bounds":{"state":"unknown"}}]"#
        );
        assert!(decode_jvm_external_type_parameters(None).unwrap().is_none());
        assert!(
            decode_jvm_external_type_parameters(Some("[]"))
                .unwrap()
                .unwrap()
                .is_empty()
        );
        let unknown = decode_jvm_external_type_parameters(Some(
            r#"[{"name":"T","bounds":{"state":"unknown"}}]"#,
        ))
        .unwrap()
        .unwrap();
        assert!(matches!(
            unknown[0].bounds,
            JvmExternalTypeParameterBounds::Unknown
        ));
        let known = decode_jvm_external_type_parameters(Some(
            r#"[{"name":"T","bounds":{"state":"known","types":[]}}]"#,
        ))
        .unwrap()
        .unwrap();
        assert!(
            matches!(&known[0].bounds, JvmExternalTypeParameterBounds::Known(types) if types.is_empty())
        );
        for invalid in [
            r#"[{"name":"T"}]"#,
            r#"[{"name":"T","bounds":{}}]"#,
            r#"[{"name":"T","bounds":{"state":"known"}}]"#,
            r#"[{"name":"T","bounds":{"state":"unexpected"}}]"#,
        ] {
            assert!(
                decode_jvm_external_type_parameters(Some(invalid)).is_err(),
                "{invalid}"
            );
        }
        // An older writer omits nullable columns: missing projection remains unknown.
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute_fixture(|conn| -> Result<()> {
            conn.execute("INSERT INTO jvm_external_provider_publications(provider_id,semantic_sha256,source_identity,projection_identity,publication_state) VALUES('old','old','',zeroblob(32),'uncertified')", [])?;
            conn.execute("INSERT INTO jvm_external_owners(provider_id,owner_fqn,callables_complete,values_complete,types_complete,supertypes_complete) VALUES('old','Old',0,0,0,0)", [])?;
            Ok(())
        }).unwrap();
        let conn = store.read_conn().unwrap();
        let encoded: Option<String> = conn
            .query_row(
                "SELECT json(type_parameters_jsonb) FROM jvm_external_owners",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            decode_jvm_external_type_parameters(encoded.as_deref())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    #[hardwon("#9559: duplicate owner names aborted JVM inventory publication during review")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn duplicate_owner_facts_keep_only_first_members() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let types: Vec<crate::analyzer::semantic_model::TypeFact> = serde_json::from_value(serde_json::json!([
            {"id":"first","name":"example.Owner","type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"fixture.jar","symbol":"first"}},
            {"id":"second","name":"example.Owner","type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"fixture.jar","symbol":"second"}}
        ])).unwrap();
        let members: Vec<MemberFact> = serde_json::from_value(serde_json::json!([
            {"id":"first-member","owner":"first","name":"kept","member_kind":"method","visibility":"public","locator":{"kind":"artifact","path":"fixture.jar","symbol":"kept"}},
            {"id":"second-member","owner":"second","name":"dropped","member_kind":"method","visibility":"public","locator":{"kind":"artifact","path":"fixture.jar","symbol":"dropped"}}
        ])).unwrap();
        let generation_before = store.jvm_external_inventory_generation().unwrap();
        store
            .publish_jvm_external_inventory_facts("provider".into(), &types, &members, true)
            .unwrap();
        assert!(store.jvm_external_inventory_generation().unwrap() > generation_before);
        let conn = store.read_conn().unwrap();
        let names: Vec<String> = conn.prepare("SELECT member_name FROM jvm_external_owner_members WHERE provider_id=(SELECT provider_id FROM jvm_external_provider_publications WHERE semantic_sha256='provider') ORDER BY ordinal").unwrap()
            .query_map([], |row| row.get(0)).unwrap().map(|row| row.unwrap()).collect();
        assert_eq!(names, ["kept"]);
        let complete: i64 = conn
            .query_row(
                "SELECT callables_complete FROM jvm_external_owners WHERE provider_id=(SELECT provider_id FROM jvm_external_provider_publications WHERE semantic_sha256='provider')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(complete, 0);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn sealed_provider_refuses_new_owners_without_child_triggers() {
        // The child-table seal triggers are gone (#15587); the writer itself
        // must refuse a sealed provider.
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let provider = jvm_external_provider_id("artifact");
        store
            .conn
            .execute(move |conn| -> Result<()> {
                conn.execute("INSERT INTO jvm_external_provider_publications(provider_id,semantic_sha256,source_identity,projection_identity,publication_state,projected_rows_sha256,owner_count,member_count,supertype_count) VALUES(?1,'artifact','source',?2,'sealed',zeroblob(32),0,0,0)", params![provider, jvm_external_projection_identity()])?;
                Ok(())
            })
            .unwrap();
        let types: Vec<TypeFact> = serde_json::from_value(serde_json::json!([
            {"id":"owner","name":"example.Owner","type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"fixture.jar","symbol":"owner"}}
        ])).unwrap();
        let members: Vec<MemberFact> = serde_json::from_value(serde_json::json!([
            {"id":"member","owner":"owner","name":"run","member_kind":"method","visibility":"public","locator":{"kind":"artifact","path":"fixture.jar","symbol":"run"}}
        ])).unwrap();
        assert_eq!(
            store
                .publish_jvm_external_inventory_facts("artifact".into(), &types, &members, true)
                .unwrap(),
            JvmExternalInventoryWrite::Sealed
        );
        let conn = store.read_conn().unwrap();
        let rows: i64 = conn
            .query_row(
                "SELECT (SELECT count(*) FROM jvm_external_owners) + (SELECT count(*) FROM jvm_external_owner_members)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    #[should_panic(expected = "intrinsic JVM provider cannot publish external inventory rows")]
    fn intrinsic_provider_publication_is_rejected_before_empty_return() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store
            .publish_jvm_external_inventory_facts(
                "jvm-intrinsic".to_owned(),
                std::iter::empty::<&crate::analyzer::semantic_model::TypeFact>(),
                std::iter::empty::<&MemberFact>(),
                true,
            )
            .unwrap();
    }
}
