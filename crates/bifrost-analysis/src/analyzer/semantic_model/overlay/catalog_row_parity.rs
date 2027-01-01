//! Integration oracle for the catalog schema and its active-set views.
//! All unbounded snapshots below are test-local and die with this one query.

use super::*;
use crate::CancellationToken;
use crate::analyzer::semantic::oracle::dispatch::split_owner_member;
use crate::analyzer::semantic_model::DecodeLimits;
use crate::analyzer::semantic_model::artifact::{CompiledPayload, compiled_from_wire};
use crate::analyzer::semantic_model::catalog::{
    CatalogOptions, SessionPackSource, SessionPackSourceKind, validate_pack,
};
#[cfg(test)]
use crate::analyzer::semantic_model::runtime::SemanticModelRuntimeLimits;
use crate::analyzer::semantic_model::runtime::{
    EvidenceRank, MatcherIndexes, SemanticModelActivationEvidence, resolved_active_models_fixture,
};
use crate::analyzer::semantic_model::{
    CatalogPackSourceKind, CompiledSemanticModelPack, SemanticPackCatalog,
};
use crate::analyzer::workspace::EmptyAnalyzer;
use crate::{Language, TestProject};
use brokk_bifrost_resolution_api::model_catalog::CatalogRowReaderStoreExt;
use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements as questions;
use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

type Snapshot = BTreeMap<(String, Vec<String>), BTreeSet<String>>;

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18114: PHP modeled type lookups must use ASCII folding in decoded and catalog-backed overlays"
)]
fn overlay_php_folded_type_lookup_decoded_and_rows() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Php]);
    let mut source: Value = serde_json::from_slice(include_bytes!(
        "../../../../tests/fixtures/php-model-class-call-binding/codeigniter.json"
    ))
    .unwrap();
    let mut alias = source["shards"][0]["payload"]["types"][0].clone();
    alias["id"] = json!("t.php.alias");
    alias["name"] = json!("CodeIgniter.HTTP.Files.MyAlias");
    alias["type_kind"] = json!("type_alias");
    alias["locator"]["symbol"] = json!("CodeIgniter.HTTP.Files.MyAlias");
    source["shards"][0]["payload"]["types"]
        .as_array_mut()
        .unwrap()
        .push(alias);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (decoded, reader) = catalog_fixture_active(&[pack], "18114-php-folded");
    let rows = metadata_only_active(&decoded, &reader);
    assert!(rows.shards.iter().all(|shard| shard.decoded.is_none()));
    let dir = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(dir.path(), Language::Php)));
    for active in [&decoded, &rows] {
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            active,
            &CancellationToken::new(),
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let exact = overlay.type_symbols_named_for("CodeIgniter.HTTP.Files.UploadedFile", "php");
        let folded = overlay.type_symbols_named_for("codeigniter.http.files.uploadedfile", "php");
        assert_eq!(exact.records.len(), 1, "{exact:?}");
        assert_eq!(folded.records.len(), 1, "{folded:?}");
        assert_eq!(exact.records[0].id, folded.records[0].id);
        let exact_alias = overlay.type_symbols_named_for("CodeIgniter.HTTP.Files.MyAlias", "php");
        let folded_alias = overlay.type_symbols_named_for("codeigniter.http.files.myalias", "php");
        assert_eq!(exact_alias.records.len(), 1, "{exact_alias:?}");
        assert_eq!(folded_alias.records.len(), 1, "{folded_alias:?}");
        assert_eq!(exact_alias.records[0].id, folded_alias.records[0].id);
    }
}

// The fixture is schema 2; newer packs forbid the old engine range.
#[cfg(test)]
fn upgrade_v48_fixture(source: &mut Value) {
    source["schema_version"] = json!(48);
    source["compatibility"]
        .as_object_mut()
        .expect("fixture compatibility")
        .remove("bifrost");
}

#[cfg(test)]
fn neutral_catalog_languages() -> crate::analyzer::languages::neutral_fixture::NeutralRulesFixture {
    crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
        Language::Java,
        Language::Rust,
        Language::Python,
        Language::Go,
        Language::JavaScript,
    ])
}

fn canonical(value: impl Serialize) -> String {
    serde_json::to_string(&serde_json::to_value(value).unwrap()).unwrap()
}

fn put(snapshot: &mut Snapshot, family: &str, key: Vec<String>, value: impl Serialize) {
    snapshot
        .entry((family.into(), key))
        .or_default()
        .insert(canonical(value));
}

#[track_caller]
fn active(shards: Vec<ActiveSemanticModelShard>) -> ResolvedActiveSemanticModels {
    let shards = shards.into_iter().map(Arc::new).collect::<Vec<_>>();
    resolved_active_models_fixture("catalog-row-parity", shards)
}

fn matcher_snapshot(active: &ResolvedActiveSemanticModels) -> Snapshot {
    let mut result = Snapshot::new();
    for (family, key, addresses) in active.indexes.parity_postings() {
        for address in addresses {
            let shard = &active.shards[address.shard as usize];
            let index = address.record as usize;
            let payload = shard.decoded().payload();
            let record = if family.starts_with("types_") {
                serde_json::to_value(&payload.declaration_facts().unwrap().0[index]).unwrap()
            } else if family.starts_with("members_") {
                serde_json::to_value(&payload.declaration_facts().unwrap().1[index]).unwrap()
            } else if family.starts_with("relations_") {
                serde_json::to_value(&payload.declaration_facts().unwrap().2[index]).unwrap()
            } else if family.starts_with("rules_") {
                serde_json::to_value(&payload.generator_rules().unwrap()[index]).unwrap()
            } else {
                serde_json::to_value(&payload.procedure_summaries().unwrap()[index]).unwrap()
            };
            put(
                &mut result,
                family,
                key.clone(),
                (
                    &shard.manifest.content_sha256,
                    shard.descriptor.shard_id.as_str(),
                    record,
                ),
            );
        }
    }
    result
}

fn sql_matcher_snapshot(connection: &Connection, expected: &Snapshot) -> Snapshot {
    let mut result = Snapshot::new();
    // Ask the production questions for every decoded posting key. Full record
    // reconstruction below independently catches surplus records and keys.
    for (family, key) in expected.keys() {
        let mut bindings = Vec::<(&str, String)>::new();
        let sql = match family.as_str() {
            "types_id" => {
                bindings.push((":id", key[0].clone()));
                questions::TYPES_BY_ID
            }
            "types_name" => {
                bindings.push((":name", key[0].clone()));
                questions::TYPES_BY_IDENTITY_NAME
            }
            "members_id" => {
                bindings.push((":id", key[0].clone()));
                questions::MEMBERS_BY_ID
            }
            "members_owner_name" => {
                bindings.extend([(":owner", key[0].clone()), (":name", key[1].clone())]);
                questions::MEMBERS_BY_OWNER_NAME
            }
            "relations_id" | "relations_from" | "relations_to" => {
                bindings.push((":id", key[0].clone()));
                match family.as_str() {
                    "relations_id" => questions::RELATIONS_BY_ID,
                    "relations_from" => questions::RELATIONS_FROM,
                    _ => questions::RELATIONS_TO,
                }
            }
            "rules_id" => {
                bindings.push((":id", key[0].clone()));
                questions::RULES_BY_ID
            }
            "rules_call" => {
                bindings.extend([(":owner", key[0].clone()), (":member", key[1].clone())]);
                questions::RULES_BY_CALL
            }
            "rules_construct" | "rules_annotation" | "rules_macro" | "rules_generator"
            | "rules_owner" => {
                let trigger = match family.as_str() {
                    "rules_construct" => "language-construct",
                    "rules_annotation" => "annotation",
                    "rules_macro" => "macro",
                    "rules_generator" => "generator",
                    _ => "owner",
                };
                bindings.extend([(":family", trigger.into()), (":key", key[0].clone())]);
                questions::RULES_BY_TRIGGER
            }
            "summaries_target" => {
                bindings.extend([
                    (":realm", key[0].clone()),
                    (":path", key[1].clone()),
                    (":symbol", key[2].clone()),
                    (":receiver", key[4].clone()),
                ]);
                questions::SUMMARY_TARGET_FAMILY
            }
            "summaries_member" => {
                bindings.extend([
                    (":realm", key[0].clone()),
                    (":owners", serde_json::to_string(&[&key[1]]).unwrap()),
                    (":member", key[2].clone()),
                    (":receiver", key[4].clone()),
                ]);
                questions::SUMMARY_MEMBER
            }
            _ => unreachable!("unknown decoded posting family: {family}"),
        };
        let params = bindings
            .iter()
            .map(|(name, value)| (*name, value as &dyn rusqlite::ToSql))
            .collect::<Vec<_>>();
        let mut statement = connection.prepare_cached(sql).unwrap();
        let rows = statement.query_map(params.as_slice(), |row| {
            if family.starts_with("summaries_") {
                let arity = key[5].parse::<i64>().unwrap();
                let variadic: bool = row.get("variadic")?;
                let declared: i64 = row.get("declared_arity")?;
                let include = match key[3].as_str() {
                    "fixed" => !variadic && declared == arity,
                    "variadic" => variadic && declared == arity,
                    "minimum" => variadic && row.get::<_,i64>("minimum_actual_count")? == arity,
                    "optional" => row.get::<_,Option<i64>>("optional_minimum")? == Some(arity) && declared == key[6].parse::<i64>().unwrap(),
                    _ => unreachable!(),
                };
                if !include { return Ok(None); }
            }
            let record = if family.starts_with("relations_") {
                json!({"id":row.get::<_,String>("record_id")?, "relation_kind":row.get::<_,String>("relation_kind")?, "from":row.get::<_,String>("from_id")?, "to":row.get::<_,String>("to_id")?})
            } else {
                serde_json::from_str::<Value>(&row.get::<_,String>("record_json")?).unwrap()
            };
            Ok(Some((row.get::<_,String>("manifest_digest")?, row.get::<_,String>("shard_id")?, record)))
        }).unwrap();
        for row in rows {
            if let Some(record) = row.unwrap() {
                put(&mut result, family, key.clone(), record);
            }
        }
    }
    result
}

fn records(connection: &Connection, table: &str, manifest: &str, shard: &str) -> Vec<Value> {
    let sql = match table {
        "catalog_declaration_types" => questions::ALL_TYPES,
        "catalog_declaration_members" => questions::ALL_MEMBERS,
        "catalog_generator_rules" => questions::RULES,
        "catalog_procedure_summaries" => questions::ALL_SUMMARIES,
        "catalog_collection_flows" => questions::ALL_COLLECTION_FLOWS,
        "catalog_conditional_type_refinements" => questions::ALL_CONDITIONAL_REFINEMENTS,
        "catalog_deferred_yields" => questions::ALL_DEFERRED_YIELDS,
        "catalog_runtime_value_payloads" => questions::ALL_RUNTIME_VALUES,
        "catalog_runtime_contract_payloads" => questions::ALL_RUNTIME_CONTRACTS,
        _ => unreachable!("unknown record family"),
    };
    let mut rows = connection
        .prepare_cached(sql)
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get::<_, String>("manifest_digest")?,
                row.get::<_, String>("shard_id")?,
                row.get::<_, i64>("record_key")?,
                row.get::<_, String>("record_json")?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .filter(|row| row.0 == manifest && row.1 == shard)
        .collect::<Vec<_>>();
    rows.sort_by_key(|row| row.2);
    rows.into_iter()
        .map(|row| serde_json::from_str(&row.3).unwrap())
        .collect()
}

fn row_shards(
    connection: &Connection,
    original: &[Arc<ActiveSemanticModelShard>],
) -> Vec<ActiveSemanticModelShard> {
    original
        .iter()
        .map(|shard| {
            let manifest = &shard.manifest.content_sha256;
            let id = shard.descriptor.shard_id.as_str();
            // Only the envelope metadata is reused. Every fact and companion is
            // replaced by records read from the scoped views, including empties.
            let mut wire = serde_json::to_value(shard.decoded()).unwrap();
            let payload = match shard.decoded().payload() {
                CompiledPayload::DeclarationFacts { .. } => {
                    let mut relations = connection.prepare_cached(questions::ALL_RELATIONS).unwrap().query_map([], |row| {
                        Ok((row.get::<_,String>("manifest_digest")?,row.get::<_,String>("shard_id")?,row.get::<_,String>("origin")?,row.get::<_,i64>("record_key")?,
                          json!({"id":row.get::<_,String>("record_id")?,"relation_kind":row.get::<_,String>("relation_kind")?,"from":row.get::<_,String>("from_id")?,"to":row.get::<_,String>("to_id")?})))
                    }).unwrap().map(Result::unwrap).filter(|row| row.0==*manifest && row.1==id && row.2=="relation_fact").collect::<Vec<_>>();
                    relations.sort_by_key(|row|row.3);
                    let relations=relations.into_iter().map(|row|row.4).collect::<Vec<_>>();
                    let mut payload = json!({"kind":"declaration_facts",
                    "types":records(connection,"catalog_declaration_types",manifest,id),
                    "members":records(connection,"catalog_declaration_members",manifest,id),
                    "relations":relations});
                    // The assembly identity and type forwards are rows of their
                    // own tables; both stay absent from the payload when empty.
                    let identity = connection.prepare_cached(questions::ASSEMBLY_IDENTITY_BY_PROVIDER).unwrap()
                        .query_map(rusqlite::named_params!{":manifest":manifest,":shard":id}, |row| {
                            Ok(json!({"name":row.get::<_,String>("name")?,"version":row.get::<_,String>("version")?,
                              "culture":row.get::<_,Option<String>>("culture")?,"public_key_token":row.get::<_,Option<String>>("public_key_token")?}))
                        }).unwrap().map(Result::unwrap).collect::<Vec<_>>();
                    assert!(identity.len() <= 1, "{identity:?}");
                    if let Some(identity) = identity.into_iter().next() {
                        payload["assembly_identity"] = identity;
                    }
                    let forwards = connection.prepare_cached(
                        "SELECT f.name,f.namespace,o.name AS outer_name,f.target_name,f.target_version,f.target_culture,f.target_public_key_token
                         FROM active_catalog_type_forwards f LEFT JOIN active_catalog_type_forwards o
                         ON o.source_db=f.source_db AND o.manifest_digest=f.manifest_digest AND o.shard_id=f.shard_id AND o.ordinal=f.outer_ordinal
                         WHERE f.manifest_digest=?1 AND f.shard_id=?2 ORDER BY f.ordinal").unwrap()
                        .query_map(rusqlite::params![manifest, id], |row| {
                            Ok(json!({"name":row.get::<_,String>("name")?,"namespace":row.get::<_,String>("namespace")?,
                              "outer":row.get::<_,Option<String>>("outer_name")?,
                              "target":{"name":row.get::<_,String>("target_name")?,"version":row.get::<_,String>("target_version")?,
                                "culture":row.get::<_,Option<String>>("target_culture")?,"public_key_token":row.get::<_,Option<String>>("target_public_key_token")?}}))
                        }).unwrap().map(Result::unwrap).collect::<Vec<_>>();
                    if !forwards.is_empty() {
                        payload["type_forwards"] = json!(forwards);
                    }
                    payload
                }
                CompiledPayload::GeneratorRules { .. } => json!({"kind":"generator_rules",
                "rules":records(connection,"catalog_generator_rules",manifest,id)}),
                CompiledPayload::ProcedureSummaries { .. } => json!({"kind":"procedure_summaries",
                "summaries":records(connection,"catalog_procedure_summaries",manifest,id)}),
            };
            wire["payload"] = payload;
            for (field, table, array) in [
                ("runtime_values", "catalog_runtime_value_payloads", None),
                (
                    "runtime_contracts",
                    "catalog_runtime_contract_payloads",
                    None,
                ),
                (
                    "collection_flows",
                    "catalog_collection_flows",
                    Some("flows"),
                ),
                (
                    "conditional_type_refinements",
                    "catalog_conditional_type_refinements",
                    Some("refinements"),
                ),
                ("deferred_yields", "catalog_deferred_yields", Some("yields")),
            ] {
                let values = records(connection, table, manifest, id);
                let value = match array {
                    Some(array) if wire.get(field).is_some() => {
                        let mut envelope = wire[field].clone();
                        envelope[array] = json!(values);
                        envelope
                    }
                    None => values.into_iter().next().unwrap_or(Value::Null),
                    _ => {
                        assert!(values.is_empty());
                        Value::Null
                    }
                };
                if value.is_null() {
                    wire.as_object_mut().unwrap().remove(field);
                } else {
                    wire[field] = value;
                }
            }
            let decoded = compiled_from_wire(serde_json::from_value(wire).unwrap());
            {
                let manifest = Arc::clone(&shard.manifest);
                let has_callable_values = decoded.callable_values().is_some();
                ActiveSemanticModelShard {
                    metadata: Arc::new(
                        brokk_bifrost_store::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                            hidden_ids: None,
                            standard_library_selection: None,
                            assumed_rust_toolchain: false,
                            descriptor: manifest
                                .shards
                                .iter()
                                .find(|descriptor| descriptor.shard_id == decoded.shard_id())
                                .expect("fixture descriptor exists")
                                .clone(),
                            selectors: decoded.activation().to_vec(),
                            row_store: None,
                            has_callable_values,
                            manifest,
                            approximation: shard.approximation,
                            source_kind: shard.source_kind,
                            source_id: shard.source_id.clone(),
                            matched_evidence: shard.matched_evidence.clone(),
                            matching_evidence: shard.matching_evidence.clone(),
                            evidence_rank: shard.evidence_rank,
                            source_rank: shard.source_rank,
                            extraction_deferred: false,
                        },
                    ),
                    decoded: Some(decoded),
                }
            }
        })
        .collect()
}

fn overlay_snapshot(overlay: &SemanticModelOverlay) -> Snapshot {
    let mut result = Snapshot::new();
    for (family, map) in [
        ("symbols_id", &overlay.symbols_by_id),
        ("symbols_name", &overlay.symbols_by_name),
        ("symbols_uri", &overlay.symbols_by_uri),
        ("symbols_path", &overlay.symbols_by_authored_path),
        ("symbols_owner", &overlay.symbols_by_owner),
    ] {
        for (key, indices) in map {
            for index in indices {
                put(
                    &mut result,
                    family,
                    vec![key.clone()],
                    &overlay.symbols[*index],
                );
            }
        }
    }
    for (family, map) in [
        ("relations_from", &overlay.relations_from),
        ("relations_to", &overlay.relations_to),
    ] {
        for (key, indices) in map {
            for index in indices {
                let r = &overlay.relations[*index];
                put(
                    &mut result,
                    family,
                    vec![key.clone()],
                    (&r.id, &r.kind, &r.from, &r.to, r.declaration_ordinal),
                );
            }
        }
    }
    for (key, indices) in &overlay.collection_flows_by_callable {
        for index in indices {
            let f = &overlay.collection_flows[*index];
            put(
                &mut result,
                "collection_flows",
                vec![key.clone()],
                (&f.callable, &f.payload, f.coverage),
            );
        }
    }
    for (key, indices) in &overlay.conditional_types_by_callable {
        for index in indices {
            let f = &overlay.conditional_type_refinements[*index];
            put(
                &mut result,
                "conditional_types",
                vec![key.clone()],
                (&f.payload, f.coverage),
            );
        }
    }
    for ((factory, resume, handle), indices) in &overlay.deferred_yields_by_scope {
        for index in indices {
            let f = &overlay.deferred_yields[*index];
            put(
                &mut result,
                "deferred_yields",
                vec![factory.clone(), resume.clone(), handle.clone()],
                (&f.payload, f.coverage),
            );
        }
    }
    result
}

fn absence_snapshot(index: &MatcherIndexes) -> BTreeMap<(String, String, bool), Vec<String>> {
    let mut result = BTreeMap::new();
    for (language, members) in &index.parity_absence_candidates().by_language {
        for (member, owners) in members {
            result.insert(
                (language.clone(), member.clone(), false),
                owners.receiverless_owners.clone(),
            );
            result.insert(
                (language.clone(), member.clone(), true),
                owners.receiver_owners.clone(),
            );
        }
    }
    result
}

fn compare(label: &str, expected: &Snapshot, actual: &Snapshot, failures: &mut Vec<String>) {
    for key in expected
        .keys()
        .chain(actual.keys())
        .collect::<BTreeSet<_>>()
    {
        if expected.get(key) != actual.get(key) {
            let empty = BTreeSet::new();
            let wanted = expected.get(key).unwrap_or(&empty);
            let got = actual.get(key).unwrap_or(&empty);
            failures.push(format!(
                "{label} {key:?}: missing={:?}, extra={:?}",
                wanted.difference(got).collect::<Vec<_>>(),
                got.difference(wanted).collect::<Vec<_>>()
            ));
        }
    }
}

pub(super) fn fixture_shards(
    pack: &CompiledSemanticModelPack,
    shards: Vec<crate::analyzer::semantic_model::catalog::ValidatedShard>,
    label: &str,
) -> Vec<ActiveSemanticModelShard> {
    let mut private =
        brokk_bifrost_semantic_model::analyzer::semantic_model::model::HiddenOwnerSet::default();
    for shard in &shards {
        if let Some((types, _, _)) = shard.decoded.payload().declaration_facts() {
            for fact in types
                .iter()
                .filter(|fact| fact.jvm_hierarchy_only.is_some())
            {
                private.ids.insert(fact.id.clone());
                private.fqns.insert(fact.name.clone());
                if let Some(inventory) = &fact.jvm_inventory {
                    private.ids.extend(
                        inventory
                            .additional_members
                            .iter()
                            .map(|member| member.id.clone()),
                    );
                }
            }
        }
    }
    for shard in &shards {
        if let Some((_, members, _)) = shard.decoded.payload().declaration_facts() {
            for member in members {
                if private.contains(&member.owner) {
                    private.ids.insert(member.id.clone());
                }
            }
        }
    }
    let private = Arc::new(private);
    shards
        .into_iter()
        .map(|shard| {
            let decoded = shard.decoded;
            let manifest = Arc::new(pack.manifest.clone());
            let has_callable_values = decoded.callable_values().is_some();
            ActiveSemanticModelShard {
                metadata: Arc::new(
                    brokk_bifrost_store::analyzer::store::active_models::ActiveSemanticModelShardMetadata {
                            hidden_ids: Some(Arc::clone(&private)),
                            standard_library_selection: None,
                        assumed_rust_toolchain: false,
                        descriptor: manifest
                            .shards
                            .iter()
                            .find(|descriptor| descriptor.shard_id == decoded.shard_id())
                            .expect("fixture descriptor exists")
                            .clone(),
                        selectors: decoded.activation().to_vec(),
                        row_store: None,
                        has_callable_values,
                        manifest,
                        approximation: None,
                        source_kind: CatalogPackSourceKind::EphemeralWorkspace,
                        source_id: label.into(),
                        matched_evidence: SemanticModelActivationEvidence {
            authored_block: None,
                            language: pack.manifest.language.clone(),
                            ecosystem: pack.manifest.ecosystem.clone(),
                            package: None,
                            module: None,
                            toolchain: None,
                            target: None,
                            configuration: None,
                            production_input_digest: None,
                            verified_raw_artifacts: Vec::new(),
                        },
                        matching_evidence: Vec::new(),
                        evidence_rank: EvidenceRank::Language,
                        source_rank: 0,
                        extraction_deferred: false,
                    },
                ),
                decoded: Some(decoded),
            }
        })
        .collect()
}

pub fn assert_pack_parity(pack: &CompiledSemanticModelPack, label: &str) {
    assert_pack_set_parity(std::slice::from_ref(pack), label);
}

fn catalog_fixture_active(
    packs: &[CompiledSemanticModelPack],
    label: &str,
) -> (
    Arc<ResolvedActiveSemanticModels>,
    crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader,
) {
    catalog_fixture_active_with_artifact(packs, label, &[])
}

fn catalog_fixture_active_with_artifact(
    packs: &[CompiledSemanticModelPack],
    label: &str,
    artifacts: &[crate::analyzer::semantic_model::runtime::VerifiedRawArtifact],
) -> (
    Arc<ResolvedActiveSemanticModels>,
    crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader,
) {
    catalog_fixture_active_with_artifact_map(packs, label, artifacts, &HashMap::default())
}

fn catalog_fixture_active_with_artifact_map(
    packs: &[CompiledSemanticModelPack],
    label: &str,
    artifacts: &[crate::analyzer::semantic_model::runtime::VerifiedRawArtifact],
    by_pack: &HashMap<String, Vec<crate::analyzer::semantic_model::runtime::VerifiedRawArtifact>>,
) -> (
    Arc<ResolvedActiveSemanticModels>,
    crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader,
) {
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let mut shards = Vec::new();
    for pack in packs {
        catalog
            .register_compiled_pack(
                pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::EphemeralWorkspace,
                    source_id: label.into(),
                },
            )
            .unwrap();
        let validated = validate_pack(pack, &DecodeLimits::default()).unwrap();
        eprintln!(
            "{label}: unresolved shard-local callees: {:?}",
            validated
                .shards
                .iter()
                .flat_map(|shard| shard.diagnostics.iter())
                .collect::<Vec<_>>()
        );
        let mut additions = fixture_shards(pack, validated.shards, label);
        if !artifacts.is_empty() {
            for shard in &mut additions {
                Arc::get_mut(&mut shard.metadata)
                    .unwrap()
                    .matched_evidence
                    .verified_raw_artifacts = by_pack
                    .get(&pack.manifest.pack_id)
                    .cloned()
                    .unwrap_or_else(|| artifacts.to_vec());
            }
        }
        shards.extend(additions);
    }
    let mut original = active(shards);
    let (reader, row_identities) = catalog
        .runtime_source_reader_with_shard_keys(original.shards.iter().map(|s| {
            (
                s.manifest.content_sha256.as_str(),
                s.descriptor.shard_id.as_str(),
                s.source_kind,
            )
        }))
        .unwrap();
    for (shard, identity) in original.shards.iter_mut().zip(row_identities) {
        let shard = Arc::get_mut(shard).expect("parity handles not yet shared");
        Arc::get_mut(&mut shard.metadata)
            .expect("parity metadata not yet shared")
            .row_store = Some(identity);
    }
    original.source_reader = Some(Arc::new(reader.clone()));
    {
        let installed_source: Option<
            Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
        > = Some(Arc::new(
            crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                Arc::new(reader.clone()),
                &original.active_model_set_hash,
            ),
        ));
        original.install_request_source(installed_source).unwrap();
    };
    (Arc::new(original), reader)
}

/// A decoded Python runtime claim beside a row-backed Java catalog, so raw
/// claim questions exercise the merged reader boundary as well as postings.
#[cfg(test)]
pub(crate) fn python_runtime_claim_fixture() -> Arc<ResolvedActiveSemanticModels> {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    let packs = ["python", "java"].map(|language| {
        let mut source = source.clone();
        if language == "python" {
            source["schema_version"] = json!(17);
            source["compatibility"]
                .as_object_mut()
                .unwrap()
                .remove("bifrost");
            source["pack_id"] = json!("acme.widget.python-runtime-claim");
            source["language"] = json!("python");
            source["ecosystem"] = json!("pypi");
            source["compatibility"]["toolchains"] = json!([]);
            source["shards"][0]["payload"]["types"][0]["runtime_bases"] = json!([]);
        }
        compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap()
    });
    let (original, reader) = catalog_fixture_active(&packs, "python-runtime-claim");
    // Rebuild postings for the final backing choices. Python keeps its exact
    // validated payload; Java's records are supplied only by its catalog rows.
    // All shard metadata and row identities remain those of the same catalog.
    let mut mixed = active(
        original
            .shards
            .iter()
            .map(|shard| ActiveSemanticModelShard {
                metadata: Arc::clone(&shard.metadata),
                decoded: (shard.manifest.language == "python")
                    .then(|| shard.decoded.clone().expect("validated Python payload")),
            })
            .collect(),
    );
    let reader = Arc::new(reader);
    mixed.source_reader = Some(reader.clone());
    mixed
        .install_request_source(Some(Arc::new(
            crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                reader,
                &mixed.active_model_set_hash,
            ),
        )))
        .unwrap();
    Arc::new(mixed)
}

struct CatalogParity {
    active: Arc<ResolvedActiveSemanticModels>,
    reader: crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader,
    overlay: SemanticModelOverlay,
    analyzer: EmptyAnalyzer,
    _directory: TempDir,
}

pub fn assert_pack_set_parity(packs: &[CompiledSemanticModelPack], label: &str) {
    let fixture = assert_catalog_row_index_parity(packs, label);
    assert_active_keyed_parity(&fixture.active, &fixture.reader);
    assert_keyed_overlay_entries(
        &fixture.analyzer,
        &fixture.active,
        &fixture.reader,
        &fixture.overlay,
        label,
    );
}

fn assert_catalog_row_index_parity(
    packs: &[CompiledSemanticModelPack],
    label: &str,
) -> CatalogParity {
    let pack = &packs[0];
    let (original, reader) = catalog_fixture_active(packs, label);
    for (family, sql) in [
        ("types", questions::ALL_TYPES),
        ("members", questions::ALL_MEMBERS),
        ("rules", questions::RULES),
        ("summaries", questions::ALL_SUMMARIES),
    ] {
        let rows = (&reader as &dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader)
            .raw_records::<Value>(sql, &[], &original.shards)
            .unwrap();
        let mut actual = Vec::new();
        for row in rows {
            assert!(
                original
                    .shards
                    .iter()
                    .any(|shard| Arc::ptr_eq(&shard.metadata, &row.shard)),
                "raw records must share selected metadata"
            );
            actual.push(canonical((
                &row.shard.manifest.content_sha256,
                row.shard.descriptor.shard_id.as_str(),
                &row.record,
            )));
        }
        let mut expected = Vec::new();
        for shard in &original.shards {
            let wire = serde_json::to_value(shard.decoded()).unwrap();
            if let Some(records) = wire["payload"][family].as_array() {
                expected.extend(records.iter().map(|record| {
                    canonical((
                        &shard.manifest.content_sha256,
                        shard.descriptor.shard_id.as_str(),
                        record,
                    ))
                }));
            }
            assert_eq!(
                (&reader as &dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader)
                    .callable_values_presence(shard.row_store.unwrap())
                    .unwrap(),
                shard.has_callable_values,
                "exact marker payload presence"
            );
        }
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected, "{label}: owned raw {family}");
    }
    for shard in &original.shards {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::rows::SemanticPayloadFamily;
        for family in SemanticPayloadFamily::ALL {
            assert_eq!(
                (&reader as &dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader)
                    .payload_family_presence(shard.row_store.unwrap(), family)
                    .unwrap(),
                family.is_present(shard.decoded()),
                "{label}: exact {family:?} presence"
            );
        }
        assert_eq!(
            shard.descriptor.payload_kind
                == crate::analyzer::semantic_model::PayloadKind::ProcedureSummaries,
            shard.decoded().payload().procedure_summaries().is_some(),
            "{label}: descriptor primary-family presence"
        );
        {
            let connection = reader.connection.lock().unwrap();
            for (statement, present) in [
                (
                    questions::ALL_RUNTIME_VALUES,
                    shard.decoded().runtime_values().is_some(),
                ),
                (
                    questions::ALL_RUNTIME_CONTRACTS,
                    shard.decoded().runtime_contracts().is_some(),
                ),
            ] {
                let mut query = connection.prepare_cached(statement).unwrap();
                let metadata = query
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>("source_db")?,
                            row.get::<_, i64>("shard_key")?,
                        ))
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                let identity = shard.row_store.unwrap();
                let source = match identity.database {
                    brokk_bifrost_store::analyzer::store::active_models::CatalogShardDatabase::Durable => {
                        "durable"
                    }
                    brokk_bifrost_store::analyzer::store::active_models::CatalogShardDatabase::Session => {
                        "session"
                    }
                };
                assert_eq!(
                    metadata
                        .iter()
                        .any(|(database, key)| database == source && *key == identity.shard_key),
                    present,
                    "{label}: whole-payload row presence"
                );
            }
        }
        if let Some(summaries) = shard.decoded().payload().procedure_summaries() {
            assert_eq!(
                (&reader as &dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader)
                    .procedure_summary_shard_order(shard, &original.shards)
                    .unwrap(),
                original
                    .procedure_summary_shard_order(shard)
                    .expect("the parity oracle compares single-reader paths"),
                "{label}: keyed summary shard order"
            );
            for summary in summaries {
                let roots = [summary.id.as_str()];
                assert_eq!(
                    (&reader as &dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader)
                        .procedure_summary_family(shard, roots)
                        .unwrap(),
                    original
                        .procedure_summary_family(shard, roots)
                        .expect("the parity oracle compares single-reader paths"),
                    "{label}: family rooted at {}",
                    summary.id
                );
            }
        }
    }
    let connection = reader.connection.lock().unwrap();
    // SQLite's busy handler belongs to the connection, including attached
    // databases; session reads must retain the opener's contention wait.
    for pragma in ["PRAGMA main.busy_timeout", "PRAGMA session.busy_timeout"] {
        assert_eq!(
            connection
                .query_row(pragma, [], |row| row.get::<_, u64>(0))
                .unwrap(),
            5_000
        );
    }
    let reconstructed = Arc::new(active(row_shards(&connection, &original.shards)));
    let mut failures = Vec::new();
    eprintln!("{label}: comparing matcher postings");
    let expected_matcher = matcher_snapshot(&original);
    let matcher_keys = expected_matcher.len();
    compare(
        "matcher",
        &expected_matcher,
        &sql_matcher_snapshot(&connection, &expected_matcher),
        &mut failures,
    );
    drop(expected_matcher);
    // Full record equality also covers all companion payload kinds, including
    // fields that no SQL predicate indexes and therefore remain in JSON.
    for (before, after) in original.shards.iter().zip(&reconstructed.shards) {
        if before.decoded() != after.decoded() {
            failures.push(format!(
                "full records differ: {}",
                before.descriptor.shard_id.as_str()
            ));
        }
    }
    let raw_expected = original
        .indexes
        .parity_raw_absence_claims()
        .into_iter()
        .collect::<BTreeSet<_>>();
    let mut raw_actual = BTreeSet::new();
    for realm in original
        .shards
        .iter()
        .map(|shard| {
            brokk_bifrost_core::analyzer::model::semantic_pack_realm(&shard.manifest.language)
        })
        .collect::<BTreeSet<_>>()
    {
        raw_actual.extend(
            connection
                .prepare_cached(questions::SUMMARY_ABSENT_FAMILIES)
                .unwrap()
                .query_map(rusqlite::named_params! { ":realm": realm }, |row| {
                    Ok((
                        realm.to_owned(),
                        row.get::<_, String>("owner_fqn")?,
                        row.get::<_, String>("member")?,
                        row.get::<_, bool>("has_receiver")?,
                    ))
                })
                .unwrap()
                .map(Result::unwrap),
        );
    }
    assert_eq!(raw_expected, raw_actual, "raw absence discovery hints");
    assert_eq!(
        absence_snapshot(&original.indexes),
        absence_snapshot(&reconstructed.indexes),
        "effective absence must resolve all raw true/false claims query-locally"
    );
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
    drop(connection);
    let (composition_groups, generated_groups) =
        assert_group_parity_with_reader(&analyzer, &original, &reader);
    eprintln!(
        "{label}: composition_groups={composition_groups}, generated_groups={generated_groups}"
    );
    let before = SemanticModelOverlay::build(
        &analyzer,
        &original,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    if label == "csharp-external" {
        assert!(
            before
                .symbols_named("Fixture.Api.Client`1..ctor")
                .records
                .iter()
                .any(|symbol| symbol.name == ".ctor")
        );
    }
    let after = SemanticModelOverlay::build(
        &analyzer,
        &reconstructed,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    eprintln!("{label}: comparing overlay postings");
    let expected_overlay = overlay_snapshot(&before);
    let overlay_keys = expected_overlay.len();
    compare(
        "overlay",
        &expected_overlay,
        &overlay_snapshot(&after),
        &mut failures,
    );
    drop(expected_overlay);
    let connection = reader.connection.lock().unwrap();
    eprintln!("{label}: comparing structural endpoints");
    check_row_relations(&connection, &analyzer, &original, &before, &mut failures);
    eprintln!("{label}: comparing spelling routes and authored paths");
    let parameter_report =
        check_names_and_paths(&connection, &analyzer, &original, &before, &mut failures);
    check_companion_postings(&connection, &original, &mut failures);
    drop(connection);
    if let Some(path) = std::env::var_os("BIFROST_PARITY_REPORT") {
        let path = Path::new(&path);
        std::fs::create_dir_all(path).unwrap();
        std::fs::write(
            path.join(format!("{}.txt", pack.manifest.content_sha256)),
            format!(
                "pack={label}\ncomposition_groups={composition_groups}\ngenerated_groups={generated_groups}\nmatcher_keys={}\noverlay_keys={}\n{parameter_report}\n{}\n",
                matcher_keys,
                overlay_keys,
                failures.join("\n")
            ),
        )
        .unwrap();
    }
    assert!(
        failures.is_empty(),
        "{label}: {} parity differences; first: {:?}",
        failures.len(),
        failures.first()
    );
    CatalogParity {
        active: original,
        reader,
        overlay: before,
        analyzer,
        _directory: directory,
    }
}

fn assert_keyed_overlay_entries(
    analyzer: &dyn IAnalyzer,
    original: &Arc<ResolvedActiveSemanticModels>,
    reader: &crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader,
    before: &SemanticModelOverlay,
    label: &str,
) {
    let row_active = metadata_only_active(original, reader);
    let mut row_overlay = SemanticModelOverlay::build(
        analyzer,
        &row_active,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    if let Some(rows) = &mut row_overlay.row_source {
        Arc::make_mut(rows).cache = Some(
            brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
                &crate::retention_budget::RetentionBudget::for_tests(),
            ),
        );
    }
    assert_overlay_entry_parity(original, &row_active, before, &row_overlay, label);
    let mut entry_ids = BTreeSet::new();
    for shard in &original.shards {
        if let Some((types, members, _)) = shard.decoded().payload().declaration_facts() {
            entry_ids.extend(types.iter().map(|r| r.id.as_str()));
            entry_ids.extend(members.iter().map(|r| r.id.as_str()));
        }
    }
    let mut names = BTreeSet::new();
    let mut owners = BTreeSet::new();
    let mut uris = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for symbol in complete_symbols(before) {
        names.insert(symbol.name.clone());
        names.insert(symbol.qualified_name.clone());
        names.extend(symbol.aliases.iter().cloned());
        if let Some(owner) = &symbol.owner_id {
            owners.insert(owner.clone());
        }
        match &symbol.location {
            SemanticModelLocation::Model(location) => {
                uris.insert(location.uri.clone());
            }
            SemanticModelLocation::Authored(anchor) => {
                paths.insert(anchor.path.clone());
            }
        }
    }
    let compare_entry =
        |question: &str,
         expected: SemanticModelOverlayMatch<SemanticModelSymbol>,
         actual: SemanticModelOverlayMatch<SemanticModelSymbol>| {
            assert_eq!(
                expected.disposition, actual.disposition,
                "{label}: {question} disposition"
            );
            assert_eq!(
                expected.records, actual.records,
                "{label}: {question} ordered records"
            );
        };
    for name in names {
        compare_entry(
            &format!("name {name}"),
            before.symbols_named(&name),
            row_overlay.symbols_named(&name),
        );
        assert_eq!(
            before.trait_owners_with_callable_member(&name),
            row_overlay.trait_owners_with_callable_member(&name),
            "{label}: trait owners {name}"
        );
    }
    for owner in owners {
        compare_entry(
            &format!("members {owner}"),
            before.members_of(&owner),
            row_overlay.members_of(&owner),
        );
    }
    for uri in uris {
        compare_entry(
            "URI",
            before.symbols_at_uri(&uri),
            row_overlay.symbols_at_uri(&uri),
        );
    }
    for path in paths {
        compare_entry(
            "authored path",
            before.symbols_at_authored_path(&path),
            row_overlay.symbols_at_authored_path(&path),
        );
    }
    for id in entry_ids {
        let expected = before.symbols_with_id(id);
        let actual = row_overlay.symbols_with_id(id);
        assert_eq!(
            expected.disposition, actual.disposition,
            "{label}: overlay ID {id} disposition"
        );
        assert_eq!(
            expected.records, actual.records,
            "{label}: overlay ID {id} records"
        );
    }
}

fn check_row_relations(
    connection: &Connection,
    analyzer: &dyn IAnalyzer,
    active: &ResolvedActiveSemanticModels,
    overlay: &SemanticModelOverlay,
    failures: &mut Vec<String>,
) {
    let mut symbols = Vec::new();
    let mut owners = HashMap::default();
    for shard in &active.shards {
        if let Some((types, _, _)) = shard.decoded().payload().declaration_facts() {
            for fact in types {
                if shard.guard_excludes(fact.guard.as_ref()) {
                    continue;
                }
                let symbol = type_symbol(analyzer, active, shard, fact, false);
                owners.insert(fact.id.clone(), symbol.qualified_name.clone());
                symbols.push(symbol);
            }
        }
    }
    for shard in &active.shards {
        if let Some((_, members, _)) = shard.decoded().payload().declaration_facts() {
            for fact in members {
                if shard.guard_excludes(fact.guard.as_ref()) {
                    continue;
                }
                symbols.push(member_symbol(
                    analyzer,
                    active,
                    shard,
                    fact,
                    owners.get(&fact.owner).map(String::as_str),
                    false,
                ));
            }
        }
    }
    let mut relations = Vec::new();
    let mut statement = connection.prepare(questions::ALL_RELATIONS).unwrap();
    for row in statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>("manifest_digest")?,
                row.get::<_, String>("shard_id")?,
                row.get::<_, String>("record_id")?,
                row.get::<_, String>("relation_kind")?,
                row.get::<_, String>("from_id")?,
                row.get::<_, String>("to_id")?,
                row.get::<_, Option<u32>>("declaration_ordinal")?,
            ))
        })
        .unwrap()
    {
        let (manifest, shard, id, kind, from, to, ordinal) = row.unwrap();
        let active_shard = active
            .shards
            .iter()
            .find(|s| {
                s.manifest.content_sha256 == manifest && s.descriptor.shard_id.as_str() == shard
            })
            .unwrap();
        // Only structural columns come from rows. Active provenance belongs to
        // the query, and composition rewrites both endpoints at query time.
        relations.push(SemanticModelRelation {
            pre_composition_endpoints: None,
            id: id.clone(),
            kind,
            from,
            to,
            declaration_ordinal: ordinal,
            provenance: provenance(
                active,
                active_shard,
                &id,
                &model_location(active_shard, "relation", &id),
                None,
                false,
            ),
        });
    }
    composition::compose_eager(
        &mut symbols,
        &mut relations,
        active,
        &CancellationToken::new(),
    )
    .unwrap();
    let mut expected = Snapshot::new();
    let mut actual = Snapshot::new();
    for (output, relations) in [
        (
            &mut expected,
            overlay
                .relations
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>(),
        ),
        (&mut actual, relations.iter().collect::<Vec<_>>()),
    ] {
        for r in relations {
            for (family, key) in [("from", &r.from), ("to", &r.to)] {
                put(
                    output,
                    family,
                    vec![key.clone()],
                    (&r.id, &r.kind, &r.from, &r.to, r.declaration_ordinal),
                );
            }
        }
    }
    compare(
        "structural relation endpoints",
        &expected,
        &actual,
        failures,
    );
}

fn check_names_and_paths(
    connection: &Connection,
    analyzer: &dyn IAnalyzer,
    active: &ResolvedActiveSemanticModels,
    overlay: &SemanticModelOverlay,
    failures: &mut Vec<String>,
) -> String {
    let mut identities = BTreeMap::<String, BTreeSet<String>>::new();
    let mut published_names = BTreeMap::<String, BTreeSet<String>>::new();
    for symbol in &overlay.symbols {
        published_names
            .entry(symbol.id.clone())
            .or_default()
            .extend(
                std::iter::once(symbol.name.clone())
                    .chain(std::iter::once(symbol.qualified_name.clone()))
                    .chain(symbol.aliases.iter().cloned()),
            );
        identities
            .entry(symbol.id.clone())
            .or_default()
            .insert(symbol.id.clone());
        for contributor in &symbol.semantic_contributors {
            identities
                .entry(contributor.record_id.clone())
                .or_default()
                .insert(symbol.id.clone());
        }
    }
    let lookup = |name: &str| -> BTreeSet<String> {
        let mut ids = BTreeSet::new();
        for sql in [
            questions::TYPE_SPELLINGS,
            questions::MEMBER_SPELLINGS,
            questions::MEMBER_ALIASES,
        ] {
            ids.extend(
                connection
                    .prepare_cached(sql)
                    .unwrap()
                    .query_map(rusqlite::named_params! { ":name": name }, |row| {
                        row.get::<_, String>("record_id")
                    })
                    .unwrap()
                    .map(Result::unwrap),
            );
        }
        if let Some((owner, member)) = split_owner_member(name) {
            // Ambiguous owners retain their raw owner-ID qualification.
            ids.extend(
                connection
                    .prepare_cached(questions::MEMBERS_BY_OWNER_NAME)
                    .unwrap()
                    .query_map(
                        rusqlite::named_params! { ":owner":owner, ":name":member },
                        |row| row.get::<_, String>("record_id"),
                    )
                    .unwrap()
                    .map(Result::unwrap),
            );
            for sql in [
                questions::MEMBERS_QUALIFIED,
                questions::MEMBERS_ALIAS_QUALIFIED,
            ] {
                ids.extend(
                    connection
                        .prepare_cached(sql)
                        .unwrap()
                        .query_map(
                            rusqlite::named_params! { ":owner_name": owner, ":member": member },
                            |row| row.get::<_, String>("record_id"),
                        )
                        .unwrap()
                        .map(Result::unwrap),
                );
            }
        }
        // An explicit interface member's metadata name contains dots, so the
        // qualified posting cannot be split at its last dot. The symbol has
        // the structured owner and exact member name needed by this query.
        for &index in overlay.symbols_by_name.get(name).into_iter().flatten() {
            let symbol = &overlay.symbols[index];
            let Some(owner_id) = symbol.owner_id.as_ref() else {
                continue;
            };
            if symbol.qualified_name != name {
                continue;
            }
            ids.extend(
                connection
                    .prepare_cached(questions::MEMBERS_BY_OWNER_NAME)
                    .unwrap()
                    .query_map(
                        rusqlite::named_params! { ":owner": owner_id, ":name": &symbol.name },
                        |row| row.get::<_, String>("record_id"),
                    )
                    .unwrap()
                    .map(Result::unwrap),
            );
        }
        ids.into_iter()
            .flat_map(|id| identities.get(&id).cloned().unwrap_or_default())
            // Raw spelling questions are a candidate superset. Composition
            // determines whether an owner spelling survives on each symbol.
            .filter(|id| {
                published_names
                    .get(id)
                    .is_some_and(|names| names.contains(name))
            })
            .collect()
    };
    let mut stripped = 0usize;
    let mut stripping_changes = 0usize;
    let mut posted_answer_changes = 0usize;
    for (name, indices) in &overlay.symbols_by_name {
        let expected = indices
            .iter()
            .map(|i| overlay.symbols[*i].id.clone())
            .collect::<BTreeSet<_>>();
        let actual = lookup(name);
        if let Some((owner, member)) = split_owner_member(name) {
            let head = format!("{owner}.{member}");
            if head != *name {
                stripped += 1;
                if actual != lookup(&head) {
                    stripping_changes += 1;
                }
                if expected != lookup(&head) {
                    posted_answer_changes += 1;
                }
            }
        }
        if expected != actual {
            failures.push(format!(
                "member/type spelling {name:?}: missing={:?}, extra={:?}",
                expected.difference(&actual).collect::<Vec<_>>(),
                actual.difference(&expected).collect::<Vec<_>>()
            ));
        }
    }
    eprintln!(
        "parameter-list question: {stripped} posted names stripped; \
         {stripping_changes} SQL answers changed by stripping"
    );
    let mut expected = Snapshot::new();
    let mut actual = Snapshot::new();
    for (path, indices) in &overlay.symbols_by_authored_path {
        for index in indices {
            put(
                &mut expected,
                "path",
                vec![path.clone()],
                &overlay.symbols[*index].id,
            );
        }
    }
    for sql in [questions::ALL_TYPES, questions::ALL_MEMBERS] {
        for row in connection
            .prepare_cached(sql)
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>("manifest_digest")?,
                    row.get::<_, String>("shard_id")?,
                    row.get::<_, String>("record_id")?,
                    row.get::<_, Option<String>>("authored_path")?,
                    row.get::<_, String>("record_json")?,
                ))
            })
            .unwrap()
        {
            let (manifest, shard, id, path, record) = row.unwrap();
            let Some(path) = path else {
                continue;
            };
            let shard = active
                .shards
                .iter()
                .find(|s| {
                    s.manifest.content_sha256 == manifest && s.descriptor.shard_id.as_str() == shard
                })
                .unwrap();
            let value: Value = serde_json::from_str(&record).unwrap();
            let locator: Locator = serde_json::from_value(value["locator"].clone()).unwrap();
            assert!(matches!(&locator,Locator::Source {path:source,..} if source==&path));
            if let Some(anchor) = authored_anchor(
                analyzer,
                &shard.manifest.carried_sources,
                &locator,
                value["name"].as_str().unwrap(),
            ) {
                for identity in identities.get(&id).into_iter().flatten() {
                    put(&mut actual, "path", vec![anchor.path.clone()], identity);
                }
            }
        }
    }
    compare("translated authored paths", &expected, &actual, failures);
    let mut signature_queries = BTreeSet::new();
    for shard in &active.shards {
        if let Some((_, members, _)) = shard.decoded().payload().declaration_facts() {
            for fact in members {
                if let Some(symbol) = locator_symbol(&fact.locator)
                    && symbol.contains('(')
                {
                    signature_queries.insert(symbol.to_owned());
                }
            }
        }
    }
    let signature_changes = signature_queries
        .iter()
        .filter(|name| {
            let expected = overlay
                .symbols_by_name
                .get(*name)
                .into_iter()
                .flatten()
                .map(|index| overlay.symbols[*index].id.clone())
                .collect::<BTreeSet<_>>();
            expected != lookup(name)
        })
        .collect::<Vec<_>>();
    // Posting keys and caller-supplied signature requests are distinct domains.
    // Probe the latter without changing the old exact-name posting oracle.
    let mut parameter_probes = Vec::new();
    for name in overlay.symbols_by_name.keys().collect::<BTreeSet<_>>() {
        if name.contains('(') || split_owner_member(name).is_none() {
            continue;
        }
        if !overlay.symbols_by_name[name]
            .iter()
            .any(|index| overlay.symbols[*index].owner_id.is_some())
        {
            continue;
        }
        let request = format!("{name}()");
        let old_answer = overlay
            .symbols_by_name
            .get(&request)
            .into_iter()
            .flatten()
            .map(|index| overlay.symbols[*index].id.clone())
            .collect::<BTreeSet<_>>();
        let row_answer = lookup(&request);
        assert_eq!(
            row_answer, old_answer,
            "exact parameter-list lookup: {request}"
        );
        assert!(
            row_answer.is_empty(),
            "unexpected parameter-list key: {request}"
        );
        parameter_probes.push((request, row_answer));
        break;
    }
    for request in ["reqwest.Client.delete()", "alloc.alloc.Global.allocate()"] {
        let row_answer = lookup(request);
        assert!(
            row_answer.is_empty(),
            "exact parameter-list lookup: {request}"
        );
        assert!(!overlay.symbols_by_name.contains_key(request));
        parameter_probes.push((request.to_owned(), row_answer));
    }
    format!(
        "parameter-list question: posted_stripped={stripped}, \
         posted_answer_changes={posted_answer_changes}, \
         alias_answer_changes={stripping_changes}; authored_signature_queries={}, \
         authored_signature_answer_changes={}, samples={:?}; \
         off-domain parameter probes={parameter_probes:?}",
        signature_queries.len(),
        signature_changes.len(),
        signature_changes.iter().take(8).collect::<Vec<_>>()
    )
}

fn check_companion_postings(
    connection: &Connection,
    active: &ResolvedActiveSemanticModels,
    failures: &mut Vec<String>,
) {
    let mut expected = Snapshot::new();
    let mut actual = Snapshot::new();
    for shard in &active.shards {
        let mut add = |family: &str, key: Vec<String>, record: Value| {
            put(
                &mut expected,
                family,
                key,
                (
                    &shard.manifest.content_sha256,
                    shard.descriptor.shard_id.as_str(),
                    record,
                ),
            );
        };
        if let Some(p) = shard.decoded().collection_flows() {
            for f in &p.flows {
                add("flows", vec![f.callable.clone()], json!(f));
            }
        }
        if let Some(p) = shard.decoded().conditional_type_refinements() {
            for f in &p.refinements {
                add("refinements", vec![f.payload.callable.clone()], json!(f));
            }
        }
        if let Some(p) = shard.decoded().deferred_yields() {
            for f in &p.yields {
                add(
                    "yields",
                    vec![f.factory.clone(), f.resume.clone(), f.handle_type.clone()],
                    json!(f),
                );
            }
        }
        if let Some(p) = shard.decoded().runtime_contracts() {
            add("contracts", vec![], json!(p));
        }
        if let Some(p) = shard.decoded().runtime_values() {
            add("values", vec![], json!(p));
            for (i, e) in p.exposures.iter().enumerate() {
                add(
                    "exposures",
                    vec![e.binding_name.clone()],
                    json!([i, e.exposure_id, e.binding_name]),
                );
            }
            for (i, b) in p.behaviors.iter().enumerate() {
                add(
                    "behaviors",
                    vec![b.exposure_id.clone(), b.container_member.clone()],
                    json!([i, b.exposure_id, b.container_member]),
                );
            }
        }
    }
    for (family, sql) in [
        ("flows", questions::ALL_COLLECTION_FLOWS),
        ("refinements", questions::ALL_CONDITIONAL_REFINEMENTS),
        ("yields", questions::ALL_DEFERRED_YIELDS),
        ("contracts", questions::ALL_RUNTIME_CONTRACTS),
        ("values", questions::ALL_RUNTIME_VALUES),
        ("exposures", questions::ALL_RUNTIME_EXPOSURES),
        ("behaviors", questions::ALL_RUNTIME_BEHAVIORS),
    ] {
        let mut statement = connection.prepare_cached(sql).unwrap();
        let rows = statement
            .query_map([], |row| {
                let (key, record) = match family {
                    "exposures" => {
                        let binding = row.get::<_, String>("binding_name")?;
                        (
                            vec![binding.clone()],
                            json!([
                                row.get::<_, i64>("exposure_ordinal")?,
                                row.get::<_, String>("exposure_id")?,
                                binding
                            ]),
                        )
                    }
                    "behaviors" => {
                        let exposure = row.get::<_, String>("exposure_id")?;
                        let member = row.get::<_, String>("container_member")?;
                        (
                            vec![exposure.clone(), member.clone()],
                            json!([row.get::<_, i64>("behavior_ordinal")?, exposure, member]),
                        )
                    }
                    _ => {
                        let record =
                            serde_json::from_str::<Value>(&row.get::<_, String>("record_json")?)
                                .unwrap();
                        let key = match family {
                            "flows" => vec![row.get::<_, String>("callable")?],
                            "refinements" => vec![row.get::<_, String>("callable")?],
                            "yields" => vec![
                                row.get::<_, String>("factory")?,
                                row.get::<_, String>("resume")?,
                                row.get::<_, String>("handle_type")?,
                            ],
                            _ => vec![],
                        };
                        (key, record)
                    }
                };
                Ok((
                    key,
                    row.get::<_, String>("manifest_digest")?,
                    row.get::<_, String>("shard_id")?,
                    record,
                ))
            })
            .unwrap();
        for row in rows {
            let (key, manifest, shard, record) = row.unwrap();
            put(&mut actual, family, key, (manifest, shard, record));
        }
    }
    compare("companion postings", &expected, &actual, failures);
    let mut keyed = Snapshot::new();
    for (family, key) in expected.keys() {
        let mut bindings = Vec::<(&str, String)>::new();
        let sql = match family.as_str() {
            "flows" | "refinements" => {
                bindings.push((":callable_ids", serde_json::to_string(&[&key[0]]).unwrap()));
                if family == "flows" {
                    questions::COLLECTION_FLOWS
                } else {
                    questions::CONDITIONAL_REFINEMENTS
                }
            }
            "yields" => {
                bindings.extend([
                    (":factory_ids", serde_json::to_string(&[&key[0]]).unwrap()),
                    (":resume", key[1].clone()),
                    (":handle_type", key[2].clone()),
                ]);
                questions::DEFERRED_YIELDS
            }
            "exposures" => {
                bindings.push((":binding", key[0].clone()));
                questions::RUNTIME_EXPOSURES
            }
            "behaviors" => {
                bindings.extend([
                    (":exposure", key[0].clone()),
                    (":container", key[1].clone()),
                ]);
                questions::RUNTIME_BEHAVIORS
            }
            "values" => questions::ALL_RUNTIME_VALUES,
            "contracts" => questions::ALL_RUNTIME_CONTRACTS,
            _ => unreachable!(),
        };
        let params = bindings
            .iter()
            .map(|(name, value)| (*name, value as &dyn rusqlite::ToSql))
            .collect::<Vec<_>>();
        let mut query = connection.prepare_cached(sql).unwrap();
        let rows = query
            .query_map(params.as_slice(), |row| {
                let record = match family.as_str() {
                    "exposures" => {
                        let value =
                            serde_json::from_str::<Value>(&row.get::<_, String>("exposure_json")?)
                                .unwrap();
                        json!([
                            row.get::<_, i64>("exposure_ordinal")?,
                            value["exposureId"],
                            value["bindingName"]
                        ])
                    }
                    "behaviors" => {
                        let value =
                            serde_json::from_str::<Value>(&row.get::<_, String>("behavior_json")?)
                                .unwrap();
                        json!([
                            row.get::<_, i64>("behavior_ordinal")?,
                            value["exposureId"],
                            value["containerMember"]
                        ])
                    }
                    _ => serde_json::from_str::<Value>(&row.get::<_, String>("record_json")?)
                        .unwrap(),
                };
                Ok((
                    row.get::<_, String>("manifest_digest")?,
                    row.get::<_, String>("shard_id")?,
                    record,
                ))
            })
            .unwrap();
        for row in rows {
            put(&mut keyed, family, key.clone(), row.unwrap());
        }
    }
    compare("keyed companion questions", &expected, &keyed, failures);
}

// In-crate and public packs only. Trimmed golden summary models run through
// the same harness in tests/suite_semantic/catalog_row_parity_corpus.rs,
// because crate tests must not read the private root corpus.
#[cfg(test)]
const GOLDEN_PACKS: &[&str] = &[
    "crates/bifrost-analysis/testdata/semantic-model-packs/declarations-v1.json",
    "crates/bifrost-analysis/testdata/semantic-model-packs/generator-rules-v1.json",
    "crates/bifrost-analysis/testdata/semantic-model-packs/procedure-summaries-v1.json",
    "semantic-packs/rust-codeql-parity/bifrost.rust-std-fs.json",
    "semantic-packs/rust-codeql-parity/bifrost.rust-std-process.json",
];

#[test]
fn lifecycle_claims_survive_catalog_row_and_decoded_readers() {
    use crate::analyzer::semantic_model::SourceFormat;
    use crate::analyzer::semantic_model::compiler::{CompilerOptions, compile_source};
    let source =
        include_bytes!("../../../../testdata/semantic-model-packs/lifecycle-coverage-v26.json");
    let pack = compile_source(SourceFormat::Json, source, &CompilerOptions::default()).unwrap();
    assert_pack_parity(&pack, "test-only lifecycle coverage carrier");
    let (active, reader) = catalog_fixture_active(std::slice::from_ref(&pack), "lifecycle claims");
    let decoded = &active.shards[0]
        .decoded()
        .payload()
        .procedure_summaries()
        .unwrap()[0];
    assert_eq!(decoded.subject_effects()[0].id, "release");
    assert_eq!(decoded.lifecycle_coverage()[0].witnesses, ["release"]);
    let key = crate::analyzer::semantic_model::ProcedureSummaryTargetKey {
        language: "java",
        path: "com/example/Resource.class",
        symbol: "Resource.close",
        has_receiver: true,
        parameter_count: 0,
    };
    let rows = metadata_only_active(&active, &reader).procedure_summaries_for(key);
    assert_eq!(rows.records.len(), 1);
    let installed = &rows.records[0].record;
    assert_eq!(installed.subject_effects(), decoded.subject_effects());
    assert_eq!(installed.lifecycle_coverage(), decoded.lifecycle_coverage());
}

#[test]
fn a_non_rust_pack_declaring_std_leaves_the_rust_root_undeclared() {
    use crate::analyzer::semantic_model::SourceFormat;
    use crate::analyzer::semantic_model::compiler::{CompilerOptions, compile_source};
    let source = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/rust_std_root_pack.json"
    ));
    let compile = |language: &str, ecosystem: &str, pack_id: &str| {
        let mut json: Value = serde_json::from_slice(source.as_slice()).unwrap();
        json["language"] = Value::from(language);
        json["ecosystem"] = Value::from(ecosystem);
        json["pack_id"] = Value::from(pack_id);
        compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&json).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap_or_else(|diagnostics| panic!("{pack_id}: {diagnostics:#?}"))
    };
    let (rust, rust_reader) =
        catalog_fixture_active(&[compile("rust", "cargo", "t.rust")], "rust-std");
    assert!(rust.declares_type_root("std"));
    assert!(metadata_only_active(&rust, &rust_reader).declares_type_root("std"));
    let (other, other_reader) =
        catalog_fixture_active(&[compile("java", "maven", "t.java")], "java-std");
    assert!(
        !other.declares_type_root("std"),
        "decoded index is Rust-only"
    );
    assert!(
        !metadata_only_active(&other, &other_reader).declares_type_root("std"),
        "catalog range is Rust-only"
    );
}

#[test]
fn receiverless_presence_memo_closed_and_open_questions() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use brokk_bifrost_resolution_api::active_models::FamilyPresence;
    use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen;
    use brokk_bifrost_store_api::model_catalog::{
        CatalogParam, CatalogReadError, CatalogRowError, CatalogRowReader, OwnedCatalogRows,
    };
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

    struct Probe {
        calls: AtomicUsize,
        failure: AtomicU8,
    }
    impl CatalogRowReader for Probe {
        fn row_error(&self, operation: &'static str, error: CatalogRowError) -> CatalogReadError {
            brokk_bifrost_store::analyzer::store::model_catalog::catalog_row_error(operation, error)
                .into()
        }
        fn owned_rows(
            &self,
            _: &str,
            _: &[(&str, CatalogParam<'_>)],
            _: &CancellationToken,
        ) -> Result<OwnedCatalogRows, CatalogReadError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            match self.failure.load(Ordering::Relaxed) {
                1 => return Err(CatalogError::FamilyOpen(FamilyOpen::jvm_cancelled()).into()),
                2 => {
                    return Err(
                        CatalogError::FamilyOpen(FamilyOpen::jvm("injected failure")).into(),
                    );
                }
                _ => {}
            }
            Ok(OwnedCatalogRows {
                columns: Vec::new(),
                rows: Vec::new(),
            })
        }
    }
    let mut source: Value = serde_json::from_slice(include_bytes!(
        "../../../../testdata/semantic-model-packs/procedure-summaries-v1.json"
    ))
    .unwrap();
    source["language"] = json!("rust");
    source["ecosystem"] = json!("cargo");
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (decoded, reader) = catalog_fixture_active(&[pack], "receiverless-presence");
    let rows = metadata_only_active(&decoded, &reader);
    let probe = Arc::new(Probe {
        calls: AtomicUsize::new(0),
        failure: AtomicU8::new(0),
    });
    let statements = Arc::new(AtomicUsize::new(0));
    let observed = statements.clone();
    let _trace = attach_listener(
        &reader.connection.lock().unwrap(),
        Arc::new(move |event| {
            if let ListenerEvent::Statement { .. } = event {
                observed.fetch_add(1, Ordering::Relaxed);
            }
        }),
    );
    let mut selected = rows.test_with_question_reader(probe.clone());
    let budget = RetentionBudget::for_test_capacity(64 * 1024);
    let region = budget.region("semantic_models.presence_memo", None);
    selected.attach_presence_memo(&region);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
    for (member, expected) in [
        ("wrapper", FamilyPresence::Present),
        ("missing", FamilyPresence::Absent),
    ] {
        let mut cold = None;
        for iteration in 0..2 {
            let scope =
                crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let before = probe.calls.load(Ordering::Relaxed);
            let sql_before = statements.load(Ordering::Relaxed);
            let (answer, receipt) = crate::analyzer::capture_query_reads(&analyzer, || {
                selected.has_receiverless_procedure_summary_member("rust", "com/acme/Flows", member)
            });
            assert_eq!(answer, expected);
            let delta = probe.calls.load(Ordering::Relaxed) - before;
            assert_eq!(delta, usize::from(iteration == 0));
            let sql_delta = statements.load(Ordering::Relaxed) - sql_before;
            if iteration == 0 {
                assert!(sql_delta > 0);
            } else {
                assert_eq!(sql_delta, 0);
            }
            let reads = (receipt.keys(), scope.captured_read_incompleteness());
            if let Some(cold) = &cold {
                assert_eq!(&reads, cold);
            } else {
                cold = Some(reads);
            }
        }
    }
    assert_eq!(region.stats().entries, 2);
    let mut other = selected.clone();
    other.active_model_set_hash = "different-selection".into();
    other.attach_presence_memo(&region);
    let before = probe.calls.load(Ordering::Relaxed);
    assert_eq!(
        other.has_receiverless_procedure_summary_member("rust", "com/acme/Flows", "missing"),
        FamilyPresence::Absent
    );
    assert_eq!(probe.calls.load(Ordering::Relaxed), before + 1);
    assert_eq!(region.stats().entries, 3);
    for (failure, open) in [
        (1, FamilyOpen::jvm_cancelled()),
        (2, FamilyOpen::jvm("injected failure")),
    ] {
        probe.failure.store(failure, Ordering::Relaxed);
        for _ in 0..2 {
            let before = probe.calls.load(Ordering::Relaxed);
            assert_eq!(
                selected.has_receiverless_procedure_summary_member(
                    "rust",
                    "com/acme/Flows.class",
                    "open"
                ),
                FamilyPresence::Open(open)
            );
            assert_eq!(probe.calls.load(Ordering::Relaxed), before + 1);
            assert_eq!(region.stats().entries, 3);
        }
    }
}

#[test]
fn row_backed_declares_type_root_memo_charges_owner_budget_and_releases_on_invalidate() {
    use crate::analyzer::semantic_model::SourceFormat;
    use crate::analyzer::semantic_model::compiler::{CompilerOptions, compile_source};
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    let source = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/rust_std_root_pack.json"
    ));
    let pack = compile_source(SourceFormat::Json, source, &CompilerOptions::default())
        .unwrap_or_else(|diagnostics| panic!("rust-std: {diagnostics:#?}"));
    let (rust, rust_reader) = catalog_fixture_active(&[pack], "rust-std-budget");
    let mut row_backed = (*metadata_only_active(&rust, &rust_reader)).clone();

    let budget = RetentionBudget::for_test_capacity(64 * 1024);
    let region = budget.region("semantic_models.presence_memo", None);
    row_backed.attach_presence_memo(&region);

    assert!(row_backed.declares_type_root("std"));
    assert!(!row_backed.declares_type_root("zzz"));
    let stats = region.stats();
    assert_eq!(stats.entries, 2);
    assert!(
        stats.accounted_bytes > 0,
        "cached type-root answers must charge the owner retention budget"
    );

    region.invalidate_all();
    region.run_pending_tasks();
    let cleared = region.stats();
    assert_eq!(cleared.entries, 0);
    assert_eq!(cleared.accounted_bytes, 0);

    // Dropping the region owner leaves the activation functional without
    // retaining uncharged entries.
    drop(region);
    assert!(row_backed.declares_type_root("std"));
    assert!(!row_backed.declares_type_root("zzz"));

    // A zero-capacity budget refuses admission while answers stay exact.
    let zero_budget = RetentionBudget::new(0);
    let zero_region = zero_budget.region("semantic_models.presence_memo", None);
    row_backed.attach_presence_memo(&zero_region);
    assert!(row_backed.declares_type_root("std"));
    assert!(!row_backed.declares_type_root("zzz"));
    let zero_stats = zero_region.stats();
    assert_eq!(zero_stats.entries, 0);
    assert_eq!(zero_stats.accounted_bytes, 0);
    assert!(zero_stats.refused_admissions >= 2);
}

#[test]
fn row_backed_declares_type_root_applies_declaration_guards() {
    use crate::analyzer::semantic_model::SourceFormat;
    use crate::analyzer::semantic_model::compiler::{CompilerOptions, compile_source};

    let source = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/rust_std_root_pack.json"
    ));

    // Case 1: every type under `std` is excluded by its target guard.
    let mut all_excluded_json: Value = serde_json::from_slice(source).unwrap();
    all_excluded_json["pack_id"] = json!("t.rust.guarded-only");
    all_excluded_json["shards"][0]["payload"]["types"][0]["guard"] =
        json!({"required_targets": ["windows"]});
    let all_excluded_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&all_excluded_json).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (mut excluded_active, excluded_reader) =
        catalog_fixture_active(&[all_excluded_pack], "rust-std-guarded-only");
    let mutable = Arc::get_mut(&mut excluded_active).unwrap();
    for shard in &mut mutable.shards {
        Arc::get_mut(&mut Arc::get_mut(shard).unwrap().metadata)
            .unwrap()
            .matched_evidence
            .target = Some("linux".into());
    }
    mutable.indexes = MatcherIndexes::build(
        &mutable.shards,
        SemanticModelRuntimeLimits::default(),
        &CancellationToken::new(),
        &mut mutable.activation_report().clone(),
    )
    .unwrap();
    assert!(
        !excluded_active.declares_type_root("std"),
        "decoded index excludes guarded std type on linux"
    );
    assert!(
        !metadata_only_active(&excluded_active, &excluded_reader).declares_type_root("std"),
        "row-backed TYPE_ROOT_PRESENT must also exclude guarded std type on linux"
    );

    // Case 2: first type in lexical name order (`std.a_win_only`) is excluded by
    // target guard, while a later type (`std.z_all`) is unguarded.
    let mut mixed_json: Value = serde_json::from_slice(source).unwrap();
    mixed_json["pack_id"] = json!("t.rust.guarded-mixed");
    let base_type = mixed_json["shards"][0]["payload"]["types"][0].clone();
    let mut excluded_first = base_type.clone();
    excluded_first["id"] = json!("std.a_win_only");
    excluded_first["name"] = json!("std.a_win_only");
    excluded_first["guard"] = json!({"required_targets": ["windows"]});
    let mut unguarded_second = base_type;
    unguarded_second["id"] = json!("std.z_all");
    unguarded_second["name"] = json!("std.z_all");
    mixed_json["shards"][0]["payload"]["types"] = json!([excluded_first, unguarded_second]);
    let mixed_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&mixed_json).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (mut mixed_active, mixed_reader) =
        catalog_fixture_active(&[mixed_pack], "rust-std-guarded-mixed");
    let mutable = Arc::get_mut(&mut mixed_active).unwrap();
    for shard in &mut mutable.shards {
        Arc::get_mut(&mut Arc::get_mut(shard).unwrap().metadata)
            .unwrap()
            .matched_evidence
            .target = Some("linux".into());
    }
    mutable.indexes = MatcherIndexes::build(
        &mutable.shards,
        SemanticModelRuntimeLimits::default(),
        &CancellationToken::new(),
        &mut mutable.activation_report().clone(),
    )
    .unwrap();
    assert!(
        mixed_active.declares_type_root("std"),
        "decoded index keeps unguarded std.z_all"
    );
    assert!(
        metadata_only_active(&mixed_active, &mixed_reader).declares_type_root("std"),
        "row-backed lookup must continue past an excluded LIMIT 1 witness to std.z_all"
    );

    // Case 3: mixed decoded + row-backed activation where the decoded shard's
    // lexicographically first type (`std.a_win_only`) is excluded by guard and
    // discarded by merged_question, while a second row-backed shard declares
    // unguarded `std.z_all`.
    let mut decoded_pack_json: Value = serde_json::from_slice(source).unwrap();
    decoded_pack_json["pack_id"] = json!("t.rust.mixed-decoded");
    decoded_pack_json["shards"][0]["payload"]["types"][0]["id"] = json!("std.a_win_only");
    decoded_pack_json["shards"][0]["payload"]["types"][0]["name"] = json!("std.a_win_only");
    decoded_pack_json["shards"][0]["payload"]["types"][0]["guard"] =
        json!({"required_targets": ["windows"]});
    let mut row_pack_json: Value = serde_json::from_slice(source).unwrap();
    row_pack_json["pack_id"] = json!("t.rust.mixed-row");
    row_pack_json["shards"][0]["payload"]["types"][0]["id"] = json!("std.z_all");
    row_pack_json["shards"][0]["payload"]["types"][0]["name"] = json!("std.z_all");
    let decoded_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&decoded_pack_json).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let row_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&row_pack_json).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (mut hybrid_active, hybrid_reader) =
        catalog_fixture_active(&[decoded_pack, row_pack], "rust-std-hybrid-decoded-row");
    let mutable = Arc::get_mut(&mut hybrid_active).unwrap();
    for (idx, shard) in mutable.shards.iter_mut().enumerate() {
        let shard_mut = Arc::get_mut(shard).unwrap();
        Arc::get_mut(&mut shard_mut.metadata)
            .unwrap()
            .matched_evidence
            .target = Some("linux".into());
        if idx == 1 {
            // Leave shard 0 decoded (excluded on linux) and shard 1 row-backed (unguarded).
            shard_mut.decoded = None;
        }
    }
    mutable.source_reader = Some(Arc::new(hybrid_reader));
    mutable.indexes = MatcherIndexes::build(
        &mutable.shards,
        SemanticModelRuntimeLimits::default(),
        &CancellationToken::new(),
        &mut mutable.activation_report().clone(),
    )
    .unwrap();
    assert!(
        hybrid_active.declares_type_root("std"),
        "mixed decoded+row-backed activation must not let a discarded decoded LIMIT 1 witness hide row-backed std.z_all"
    );
}

#[test]
fn catalog_row_index_parity_for_golden_packs() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::SourceFormat;
    use crate::analyzer::semantic_model::compiler::{CompilerOptions, compile_source};
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut packs = Vec::new();
    for path in GOLDEN_PACKS {
        eprintln!("parity fixture: {path}");
        let pack = compile_source(
            SourceFormat::Json,
            &std::fs::read(root.join(path)).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap_or_else(|diagnostics| panic!("{path}: {diagnostics:#?}"));
        assert_pack_parity(&pack, path);
        packs.push(pack);
    }
    assert_pack_set_parity(&packs, "mixed-public-packs");
}

/// Every branch of the result-contract name inventory filter: the decoded
/// `Completeness`/`normal_continuation_absent` test and the
/// `SUMMARY_CONTRACT_TARGETS_BY_SHARD` row query must select the same
/// summaries, and that set must be the expected one rather than merely equal.
/// The pack is Java because Go shards always stay decoded, so a Go pack never
/// reaches the row query.
#[test]
fn result_contract_name_inventory_selects_the_same_branches_from_rows() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{
        CompilerOptions, SEMANTIC_MODEL_LATEST_SUPPORTED_SCHEMA_VERSION, SourceFormat,
        compile_source,
    };
    let summary = |name: &str, completeness: &str, contracts: bool, absent: bool| {
        let mut summary = json!({
            "id": format!("summary.{}", name.to_ascii_lowercase()),
            "target": {
                "path": "com/acme/Fx.class",
                "symbol": format!("{name}(java.lang.String)"),
                "has_receiver": false,
                "parameter_count": 1
            },
            "completeness": completeness,
            "transfers": [],
        });
        if absent {
            summary["normal_continuation_absent"] = json!(true);
        } else {
            summary["transfers"] = json!([{
                "input": {"kind": "parameter", "ordinal": 0},
                "exit_kind": "normal",
                "output": {"kind": "normal_return"}
            }]);
        }
        if contracts {
            summary["normal_result_count"] = json!(1);
            summary["result_contracts"] = json!([{
                "result_ordinal": 0,
                "result_success_predicate": "non_null",
                "member_contracts": [{
                    "member": "Close",
                    "parameter_count": 0,
                    "completeness": "complete",
                    "preconditions": [],
                    "declared_effects": []
                }]
            }]);
        }
        summary
    };
    let source = json!({
        "schema_version": SEMANTIC_MODEL_LATEST_SUPPORTED_SCHEMA_VERSION,
        "pack_id": "fixture.java.result-contract-branches",
        "version": "1.0.0",
        "producer": {"name": "test-only", "version": "1.0.0"},
        "language": "java",
        "ecosystem": "maven",
        "compatibility": {"toolchains": []},
        "provenance": {"source": "synthetic", "revision": "test"},
        "license": "MIT",
        "completeness": "complete",
        "safety": {"generated_code_only": false, "review_required": false},
        "shards": [{
            "id": "fixture.java.result-contract-branches.summaries",
            "activation": [{}],
            "payload": {"kind": "procedure_summaries", "summaries": [
                summary("completeContracted", "complete", true, false),
                summary("completeEmpty", "complete", false, false),
                summary("partialReturning", "partial", false, false),
                summary("partialNonreturning", "partial", false, true),
                summary("fencedReturning", "fenced", false, false),
                summary("fencedNonreturning", "fenced", false, true),
            ]}
        }]
    });
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap_or_else(|diagnostics| panic!("{diagnostics:#?}"));
    assert_pack_parity(&pack, "result-contract-branches");

    let (decoded, reader) = catalog_fixture_active(&[pack], "result-contract-branches");
    let rows = metadata_only_active(&decoded, &reader);
    assert!(decoded.shards().iter().all(|shard| shard.decoded.is_some()));
    assert!(rows.shards().iter().all(|shard| shard.decoded.is_none()));
    let inventory = |active: &ResolvedActiveSemanticModels| {
        let family = active.result_contract_name_inventory();
        assert!(family.jvm_open.is_none());
        family
            .rows
            .into_iter()
            .map(|(language, member, has_receiver, _)| (language, member, has_receiver))
            .collect::<Vec<_>>()
    };
    // Canonical payload order sorts summaries by ID.
    let expected = ["completeContracted", "fencedReturning", "partialReturning"]
        .map(|name| ("java".to_owned(), name.to_owned(), false));
    assert_eq!(inventory(&decoded), expected, "decoded inventory");
    assert_eq!(inventory(&rows), expected, "row inventory");
}

#[test]
#[ignore = "operator supplies BIFROST_PARITY_BUNDLE pointing at a copied real release bundle"]
fn catalog_row_index_parity_for_real_bundle() {
    assert_catalog_row_index_parity(&real_bundle_packs(), "real-std-and-curated-rust");
}

#[cfg(test)]
fn real_bundle_packs() -> Vec<CompiledSemanticModelPack> {
    use crate::analyzer::semantic_model::artifact::CompiledShardArtifact;
    use crate::analyzer::semantic_model::decode_manifest;
    let root = std::env::var_os("BIFROST_PARITY_BUNDLE").expect("BIFROST_PARITY_BUNDLE");
    let root = Path::new(&root);
    let index: Value =
        serde_json::from_slice(&std::fs::read(root.join("index.json")).unwrap()).unwrap();
    let mut packs = Vec::new();
    for entry in index["packs"].as_array().unwrap() {
        let manifest_bytes =
            std::fs::read(root.join(entry["manifest"]["path"].as_str().unwrap())).unwrap();
        let manifest = decode_manifest(&manifest_bytes, &DecodeLimits::default()).unwrap();
        let shards = entry["shards"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| CompiledShardArtifact {
                descriptor: manifest
                    .shards
                    .iter()
                    .find(|d| d.shard_id == s["shard_id"].as_str().unwrap())
                    .unwrap()
                    .clone(),
                bytes: std::fs::read(root.join(s["asset"]["path"].as_str().unwrap())).unwrap(),
            })
            .collect();
        let pack = CompiledSemanticModelPack {
            manifest,
            manifest_bytes,
            shards,
        };
        packs.push(pack);
    }
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for path in GOLDEN_PACKS
        .iter()
        .filter(|path| path.starts_with("semantic-packs/rust-codeql-parity/"))
    {
        let pack = crate::analyzer::semantic_model::compile_source(
            crate::analyzer::semantic_model::SourceFormat::Json,
            &std::fs::read(repository.join(path)).unwrap(),
            &crate::analyzer::semantic_model::CompilerOptions::default(),
        )
        .unwrap();
        packs.push(pack);
    }
    packs
}

#[test]
fn catalog_full_ordered_selectors_preserve_activation_and_explanations() {
    use crate::analyzer::semantic_model::SourceFormat;
    use crate::analyzer::semantic_model::catalog::{DurablePackSource, DurablePackSourceKind};
    use crate::analyzer::semantic_model::compiler::{CompilerOptions, compile_source};
    use crate::analyzer::semantic_model::runtime::{
        strict_activation_match, strict_activation_mismatch_reason,
    };
    use crate::analyzer::semantic_model::{CatalogCoordinate, SemanticPackSelectorQuery};
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let version = semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
    let mut checked = 0;
    for path in GOLDEN_PACKS {
        let mut source: Value =
            serde_json::from_slice(&std::fs::read(root.join(path)).unwrap()).unwrap();
        if path.ends_with("/declarations-v1.json") {
            // Exercise multiple ordered selectors, including rows that reject
            // a selected evidence case. The on-disk golden pack is unchanged.
            let selectors = source["shards"][0]["activation"].as_array_mut().unwrap();
            let mut alternate = selectors[0].clone();
            alternate["targets"] = json!(["alternate-selector-target"]);
            alternate["configurations"] = json!(["alternate-selector-profile"]);
            selectors.push(alternate);
        }
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: path.to_string(),
                },
            )
            .unwrap();
        catalog
            .register_compiled_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::EphemeralWorkspace,
                    source_id: path.to_string(),
                },
            )
            .unwrap();
        let candidates = catalog
            .candidates(&SemanticPackSelectorQuery {
                verified_raw_artifacts: Vec::new(),
                production_input_digest: None,
                language: pack.manifest.language.clone(),
                ecosystem: pack.manifest.ecosystem.clone(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                artifact_sha256: None,
                bifrost_version: version.clone(),
            })
            .unwrap();
        assert_eq!(
            candidates.len(),
            pack.shards.len() * 2,
            "both publishing databases: {path}"
        );
        for candidate in candidates {
            let loaded = catalog.load_decoded_for_test(&candidate).unwrap();
            let reads = crate::analyzer::semantic_model::artifact::thread_shard_wire_read_count();
            let metadata = catalog.load_metadata_only_for_test(&candidate).unwrap();
            assert!(metadata.shard.is_none(), "metadata-only load: {path}");
            assert!(
                crate::analyzer::semantic_model::artifact::thread_shard_wire_read_count() - reads
                    <= 1,
                "metadata-only loading verifies at most once: {path}"
            );
            assert_eq!(metadata.manifest, loaded.manifest);
            assert_eq!(metadata.descriptor, loaded.descriptor);
            assert_eq!(metadata.selectors, loaded.selectors);
            assert_eq!(metadata.source_kind, loaded.source_kind);
            assert_eq!(metadata.source_id, loaded.source_id);
            assert_eq!(metadata.has_callable_values, loaded.has_callable_values);
            let header = loaded.decoded();
            assert_eq!(
                loaded.selectors,
                header.activation(),
                "full ordered selectors: {path}"
            );
            assert_eq!(loaded.descriptor.record_count, header.record_count() as u64);
            assert_eq!(loaded.descriptor.payload_kind, header.payload_kind());
            assert_eq!(loaded.descriptor.shard_id, header.shard_id());
            assert_eq!(loaded.manifest.safety, *header.safety());
            let mut cases = vec![Vec::new()];
            for selector in header.activation() {
                let coordinate =
                    |selector: &Option<crate::analyzer::semantic_model::NameSelector>| {
                        selector.as_ref().map(|selector| CatalogCoordinate {
                            name: selector.name.clone(),
                            version: Some(semver::Version::new(21, 0, 0)),
                        })
                    };
                let evidence = SemanticModelActivationEvidence {
            authored_block: None,
                    language: loaded.manifest.language.clone(),
                    ecosystem: loaded.manifest.ecosystem.clone(),
                    package: coordinate(&selector.package),
                    module: coordinate(&selector.module),
                    toolchain: coordinate(&selector.toolchain),
                    target: selector.targets.first().cloned(),
                    configuration: selector.configurations.first().cloned(),
                    production_input_digest: None,
verified_raw_artifacts: (selector.artifact_sha256.clone()).into_iter().map(|sha256: String| brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
                };
                cases.push(vec![evidence.clone()]);
                cases.push(vec![SemanticModelActivationEvidence {
                    authored_block: None,
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                    ..evidence.clone()
                }]);
                cases.push(vec![SemanticModelActivationEvidence {
            authored_block: None,
                    target: Some("nonmatching-target".into()),
                    configuration: Some("nonmatching-configuration".into()),
                    production_input_digest: None,
verified_raw_artifacts: (Some("ff".repeat(32))).into_iter().map(|sha256: String| brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference, brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar, &sha256)).collect(),
                    ..evidence
                }]);
            }
            for evidence in cases {
                let outcome = |selectors: &[_]| {
                    strict_activation_match(
                        &loaded.manifest,
                        selectors,
                        &evidence,
                        &version,
                        loaded.origin,
                    )
                    .map(|matched| {
                        (
                            matched.evidence_rank,
                            matched.matched_evidence,
                            matched.matching_evidence,
                            matched.matched_requirements,
                        )
                    })
                };
                assert_eq!(
                    outcome(&loaded.selectors),
                    outcome(header.activation()),
                    "strict activation: {path}"
                );
                assert_eq!(
                    strict_activation_mismatch_reason(
                        &loaded.manifest,
                        &loaded.selectors,
                        &evidence,
                        loaded.origin,
                    ),
                    strict_activation_mismatch_reason(
                        &loaded.manifest,
                        header.activation(),
                        &evidence,
                        loaded.origin,
                    ),
                    "explanation: {path}"
                );
                checked += 1;
            }
        }
    }
    assert!(
        checked > GOLDEN_PACKS.len() * 2,
        "both selector sources and evidence variants ran"
    );
}

/// Exercise the group driver on a live analyzer, including workspace-generated
/// owners and members. The source reader belongs to the selected active set.
pub fn assert_active_group_parity(
    analyzer: &dyn IAnalyzer,
    active: &ResolvedActiveSemanticModels,
) -> (usize, usize) {
    assert_group_parity_with_reader(
        analyzer,
        active,
        active
            .source_reader
            .as_deref()
            .expect("activated catalog reader"),
    )
}

fn assert_group_parity_with_reader(
    analyzer: &dyn IAnalyzer,
    active: &ResolvedActiveSemanticModels,
    reader: &dyn crate::analyzer::store::model_catalog::ActivationCatalogReader,
) -> (usize, usize) {
    let mut type_ids = BTreeSet::new();
    let mut member_ids = BTreeSet::new();
    let mut relation_ids = BTreeSet::new();
    for shard in &active.shards {
        if let Some((types, members, relations)) = shard.decoded().payload().declaration_facts() {
            type_ids.extend(
                types
                    .iter()
                    .filter(|r| !shard.guard_excludes(r.guard.as_ref()))
                    .map(|r| r.id.clone()),
            );
            member_ids.extend(
                members
                    .iter()
                    .filter(|r| !shard.guard_excludes(r.guard.as_ref()))
                    .map(|r| r.id.clone()),
            );
            relation_ids.extend(relations.iter().map(|r| r.id.clone()));
        }
    }
    let cancellation = CancellationToken::new();
    let ActivationDeclarations {
        symbols, relations, ..
    } = overlay_declarations(
        analyzer,
        active,
        &cancellation,
        type_ids.into_iter().collect(),
        member_ids.into_iter().collect(),
        relation_ids.into_iter().collect(),
    )
    .unwrap();
    let generated = generated_overlay_facts(analyzer, active, &cancellation).unwrap();
    composition::assert_group_parity(
        analyzer,
        active,
        reader,
        &symbols,
        &relations,
        &generated.symbols,
        &generated.relations,
    )
}

fn assert_active_keyed_parity(
    decoded: &ResolvedActiveSemanticModels,
    reader: &crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader,
) {
    use crate::analyzer::semantic_model::RuleTriggerKey;
    let rows = metadata_only_active(decoded, reader);
    fn single_reader_rows<R>(
        family: brokk_bifrost_store::analyzer::store::active_models::FamilyRows<R>,
    ) -> R {
        assert!(
            family.jvm_open.is_none(),
            "the parity oracle compares single-reader paths"
        );
        family.rows
    }
    fn records<T: Serialize>(
        records: Vec<crate::analyzer::semantic_model::ActivatedSemanticModelRecord<T>>,
    ) -> Vec<String> {
        payloads(records.into_iter().map(|r| r.into_parts()))
    }
    fn matched<T: Serialize>(
        label: &str,
        left: SemanticModelMatch<T>,
        right: SemanticModelMatch<T>,
    ) {
        assert_eq!(left.disposition, right.disposition, "{label}: disposition");
        assert_eq!(
            left.candidates_examined, right.candidates_examined,
            "{label}: candidates"
        );
        assert_eq!(
            left.fallback_candidates_examined, right.fallback_candidates_examined,
            "{label}: fallback candidates"
        );
        assert_eq!(
            records(left.records),
            records(right.records),
            "{label}: ordered records"
        );
    }
    fn payloads<T: Serialize>(
        records: impl Iterator<Item = (Arc<T>, Arc<ActiveSemanticModelShard>)>,
    ) -> Vec<String> {
        records
            .map(|(record, shard)| {
                canonical((
                    record,
                    &shard.manifest.content_sha256,
                    &shard.descriptor.shard_id,
                    shard.source_kind,
                    &shard.source_id,
                ))
            })
            .collect()
    }
    assert_eq!(
        single_reader_rows(decoded.result_contract_name_inventory())
            .into_iter()
            .collect::<Vec<_>>(),
        single_reader_rows(rows.result_contract_name_inventory())
            .into_iter()
            .collect::<Vec<_>>(),
        "result-contract name inventory"
    );
    let targets = |active: &ResolvedActiveSemanticModels| {
        let mut result = Vec::new();
        active
            .visit_procedure_summary_targets(|digest, language, targets| {
                result.push((
                    digest.to_owned(),
                    language.to_owned(),
                    targets
                        .map(|(id, target)| (id.to_owned(), target.clone()))
                        .collect::<Vec<_>>(),
                ));
            })
            .expect("the parity oracle compares single-reader paths");
        result
    };
    assert_eq!(
        targets(decoded),
        targets(&rows),
        "target census, including present-empty primary payloads"
    );
    assert_eq!(
        payloads(single_reader_rows(decoded.runtime_values()).into_iter()),
        payloads(single_reader_rows(rows.runtime_values()).into_iter()),
        "runtime values"
    );
    assert_eq!(
        payloads(single_reader_rows(decoded.runtime_contracts()).into_iter()),
        payloads(single_reader_rows(rows.runtime_contracts()).into_iter()),
        "runtime contracts"
    );
    assert_eq!(
        payloads(single_reader_rows(decoded.collection_flows()).into_iter()),
        payloads(single_reader_rows(rows.collection_flows()).into_iter()),
        "collection flows"
    );
    assert_eq!(
        payloads(single_reader_rows(decoded.deferred_yields()).into_iter()),
        payloads(single_reader_rows(rows.deferred_yields()).into_iter()),
        "deferred yields"
    );
    assert_eq!(
        records(
            single_reader_rows(decoded.generator_rules())
                .into_iter()
                .collect()
        ),
        records(
            single_reader_rows(rows.generator_rules())
                .into_iter()
                .collect()
        ),
        "generator inventory"
    );
    for (family, key, _) in decoded.indexes.parity_postings() {
        let label = format!("{family}: {key:?}");
        match family {
            "types_id" => {
                matched(
                    &label,
                    decoded.types_with_id(&key[0]),
                    rows.types_with_id(&key[0]),
                );
                assert_eq!(
                    records(
                        single_reader_rows(decoded.all_type_records_with_id(&key[0])).collect()
                    ),
                    records(single_reader_rows(rows.all_type_records_with_id(&key[0])).collect()),
                    "{label}: raw records"
                );
            }
            "types_name" => {
                matched(
                    &label,
                    decoded.types_named(&key[0]),
                    rows.types_named(&key[0]),
                );
                assert_eq!(
                    records(single_reader_rows(decoded.all_type_records_named(&key[0])).collect()),
                    records(single_reader_rows(rows.all_type_records_named(&key[0])).collect()),
                    "{label}: raw records"
                );
                let root = key[0]
                    .split_once('.')
                    .map_or(key[0].as_str(), |(root, _)| root);
                assert_eq!(
                    decoded.declares_type_root(root),
                    rows.declares_type_root(root),
                    "{label}: root {root}"
                );
                assert!(!decoded.declares_type_root("absent_root_13601"));
                assert!(!rows.declares_type_root("absent_root_13601"));
            }
            "members_id" => {
                matched(
                    &label,
                    decoded.members_with_id(&key[0]),
                    rows.members_with_id(&key[0]),
                );
                assert_eq!(
                    records(
                        single_reader_rows(decoded.all_member_records_with_id(&key[0])).collect()
                    ),
                    records(single_reader_rows(rows.all_member_records_with_id(&key[0])).collect()),
                    "{label}: raw records"
                );
            }
            "members_owner_name" => matched(
                &label,
                decoded.members_named(&key[0], &key[1]),
                rows.members_named(&key[0], &key[1]),
            ),
            "relations_id" => matched(
                &label,
                decoded.relations_with_id(&key[0]),
                rows.relations_with_id(&key[0]),
            ),
            "relations_from" => matched(
                &label,
                decoded.relations_from(&key[0]),
                rows.relations_from(&key[0]),
            ),
            "relations_to" => matched(
                &label,
                decoded.relations_to(&key[0]),
                rows.relations_to(&key[0]),
            ),
            "rules_id" => matched(
                &label,
                decoded.rules_with_id(&key[0]),
                rows.rules_with_id(&key[0]),
            ),
            "rules_call" | "rules_construct" | "rules_annotation" | "rules_macro"
            | "rules_generator" | "rules_owner" => {
                let trigger = || match family {
                    "rules_call" => RuleTriggerKey::ResolvedCall {
                        owner: &key[0],
                        name: &key[1],
                    },
                    "rules_construct" => RuleTriggerKey::LanguageConstruct(&key[0]),
                    "rules_annotation" => RuleTriggerKey::Annotation(&key[0]),
                    "rules_macro" => RuleTriggerKey::MacroInvocation(&key[0]),
                    "rules_generator" => RuleTriggerKey::GeneratorInvocation(&key[0]),
                    "rules_owner" => RuleTriggerKey::ResolvedOwner(&key[0]),
                    _ => unreachable!(),
                };
                matched(
                    &label,
                    decoded.rules_for("jvm", trigger()),
                    rows.rules_for("jvm", trigger()),
                );
            }
            _ => {}
        }
    }
    matched(
        "missing type",
        decoded.types_with_id("not.in.this.pack"),
        rows.types_with_id("not.in.this.pack"),
    );
    matched(
        "missing member",
        decoded.members_with_id("not.in.this.pack"),
        rows.members_with_id("not.in.this.pack"),
    );
    for (shard, row_shard) in decoded.shards.iter().zip(&rows.shards) {
        if let Some(summaries) = shard.decoded().payload().procedure_summaries() {
            assert_eq!(
                decoded.procedure_summary_shard_order(shard),
                rows.procedure_summary_shard_order(row_shard)
            );
            for summary in summaries {
                use crate::analyzer::semantic_model::{
                    ProcedureSummaryDeclarationKey, ProcedureSummaryMemberKey,
                    ProcedureSummaryTargetKey,
                };
                let target = &summary.target;
                let key = ProcedureSummaryTargetKey {
                    language: &shard.manifest.language,
                    path: &target.path,
                    symbol: &target.symbol,
                    has_receiver: target.has_receiver,
                    parameter_count: target.parameter_count,
                };
                summary_match(
                    "exact target",
                    decoded.procedure_summaries_for(key),
                    rows.procedure_summaries_for(key),
                );
                if let Some((owner, member)) =
                    crate::analyzer::semantic::oracle::dispatch::authored_procedure_target_identity(
                        &target.path,
                        &target.symbol,
                    )
                {
                    let mut counts = BTreeSet::from([0, target.parameter_count]);
                    if let Some(next) = target.parameter_count.checked_add(1) {
                        counts.insert(next);
                    }
                    for count in counts {
                        let key = ProcedureSummaryMemberKey::new(
                            &shard.manifest.language,
                            &owner,
                            member,
                            target.has_receiver,
                            count,
                        );
                        summary_match(
                            "member",
                            decoded.procedure_summaries_for_member(key),
                            rows.procedure_summaries_for_member(key),
                        );
                        if let Some(language) =
                            Language::from_config_label(&shard.manifest.language)
                        {
                            let external = crate::analyzer::semantic::oracle::dispatch::UnmaterializedExternalTarget::new_modeled(
                                &*owner,
                                member,
                                crate::analyzer::semantic::ids::SemanticLanguage::Standard(language),
                                count,
                                target.has_receiver,
                            ).expect("authored summary target has a modeled locator");
                            summary_match(
                                "external target",
                                decoded.procedure_summaries_for_external_target(&external),
                                rows.procedure_summaries_for_external_target(&external),
                            );
                            summary_match(
                                "selected JDK requires resolver-owned evidence",
                                decoded.procedure_summaries_for_selected_jdk_artifact(&external),
                                rows.procedure_summaries_for_selected_jdk_artifact(&external),
                            );
                        }
                        assert_eq!(
                            decoded.has_normal_return_type_refinement_candidate(
                                &shard.manifest.language,
                                member,
                                target.has_receiver,
                                count
                            ),
                            rows.has_normal_return_type_refinement_candidate(
                                &shard.manifest.language,
                                member,
                                target.has_receiver,
                                count
                            ),
                            "return refinement hint"
                        );
                        assert_eq!(
                            decoded.proves_normal_continuation_absent(key),
                            rows.proves_normal_continuation_absent(key),
                            "absence proof"
                        );
                        assert_eq!(
                            decoded.normal_continuation_absence_candidate_owners(
                                &shard.manifest.language,
                                member,
                                target.has_receiver
                            ),
                            rows.normal_continuation_absence_candidate_owners(
                                &shard.manifest.language,
                                member,
                                target.has_receiver
                            ),
                            "absence candidate owners"
                        );
                        assert_eq!(
                            decoded.has_normal_continuation_absence_candidates(
                                &shard.manifest.language
                            ),
                            rows.has_normal_continuation_absence_candidates(
                                &shard.manifest.language
                            ),
                            "absence language hint"
                        );
                        assert_eq!(
                            decoded.has_receiverless_procedure_summary_member(
                                &shard.manifest.language,
                                &owner,
                                member
                            ),
                            rows.has_receiverless_procedure_summary_member(
                                &shard.manifest.language,
                                &owner,
                                member
                            ),
                            "receiverless hint"
                        );
                        let key = ProcedureSummaryDeclarationKey::new(
                            &shard.manifest.language,
                            &target.path,
                            member,
                            target.has_receiver,
                            count,
                        );
                        summary_match(
                            "declaration",
                            decoded.procedure_summaries_for_declaration(key),
                            rows.procedure_summaries_for_declaration(key),
                        );
                    }
                }
                assert_eq!(
                    decoded.procedure_summary_family(shard, [summary.id.as_str()]),
                    rows.procedure_summary_family(row_shard, [summary.id.as_str()])
                );
            }
        }
    }
}

fn summary_match(
    label: &str,
    left: crate::analyzer::semantic_model::runtime::ProcedureSummaryMatch,
    right: crate::analyzer::semantic_model::runtime::ProcedureSummaryMatch,
) {
    assert_eq!(
        left.applicability, right.applicability,
        "{label}: applicability"
    );
    assert_eq!(left.disposition, right.disposition, "{label}: disposition");
    assert_eq!(
        left.candidates_examined, right.candidates_examined,
        "{label}: candidates"
    );
    assert_eq!(
        left.fallback_candidates_examined, right.fallback_candidates_examined,
        "{label}: fallback candidates"
    );
    assert_eq!(
        left.records.len(),
        right.records.len(),
        "{label}: selected count"
    );
    for (left, right) in left.records.iter().zip(&right.records) {
        assert_eq!(left.record, right.record, "{label}: ordered summary");
        assert_eq!(
            left.actual_to_formal, right.actual_to_formal,
            "{label}: formal mapping"
        );
        assert_eq!(
            left.matched_owner_identity, right.matched_owner_identity,
            "{label}: owner"
        );
        assert_eq!(
            left.matched_target_locator, right.matched_target_locator,
            "{label}: locator"
        );
        assert_eq!(
            left.matched_call_arguments, right.matched_call_arguments,
            "{label}: arguments"
        );
        assert_eq!(
            left.shard.manifest.content_sha256, right.shard.manifest.content_sha256,
            "{label}: manifest"
        );
        assert_eq!(
            left.shard.descriptor.shard_id, right.shard.descriptor.shard_id,
            "{label}: shard"
        );
    }
}

#[doc(hidden)]
pub fn metadata_only_active(
    decoded: &ResolvedActiveSemanticModels,
    reader: &crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader,
) -> Arc<ResolvedActiveSemanticModels> {
    metadata_only_active_with_reader(decoded, Arc::new(reader.clone()))
}

#[doc(hidden)]
pub fn metadata_only_active_with_reader(
    decoded: &ResolvedActiveSemanticModels,
    reader: Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
) -> Arc<ResolvedActiveSemanticModels> {
    let mut rows = active(
        decoded
            .shards
            .iter()
            .map(|shard| ActiveSemanticModelShard {
                metadata: Arc::clone(&shard.metadata),
                decoded: if crate::analyzer::semantic_model::runtime::row_backing_language_supported_in_m2(&shard.manifest.language) {
                    None
                } else { shard.decoded.clone() },
            })
            .collect(),
    );
    rows.set_report_for_test(decoded.activation_report().clone());
    rows.active_model_set_hash = decoded.active_model_set_hash.clone();
    rows.extraction_gaps = decoded.extraction_gaps.clone();
    rows.extraction_gaps_by_declaration = decoded.extraction_gaps_by_declaration.clone();
    rows.packs_naming_every_loss = decoded.packs_naming_every_loss.clone();
    rows.packs_requiring_loss_receipt = decoded.packs_requiring_loss_receipt.clone();
    {
        let installed_source: Option<
            Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
        > = Some(Arc::new(
            crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                Arc::clone(&reader)
                    as Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
                &rows.active_model_set_hash,
            ),
        ));
        rows.install_request_source(installed_source).unwrap();
    };
    rows.source_reader = Some(reader);
    eprintln!(
        "entry backing: row_backed_shards={}, decoded_shards={}",
        rows.shards
            .iter()
            .filter(|shard| shard.decoded.is_none())
            .count(),
        rows.shards
            .iter()
            .filter(|shard| shard.decoded.is_some())
            .count()
    );
    Arc::new(rows)
}

#[cfg(test)]
#[test]
fn constructor_index_limits_match_for_large_decoded_and_row_backings() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::{
        owner_constructor_family_confined, provider_hierarchy_owners,
    };

    // 70,000 short postings crossed the former SQL-only transport allowance,
    // although 35,000 distinct owners and all postings fit semantic limits.
    // The second case exceeds the shared 65,536 distinct-owner limit.
    for (count, repeated_owners, should_fit) in [(70_000usize, true, true), (65_537, false, false)]
    {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut source);
        let payload = &mut source["shards"][0]["payload"];
        let owner_count = if repeated_owners { count / 2 } else { count };
        let types = payload["types"].as_array_mut().unwrap();
        types.extend((1..owner_count).map(|number| json!({
            "id":format!("type.synthetic.{number}"), "name":format!("com.acme.Synthetic{number}"),
            "type_kind":"class", "visibility":"public",
            "locator":{"kind":"artifact", "path":"fixture.class", "symbol":format!("com.acme.Synthetic{number}")}
        })));
        payload["members"] = Value::Array((0..count).map(|i| {
            let number = if repeated_owners { i / 2 } else { i };
            let owner = if number == 0 { "type.widget".to_owned() } else { format!("type.synthetic.{number}") };
            json!({"id":format!("member.synthetic.{i}"), "owner":owner, "name":"create", "member_kind":"constructor", "visibility":"public", "locator":{"kind":"artifact", "path":"fixture.class", "symbol":"create"}})
        }).collect());
        payload["relations"] = json!([]);
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (mut decoded, reader) = catalog_fixture_active(&[pack], "constructor-limit-parity");
        let mut rows = metadata_only_active(&decoded, &reader);
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        let region = budget.region_with_byte_cap("test.constructor-limit-parity", 32 * 1024 * 1024);
        Arc::get_mut(&mut decoded)
            .unwrap()
            .attach_constructor_index(&region);
        Arc::get_mut(&mut rows)
            .unwrap()
            .attach_constructor_index(&region);
        let provider = decoded.shards[0].inventory_provider_id();
        for active in [&*decoded, &*rows] {
            let owner = provider_hierarchy_owners(active, &provider, "type.widget", "java")
                .unwrap()
                .remove(0);
            let result =
                owner_constructor_family_confined(active, &owner, &CancellationToken::new());
            if should_fit {
                assert!(result.unwrap());
                assert_eq!(
                    active.constructor_index_postings_for_test(&owner),
                    Some(count)
                );
            } else {
                assert!(result.is_err(), "over-limit inventory must remain open");
            }
        }
    }
}

#[cfg(test)]
#[test]
fn constructor_index_counts_projected_and_private_postings_once() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::{
        owner_constructor_family_confined, provider_hierarchy_owners,
    };

    for visible_count in [1, 2] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut source);
        let payload = &mut source["shards"][0]["payload"];
        let mut constructor = payload["members"][0].clone();
        constructor["member_kind"] = json!("constructor");
        let mut visible_members = Vec::new();
        for index in 0..visible_count {
            let mut member = constructor.clone();
            member["id"] = json!(format!("member.visible.{index}"));
            member["owner"] = json!("type.widget");
            if index == 0 {
                member["guard"] = json!({"required_targets": ["windows"]});
            }
            visible_members.push(member);
        }
        let inventory = |members: Vec<Value>| {
            json!({
                "callables_complete": true, "values_complete": true, "types_complete": true,
                "supertypes_complete": true, "supertypes": [], "nested_types": [], "additional_members": members
            })
        };
        let mut hidden = payload["types"][0].clone();
        hidden["id"] = json!("type.hidden");
        hidden["name"] = json!("com.acme.Hidden");
        hidden["visibility"] = json!("private");
        hidden["aliases"] = json!([]);
        hidden["extension_surfaces"] = json!([]);
        hidden["hierarchy"] = json!([]);
        hidden["jvm_hierarchy_only"] = json!({"module":"java.base", "package":"com.acme", "enclosing":[], "declaration":"type.hidden"});
        let mut private_extra = constructor.clone();
        private_extra["id"] = json!("member.hidden.extra");
        private_extra["owner"] = json!("type.hidden");
        hidden["jvm_inventory"] = inventory(vec![private_extra]);
        payload["types"][0]["hierarchy"] =
            json!([{"hierarchy_kind":"extends", "target":{"kind":"declared", "id":"type.hidden"}}]);
        payload["types"][0]["jvm_inventory"] = inventory(visible_members);
        payload["types"].as_array_mut().unwrap().push(hidden);
        constructor["id"] = json!("member.hidden.raw");
        constructor["owner"] = json!("type.hidden");
        payload["members"] = json!([constructor]);
        payload["relations"] = json!([]);
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (mut decoded, reader) = catalog_fixture_active(&[pack], "constructor-posting-count");
        let mut rows = metadata_only_active(&decoded, &reader);
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        let region =
            budget.region_with_byte_cap("test.constructor-posting-count", 32 * 1024 * 1024);
        Arc::get_mut(&mut decoded)
            .unwrap()
            .attach_constructor_index(&region);
        Arc::get_mut(&mut rows)
            .unwrap()
            .attach_constructor_index(&region);
        let provider = decoded.shards[0].inventory_provider_id();
        for active in [&*decoded, &*rows] {
            let owner = provider_hierarchy_owners(active, &provider, "type.widget", "java")
                .unwrap()
                .remove(0);
            assert!(
                !owner_constructor_family_confined(active, &owner, &CancellationToken::new())
                    .unwrap()
            );
            assert_eq!(
                active.constructor_index_postings_for_test(&owner),
                Some(visible_count + 2)
            );
        }
    }
}

#[cfg(test)]
#[test]
fn constructor_request_owned_refuses_unsealed_through_activation_source() {
    use crate::analyzer::semantic_model::runtime::FamilyOpen;
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::{
        owner_constructor_family_confined, provider_hierarchy_owners,
    };
    use brokk_bifrost_resolution_api::model_catalog::{
        CatalogPackSourceKind, CatalogRowReader, ReaderBinding, RequestRowReader,
        RequestRowReaderSource,
    };

    struct ForgedSource {
        reader: Arc<dyn CatalogRowReader + Send + Sync>,
        provider: String,
        certified: bool,
    }
    impl std::fmt::Debug for ForgedSource {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ForgedSource").finish_non_exhaustive()
        }
    }
    impl RequestRowReaderSource for ForgedSource {
        fn reads_through_activation(&self) -> bool {
            true
        }
        fn jvm_reader(
            &self,
            _: &ResolvedActiveSemanticModels,
        ) -> Result<RequestRowReader, FamilyOpen> {
            Ok(RequestRowReader {
                derivation_extension: Default::default(),
                certified_providers: if self.certified {
                    [self.provider.clone()].into_iter().collect()
                } else {
                    Default::default()
                },
                uncertified_providers: Default::default(),
                inventory_generation: Some(0),
                inventory_clock: None,
                reader: Arc::clone(&self.reader),
                binding: ReaderBinding([0; 32]),
            })
        }
    }

    for (certified, mismatch) in [(false, false), (true, false), (true, true)] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut source);
        source["shards"][0]["payload"]["members"][0]["member_kind"] = json!("constructor");
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, reader) = catalog_fixture_active(&[pack], "constructor-unsealed-reader");
        let mut rows = metadata_only_active(&decoded, &reader);
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        let region =
            budget.region_with_byte_cap("test.constructor-unsealed-reader", 32 * 1024 * 1024);
        let active = Arc::get_mut(&mut rows).unwrap();
        for shard in &mut active.shards {
            let shard = Arc::get_mut(shard).unwrap();
            Arc::make_mut(&mut shard.metadata).source_kind = CatalogPackSourceKind::Installed;
        }
        let provider = active.shards[0].inventory_provider_id();
        let source_reader: Arc<dyn CatalogRowReader + Send + Sync> = if mismatch {
            Arc::new(reader.clone())
        } else {
            active.source_reader.as_ref().unwrap().clone()
        };
        active
            .install_request_source(Some(Arc::new(ForgedSource {
                reader: source_reader,
                provider: provider.clone(),
                certified,
            })))
            .unwrap();
        active.attach_constructor_index(&region);
        let owner = provider_hierarchy_owners(active, &provider, "type.widget", "java")
            .unwrap()
            .remove(0);
        assert!(
            owner_constructor_family_confined(active, &owner, &CancellationToken::new()).is_err(),
            "uncertified or unsealed fields cannot authorize a proof (certified={certified}, mismatch={mismatch})"
        );
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(
            owner_constructor_family_confined(active, &owner, &cancelled)
                .unwrap_err()
                .is_cancellation()
        );
    }
}

#[cfg(test)]
#[test]
fn constructor_index_refused_admission_returns_verified_result_and_recomputes() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use brokk_bifrost_resolution_api::active_models::{
        owner_constructor_family_confined, provider_hierarchy_owners,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    for guarded in [false, true] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut source);
        let member = &mut source["shards"][0]["payload"]["members"][0];
        member["member_kind"] = json!("constructor");
        if guarded {
            member["guard"] = json!({"required_targets": ["windows"]});
        }
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (mut decoded, reader) =
            catalog_fixture_active(&[pack], "constructor-refused-admission");
        let mut rows = metadata_only_active(&decoded, &reader);
        let provider = rows.shards[0].inventory_provider_id();
        let owner = provider_hierarchy_owners(&rows, &provider, "type.widget", "java")
            .unwrap()
            .remove(0);
        let token = CancellationToken::new();
        assert!(
            owner_constructor_family_confined(&rows, &owner, &token).is_err(),
            "genuinely cacheless remains open"
        );
        let zero_budget =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(0);
        let zero_region = zero_budget.region_with_byte_cap("test.constructor-refusal", 1);
        Arc::get_mut(&mut rows)
            .unwrap()
            .attach_constructor_index(&zero_region);
        Arc::get_mut(&mut decoded)
            .unwrap()
            .attach_constructor_index(&zero_region);
        let decoded_owner = provider_hierarchy_owners(&decoded, &provider, "type.widget", "java")
            .unwrap()
            .remove(0);
        for _ in 0..2 {
            assert_eq!(
                owner_constructor_family_confined(&decoded, &decoded_owner, &token).unwrap(),
                !guarded
            );
            assert!(
                decoded
                    .constructor_index_postings_for_test(&decoded_owner)
                    .is_none()
            );
        }
        let scans = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&scans);
        let _trace = attach_listener(
            &reader.connection.lock().unwrap(),
            Arc::new(move |event: ListenerEvent<'_>| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                    && sql.contains("owner_bytes")
                    && sql.contains("member_json")
                {
                    observed.fetch_add(1, Ordering::Relaxed);
                }
            }),
        );
        for attempt in 1..=2 {
            assert_eq!(
                owner_constructor_family_confined(&rows, &owner, &token).unwrap(),
                !guarded
            );
            assert_eq!(
                scans.load(Ordering::Relaxed),
                attempt,
                "refusal must recompute"
            );
        }
        assert!(zero_region.stats().refused_admissions >= 4);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(
            owner_constructor_family_confined(&rows, &owner, &cancelled)
                .unwrap_err()
                .is_cancellation()
        );
        assert_eq!(scans.load(Ordering::Relaxed), 2);
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        let region =
            budget.region_with_byte_cap("test.constructor-refusal-retry", 32 * 1024 * 1024);
        Arc::get_mut(&mut rows)
            .unwrap()
            .attach_constructor_index(&region);
        assert_eq!(
            owner_constructor_family_confined(&rows, &owner, &token).unwrap(),
            !guarded
        );
        assert_eq!(
            owner_constructor_family_confined(&rows, &owner, &token).unwrap(),
            !guarded
        );
        assert_eq!(
            scans.load(Ordering::Relaxed),
            3,
            "admitted retry should be reused"
        );
    }
}

#[cfg(test)]
#[test]
fn constructor_index_cold_flight_waiters_retry_and_cancel_independently() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use brokk_bifrost_resolution_api::active_models::{
        owner_constructor_family_confined, provider_hierarchy_owners,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    for mode in ["both", "cancel-waiter", "cancel-builder"] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut source);
        source["shards"][0]["payload"]["members"][0]["member_kind"] = json!("constructor");
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, reader) = catalog_fixture_active(&[pack], "constructor-flight");
        let mut rows = metadata_only_active(&decoded, &reader);
        let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
        let region = budget.region_with_byte_cap("test.constructor-flight", 32 * 1024 * 1024);
        Arc::get_mut(&mut rows)
            .unwrap()
            .attach_constructor_index(&region);
        let provider = rows.shards[0].inventory_provider_id();
        let owner = provider_hierarchy_owners(&rows, &provider, "type.widget", "java")
            .unwrap()
            .remove(0);
        let counts = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&counts);
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let observer_gate = Arc::clone(&gate);
        let (entered, started) = std::sync::mpsc::channel();
        let _trace = attach_listener(
            &reader.connection.lock().unwrap(),
            Arc::new(move |event: ListenerEvent<'_>| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                    && sql.contains("owner_bytes")
                    && sql.contains("member_json")
                    && observed.fetch_add(1, Ordering::SeqCst) == 0
                {
                    let _ = entered.send(());
                    let (lock, changed) = &*observer_gate;
                    let mut released = lock.lock().unwrap();
                    while !*released {
                        released = changed.wait(released).unwrap();
                    }
                }
            }),
        );
        let builder_token = CancellationToken::new();
        let waiter_token = CancellationToken::new();
        std::thread::scope(|scope| {
            struct ReleaseOnDrop(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
            impl Drop for ReleaseOnDrop {
                fn drop(&mut self) {
                    let (lock, changed) = &*self.0;
                    *lock.lock().unwrap_or_else(|error| error.into_inner()) = true;
                    changed.notify_all();
                }
            }
            let _release = ReleaseOnDrop(Arc::clone(&gate));
            let builder =
                scope.spawn(|| owner_constructor_family_confined(&rows, &owner, &builder_token));
            started
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("cold SQL must start");
            let waiter =
                scope.spawn(|| owner_constructor_family_confined(&rows, &owner, &waiter_token));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while rows.constructor_index_waiters_for_test() == 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "waiter must join cold flight"
                );
                std::thread::yield_now();
            }
            if mode == "cancel-builder" {
                builder_token.cancel();
            }
            if mode == "cancel-waiter" {
                waiter_token.cancel();
                assert!(waiter.join().unwrap().unwrap_err().is_cancellation());
                let (lock, changed) = &*gate;
                *lock.lock().unwrap() = true;
                changed.notify_all();
                assert!(builder.join().unwrap().unwrap());
            } else {
                let (lock, changed) = &*gate;
                *lock.lock().unwrap() = true;
                changed.notify_all();
                let result = builder.join().unwrap();
                if mode == "cancel-builder" {
                    assert!(result.unwrap_err().is_cancellation());
                } else {
                    assert!(result.unwrap());
                }
                assert!(waiter.join().unwrap().unwrap());
            }
        });
        let expected_scans = if mode == "cancel-builder" { 2 } else { 1 };
        assert_eq!(counts.load(Ordering::SeqCst), expected_scans, "{mode}");
        assert!(
            owner_constructor_family_confined(&rows, &owner, &CancellationToken::new()).unwrap()
        );
        assert_eq!(
            counts.load(Ordering::SeqCst),
            expected_scans,
            "{mode} warm lookup"
        );
    }
}

#[cfg(test)]
#[test]
fn constructor_index_reuses_one_scan_for_distinct_owners_and_rebuilds_after_eviction() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use brokk_bifrost_resolution_api::active_models::{
        owner_constructor_family_confined, provider_hierarchy_owners,
    };

    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    upgrade_v48_fixture(&mut source);
    let payload = &mut source["shards"][0]["payload"];
    let mut second = payload["types"][0].clone();
    second["id"] = json!("type.second");
    second["name"] = json!("com.acme.Second");
    second["aliases"] = json!([]);
    payload["types"].as_array_mut().unwrap().push(second);
    let mut first_member = payload["members"][0].clone();
    first_member["member_kind"] = json!("constructor");
    let mut second_member = first_member.clone();
    second_member["id"] = json!("member.second.constructor");
    second_member["owner"] = json!("type.second");
    payload["members"] = json!([first_member, second_member]);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (decoded, reader) = catalog_fixture_active(&[pack], "constructor-index");
    let mut rows = metadata_only_active(&decoded, &reader);
    let provider = rows.shards[0].inventory_provider_id();
    let first = provider_hierarchy_owners(&rows, &provider, "type.widget", "java")
        .unwrap()
        .remove(0);
    let second = provider_hierarchy_owners(&rows, &provider, "type.second", "java")
        .unwrap()
        .remove(0);
    let token = CancellationToken::new();
    assert!(owner_constructor_family_confined(&rows, &first, &token).is_err());
    let zero_budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(0);
    let zero_region = zero_budget.region_with_byte_cap("test.constructor-index-refused", 1);
    Arc::get_mut(&mut rows)
        .unwrap()
        .attach_constructor_index(&zero_region);
    assert!(owner_constructor_family_confined(&rows, &first, &token).unwrap());
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
    let region = budget.region_with_byte_cap("test.constructor-index", 32 * 1024 * 1024);
    Arc::get_mut(&mut rows)
        .unwrap()
        .attach_constructor_index(&region);
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = Arc::clone(&count);
    let _trace = attach_listener(
        &reader.connection.lock().unwrap(),
        Arc::new(move |event: ListenerEvent<'_>| {
            if let ListenerEvent::Statement { sql: Some(sql), .. } = event
                && sql.contains("owner_bytes")
                && sql.contains("member_json")
            {
                observed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }),
    );
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(owner_constructor_family_confined(&rows, &first, &cancelled).is_err());
    assert!(owner_constructor_family_confined(&rows, &first, &token).unwrap());
    assert!(owner_constructor_family_confined(&rows, &second, &token).unwrap());
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert!(owner_constructor_family_confined(&rows, &second, &cancelled).is_err());
    region.invalidate_all();
    assert!(owner_constructor_family_confined(&rows, &second, &token).unwrap());
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 2);
    Arc::get_mut(&mut rows).unwrap().source_reader = Some(Arc::new(reader.clone()));
    assert!(owner_constructor_family_confined(&rows, &first, &token).unwrap());
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 3);
}

#[cfg(test)]
#[test]
fn guarded_constructor_question_preserves_guards_across_backings() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::{
        owner_constructor_family_confined, provider_hierarchy_owners,
    };
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
    let region = budget.region_with_byte_cap("test.constructor_index", 32 * 1024 * 1024);
    for hidden in [false, true] {
        for additional in [false, true] {
            for guarded in [false, true] {
                let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/testdata/semantic-model-packs/declarations-v1.json"
                )))
                .unwrap();
                upgrade_v48_fixture(&mut source);
                let payload = &mut source["shards"][0]["payload"];
                if hidden {
                    payload["types"][0]["jvm_hierarchy_only"] = json!({
                        "module": "java.base", "package": "com.acme", "enclosing": [], "declaration": "type.widget"
                    });
                }
                let mut constructor = payload["members"][0].clone();
                constructor["member_kind"] = json!("constructor");
                if guarded {
                    constructor["guard"] = json!({"required_targets": ["windows"]});
                }
                if additional {
                    payload["members"] = json!([]);
                    payload["relations"] = json!([]);
                    payload["types"][0]["jvm_inventory"] = json!({
                        "callables_complete": true, "values_complete": true,
                        "types_complete": true, "supertypes_complete": true,
                        "supertypes": [], "nested_types": [], "additional_members": [constructor]
                    });
                } else {
                    payload["members"][0] = constructor;
                }
                let pack = compile_source(
                    SourceFormat::Json,
                    &serde_json::to_vec(&source).unwrap(),
                    &CompilerOptions::default(),
                )
                .unwrap();
                let (mut decoded, reader) = catalog_fixture_active(&[pack], "guarded-constructor");
                let mut rows = metadata_only_active(&decoded, &reader);
                Arc::get_mut(&mut decoded)
                    .unwrap()
                    .attach_constructor_index(&region);
                Arc::get_mut(&mut rows)
                    .unwrap()
                    .attach_constructor_index(&region);
                let provider = decoded.shards[0].inventory_provider_id();
                for active in [&*decoded, &*rows] {
                    let owners =
                        provider_hierarchy_owners(active, &provider, "type.widget", "java")
                            .unwrap();
                    assert_eq!(owners.len(), 1);
                    let token = CancellationToken::new();
                    assert_eq!(
                        owner_constructor_family_confined(active, &owners[0], &token).unwrap(),
                        !guarded,
                        "confinement hidden={hidden} additional={additional} guarded={guarded}"
                    );
                    token.cancel();
                    assert!(owner_constructor_family_confined(active, &owners[0], &token).is_err());
                }
            }
        }
    }
}

#[cfg(test)]
#[test]
fn constructor_confinement_refuses_remote_and_inactive_shards() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::{
        owner_constructor_family_confined, provider_hierarchy_owners,
    };
    let budget = brokk_bifrost_core::retention_budget::RetentionBudget::for_tests();
    let region = budget.region_with_byte_cap("test.constructor_index", 32 * 1024 * 1024);
    for additional in [false, true] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut source);
        let mut remote = source["shards"][0].clone();
        remote["id"] = json!("declarations.remote");
        remote["payload"]["types"][0]["id"] = json!("type.remote");
        remote["payload"]["types"][0]["name"] = json!("com.acme.Remote");
        remote["payload"]["types"][0]["aliases"] = json!([]);
        let mut constructor = remote["payload"]["members"][0].clone();
        constructor["id"] = json!("member.remote.constructor");
        constructor["owner"] = json!("type.widget");
        constructor["member_kind"] = json!("constructor");
        remote["payload"]["relations"] = json!([]);
        if additional {
            remote["payload"]["members"] = json!([]);
            remote["payload"]["types"][0]["jvm_inventory"] = json!({
                "callables_complete": true, "values_complete": true, "types_complete": true,
                "supertypes_complete": true, "supertypes": [], "nested_types": [], "additional_members": [constructor]
            });
        } else {
            remote["payload"]["members"] = json!([constructor]);
        }
        source["shards"].as_array_mut().unwrap().push(remote);
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (mut decoded, reader) =
            catalog_fixture_active(std::slice::from_ref(&pack), "remote-constructor");
        let mut rows = metadata_only_active(&decoded, &reader);
        Arc::get_mut(&mut decoded)
            .unwrap()
            .attach_constructor_index(&region);
        Arc::get_mut(&mut rows)
            .unwrap()
            .attach_constructor_index(&region);
        let provider = decoded.shards[0].inventory_provider_id();
        for active in [&*decoded, &*rows] {
            let owners =
                provider_hierarchy_owners(active, &provider, "type.widget", "java").unwrap();
            assert_eq!(owners.len(), 1);
            assert!(
                !owner_constructor_family_confined(active, &owners[0], &CancellationToken::new())
                    .unwrap(),
                "additional={additional}"
            );
        }
        let validated = validate_pack(&pack, &DecodeLimits::default()).unwrap();
        let mut fresh = fixture_shards(&pack, validated.shards, "partial-constructor");
        let root = fresh
            .drain(..)
            .find(|shard| shard.descriptor.shard_id == "declarations.widget")
            .unwrap();
        let mut partial = active(vec![root]);
        partial.attach_constructor_index(&region);
        let owners = provider_hierarchy_owners(&partial, &provider, "type.widget", "java").unwrap();
        assert!(
            owner_constructor_family_confined(&partial, &owners[0], &CancellationToken::new())
                .is_err()
        );
    }
}

#[cfg(test)]
#[test]
fn scoped_hidden_member_guard_question_is_bounded_and_preserves_ordinals() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::{
        owner_has_guarded_named_member_bounded, owner_provider_members_bounded,
        provider_hierarchy_owners,
    };
    for mode in [
        "same",
        "same-matching",
        "same-excluded",
        "other",
        "alias",
        "additional",
        "unguarded",
    ] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut source);
        let payload = &mut source["shards"][0]["payload"];
        payload["types"][0]["jvm_hierarchy_only"] = json!({
            "module": "java.base", "package": "com.acme", "enclosing": [], "declaration": "type.widget"
        });
        let mut competitor = payload["members"][0].clone();
        competitor["id"] = json!("member.widget.guarded");
        competitor["name"] = json!(if mode.starts_with("same") || mode == "additional" {
            "create"
        } else {
            "other"
        });
        if mode == "alias" {
            competitor["aliases"] = json!(["create"]);
        }
        if mode != "unguarded" {
            competitor["guard"] = json!({"required_targets": ["windows"]});
        }
        if mode == "additional" {
            payload["types"][0]["jvm_inventory"] = json!({
                "callables_complete": true, "values_complete": true, "types_complete": true,
                "supertypes_complete": true, "supertypes": [], "nested_types": [], "additional_members": [competitor]
            });
        } else {
            payload["members"].as_array_mut().unwrap().push(competitor);
        }
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (mut decoded, reader) = catalog_fixture_active(&[pack], "hidden-member-guard");
        if matches!(mode, "same-matching" | "same-excluded") {
            let active = Arc::get_mut(&mut decoded).unwrap();
            let shard = Arc::get_mut(&mut active.shards[0]).unwrap();
            let metadata = Arc::get_mut(&mut shard.metadata).unwrap();
            metadata.matched_evidence.target = Some(
                if mode == "same-matching" {
                    "windows"
                } else {
                    "linux"
                }
                .into(),
            );
        }
        let rows = metadata_only_active(&decoded, &reader);
        let provider = decoded.shards[0].inventory_provider_id();
        for active in [&*decoded, &*rows] {
            let owners =
                provider_hierarchy_owners(active, &provider, "type.widget", "java").unwrap();
            assert_eq!(owners.len(), 1);
            let token = CancellationToken::new();
            assert_eq!(
                owner_has_guarded_named_member_bounded(active, &owners[0], "create", 8, &token)
                    .unwrap(),
                Some(mode.starts_with("same") || matches!(mode, "alias" | "additional")),
                "{mode}"
            );
            assert!(
                owner_has_guarded_named_member_bounded(active, &owners[0], "absent", 0, &token)
                    .unwrap()
                    .is_none()
            );
            let members = owner_provider_members_bounded(active, &owners[0], 8)
                .unwrap()
                .unwrap();
            assert_eq!(
                members[0].id, "member.widget.create",
                "filtered provider ordinal remains zero"
            );
            assert_eq!(members.len(), if mode == "unguarded" { 2 } else { 1 });
            token.cancel();
            assert!(
                owner_has_guarded_named_member_bounded(active, &owners[0], "create", 8, &token)
                    .is_err()
            );
        }
        if mode == "same" {
            let owner = provider_hierarchy_owners(&rows, &provider, "type.widget", "java")
                .unwrap()
                .pop()
                .unwrap();
            let shard = owner.shard.row_store.unwrap().shard_key;
            let session = reader.session_catalog.lock().unwrap();
            session.as_ref().unwrap().connection.execute(
                "INSERT INTO catalog_declaration_types(shard_key,record_id,authored_path,record_json) SELECT shard_key,record_id,authored_path,record_json FROM catalog_declaration_types WHERE shard_key=?1 AND record_id=char(1)||'type.widget'", [shard],
            ).unwrap();
            assert!(
                owner_has_guarded_named_member_bounded(
                    &rows,
                    &owner,
                    "create",
                    8,
                    &CancellationToken::new()
                )
                .is_err()
            );
            session.as_ref().unwrap().connection.execute(
                "DELETE FROM catalog_declaration_types WHERE shard_key=?1 AND record_id=char(1)||'type.widget'", [shard],
            ).unwrap();
            assert!(
                owner_has_guarded_named_member_bounded(
                    &rows,
                    &owner,
                    "create",
                    8,
                    &CancellationToken::new()
                )
                .is_err()
            );
        }
    }
}

#[cfg(test)]
#[test]
fn visible_surviving_member_guard_is_provider_bound_batched_and_bounded() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use brokk_bifrost_resolution_api::active_models::surviving_provider_members_guarded_bounded;
    use std::sync::atomic::{AtomicUsize, Ordering};
    for mode in [
        "unguarded",
        "unknown",
        "uninterpreted",
        "matching",
        "excluded",
    ] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut source);
        let members = &mut source["shards"][0]["payload"]["members"];
        let mut second = members[0].clone();
        second["id"] = json!("member.widget.second");
        second["name"] = json!("second");
        members.as_array_mut().unwrap().push(second);
        match mode {
            "unknown" | "matching" | "excluded" => {
                members[0]["guard"] = json!({"required_targets": ["windows"]})
            }
            "uninterpreted" => members[0]["guard"] = json!({"uninterpreted": true}),
            _ => {}
        }
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (mut decoded, reader) = catalog_fixture_active(&[pack], "visible-member-guard");
        if matches!(mode, "matching" | "excluded") {
            let active = Arc::get_mut(&mut decoded).unwrap();
            let shard = Arc::get_mut(&mut active.shards[0]).unwrap();
            let metadata = Arc::get_mut(&mut shard.metadata).unwrap();
            metadata.matched_evidence.target = Some(
                if mode == "matching" {
                    "windows"
                } else {
                    "linux"
                }
                .into(),
            );
        }
        let rows = metadata_only_active(&decoded, &reader);
        let digest = decoded.shards[0].manifest.semantic_sha256.clone();
        for active in [&*decoded, &*rows] {
            let token = CancellationToken::new();
            let both = [
                (&*digest, "member.widget.create"),
                (&*digest, "member.widget.second"),
            ];
            if mode == "excluded" {
                assert!(
                    surviving_provider_members_guarded_bounded(active, &both, 4, &token).is_err()
                );
                assert_eq!(
                    surviving_provider_members_guarded_bounded(active, &[both[1]], 4, &token)
                        .unwrap(),
                    Some(false)
                );
            } else {
                assert_eq!(
                    surviving_provider_members_guarded_bounded(active, &both, 4, &token).unwrap(),
                    Some(mode != "unguarded"),
                    "{mode}"
                );
            }
            assert!(
                surviving_provider_members_guarded_bounded(active, &both, 1, &token)
                    .unwrap()
                    .is_none()
            );
            assert!(
                surviving_provider_members_guarded_bounded(
                    active,
                    &[(&digest, "member.absent")],
                    4,
                    &token
                )
                .is_err()
            );
            assert!(
                surviving_provider_members_guarded_bounded(
                    active,
                    &[("foreign-provider", "member.widget.create")],
                    4,
                    &token
                )
                .is_err()
            );
            assert_eq!(
                surviving_provider_members_guarded_bounded(active, &[], 0, &token).unwrap(),
                Some(false)
            );
            token.cancel();
            assert!(surviving_provider_members_guarded_bounded(active, &both, 4, &token).is_err());
        }
        if mode == "unguarded" {
            let key = rows.shards[0].row_store.unwrap().shard_key;
            let shards =
                json!([{ "source_db": "session", "shard_key": key, "digest": digest.as_str() }])
                    .to_string();
            let pairs = json!([
                [digest.as_str(), "member.widget.create"],
                [digest.as_str(), "member.widget.second"]
            ])
            .to_string();
            let sql = format!(
                "EXPLAIN QUERY PLAN {}",
                questions::SURVIVING_PROVIDER_MEMBERS_GUARDS
            );
            let plan = {
                let connection = reader.connection.lock().unwrap();
                let mut statement = connection.prepare(&sql).unwrap();
                statement
                    .query_map(
                        rusqlite::named_params! { ":shards": shards, ":pairs": pairs, ":cap": 4 },
                        |row| row.get::<_, String>(3),
                    )
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            assert!(
                plan.iter()
                    .any(|line| line.contains("catalog_declaration_members_id")
                        && line.contains("record_id=?")),
                "{plan:?}"
            );
            let count = Arc::new(AtomicUsize::new(0));
            let observed = Arc::clone(&count);
            let _trace = attach_listener(
                &reader.connection.lock().unwrap(),
                Arc::new(move |event: ListenerEvent<'_>| {
                    if matches!(event, ListenerEvent::Statement { .. }) {
                        observed.fetch_add(1, Ordering::Relaxed);
                    }
                }),
            );
            let both = [
                (&*digest, "member.widget.create"),
                (&*digest, "member.widget.second"),
            ];
            assert_eq!(
                surviving_provider_members_guarded_bounded(
                    &rows,
                    &both,
                    4,
                    &CancellationToken::new()
                )
                .unwrap(),
                Some(false)
            );
            assert_eq!(
                count.load(Ordering::Relaxed),
                1,
                "one reader question for both contributors"
            );
        }
    }
}

#[cfg(test)]
#[test]
fn scoped_declared_owner_never_borrows_a_foreign_provider_id() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::{
        provider_hierarchy_owners, surviving_provider_members_guarded_bounded,
    };

    let mut a: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    upgrade_v48_fixture(&mut a);
    a["pack_id"] = json!("test.provider-a");
    let mut local = a["shards"][0]["payload"]["types"][0].clone();
    local["id"] = json!("type.local");
    local["name"] = json!("com.acme.Local");
    local["aliases"] = json!([]);
    a["shards"][0]["payload"]["types"]
        .as_array_mut()
        .unwrap()
        .push(local);
    let mut b = a.clone();
    b["pack_id"] = json!("test.provider-b");
    b["shards"][0]["payload"]["members"][0]["guard"] = json!({"uninterpreted": true});
    b["shards"][0]["payload"]["types"][1]["id"] = json!("type.foreign");
    b["shards"][0]["payload"]["types"][1]["name"] = json!("com.acme.Foreign");
    let compile = |source: &Value| {
        compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap()
    };
    let pack_a = compile(&a);
    let pack_b = compile(&b);
    let (decoded, reader) =
        catalog_fixture_active(&[pack_a.clone(), pack_b], "declared-provider-boundary");
    let rows = metadata_only_active(&decoded, &reader);
    let owner_a = decoded
        .shards
        .iter()
        .find(|shard| shard.manifest.pack_id == "test.provider-a")
        .unwrap();
    let owner_b = decoded
        .shards
        .iter()
        .find(|shard| shard.manifest.pack_id == "test.provider-b")
        .unwrap();
    let provider_a = owner_a.inventory_provider_id();
    let provider_b = owner_b.inventory_provider_id();
    assert_ne!(provider_a, provider_b);
    for active in [&*decoded, &*rows] {
        assert!(
            provider_hierarchy_owners(active, &provider_a, "type.foreign", "java")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            provider_hierarchy_owners(active, &provider_b, "type.foreign", "java")
                .unwrap()
                .len(),
            1
        );
        let local = provider_hierarchy_owners(active, &provider_a, "type.local", "java").unwrap();
        assert_eq!(local.len(), 1);
        assert_eq!(local[0].record.name, "com.acme.Local");
        let digest_a = owner_a.manifest.semantic_sha256.as_str();
        let digest_b = owner_b.manifest.semantic_sha256.as_str();
        let token = CancellationToken::new();
        assert_eq!(
            surviving_provider_members_guarded_bounded(
                active,
                &[(digest_a, "member.widget.create")],
                4,
                &token
            )
            .unwrap(),
            Some(false)
        );
        assert_eq!(
            surviving_provider_members_guarded_bounded(
                active,
                &[(digest_b, "member.widget.create")],
                4,
                &token
            )
            .unwrap(),
            Some(true)
        );
        assert_eq!(
            surviving_provider_members_guarded_bounded(
                active,
                &[
                    (digest_a, "member.widget.create"),
                    (digest_b, "member.widget.create")
                ],
                4,
                &token
            )
            .unwrap(),
            Some(true)
        );
    }

    // A malformed duplicate in a decoded shard must open the question rather
    // than select an arbitrary local record.
    let validated = validate_pack(&pack_a, &DecodeLimits::default()).unwrap();
    let mut fresh = fixture_shards(&pack_a, validated.shards, "duplicate-local");
    let CompiledPayload::DeclarationFacts { types, .. } =
        &mut fresh[0].decoded.as_mut().unwrap().payload
    else {
        panic!("declaration fixture")
    };
    let duplicate = types
        .iter()
        .find(|fact| fact.id == "type.local")
        .unwrap()
        .clone();
    types.push(duplicate);
    let duplicate = active(fresh);
    assert!(provider_hierarchy_owners(&duplicate, &provider_a, "type.local", "java").is_err());

    // The same duplicate corruption on the SQL backing is also open.
    let shard = rows
        .shards
        .iter()
        .find(|shard| shard.manifest.pack_id == "test.provider-a")
        .unwrap()
        .row_store
        .unwrap()
        .shard_key;
    let session = reader.session_catalog.lock().unwrap();
    session.as_ref().unwrap().connection.execute(
        "INSERT INTO catalog_declaration_types(shard_key,record_id,authored_path,record_json) SELECT shard_key,record_id,authored_path,record_json FROM catalog_declaration_types WHERE shard_key=?1 AND record_id='type.local'",
        [shard],
    ).unwrap();
    assert!(provider_hierarchy_owners(&rows, &provider_a, "type.local", "java").is_err());
}

#[cfg(test)]
#[test]
fn scoped_hierarchy_lookup_uses_one_statement_independent_of_shard_count() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use brokk_bifrost_resolution_api::active_models::provider_hierarchy_owners;
    use std::sync::atomic::{AtomicUsize, Ordering};

    for count in [1, 32] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut source);
        source["shards"][0]["payload"]["types"][0]["jvm_hierarchy_only"] = json!({
            "module": "java.base", "package": "com.acme", "enclosing": [], "declaration": "type.widget"
        });
        for index in 1..count {
            let mut shard = source["shards"][0].clone();
            shard["id"] = json!(format!("declarations.extra{index}"));
            let owner = &mut shard["payload"]["types"][0];
            owner.as_object_mut().unwrap().remove("jvm_hierarchy_only");
            owner["id"] = json!(format!("type.extra{index}"));
            owner["name"] = json!(format!("com.acme.Extra{index}"));
            owner["aliases"] = json!([]);
            shard["payload"]["members"] = json!([]);
            shard["payload"]["relations"] = json!([]);
            source["shards"].as_array_mut().unwrap().push(shard);
        }
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, reader) = catalog_fixture_active(&[pack], "scoped-owner-count");
        let rows = metadata_only_active(&decoded, &reader);
        let provider = rows.shards[0].inventory_provider_id();
        let queries = Arc::new(AtomicUsize::new(0));
        let total_queries = Arc::new(AtomicUsize::new(0));
        let sink = Arc::clone(&queries);
        let total_sink = Arc::clone(&total_queries);
        let _trace = attach_listener(
            &reader.connection.lock().unwrap(),
            Arc::new(move |event: ListenerEvent<'_>| {
                if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                    total_sink.fetch_add(1, Ordering::Relaxed);
                    if sql == questions::JVM_PROVIDER_HIERARCHY_OWNER {
                        sink.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }),
        );
        assert_eq!(
            provider_hierarchy_owners(&rows, &provider, "type.widget", "java")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(queries.load(Ordering::Relaxed), 1, "{count} shards");
        assert_eq!(
            total_queries.load(Ordering::Relaxed),
            1,
            "all statements, {count} shards"
        );
        assert!(
            provider_hierarchy_owners(&rows, &provider, "type.absent", "java")
                .unwrap()
                .is_empty()
        );
        assert_eq!(queries.load(Ordering::Relaxed), 2, "{count} shards");
        assert_eq!(
            total_queries.load(Ordering::Relaxed),
            2,
            "all statements, {count} shards"
        );
        assert!(
            provider_hierarchy_owners(&rows, "wrong-provider", "type.widget", "java")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            queries.load(Ordering::Relaxed),
            2,
            "wrong provider must not query"
        );
        if count == 1 {
            let shard = rows.shards[0].row_store.unwrap().shard_key;
            let session = reader.session_catalog.lock().unwrap();
            let connection = &session.as_ref().unwrap().connection;
            connection.execute(
                "INSERT INTO catalog_declaration_types(shard_key,record_id,authored_path,record_json) SELECT shard_key,record_id,authored_path,record_json FROM catalog_declaration_types WHERE shard_key=?1 AND record_id=char(1)||'type.widget'",
                [shard],
            ).unwrap();
            assert!(provider_hierarchy_owners(&rows, &provider, "type.widget", "java").is_err());
        }
    }
}

#[cfg(test)]
#[test]
fn hierarchy_only_records_are_provider_scoped_across_backings() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::{
        hierarchy_only_owners, owner_provider_members,
    };

    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    upgrade_v48_fixture(&mut source);
    let payload = &mut source["shards"][0]["payload"];
    payload["types"][0]["jvm_hierarchy_only"] = json!({
        "module": "java.base", "package": "com.acme", "enclosing": [], "declaration": "type.widget"
    });
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (decoded, reader) = catalog_fixture_active(&[pack], "hierarchy-only");
    let rows = metadata_only_active(&decoded, &reader);
    let provider = decoded.shards[0].inventory_provider_id();
    for active in [&*decoded, &*rows] {
        assert!(
            active
                .all_type_records_with_id("type.widget")
                .rows
                .next()
                .is_none()
        );
        assert!(
            active
                .all_type_records_named("com.acme.Widget")
                .rows
                .next()
                .is_none()
        );
        assert!(
            active
                .all_type_records_named("com.acme.LegacyWidget")
                .rows
                .next()
                .is_none()
        );
        assert!(
            active
                .all_member_records_with_id("member.widget.create")
                .rows
                .next()
                .is_none()
        );
        assert!(
            active
                .relations_with_id("relation.widget.navigation")
                .records
                .is_empty()
        );
        assert!(
            hierarchy_only_owners(active, "wrong-provider", "type.widget", "java")
                .unwrap()
                .is_empty()
        );
        let owners = hierarchy_only_owners(active, &provider, "type.widget", "java").unwrap();
        assert_eq!(owners.len(), 1);
        let members = owner_provider_members(active, &owners[0]).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].id, "member.widget.create");
        assert!(
            brokk_bifrost_resolution_api::active_models::owner_provider_members_bounded(
                active, &owners[0], 0
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            brokk_bifrost_resolution_api::active_models::owner_provider_members_bounded(
                active, &owners[0], 1
            )
            .unwrap()
            .unwrap()
            .len(),
            1
        );
        use crate::analyzer::resolution::{ExternalMemberIdentity, ExternalOwnerIdentity};
        use brokk_bifrost_resolution_api::active_models::selected_external_descriptor;
        let mut selected = ExternalMemberIdentity {
            owner: ExternalOwnerIdentity {
                provider_id: provider.clone().into(),
                owner_fqn: "com.acme.Widget".into(),
            },
            hidden_owner_record_id: Some("type.widget".into()),
            hidden_visible_lookup: None,
            ordinal: 0,
        };
        assert_eq!(
            selected_external_descriptor(active, &selected, "java").unwrap(),
            Some((
                decoded.shards[0].manifest.semantic_sha256.clone(),
                "member.widget.create".into()
            ))
        );
        selected.ordinal = 1;
        assert!(
            selected_external_descriptor(active, &selected, "java")
                .unwrap()
                .is_none()
        );
        selected.ordinal = 0;
        selected.owner.owner_fqn = "com.acme.Wrong".into();
        assert!(
            selected_external_descriptor(active, &selected, "java")
                .unwrap()
                .is_none()
        );
        selected.owner.owner_fqn = "com.acme.Widget".into();
        selected.hidden_owner_record_id = Some("wrong".into());
        assert!(
            selected_external_descriptor(active, &selected, "java")
                .unwrap()
                .is_none()
        );
        selected.hidden_owner_record_id = Some("type.widget".into());
        selected.owner.provider_id = "wrong-provider".into();
        assert!(
            selected_external_descriptor(active, &selected, "java")
                .unwrap()
                .is_none()
        );
    }
}

#[cfg(test)]
#[test]
fn visible_owner_hides_inactive_private_ancestor_from_public_hierarchy() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::provider_hierarchy_owners;
    let _languages = neutral_catalog_languages();
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    upgrade_v48_fixture(&mut source);
    let mut visible_shard = source["shards"][0].clone();
    source["shards"][0]["payload"]["types"][0]["jvm_hierarchy_only"] = json!({
        "module": "java.base", "package": "com.acme", "enclosing": [], "declaration": "type.widget"
    });
    source["shards"][0]["payload"]["types"][0]["name"] = json!("com.acme.Visible.Hidden");
    visible_shard["id"] = json!("declarations.visible");
    let owner = &mut visible_shard["payload"]["types"][0];
    owner["id"] = json!("type.visible");
    owner["name"] = json!("com.acme.Visible");
    owner["aliases"] = json!([]);
    owner["hierarchy"] = json!([
        {"hierarchy_kind":"extends", "target":{"kind":"declared", "id":"type.widget"}},
        {"hierarchy_kind":"implements", "target":{"kind":"named", "name":"com.acme.Generic", "arguments":[{"kind":"declared", "id":"type.widget"}]}},
        {"hierarchy_kind":"implements", "target":{"kind":"named", "name":"com.acme.Widget"}},
        {"hierarchy_kind":"implements", "target":{"kind":"named", "name":"com.acme.Visible.Hidden"}},
        {"hierarchy_kind":"implements", "target":{"kind":"named", "name":"com.acme.Base", "arguments":[{"kind":"named", "name":"com.acme.Visible.Hidden"}]}}
    ]);
    owner["type_parameter_constraints"] = json!([{"parameter":"t", "constraint":{"display":"com.acme.Visible.Hidden", "referenced_types":[{"kind":"named", "name":"com.acme.Visible.Hidden"}]}}]);
    owner["callable_surface_complete"] = json!(true);
    owner["jvm_inventory"] = json!({
        "callables_complete": true, "values_complete": true, "types_complete": true,
        "supertypes_complete": true, "supertypes": owner["hierarchy"].clone(),
        "nested_types": [
            {"name":"Hidden", "owner_fqn":"com.acme.Visible.Hidden", "visibility":"private", "is_static":true},
            {"name":"Public", "owner_fqn":"com.acme.Visible.Public", "visibility":"public", "is_static":true}
        ], "additional_members": []
    });
    let mut public_nested = visible_shard["payload"]["types"][0].clone();
    public_nested["id"] = json!("type.visible.public");
    public_nested["name"] = json!("com.acme.Visible.Public");
    public_nested["hierarchy"] = json!([]);
    public_nested
        .as_object_mut()
        .unwrap()
        .remove("jvm_inventory");
    visible_shard["payload"]["types"]
        .as_array_mut()
        .unwrap()
        .push(public_nested);
    let mut visible_member = visible_shard["payload"]["members"][0].clone();
    visible_member["id"] = json!("member.visible.named");
    visible_member["owner"] = json!("type.visible");
    visible_member["signature"]["returns"] =
        json!({"kind":"named", "name":"com.acme.Visible.Hidden"});
    visible_shard["payload"]["members"] = json!([visible_member]);
    visible_shard["payload"]["relations"] = json!([]);
    source["shards"].as_array_mut().unwrap().push(visible_shard);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (full, reader) =
        catalog_fixture_active(std::slice::from_ref(&pack), "partial-private-target");
    let validated = validate_pack(&pack, &DecodeLimits::default()).unwrap();
    let mut fresh = fixture_shards(&pack, validated.shards, "partial-private-target");
    let mut visible = fresh
        .drain(..)
        .find(|shard| shard.descriptor.shard_id == "declarations.visible")
        .unwrap();
    let loaded = full
        .shards
        .iter()
        .find(|shard| shard.descriptor.shard_id == "declarations.visible")
        .unwrap();
    Arc::get_mut(&mut visible.metadata).unwrap().row_store = loaded.row_store;
    let provider = visible.inventory_provider_id();
    // The private owner and its member are in an active sibling shard. Public
    // decoded enumeration and positional matcher indexes must omit both.
    for shard in &full.shards {
        if let Some((types, members, relations)) = shard.decoded().payload().declaration_facts() {
            assert!(types.iter().all(|fact| fact.id != "type.widget"));
            assert!(members.iter().all(|fact| fact.id != "member.widget.create"));
            assert!(
                relations
                    .iter()
                    .all(|fact| fact.id != "relation.widget.navigation")
            );
        }
    }
    assert!(
        full.all_type_records_with_id("type.widget")
            .rows
            .next()
            .is_none()
    );
    assert!(
        full.all_member_records_with_id("member.widget.create")
            .rows
            .next()
            .is_none()
    );
    assert!(
        full.all_type_records_with_id("type.visible")
            .rows
            .next()
            .is_some()
    );
    assert_eq!(
        hierarchy_only_owners_for_test(&full, &provider, "type.widget").len(),
        1
    );
    let partial = active(vec![visible]);
    let partial = Arc::new(partial);
    // A row reader's active membership must match its activation metadata.
    // Keep the full reader above to prove the inactive private owner exists,
    // then bind a separate snapshot containing only the selected visible shard.
    let partial_reader = reader
        .reopen_with_shard_keys(partial.shards.iter().map(|shard| {
            shard
                .row_store
                .expect("selected shard has catalog identity")
        }))
        .unwrap();
    let rows = metadata_only_active(&partial, &partial_reader);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
    for active in [&partial, &rows] {
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            active,
            &CancellationToken::new(),
            u64::MAX,
            &RetentionBudget::for_tests(),
        )
        .unwrap();
        let child = overlay
            .symbols_with_id("type.visible")
            .records
            .into_iter()
            .next()
            .unwrap();
        let sibling = overlay
            .symbols_with_id("type.visible.public")
            .records
            .into_iter()
            .next()
            .unwrap();
        assert!(overlay.jvm_hierarchy_projection_open(&child));
        assert!(!overlay.jvm_hierarchy_projection_open(&sibling));
        assert!(overlay.owner_surface(&child).gaps.iter().any(|gap| matches!(gap,
            SemanticModelSurfaceGap::UnresolvedEdge(edge) if edge.defect == SemanticModelEdgeDefect::RelationsOpen
        )));
    }
    for selected in [&*partial, &*rows] {
        assert!(
            selected
                .all_type_records_named("com.acme.Visible.Hidden")
                .rows
                .next()
                .is_none()
        );
        assert!(
            selected
                .all_type_records_named("com.acme.Visible.Public")
                .rows
                .next()
                .is_some()
        );
        let public = selected
            .all_type_records_with_id("type.visible")
            .rows
            .collect::<Vec<_>>();
        assert_eq!(public.len(), 1);
        assert_eq!(public[0].record.hierarchy.len(), 1);
        assert!(
            matches!(&public[0].record.type_parameter_constraints[0].constraint.referenced_types[0], TypeRef::Named { name, .. } if name == "com.acme.Visible.Hidden")
        );
        let member = selected
            .all_member_records_with_id("member.visible.named")
            .rows
            .next()
            .unwrap();
        assert!(
            matches!(member.record.signature.as_ref().unwrap().returns.as_ref().unwrap(), TypeRef::Named { name, .. } if name == "com.acme.Visible.Hidden")
        );
        assert!(!public[0].record.callable_surface_complete);
        let inventory = public[0].record.jvm_inventory.as_ref().unwrap();
        assert!(
            !inventory.supertypes_complete
                && inventory.callables_complete
                && !inventory.types_complete
                && inventory.values_complete
        );
        assert_eq!(inventory.supertypes.len(), 1);
        assert_eq!(inventory.nested_types.len(), 1);
        assert_eq!(inventory.nested_types[0].name, "Public");
        let coverage =
            brokk_bifrost_resolution_api::resolution::typed_facts::ExternalMemberCoverage {
                callables_complete: inventory.callables_complete,
                values_complete: inventory.values_complete,
                types_complete: inventory.types_complete,
                supertypes_complete: inventory.supertypes_complete,
                member_names_only: false,
            };
        assert!(
            !coverage
                .covers(brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type)
        );
        assert!(
            matches!(&public[0].record.hierarchy[0].target, TypeRef::Named { name, .. } if name == "com.acme.Widget")
        );
        assert!(
            selected
                .relations_from("type.visible")
                .records
                .iter()
                .all(|relation| !relation.record.to.contains("type.widget"))
        );
        let original =
            provider_hierarchy_owners(selected, &provider, "type.visible", "java").unwrap();
        assert_eq!(original.len(), 1);
        assert_eq!(original[0].record.hierarchy.len(), 5);
        assert_eq!(
            original[0]
                .record
                .jvm_inventory
                .as_ref()
                .unwrap()
                .nested_types
                .len(),
            2
        );
        assert!(original[0].record.callable_surface_complete);
        assert!(
            original[0]
                .record
                .jvm_inventory
                .as_ref()
                .unwrap()
                .supertypes_complete
        );
        assert!(hierarchy_only_owners_for_test(selected, &provider, "type.widget").is_empty());
    }
    let shard = rows.shards[0].row_store.unwrap().shard_key;
    let session = reader.session_catalog.lock().unwrap();
    session.as_ref().unwrap().connection.execute(
        "UPDATE catalog_declaration_types SET record_json=json_set(record_json,'$.__jvm_hierarchy_payload.type.name','p.Wrong') WHERE shard_key=?1 AND record_id=char(1)||'type.visible'",
        [shard],
    ).unwrap();
    assert!(provider_hierarchy_owners(&rows, &provider, "type.visible", "java").is_err());
}

#[cfg(test)]
#[test]
fn legacy_hierarchy_edges_remain_public_across_backings() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let pack = compile_source(
        SourceFormat::Json,
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (decoded, reader) = catalog_fixture_active(&[pack], "legacy-public-hierarchy");
    let rows = metadata_only_active(&decoded, &reader);
    for active in [&*decoded, &*rows] {
        let owners = active
            .all_type_records_with_id("type.widget")
            .rows
            .collect::<Vec<_>>();
        assert_eq!(owners.len(), 1);
        assert_eq!(owners[0].record.hierarchy.len(), 1);
        assert!(
            matches!(&owners[0].record.hierarchy[0].target, TypeRef::Named { name, .. } if name == "java.lang.Object")
        );
    }
}

#[cfg(test)]
fn hierarchy_only_owners_for_test(
    active: &ResolvedActiveSemanticModels,
    provider: &str,
    id: &str,
) -> Vec<brokk_bifrost_resolution_api::active_models::ActivatedSemanticModelRecord<TypeFact>> {
    brokk_bifrost_resolution_api::active_models::hierarchy_only_owners(active, provider, id, "java")
        .unwrap()
}

#[cfg(test)]
#[test]
fn selected_external_descriptor_preserves_owner_member_ordinal_across_backings() {
    use crate::analyzer::resolution::{ExternalMemberIdentity, ExternalOwnerIdentity};
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_store::analyzer::store::active_models::selected_external_descriptor;

    // Test-only declaration fixture: public members precede additional inventory
    // members, with guards excluded before assigning provider ordinals.
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    let payload = &mut source["shards"][0]["payload"];
    let member = payload["members"][0].clone();
    let mut second = member.clone();
    second["id"] = json!("member.widget.z");
    second["name"] = json!("second");
    let mut additional = member.clone();
    additional["id"] = json!("member.widget.a");
    additional["name"] = json!("additional");
    payload["members"] = json!([second, member]);
    payload["types"][0]["jvm_inventory"] = json!({
        "callables_complete": true, "values_complete": true,
        "types_complete": true, "supertypes_complete": true,
        "supertypes": [], "nested_types": [], "additional_members": [additional]
    });
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (decoded, reader) = catalog_fixture_active(&[pack], "external-descriptor-order");
    let mut rows = active(
        decoded
            .shards
            .iter()
            .map(|shard| ActiveSemanticModelShard {
                metadata: Arc::clone(&shard.metadata),
                decoded: None,
            })
            .collect(),
    );
    let reader = Arc::new(reader);
    {
        let installed_source: Option<
            Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
        > = Some(Arc::new(
            crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                Arc::clone(&reader)
                    as Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
                &rows.active_model_set_hash,
            ),
        ));
        rows.install_request_source(installed_source).unwrap();
    };
    rows.source_reader = Some(reader);
    assert!(decoded.shards.iter().all(|shard| shard.decoded.is_some()));
    assert!(rows.shards.iter().all(|shard| shard.decoded.is_none()));
    let shard = &decoded.shards[0];
    let (types, members, _) = shard.decoded().payload().declaration_facts().unwrap();
    let owner = &types[0];
    let published = members
        .iter()
        .map(AsRef::as_ref)
        .chain(&owner.jvm_inventory.as_ref().unwrap().additional_members)
        .filter(|member| member.owner == owner.id && member.guard.is_none())
        .collect::<Vec<_>>();
    assert_eq!(published.len(), 3);
    for (ordinal, member) in published.iter().enumerate() {
        let selected = ExternalMemberIdentity {
            hidden_owner_record_id: None, hidden_visible_lookup: None,
            owner: ExternalOwnerIdentity {
                provider_id:
                    brokk_bifrost_store::analyzer::store::jvm_external_publication::jvm_external_provider_id(
                        &shard.manifest.semantic_sha256,
                    )
                    .into(),
                owner_fqn: owner.name.as_str().into(),
            },
            ordinal: u32::try_from(ordinal).unwrap(),
        };
        let expected = Some((shard.manifest.semantic_sha256.clone(), member.id.clone()));
        assert_eq!(
            selected_external_descriptor(&decoded, &selected, "java")
                .expect("the parity oracle compares single-reader paths"),
            expected
        );
        assert_eq!(
            selected_external_descriptor(&rows, &selected, "java")
                .expect("the parity oracle compares single-reader paths"),
            expected
        );
    }
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17104: durable JVM hierarchy rows depended on activation order"
)]
fn workspace_jvm_inventory_is_independent_of_shard_activation_order() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};

    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    upgrade_v48_fixture(&mut source);
    let mut parent = source["shards"][0].clone();
    parent["id"] = json!("base-shard");
    parent["payload"]["types"][0]["id"] = json!("type.base");
    parent["payload"]["types"][0]["name"] = json!("com.acme.Base");
    parent["payload"]["types"][0]["hierarchy"] = json!([]);
    parent["payload"]["members"] = json!([]);
    parent["payload"]["relations"] = json!([]);
    let child = &mut source["shards"][0]["payload"]["types"][0];
    child["hierarchy"] =
        json!([{"hierarchy_kind":"extends", "target":{"kind":"declared", "id":"type.base"}}]);
    child["jvm_inventory"] = json!({
        "callables_complete":true, "values_complete":true, "types_complete":true,
        "supertypes_complete":true, "supertypes":child["hierarchy"].clone(),
        "nested_types":[], "additional_members":[]
    });
    source["shards"].as_array_mut().unwrap().push(parent);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (mut decoded, reader) =
        catalog_fixture_active(&[pack], "workspace-inventory-order-independent");
    for shard in &mut Arc::get_mut(&mut decoded).unwrap().shards {
        Arc::make_mut(&mut Arc::get_mut(shard).unwrap().metadata).source_kind =
            CatalogPackSourceKind::WorkspaceProduced;
    }
    let child = decoded
        .shards
        .iter()
        .find(|shard| shard.descriptor.shard_id == "declarations.widget")
        .unwrap();
    let selected_reader = reader
        .reopen_with_shard_keys([child.row_store.unwrap()])
        .unwrap();
    let only_child = active(vec![ActiveSemanticModelShard {
        metadata: Arc::clone(&child.metadata),
        decoded: child.decoded.clone(),
    }]);
    let first = metadata_only_active(&only_child, &selected_reader);
    let both = metadata_only_active(&decoded, &reader);
    assert_eq!(first.shards.len(), 1);
    let state = |store: &brokk_bifrost_store::analyzer::store::AnalyzerStore| {
        let conn = crate::test_support::store_read_connection(store);
        let coverage: (i64, i64, i64, i64) = conn.query_row(
            "SELECT callables_complete,values_complete,types_complete,supertypes_complete FROM jvm_external_owners WHERE owner_fqn='com.acme.Widget'",
            [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        ).unwrap();
        let parents = conn.prepare("SELECT supertype_fqn FROM jvm_external_owner_supertypes WHERE owner_fqn='com.acme.Widget' ORDER BY ordinal")
            .unwrap().query_map([], |row| row.get::<_, String>(0)).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap();
        (coverage, parents)
    };
    let incremental =
        brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
    incremental
        .publish_jvm_external_owner_inventories_from_activation(&first)
        .unwrap();
    let provider =
        brokk_bifrost_store::analyzer::store::jvm_external_publication::jvm_external_provider_id(
            &child.manifest.semantic_sha256,
        );
    let source_identity = format!("workspace-produced:{}", child.manifest.content_sha256);
    assert!(
        incremental
            .jvm_external_source_certificate(&provider, &source_identity)
            .unwrap()
            .is_none(),
        "a child-only multi-shard activation is never certified"
    );
    assert_eq!(
        state(&incremental),
        // Uncertified legacy rows retain the parent edge, but cannot
        // certify owner exhaustion even for a complete source.
        ((0, 0, 0, 0), vec!["com.acme.Base".to_owned()])
    );
    incremental
        .publish_jvm_external_owner_inventories_from_activation(&both)
        .unwrap();
    assert!(
        incremental
            .jvm_external_source_certificate(&provider, &source_identity)
            .unwrap()
            .is_none(),
        "a full multi-shard activation remains uncertified"
    );
    let fresh = brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
    fresh
        .publish_jvm_external_owner_inventories_from_activation(&both)
        .unwrap();
    assert_eq!(state(&incremental), state(&fresh));

    // A standalone decoded subset has no catalog reader for inactive shards.
    // Do not persist the child until the entire pack is available.
    let mut child_without_catalog = ActiveSemanticModelShard {
        metadata: Arc::clone(&child.metadata),
        decoded: child.decoded.clone(),
    };
    Arc::make_mut(&mut child_without_catalog.metadata).row_store = None;
    let decoded_subset = active(vec![child_without_catalog]);
    let fallback = brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
    fallback
        .publish_jvm_external_owner_inventories_from_activation(&decoded_subset)
        .unwrap();
    let count: i64 = crate::test_support::store_read_connection(&fallback)
        .query_row("SELECT count(*) FROM jvm_external_owners", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
    fallback
        .publish_jvm_external_owner_inventories_from_activation(&decoded)
        .unwrap();
    assert_eq!(state(&fallback), state(&fresh));
}

#[cfg(test)]
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn workspace_jvm_inventory_publication_preserves_rows_and_digest() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use sha2::{Digest, Sha256};

    // Test-only declaration fixture: public members precede additional inventory
    // members, with guards excluded before assigning provider ordinals.
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    let payload = &mut source["shards"][0]["payload"];
    let member = payload["members"][0].clone();
    let mut second = member.clone();
    second["id"] = json!("member.widget.z");
    second["name"] = json!("second");
    let mut additional = member.clone();
    additional["id"] = json!("member.widget.a");
    additional["name"] = json!("additional");
    payload["members"] = json!([second, member]);
    payload["types"][0]["jvm_inventory"] = json!({
        "callables_complete": true, "values_complete": true,
        "types_complete": true, "supertypes_complete": true,
        "supertypes": [
            {"hierarchy_kind":"extends", "target":{"kind":"named", "name":"java.lang.Object"}},
            {"hierarchy_kind":"implements", "target":{"kind":"named", "name":"java.io.Serializable"}}
        ], "nested_types": [{"name":"Nested", "owner_fqn":"com.acme.Widget.Nested", "visibility":"public", "is_static":true}], "additional_members": [additional]
    });
    let mut other = payload["types"][0].clone();
    other["id"] = json!("type.other");
    other["name"] = json!("com.acme.Other");
    other["jvm_inventory"]["additional_members"] = json!([]);
    payload["types"].as_array_mut().unwrap().push(other);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (mut decoded, reader) = catalog_fixture_active(&[pack], "workspace-inventory-order");
    for shard in &mut Arc::get_mut(&mut decoded).unwrap().shards {
        Arc::make_mut(&mut Arc::get_mut(shard).unwrap().metadata).source_kind =
            CatalogPackSourceKind::WorkspaceProduced;
    }
    let mut rows = active(
        decoded
            .shards
            .iter()
            .map(|shard| ActiveSemanticModelShard {
                metadata: Arc::clone(&shard.metadata),
                decoded: None,
            })
            .collect(),
    );
    let reader = Arc::new(reader);
    {
        let installed_source: Option<
            Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
        > = Some(Arc::new(
            crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                Arc::clone(&reader)
                    as Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
                &rows.active_model_set_hash,
            ),
        ));
        rows.install_request_source(installed_source).unwrap();
    };
    rows.source_reader = Some(reader);
    assert!(decoded.shards.iter().all(|shard| shard.decoded.is_some()));
    assert!(rows.shards.iter().all(|shard| shard.decoded.is_none()));
    let snapshot = |activation: &ResolvedActiveSemanticModels| {
        let store = brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        for shard in &activation.shards {
            store
                .publish_jvm_external_owner_inventory_from_activation(shard, activation)
                .unwrap();
        }
        let connection = store.read_conn().unwrap();
        let mut result = Vec::new();
        for table in [
            "jvm_external_owners",
            "jvm_external_owner_members",
            "jvm_external_owner_supertypes",
        ] {
            let mut statement = connection
                .prepare(&format!("SELECT * FROM {table} ORDER BY 1,2,3"))
                .unwrap();
            let width = statement.column_count();
            let values = statement
                .query_map([], |row| {
                    (0..width)
                        .map(|i| row.get::<_, rusqlite::types::Value>(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(!values.is_empty(), "{table}");
            result.push(values);
        }
        format!("{result:?}").into_bytes()
    };
    let expected = snapshot(&decoded);
    let actual = snapshot(&rows);
    assert_eq!(expected, actual);
    assert_eq!(Sha256::digest(&expected), Sha256::digest(&actual));
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21486: a complete activation must replace an uncertified stale provider before sealing"
)]
fn complete_workspace_inventory_replaces_stale_rows_and_keeps_partial_open() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;
    use brokk_bifrost_store::analyzer::store::jvm_external_publication::jvm_external_provider_id;

    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    upgrade_v48_fixture(&mut source);
    source["shards"][0]["payload"]["types"][0]["jvm_inventory"] = json!({
        "callables_complete":true, "values_complete":true, "types_complete":true,
        "supertypes_complete":true, "supertypes":[], "nested_types":[], "additional_members":[]
    });
    source["shards"][0]["payload"]["types"][0]["hierarchy"] = json!([]);
    source["shards"][0]["payload"]["members"][0]["callable_family_complete"] = json!(true);
    let make = |value: &Value, label: &str| {
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(value).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (mut models, reader) = catalog_fixture_active(&[pack], label);
        for shard in &mut Arc::get_mut(&mut models).unwrap().shards {
            Arc::make_mut(&mut Arc::get_mut(shard).unwrap().metadata).source_kind =
                CatalogPackSourceKind::WorkspaceProduced;
        }
        let rows = metadata_only_active(&models, &reader);
        (models, rows)
    };
    let (complete, complete_rows) = make(&source, "21486-complete");
    source["completeness"] = json!("partial");
    let (partial, _) = make(&source, "21486-partial");
    let shard = &complete.shards[0];
    let digest = shard.manifest.semantic_sha256.clone();
    let provider = jvm_external_provider_id(&digest);
    let identity = format!("workspace-produced:{}", shard.manifest.content_sha256);
    let (types, members, _) = shard.decoded().payload().declaration_facts().unwrap();
    let mut stale = members[0].as_ref().clone();
    stale.name = "stale".into();
    let fresh = AnalyzerStore::open_ephemeral().unwrap();
    fresh
        .publish_jvm_external_owner_inventories_from_activation(&complete_rows)
        .unwrap();
    let expected = fresh
        .jvm_external_provider_inventory_digest(&provider)
        .unwrap();
    assert!(
        fresh
            .jvm_external_source_certificate(&provider, &identity)
            .unwrap()
            .is_some()
    );

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("inventory.sqlite");
    {
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        store
            .publish_jvm_external_inventory_facts(
                digest.clone(),
                types.iter().map(AsRef::as_ref),
                [&stale],
                true,
            )
            .unwrap();
        assert!(
            store
                .jvm_external_source_certificate(&provider, &identity)
                .unwrap()
                .is_none()
        );
        store
            .publish_jvm_external_owner_inventories_from_activation(&complete)
            .unwrap();
        assert!(
            store
                .jvm_external_source_certificate(&provider, &identity)
                .unwrap()
                .is_some()
        );
        store
            .publish_jvm_external_owner_inventories_from_activation(&complete)
            .unwrap();
    }
    let reopened = AnalyzerStore::open_persistent(&path).unwrap();
    assert_eq!(
        reopened
            .jvm_external_provider_inventory_digest(&provider)
            .unwrap(),
        expected
    );
    let conn = crate::test_support::store_read_connection(&reopened);
    let stale_count: i64 = conn.query_row("SELECT count(*) FROM jvm_external_owner_members WHERE provider_id=?1 AND member_name='stale'", [&provider], |row| row.get(0)).unwrap();
    assert_eq!(stale_count, 0);
    let correct_count: i64 = conn.query_row("SELECT count(*) FROM jvm_external_owner_members WHERE provider_id=?1 AND member_name='create'", [&provider], |row| row.get(0)).unwrap();
    assert_eq!(correct_count, 1);
    drop(conn);
    // A Partial clone carries true authored bits but is never certified, in
    // either activation order, even when a complete sibling was sealed first.
    let partial_provider = jvm_external_provider_id(&partial.shards[0].manifest.semantic_sha256);
    for order in [[&complete, &partial], [&partial, &complete]] {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        for models in order {
            store
                .publish_jvm_external_owner_inventories_from_activation(models)
                .unwrap();
        }
        let conn = crate::test_support::store_read_connection(&store);
        let bits: (i64,i64,i64,i64) = conn.query_row("SELECT callables_complete,values_complete,types_complete,supertypes_complete FROM jvm_external_owners WHERE provider_id=?1 AND owner_fqn='com.acme.Widget'", [&partial_provider], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).unwrap();
        assert_eq!(bits, (0, 0, 0, 0));
        drop(conn);
        let source_identity = format!(
            "workspace-produced:{}",
            partial.shards[0].manifest.content_sha256
        );
        assert!(
            store
                .jvm_external_source_certificate(&partial_provider, &source_identity)
                .unwrap()
                .is_none()
        );
    }
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21486: single-shard seals must match catalog privacy and hierarchy projections"
)]
fn sealed_workspace_inventory_matches_catalog_with_hidden_ancestor() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;
    use brokk_bifrost_store::analyzer::store::jvm_external_publication::jvm_external_provider_id;
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    upgrade_v48_fixture(&mut source);
    let payload = &mut source["shards"][0]["payload"];
    let mut hidden = payload["types"][0].clone();
    hidden["id"] = json!("type.hidden");
    hidden["name"] = json!("com.acme.Hidden");
    hidden["visibility"] = json!("private");
    hidden["aliases"] = json!([]);
    hidden["extension_surfaces"] = json!([]);
    hidden["hierarchy"] = json!([]);
    hidden["jvm_hierarchy_only"] = json!({"module":"java.base","package":"com.acme","enclosing":[],"declaration":"type.hidden"});
    let owner = &mut payload["types"][0];
    owner["hierarchy"] =
        json!([{"hierarchy_kind":"extends","target":{"kind":"declared","id":"type.hidden"}}]);
    owner["jvm_inventory"] = json!({
        "callables_complete":true,"values_complete":true,"types_complete":true,"supertypes_complete":true,
        "supertypes":owner["hierarchy"].clone(),
        "nested_types":[{"name":"Hidden","owner_fqn":"com.acme.Hidden","visibility":"public","is_static":true}],
        "additional_members":[]
    });
    payload["types"].as_array_mut().unwrap().push(hidden);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (mut decoded, reader) = catalog_fixture_active(&[pack], "21486-single-hidden");
    for shard in &mut Arc::get_mut(&mut decoded).unwrap().shards {
        Arc::make_mut(&mut Arc::get_mut(shard).unwrap().metadata).source_kind =
            CatalogPackSourceKind::WorkspaceProduced;
    }
    let rows = metadata_only_active(&decoded, &reader);
    let shard = &decoded.shards[0];
    let provider = jvm_external_provider_id(&shard.manifest.semantic_sha256);
    let source_identity = format!("workspace-produced:{}", shard.manifest.content_sha256);
    let make = |active: &ResolvedActiveSemanticModels| {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        store
            .publish_jvm_external_owner_inventories_from_activation(active)
            .unwrap();
        assert!(
            store
                .jvm_external_source_certificate(&provider, &source_identity)
                .unwrap()
                .is_some()
        );
        store
    };
    let decoded_store = make(&decoded);
    let row_store = make(&rows);
    // Match catalog_reader::external_projection's public-row inputs.
    use crate::analyzer::store::model_catalog::CatalogRowReader;
    let reader = rows.activation_reader().unwrap();
    let key = rows.shards[0].row_store.unwrap().shard_key;
    let load = |table: &str| -> Vec<String> {
        (reader as &dyn CatalogRowReader).scalar_question(
            &format!("SELECT record_json FROM active_catalog_declaration_{table} WHERE source_db=:source_db AND shard_key=:shard_key ORDER BY record_key"),
            brokk_bifrost_store_api::catalog_params! { ":source_db": "session", ":shard_key": key },
            |row| row.get(0),
        ).unwrap()
    };
    let types: Vec<crate::analyzer::semantic_model::TypeFact> = load("types")
        .iter()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    let members: Vec<crate::analyzer::semantic_model::MemberFact> = load("members")
        .iter()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    let names = types
        .iter()
        .map(|t| (t.id.clone(), t.name.clone()))
        .collect();
    let projection = brokk_bifrost_resolution_api::jvm_external_inventory::jvm_external_projection(
        shard.manifest.semantic_sha256.clone(),
        "installed:test".into(),
        types.iter(),
        members.iter(),
        true,
        &names,
    )
    .unwrap();
    let installed_store = AnalyzerStore::open_ephemeral().unwrap();
    let installed_projection =
        brokk_bifrost_resolution_api::jvm_external_inventory::jvm_external_projection(
            shard.manifest.semantic_sha256.clone(),
            "installed:test".into(),
            types.iter(),
            members.iter(),
            true,
            &names,
        )
        .unwrap();
    assert_eq!(installed_store.publish_jvm_external_projection(|| Ok(Some(installed_projection)), || false).unwrap(), brokk_bifrost_store::analyzer::store::jvm_external_publication::JvmExternalPublication::Available);
    let generation = installed_store.jvm_external_inventory_generation().unwrap();
    installed_store
        .publish_jvm_external_owner_inventories_from_activation(&rows)
        .unwrap();
    assert_eq!(
        generation,
        installed_store.jvm_external_inventory_generation().unwrap()
    );
    assert!(
        installed_store
            .jvm_external_source_certificate(&provider, "installed:test")
            .unwrap()
            .is_some()
    );
    // A foreign current seal is reused even when its stored digest differs;
    // direct conflicting publication remains a typed conflict.
    let different_store = AnalyzerStore::open_ephemeral().unwrap();
    let mut different_types = types.clone();
    different_types[0].name.push_str("Different");
    let different = brokk_bifrost_resolution_api::jvm_external_inventory::jvm_external_projection(
        shard.manifest.semantic_sha256.clone(),
        "foreign-different".into(),
        different_types.iter(),
        members.iter(),
        true,
        &names,
    )
    .unwrap();
    assert_eq!(different_store.publish_jvm_external_projection(|| Ok(Some(different)), || false).unwrap(), brokk_bifrost_store::analyzer::store::jvm_external_publication::JvmExternalPublication::Available);
    let generation = different_store.jvm_external_inventory_generation().unwrap();
    different_store
        .publish_jvm_external_owner_inventories_from_activation(&rows)
        .unwrap();
    assert_eq!(
        generation,
        different_store.jvm_external_inventory_generation().unwrap()
    );
    assert!(
        different_store
            .jvm_external_source_certificate(&provider, "foreign-different")
            .unwrap()
            .is_some()
    );
    let projection_debug = format!("{projection:?}");
    let outcome = row_store
        .publish_jvm_external_projection(|| Ok(Some(projection)), || false)
        .unwrap();
    assert_eq!(outcome, brokk_bifrost_store::analyzer::store::jvm_external_publication::JvmExternalPublication::Available, "catalog public projection: {projection_debug}");
    assert_eq!(
        decoded_store
            .jvm_external_provider_inventory_digest(&provider)
            .unwrap(),
        row_store
            .jvm_external_provider_inventory_digest(&provider)
            .unwrap()
    );
    for store in [&decoded_store, &row_store] {
        let conn = crate::test_support::store_read_connection(store);
        let hidden_rows: i64 = conn.query_row("SELECT (SELECT count(*) FROM jvm_external_owners WHERE owner_fqn='com.acme.Hidden') + (SELECT count(*) FROM jvm_external_owner_members WHERE owner_fqn='com.acme.Hidden' OR member_name='Hidden') + (SELECT count(*) FROM jvm_external_owner_supertypes WHERE supertype_fqn='com.acme.Hidden')", [], |row| row.get(0)).unwrap();
        assert_eq!(hidden_rows, 0);
        let bits: (i64,i64,i64,i64) = conn.query_row("SELECT callables_complete,values_complete,types_complete,supertypes_complete FROM jvm_external_owners WHERE owner_fqn='com.acme.Widget'", [], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).unwrap();
        assert_eq!(bits, (1, 1, 0, 0));
    }
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "327a185c358a: catalog-backed workspace sealing ignored private hierarchy guards that decoded activation honoured"
)]
fn workspace_inventory_private_guards_match_decoded_and_catalog() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;
    use brokk_bifrost_store::analyzer::store::jvm_external_publication::jvm_external_provider_id;

    for variant in ["unguarded", "owner", "member"] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut source);
        let payload = &mut source["shards"][0]["payload"];
        let mut hidden = payload["types"][0].clone();
        hidden["id"] = json!("type.hidden");
        hidden["name"] = json!("com.acme.Hidden");
        hidden["visibility"] = json!("private");
        hidden["aliases"] = json!([]);
        hidden["extension_surfaces"] = json!([]);
        hidden["hierarchy"] = json!([]);
        hidden["jvm_hierarchy_only"] = json!({"module":"java.base","package":"com.acme","enclosing":[],"declaration":"type.hidden"});
        if variant == "owner" {
            hidden["guard"] = json!({"required_targets":["windows"]});
        }
        payload["types"][0]["hierarchy"] = json!([]);
        payload["types"][0]["jvm_inventory"] = json!({
            "callables_complete":true,"values_complete":true,"types_complete":true,"supertypes_complete":true,
            "supertypes":[],"nested_types":[],"additional_members":[]
        });
        payload["types"].as_array_mut().unwrap().push(hidden);
        let mut member = payload["members"][0].clone();
        member["id"] = json!("member.hidden");
        member["owner"] = json!("type.hidden");
        if variant == "member" {
            member["guard"] = json!({"required_targets":["windows"]});
        }
        payload["members"].as_array_mut().unwrap().push(member);
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let original = validate_pack(&pack, &DecodeLimits::default())
            .unwrap()
            .shards
            .remove(0)
            .decoded;
        let (mut decoded, reader) = catalog_fixture_active(&[pack], variant);
        Arc::get_mut(&mut Arc::get_mut(&mut decoded).unwrap().shards[0])
            .unwrap()
            .decoded = Some(original);
        for shard in &mut Arc::get_mut(&mut decoded).unwrap().shards {
            Arc::make_mut(&mut Arc::get_mut(shard).unwrap().metadata).source_kind =
                CatalogPackSourceKind::WorkspaceProduced;
        }
        let rows = metadata_only_active(&decoded, &reader);
        let shard = &decoded.shards[0];
        let provider = jvm_external_provider_id(&shard.manifest.semantic_sha256);
        let identity = format!("workspace-produced:{}", shard.manifest.content_sha256);
        let mut digests = Vec::new();
        for models in [&decoded, &rows] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            store
                .publish_jvm_external_owner_inventories_from_activation(models)
                .unwrap();
            let certificate = store
                .jvm_external_source_certificate(&provider, &identity)
                .unwrap();
            assert!(certificate.is_some(), "{variant}");
            let conn = crate::test_support::store_read_connection(&store);
            let bits: (i64, i64) = conn.query_row("SELECT callables_complete,types_complete FROM jvm_external_owners WHERE provider_id=?1 AND owner_fqn='com.acme.Widget'", [&provider], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
            assert_eq!(bits, (1, 1), "{variant}");
            drop(conn);
            digests.push(
                store
                    .jvm_external_provider_inventory_digest(&provider)
                    .unwrap(),
            );
        }
        assert_eq!(digests[0], digests[1], "{variant}");
    }
}

#[cfg(test)]
#[test]
#[allow(
    clippy::disallowed_methods,
    reason = "#12820: inventory publication parity is a storage test"
)]
fn workspace_jvm_inventory_redacts_cross_shard_hidden_owners_per_provider() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};

    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    upgrade_v48_fixture(&mut source);
    source["pack_id"] = json!("test.inventory-private");
    let mut hidden_shard = source["shards"][0].clone();
    hidden_shard["id"] = json!("declarations.hidden");
    let hidden = &mut hidden_shard["payload"]["types"][0];
    hidden["id"] = json!("type.hidden");
    hidden["name"] = json!("com.acme.Widget.Hidden");
    hidden["aliases"] = json!([]);
    hidden["jvm_hierarchy_only"] = json!({
        "module": "java.base", "package": "com.acme", "enclosing": [], "declaration": "type.hidden"
    });
    hidden_shard["payload"]["members"] = json!([]);
    hidden_shard["payload"]["relations"] = json!([]);
    let payload = &mut source["shards"][0]["payload"];
    let owner = &mut payload["types"][0];
    owner["hierarchy"] = json!([
        {"hierarchy_kind":"extends", "target":{"kind":"named", "name":"com.acme.Widget.Hidden"}},
        {"hierarchy_kind":"implements", "target":{"kind":"named", "name":"java.lang.Object"}}
    ]);
    owner["callable_surface_complete"] = json!(true);
    owner["jvm_inventory"] = json!({
        "callables_complete": true, "values_complete": true,
        "types_complete": true, "supertypes_complete": true,
        "supertypes": owner["hierarchy"].clone(),
        "nested_types": [
            {"name":"Hidden", "owner_fqn":"com.acme.Widget.Hidden", "visibility":"public", "is_static":true},
            {"name":"Public", "owner_fqn":"com.acme.Widget.Public", "visibility":"public", "is_static":true}
        ], "additional_members": []
    });
    let mut unaffected = owner.clone();
    unaffected["id"] = json!("type.unaffected");
    unaffected["name"] = json!("com.acme.Unaffected");
    unaffected["aliases"] = json!([]);
    unaffected["hierarchy"] = json!([]);
    unaffected["jvm_inventory"]["supertypes"] = json!([]);
    unaffected["jvm_inventory"]["nested_types"] = json!([]);
    let mut nested_only = unaffected.clone();
    nested_only["id"] = json!("type.nested-only");
    nested_only["name"] = json!("com.acme.NestedOnly");
    nested_only["jvm_inventory"]["nested_types"] = json!([
        {"name":"Hidden", "owner_fqn":"com.acme.Widget.Hidden", "visibility":"public", "is_static":true}
    ]);
    payload["types"]
        .as_array_mut()
        .unwrap()
        .extend([unaffected, nested_only]);
    let constructor = &mut payload["members"][0];
    constructor["id"] = json!("member.widget.ctor");
    constructor["name"] = json!("<init>");
    constructor["member_kind"] = json!("constructor");
    constructor["signature"] = json!({"parameters": []});
    constructor["callable_family_complete"] = json!(true);
    payload["relations"] = json!([]);
    source["shards"].as_array_mut().unwrap().push(hidden_shard);
    let mut public_source = source.clone();
    public_source["pack_id"] = json!("test.inventory-public");
    public_source["shards"][1]["payload"]["types"][0]
        .as_object_mut()
        .unwrap()
        .remove("jvm_hierarchy_only");
    let compile = |source: &Value| {
        compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap()
    };
    let packs = [compile(&source), compile(&public_source)];
    let (mut decoded, reader) = catalog_fixture_active(&packs, "workspace-inventory-privacy");
    for shard in &mut Arc::get_mut(&mut decoded).unwrap().shards {
        Arc::make_mut(&mut Arc::get_mut(shard).unwrap().metadata).source_kind =
            CatalogPackSourceKind::WorkspaceProduced;
    }
    let rows = metadata_only_active(&decoded, &reader);
    let raw: Vec<_> = packs
        .iter()
        .flat_map(|pack| {
            fixture_shards(
                pack,
                validate_pack(pack, &DecodeLimits::default())
                    .unwrap()
                    .shards,
                "workspace-inventory-privacy-raw",
            )
        })
        .filter(|shard| shard.descriptor.shard_id == "declarations.widget")
        .map(|mut shard| {
            Arc::make_mut(&mut shard.metadata).source_kind =
                CatalogPackSourceKind::WorkspaceProduced;
            shard
        })
        .collect();
    assert_eq!(raw.len(), 2);
    let snapshot = |shards: Vec<&ActiveSemanticModelShard>,
                    active: &ResolvedActiveSemanticModels| {
        let store = brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        for shard in shards {
            store
                .publish_jvm_external_owner_inventory_from_activation(shard, active)
                .unwrap();
        }
        let conn = crate::test_support::store_read_connection(&store);
        let coverage = |sha: &str, owner: &str| -> (i64, i64, i64, i64) {
            conn.query_row(
                "SELECT o.callables_complete,o.values_complete,o.types_complete,o.supertypes_complete FROM jvm_external_owners o JOIN jvm_external_provider_publications p USING(provider_id) WHERE p.semantic_sha256=?1 AND o.owner_fqn=?2",
                [sha, owner], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            ).unwrap()
        };
        let private = &packs[0].manifest.semantic_sha256;
        let public = &packs[1].manifest.semantic_sha256;
        assert_eq!(coverage(private, "com.acme.Widget"), (0, 0, 0, 0));
        assert_eq!(coverage(private, "com.acme.Unaffected"), (0, 0, 0, 0));
        assert_eq!(coverage(private, "com.acme.NestedOnly"), (0, 0, 0, 0));
        assert_eq!(coverage(public, "com.acme.Widget"), (0, 0, 0, 0));
        assert_eq!(coverage(public, "com.acme.NestedOnly"), (0, 0, 0, 0));
        for sha in [private, public] {
            let constructor: (String, i64, i64) = conn.query_row(
                "SELECT member_kind,signature_present,callable_family_complete FROM jvm_external_owner_members m JOIN jvm_external_provider_publications p USING(provider_id) WHERE p.semantic_sha256=?1 AND m.owner_fqn='com.acme.Widget' AND m.member_name='<init>'",
                [sha], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            ).unwrap();
            // Legacy publication keeps the constructor and signature but no
            // callable-family exhaustion without a source certificate.
            assert_eq!(constructor, ("constructor".into(), 1, 0));
        }
        let rows_for = |sha: &str, table: &str, field: &str| -> Vec<String> {
            let sql = format!(
                "SELECT {field} FROM {table} x JOIN jvm_external_provider_publications p USING(provider_id) WHERE p.semantic_sha256=?1 AND x.owner_fqn='com.acme.Widget' ORDER BY {field}"
            );
            conn.prepare(&sql)
                .unwrap()
                .query_map([sha], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        assert_eq!(
            rows_for(private, "jvm_external_owner_supertypes", "supertype_fqn"),
            vec!["java.lang.Object"]
        );
        assert_eq!(
            rows_for(public, "jvm_external_owner_supertypes", "supertype_fqn"),
            vec!["com.acme.Widget.Hidden", "java.lang.Object"]
        );
        assert_eq!(
            rows_for(private, "jvm_external_owner_members", "member_name"),
            vec!["<init>", "Public"]
        );
        assert_eq!(
            rows_for(public, "jvm_external_owner_members", "member_name"),
            vec!["<init>", "Hidden", "Public"]
        );
        let mut snapshot = Vec::new();
        for table in [
            "jvm_external_owners",
            "jvm_external_owner_members",
            "jvm_external_owner_supertypes",
        ] {
            let mut statement = conn
                .prepare(&format!("SELECT * FROM {table} ORDER BY 1,2,3"))
                .unwrap();
            let width = statement.column_count();
            let values = statement
                .query_map([], |row| {
                    (0..width)
                        .map(|i| row.get::<_, rusqlite::types::Value>(i))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            snapshot.push(values);
        }
        snapshot
    };
    let expected = snapshot(raw.iter().collect(), &decoded);
    let actual = snapshot(
        rows.shards
            .iter()
            .filter(|shard| shard.descriptor.shard_id == "declarations.widget")
            .map(AsRef::as_ref)
            .collect(),
        &rows,
    );
    assert_eq!(expected, actual);
    let mut unverified = ActiveSemanticModelShard {
        metadata: Arc::clone(&raw[0].metadata),
        decoded: raw[0].decoded.clone(),
    };
    Arc::make_mut(&mut unverified.metadata).hidden_ids = None;
    let store = brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
    assert!(
        store
            .publish_jvm_external_owner_inventory_from_activation(&unverified, &decoded)
            .is_err()
    );
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#6685: summaries for a declaration followed HashMap bucket order"
)]
fn declaration_summaries_follow_symbol_publication_order() {
    use crate::analyzer::semantic_model::{
        CompilerOptions, ProcedureSummaryDeclarationKey, SourceFormat, compile_source,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/procedure-summaries-v1.json"
    )))
    .unwrap();
    let mut first = source["shards"][0]["payload"]["summaries"][0].clone();
    first["id"] = json!("summary.a");
    first["target"]["symbol"] = json!("lookup(Z)");
    first["effects"] = json!([]);
    first["locations"] = json!([]);
    first["transfers"] = json!([{ "input": { "kind":"parameter", "ordinal":0 },
        "exit_kind":"normal", "output": { "kind":"normal_return" } }]);
    first["completeness"] = json!("partial");
    let mut second = first.clone();
    second["id"] = json!("summary.b");
    second["target"]["symbol"] = json!("lookup(A)");
    second["completeness"] = json!("complete");
    source["shards"][0]["payload"]["summaries"] = json!([second, first]);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let validated = validate_pack(&pack, &DecodeLimits::default()).unwrap();
    let active = active(fixture_shards(&pack, validated.shards, "declaration-order"));
    let result = active.procedure_summaries_for_declaration(ProcedureSummaryDeclarationKey::new(
        "java",
        "com/acme/Flows.class",
        "lookup",
        true,
        1,
    ));
    assert_eq!(
        result
            .records
            .iter()
            .map(|r| r.record.id.as_str())
            .collect::<Vec<_>>(),
        ["summary.a", "summary.b"]
    );
    assert_pack_parity(&pack, "declaration-publication-order");
}

#[cfg(test)]
#[test]
fn catalog_presence_distinguishes_absent_and_present_empty_payloads() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["language"] = json!("rust");
    source["ecosystem"] = json!("cargo");
    source["compatibility"]["toolchains"] = json!([]);
    let absent = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    assert_pack_parity(&absent, "absent-companions");
    use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::rows::SemanticPayloadFamily;
    // These companions live on the shard and distinguish absence from an
    // explicitly empty payload. Type forwards are a declaration vector;
    // an empty vector is omitted, not a present-empty companion.
    let present_empty = [
        SemanticPayloadFamily::CollectionFlows,
        SemanticPayloadFamily::ConditionalTypeRefinements,
        SemanticPayloadFamily::DeferredYields,
    ];
    for family in present_empty {
        source["shards"][0][family.as_str()] = json!({});
    }
    source["shards"][0]["runtime_values"] = json!({});
    let present = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let validated = validate_pack(&present, &DecodeLimits::default()).unwrap();
    assert_eq!(validated.shards.len(), 1);
    for family in
        brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::rows::SemanticPayloadFamily::ALL
    {
        assert_eq!(
            family.is_present(&validated.shards[0].decoded),
            present_empty.contains(&family),
            "{family:?} fixture route ran"
        );
    }
    assert_pack_parity(&present, "present-empty-companions");
}

fn assert_overlay_entry_parity(
    decoded_active: &ResolvedActiveSemanticModels,
    row_active: &ResolvedActiveSemanticModels,
    decoded: &SemanticModelOverlay,
    rows: &SemanticModelOverlay,
    label: &str,
) {
    let symbols = complete_symbols(decoded);
    assert_eq!(
        symbols,
        complete_symbols(rows),
        "{label}: symbol enumeration"
    );
    let relations = decoded.relations();
    let by_family = |relations: Vec<Arc<SemanticModelRelation>>| {
        let mut families = BTreeMap::new();
        for relation in relations {
            let family = brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                &relation.provenance.activation.matched_evidence.language,
            );
            families
                .entry(family.to_owned())
                .or_insert_with(Vec::new)
                .push(relation);
        }
        families
    };
    // Owner rule: cross-family interleaving is a choice; within-family order is checked.
    assert_eq!(
        by_family(relations.clone()),
        by_family(rows.relations()),
        "{label}: relation enumeration by family"
    );
    assert_eq!(
        decoded.composition_diagnostics(),
        rows.composition_diagnostics(),
        "{label}: diagnostic enumeration"
    );
    assert_eq!(
        format!("{:?}", decoded.runtime_value_contracts()),
        format!("{:?}", rows.runtime_value_contracts()),
        "{label}: runtime contracts"
    );
    assert_eq!(
        format!("{:?}", decoded.collection_flow_contracts()),
        format!("{:?}", rows.collection_flow_contracts()),
        "{label}: flow inventory"
    );
    assert_eq!(
        format!("{:?}", decoded.deferred_yield_contracts()),
        format!("{:?}", rows.deferred_yield_contracts()),
        "{label}: yield inventory"
    );
    let mut endpoints = BTreeSet::new();
    for relation in &relations {
        endpoints.insert(relation.from.as_str());
        endpoints.insert(relation.to.as_str());
    }
    endpoints.insert("not.in.this.pack");
    for id in endpoints {
        for (decoded, rows) in [
            (decoded.relations_from(id), rows.relations_from(id)),
            (decoded.relations_to(id), rows.relations_to(id)),
        ] {
            assert_eq!(
                decoded.disposition, rows.disposition,
                "{label}: relation disposition {id}"
            );
            assert_eq!(
                by_family(decoded.records),
                by_family(rows.records),
                "{label}: relations for {id}"
            );
        }
    }
    for symbol in &symbols {
        assert_eq!(
            decoded.visible_public_symbol(&symbol.qualified_name, &symbol.language),
            rows.visible_public_symbol(&symbol.qualified_name, &symbol.language),
            "{label}: public symbol"
        );
        assert_eq!(
            decoded.callable_family_id_for_symbol(symbol),
            rows.callable_family_id_for_symbol(symbol),
            "{label}: callable family"
        );
        assert_eq!(
            format!("{:?}", decoded.collection_flows_for(symbol)),
            format!("{:?}", rows.collection_flows_for(symbol)),
            "{label}: collection flow"
        );
        assert_eq!(
            format!(
                "{:?}",
                decoded
                    .conditional_type_refinements_for(symbol)
                    .collect::<Vec<_>>()
            ),
            format!(
                "{:?}",
                rows.conditional_type_refinements_for(symbol)
                    .collect::<Vec<_>>()
            ),
            "{label}: refinement"
        );
        assert_eq!(
            format!("{:?}", decoded.deferred_yields_for_factory(symbol)),
            format!("{:?}", rows.deferred_yields_for_factory(symbol)),
            "{label}: yield factory"
        );
        assert_eq!(
            decoded.has_generated_functions(&symbol.language),
            rows.has_generated_functions(&symbol.language),
            "{label}: generated language"
        );
        assert_eq!(
            format!(
                "{:?}",
                decoded.universal_root_for_language(&symbol.language)
            ),
            format!("{:?}", rows.universal_root_for_language(&symbol.language)),
            "{label}: universal root"
        );
        // This shared crate does not link language hook implementations. The
        // root corpus invokes this same matrix with the real language table.
        if Language::from_config_label(&symbol.language)
            .and_then(crate::analyzer::languages::language_support)
            .is_none()
        {
            continue;
        }
        if let Some(owner_id) = &symbol.owner_id {
            assert_eq!(
                format!("{:?}", decoded.members_named(owner_id, &symbol.name)),
                format!("{:?}", rows.members_named(owner_id, &symbol.name)),
                "{label}: named member"
            );
            assert_eq!(
                format!(
                    "{:?}",
                    decoded.member_target_on_owner(owner_id, &symbol.name)
                ),
                format!("{:?}", rows.member_target_on_owner(owner_id, &symbol.name)),
                "{label}: member target"
            );
            assert_eq!(
                decoded.member_present_on_owner(owner_id, &symbol.name),
                rows.member_present_on_owner(owner_id, &symbol.name),
                "{label}: member presence"
            );
            if let Some(operation) = &symbol.implicit_operation {
                assert_eq!(
                    format!(
                        "{:?}",
                        decoded.implicit_member_target_on_owner(owner_id, operation)
                    ),
                    format!(
                        "{:?}",
                        rows.implicit_member_target_on_owner(owner_id, operation)
                    ),
                    "{label}: implicit operation"
                );
            }
            let owners = decoded.symbols_with_id(owner_id);
            for owner in owners.records {
                assert_eq!(
                    format!(
                        "{:?}",
                        decoded.callable_owners_on_surface(decoded_active, &owner, &symbol.name)
                    ),
                    format!(
                        "{:?}",
                        rows.callable_owners_on_surface(row_active, &owner, &symbol.name)
                    ),
                    "{label}: callable owner surface"
                );
                let count = symbol
                    .structured_signature
                    .as_ref()
                    .map_or(0, |signature| signature.parameters.len() as u32);
                for arity in [0, count, count.saturating_add(1)] {
                    let key = SemanticModelCallableKey::new(
                        &symbol.language,
                        &owner.qualified_name,
                        &symbol.name,
                        symbol.has_receiver(),
                        arity,
                    );
                    assert_eq!(
                        format!("{:?}", decoded.callable_for_target(key)),
                        format!("{:?}", rows.callable_for_target(key)),
                        "{label}: callable target"
                    );
                    assert_eq!(
                        format!(
                            "{:?}",
                            decoded.callable_for_application(
                                key,
                                &SemanticModelCallApplication::positional(arity)
                            )
                        ),
                        format!(
                            "{:?}",
                            rows.callable_for_application(
                                key,
                                &SemanticModelCallApplication::positional(arity)
                            )
                        ),
                        "{label}: callable application"
                    );
                    assert_eq!(
                        decoded.callable_family_id_for_target(key),
                        rows.callable_family_id_for_target(key),
                        "{label}: target family"
                    );
                    assert_eq!(
                        format!(
                            "{:?}",
                            decoded.explicit_member_target_on_owner(
                                owner_id,
                                &symbol.name,
                                arity as usize
                            )
                        ),
                        format!(
                            "{:?}",
                            rows.explicit_member_target_on_owner(
                                owner_id,
                                &symbol.name,
                                arity as usize
                            )
                        ),
                        "{label}: explicit operation"
                    );
                }
            }
        } else {
            let ancestry = decoded.ancestors_of(symbol);
            let actual = rows.ancestors_of(symbol);
            assert_eq!(ancestry.records, actual.records, "{label}: ancestor order");
            assert_eq!(
                ancestry.disposition, actual.disposition,
                "{label}: ancestor disposition"
            );
            assert_eq!(
                ancestry.defects, actual.defects,
                "{label}: ancestor defects"
            );
            assert_eq!(
                format!("{:?}", decoded.owner_surface(symbol)),
                format!("{:?}", rows.owner_surface(symbol)),
                "{label}: owner surface"
            );
        }
    }
    for contract in decoded.runtime_value_contracts() {
        for exposure in contract.exposures() {
            for language in &exposure.languages {
                assert_eq!(
                    format!(
                        "{:?}",
                        decoded.runtime_exposures(&exposure.binding_name, language)
                    ),
                    format!(
                        "{:?}",
                        rows.runtime_exposures(&exposure.binding_name, language)
                    ),
                    "{label}: runtime exposure"
                );
            }
        }
    }
    for contract in decoded.deferred_yield_contracts() {
        for symbol in decoded.symbols_with_id(&contract.factory).records {
            assert_eq!(
                format!(
                    "{:?}",
                    decoded.deferred_yields_for(&symbol, &contract.resume, &contract.handle_type)
                ),
                format!(
                    "{:?}",
                    rows.deferred_yields_for(&symbol, &contract.resume, &contract.handle_type)
                ),
                "{label}: deferred scope"
            );
        }
    }
    for pattern in [".*", "create|open|spawn", "^no_such_semantic_symbol$"] {
        let patterns = crate::analyzer::SearchSymbolPatternBatch::compile(
            vec![pattern.to_owned()],
            false,
            None,
        );
        for limit in [0, 1, 3, usize::MAX] {
            assert_eq!(
                decoded.search_with_limit(&patterns, limit, None),
                rows.search_with_limit(&patterns, limit, None),
                "{label}: bounded search {pattern} limit {limit}"
            );
            assert_eq!(
                decoded.search_with_limit_filter(&patterns, limit, None, |s| s.name.len() % 2 == 0),
                rows.search_with_limit_filter(&patterns, limit, None, |s| s.name.len() % 2 == 0),
                "{label}: predicate search {pattern}"
            );
            let expected =
                rows.search_with_limit_filter(&patterns, limit, None, |s| s.name.len() % 2 == 0);
            let calls = std::cell::Cell::new(0usize);
            let actual = rows.augmentation_symbols(&patterns, limit, None, |s| {
                calls.set(calls.get() + 1);
                s.name.len() % 2 == 0
            });
            assert_eq!(
                (expected.0, expected.2),
                actual,
                "{label}: augmentation {pattern} limit {limit}"
            );
            if rows
                .row_source
                .as_ref()
                .and_then(|r| r.indexed_inputs(None))
                .is_some()
                && limit == 0
            {
                assert_eq!(calls.get(), 0, "resident cap stops before visiting slots");
            }
        }
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        // Cancellation stops pending row work. Both complete answers must
        // match exactly; a cancelled row read may be incomplete where an
        // already-composed empty decoded publication needs no further work.
        let expected = decoded.search_with_limit(&patterns, 3, Some(&cancelled));
        let actual = rows.search_with_limit(&patterns, 3, Some(&cancelled));
        if expected.2 && !actual.2 {
            assert!(
                cancelled.is_cancelled(),
                "only cancellation permits incomplete row parity"
            );
        } else {
            assert_eq!(expected, actual, "{label}: cancelled search");
        }
    }
    eprintln!(
        "{label}: full entry parity, symbols={}, relations={}",
        symbols.len(),
        relations.len()
    );
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17742: schema-48 Ruby hash targets changed canonical summary binding"
)]
fn ruby_schema_48_hash_target_keeps_legacy_binding() {
    use crate::analyzer::semantic_model::{
        CompilerOptions, ProcedureSummaryMemberKey, SourceFormat, compile_source,
    };
    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Ruby]);
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/procedure-summaries-v1.json"
    )))
    .unwrap();
    source["schema_version"] = json!(48);
    source["language"] = json!("ruby");
    source["ecosystem"] = json!("rubygems");
    source["compatibility"] = json!({"toolchains": []});
    source["shards"][0]["activation"] = json!([{"targets": [], "configurations": []}]);
    source["shards"][0]["payload"]["summaries"][0]["target"]["path"] = json!("foo.rb");
    source["shards"][0]["payload"]["summaries"][0]["target"]["symbol"] = json!("Foo#bar");
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (decoded, reader) = catalog_fixture_active(&[pack], "ruby-schema-48-hash");
    let rows = metadata_only_active(&decoded, &reader);
    for active in [&decoded, &rows] {
        let legacy = active.procedure_summaries_for_member(ProcedureSummaryMemberKey::new(
            "ruby", "foo", "Foo#bar", true, 1,
        ));
        let new_domain = active.procedure_summaries_for_member(ProcedureSummaryMemberKey::new(
            "ruby", "Foo", "bar", true, 1,
        ));
        assert!(
            legacy
                .records
                .iter()
                .any(|summary| summary.record.target.symbol == "Foo#bar")
        );
        assert!(new_domain.records.is_empty());
        let mut target = crate::analyzer::semantic::UnmaterializedExternalTarget::new_modeled(
            "foo",
            "Foo#bar",
            crate::analyzer::semantic::SemanticLanguage::Standard(Language::Ruby),
            1,
            true,
        )
        .unwrap();
        target.ruby_is_static = Some(false);
        let selected = active.procedure_summaries_for_external_target(&target);
        assert_eq!(selected.records.len(), 1);
        assert!(
            selected.records[0]
                .bind_unmaterialized_call_shape(&target)
                .is_some()
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17742: Ruby dot targets must not silently retarget across packs"
)]
fn ruby_dot_target_is_ambiguous_when_another_pack_adds_a_domain() {
    use crate::analyzer::semantic::{SemanticLanguage, UnmaterializedExternalTarget};
    use crate::analyzer::semantic_model::{
        CompilerOptions, SemanticModelMatchDisposition, SourceFormat, compile_source,
    };
    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Ruby]);
    let original: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/ruby-member-domains.json"
    )))
    .unwrap();
    let mut instance = original.clone();
    instance["pack_id"] = json!("test.ruby.member.instance");
    instance["shards"][0]["payload"]["members"]
        .as_array_mut()
        .unwrap()
        .retain(|member| member["id"] != "m.mustache-class-render");
    let summaries = instance["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap();
    summaries.retain(|summary| summary["id"] != "summary.mustache-class-render");
    summaries
        .iter_mut()
        .find(|summary| summary["id"] == "summary.mustache-instance-render")
        .unwrap()["target"]["symbol"] = json!("Mustache.render");
    let mut singleton = original;
    singleton["pack_id"] = json!("test.ruby.member.singleton");
    singleton["shards"][0]["payload"]["members"]
        .as_array_mut()
        .unwrap()
        .retain(|member| member["id"] != "m.mustache-instance-render");
    singleton["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap()
        .retain(|summary| summary["id"] != "summary.mustache-instance-render");
    let compile = |source: &Value| {
        compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap()
    };
    let (decoded, reader) = catalog_fixture_active(
        &[compile(&instance), compile(&singleton)],
        "ruby-cross-pack-domains",
    );
    let rows = metadata_only_active(&decoded, &reader);
    let mut target = UnmaterializedExternalTarget::new_modeled(
        "Mustache",
        "render",
        SemanticLanguage::Standard(Language::Ruby),
        2,
        true,
    )
    .unwrap();
    target.ruby_is_static = Some(false);
    for active in [&decoded, &rows] {
        let matched = active.procedure_summaries_for_external_target(&target);
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Conflict);
        assert_eq!(
            matched.applicability,
            crate::analyzer::semantic_model::ProcedureSummaryApplicability::Incomplete
        );
    }
    target.ruby_is_static = None;
    for active in [&decoded, &rows] {
        let matched = active.procedure_summaries_for_external_target(&target);
        assert_eq!(
            matched.applicability,
            crate::analyzer::semantic_model::ProcedureSummaryApplicability::Incomplete
        );
        assert!(matched.records.is_empty());
    }
    target.ruby_is_static = Some(false);

    // Two spellings for the same instance declaration may not be silently
    // collapsed even when their flow claims are identical.
    let mut aliases = instance.clone();
    let summaries = aliases["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap();
    let mut second = summaries
        .iter()
        .find(|summary| summary["id"] == "summary.mustache-instance-render")
        .unwrap()
        .clone();
    second["id"] = json!("summary.mustache-instance-explicit");
    second["target"]["symbol"] = json!("Mustache#render");
    summaries.push(second);
    let (decoded, reader) =
        catalog_fixture_active(&[compile(&aliases)], "ruby-duplicate-spellings");
    let rows = metadata_only_active(&decoded, &reader);
    for active in [&decoded, &rows] {
        let matched = active.procedure_summaries_for_external_target(&target);
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Conflict);
        assert_eq!(
            matched.applicability,
            crate::analyzer::semantic_model::ProcedureSummaryApplicability::Incomplete
        );
    }

    // Record IDs are pack-local: a different class may reuse the owner ID
    // and name a singleton render without adding a domain to Mustache.
    let mut unrelated = singleton;
    unrelated["pack_id"] = json!("test.ruby.member.unrelated");
    let owner = unrelated["shards"][0]["payload"]["types"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|owner| owner["name"] == "Mustache")
        .unwrap();
    owner["name"] = json!("Other");
    owner["locator"]["symbol"] = json!("Other");
    for summary in unrelated["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap()
    {
        let symbol = summary["target"]["symbol"].as_str().unwrap();
        if symbol.starts_with("Mustache") {
            summary["target"]["symbol"] = json!(symbol.replacen("Mustache", "Other", 1));
        }
    }
    let (decoded, reader) = catalog_fixture_active(
        &[compile(&instance), compile(&unrelated)],
        "ruby-unrelated-owner-id-collision",
    );
    let rows = metadata_only_active(&decoded, &reader);
    for active in [&decoded, &rows] {
        let key = crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
            "ruby", "Mustache", "render", true, 2,
        )
        .with_ruby_member_domain(Some(false))
        .with_ruby_workspace_domains(
            crate::analyzer::semantic_model::RubyWorkspaceMemberDomains::Empty,
        );
        let matched = active.procedure_summaries_for_member(key);
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Unique);
        assert_eq!(matched.records.len(), 1);
        assert_eq!(matched.records[0].record.target.symbol, "Mustache.render");
    }

    let mut same_domain = instance;
    let summaries = same_domain["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap();
    let mut overload = summaries
        .iter()
        .find(|summary| summary["id"] == "summary.mustache-instance-render")
        .unwrap()
        .clone();
    overload["id"] = json!("summary.mustache-instance-overload");
    overload["target"]["symbol"] = json!("Mustache.render(data,ctx)");
    summaries.push(overload);
    let (decoded, reader) =
        catalog_fixture_active(&[compile(&same_domain)], "ruby-same-domain-overloads");
    let rows = metadata_only_active(&decoded, &reader);
    for active in [&decoded, &rows] {
        let key = crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
            "ruby", "Mustache", "render", true, 2,
        )
        .with_ruby_member_domain(Some(false))
        .with_ruby_workspace_domains(
            crate::analyzer::semantic_model::RubyWorkspaceMemberDomains::Empty,
        );
        let matched = active.procedure_summaries_for_member(key);
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Unique);
        assert!(!matched.records.is_empty());
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17742: a one-domain Ruby dot summary applied to the opposite call domain"
)]
fn ruby_single_domain_dot_summary_matches_only_its_domain() {
    use crate::analyzer::semantic::{SemanticLanguage, UnmaterializedExternalTarget};
    use crate::analyzer::semantic_model::{
        CompilerOptions, ProcedureSummaryApplicability, ProcedureSummaryMemberKey,
        SemanticModelMatchDisposition, SourceFormat, compile_source,
    };
    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Ruby]);
    let original: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/ruby-member-domains.json"
    )))
    .unwrap();
    for is_static in [false, true] {
        let mut source = original.clone();
        source["pack_id"] = json!(format!("test.ruby.dot-domain.{is_static}"));
        source["shards"][0]["payload"]["members"]
            .as_array_mut()
            .unwrap()
            .retain(|member| member["name"] != "render" || member["is_static"] == is_static);
        let summaries = source["shards"][1]["payload"]["summaries"]
            .as_array_mut()
            .unwrap();
        summaries.retain(|summary| {
            let id = summary["id"].as_str().unwrap();
            id != if is_static {
                "summary.mustache-instance-render"
            } else {
                "summary.mustache-class-render"
            }
        });
        let summary = summaries
            .iter_mut()
            .find(|summary| {
                summary["target"]["symbol"]
                    .as_str()
                    .unwrap()
                    .contains("render")
            })
            .unwrap();
        summary["target"]["symbol"] = json!("Mustache.render");
        summary["target"]["formals"] = json!([]);
        summary["declared_effects"] = json!([{
            "id": "test.ruby.dot-domain", "timing": "immediate", "certainty": "definite"
        }]);
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, reader) = catalog_fixture_active(&[pack], "ruby-dot-single-domain");
        let rows = metadata_only_active(&decoded, &reader);
        for active in [&decoded, &rows] {
            for selected in [Some(is_static), Some(!is_static), None] {
                let key = ProcedureSummaryMemberKey::new("ruby", "Mustache", "render", true, 2)
                    .with_ruby_member_domain(selected)
                    .with_ruby_workspace_domains(
                        crate::analyzer::semantic_model::RubyWorkspaceMemberDomains::Empty,
                    );
                let effects = active.procedure_summaries_for_member(key);
                let mut target = UnmaterializedExternalTarget::new_modeled(
                    "Mustache",
                    "render",
                    SemanticLanguage::Standard(Language::Ruby),
                    2,
                    true,
                )
                .unwrap();
                target.ruby_is_static = selected;
                // This fixture simulates the Ruby resolver's owner-absence proof.
                target.resolver_owned_call_shape = true;
                let external = active.procedure_summaries_for_external_target(&target);
                for matched in [&effects, &external] {
                    if selected == Some(is_static) {
                        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Unique);
                        assert_eq!(matched.records.len(), 1);
                        assert_eq!(
                            matched.applicability,
                            ProcedureSummaryApplicability::Complete
                        );
                        assert_eq!(matched.records[0].declared_effects().len(), 1);
                    } else {
                        assert!(matched.records.is_empty(), "{matched:?}");
                        if selected.is_none() {
                            assert_eq!(
                                matched.applicability,
                                ProcedureSummaryApplicability::Incomplete
                            );
                        }
                    }
                }
            }
            let conflicting = ProcedureSummaryMemberKey::new("ruby", "Mustache", "render", true, 2)
                .with_ruby_member_domain(Some(is_static))
                .with_ruby_workspace_domains(
                    crate::analyzer::semantic_model::RubyWorkspaceMemberDomains::Both,
                );
            let matched = active.procedure_summaries_for_member(conflicting);
            assert_eq!(
                matched.applicability,
                ProcedureSummaryApplicability::Incomplete
            );
            assert!(matched.records.is_empty());
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17742: exact Ruby task and allocation summaries lost their selected member domain"
)]
fn ruby_exact_target_preserves_domain_for_task_and_allocation_summaries() {
    use crate::analyzer::semantic::{
        ArgumentDomain, SemanticCallArgument, SemanticLanguage, UnmaterializedExternalTarget,
        ValueId,
    };
    use crate::analyzer::semantic_model::{
        CompiledConcurrencyEffect, CompiledSummaryEffect, CompilerOptions,
        SemanticModelMatchDisposition, SourceFormat, compile_source,
    };
    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Ruby]);
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/ruby-member-domains.json"
    )))
    .unwrap();
    for summary in source["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .filter(|summary| {
            summary["target"]["symbol"]
                .as_str()
                .unwrap()
                .contains("render")
        })
    {
        summary["concurrency_effects"] = json!([{
            "kind": "task_spawn", "callable": {"kind": "parameter", "ordinal": 0}
        }]);
        summary["effects"] = json!([{
            "kind": "allocation", "event": "test.fresh", "output": {"kind": "normal_return"}
        }]);
    }
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (decoded, reader) = catalog_fixture_active(&[pack], "ruby-exact-domain-effects");
    let rows = metadata_only_active(&decoded, &reader);
    for active in [&decoded, &rows] {
        for (is_static, expected) in [(false, "Mustache#render"), (true, "Mustache::render")] {
            let mut target = UnmaterializedExternalTarget::new_modeled(
                "Mustache",
                "render",
                SemanticLanguage::Standard(Language::Ruby),
                2,
                true,
            )
            .unwrap()
            .with_call_arguments(&[
                SemanticCallArgument::direct(ValueId::new(0), ArgumentDomain::Positional),
                if is_static {
                    SemanticCallArgument::keyword(ValueId::new(1), "user")
                } else {
                    SemanticCallArgument::direct(ValueId::new(1), ArgumentDomain::Positional)
                },
            ]);
            target.ruby_is_static = Some(is_static);
            target.resolver_owned_call_shape = true;
            let selected = active.procedure_summaries_for_external_target(&target);
            assert_eq!(
                selected.disposition,
                SemanticModelMatchDisposition::Unique,
                "{selected:?}"
            );
            let [summary] = selected.records.as_slice() else {
                panic!("{selected:?}")
            };
            assert_eq!(summary.record.target.symbol, expected);
            assert!(
                summary
                    .record
                    .concurrency_effects
                    .iter()
                    .any(|effect| matches!(effect, CompiledConcurrencyEffect::TaskSpawn { .. }))
            );
            assert!(
                summary
                    .record
                    .effects
                    .iter()
                    .any(|effect| matches!(effect, CompiledSummaryEffect::Allocation { .. }))
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17742: an open Ruby member-domain read left a nonreturn summary uniquely selected"
)]
fn ruby_open_domain_read_cannot_prove_normal_continuation_absent() {
    use crate::analyzer::semantic_model::{
        CatalogError, CompilerOptions, FamilyOpen, ProcedureSummaryMemberKey,
        SemanticModelMatchDisposition, SourceFormat, compile_source,
        procedure_match_proves_normal_continuation_absent,
    };
    use crate::analyzer::store::model_catalog::{CatalogRowReader, OwnedCatalogRows};
    use brokk_bifrost_store_api::model_catalog::{CatalogParam, CatalogReadError, CatalogRowError};

    struct OpenRubyMembers;
    impl CatalogRowReader for OpenRubyMembers {
        fn row_error(&self, operation: &'static str, error: CatalogRowError) -> CatalogReadError {
            brokk_bifrost_store::analyzer::store::model_catalog::catalog_row_error(operation, error)
                .into()
        }
        fn owned_rows(
            &self,
            statement: &str,
            _: &[(&str, CatalogParam<'_>)],
            _: &CancellationToken,
        ) -> Result<OwnedCatalogRows, CatalogReadError> {
            if statement == questions::MEMBERS_BY_OWNER_NAME {
                return Err(CatalogError::FamilyOpen(FamilyOpen::content_for_realm(
                    "injected Ruby member read failure",
                    "ruby",
                ))
                .into());
            }
            Ok(OwnedCatalogRows {
                columns: Vec::new(),
                rows: Vec::new(),
            })
        }
    }

    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Ruby]);
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/ruby-member-domains.json"
    )))
    .unwrap();
    let summary = source["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|summary| summary["id"] == "summary.mustache-instance-render")
        .unwrap();
    summary["target"]["formals"] = json!([]);
    summary["normal_continuation_absent"] = json!(true);
    summary["transfers"] = json!([]);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (decoded, reader) = catalog_fixture_active(&[pack], "ruby-open-member-domain");
    let rows = metadata_only_active(&decoded, &reader);
    let key = ProcedureSummaryMemberKey::new("ruby", "Mustache", "render", true, 2)
        .with_ruby_member_domain(Some(false));
    assert!(procedure_match_proves_normal_continuation_absent(
        &rows.procedure_summaries_for_member(key)
    ));
    let open = rows.test_with_question_reader(Arc::new(OpenRubyMembers));
    let matched = open.procedure_summaries_for_member(key);
    assert_eq!(
        matched.records.len(),
        1,
        "the nonreturn claim was actually read"
    );
    assert!(matches!(
        matched.disposition,
        SemanticModelMatchDisposition::Open(_)
    ));
    assert!(!procedure_match_proves_normal_continuation_absent(&matched));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17742: Ruby domain conflicts replaced cancellation or stale summary reads"
)]
fn ruby_summary_open_cause_survives_domain_conflict() {
    use crate::analyzer::semantic::{SemanticLanguage, UnmaterializedExternalTarget};
    use crate::analyzer::semantic_model::{
        CatalogError, CompilerOptions, FamilyOpen, ProcedureSummaryMemberKey,
        SemanticModelMatchDisposition, SourceFormat, compile_source,
    };
    use crate::analyzer::store::model_catalog::{CatalogRowReader, OwnedCatalogRows};
    use brokk_bifrost_store_api::model_catalog::{CatalogParam, CatalogReadError, CatalogRowError};

    struct OpenReads(FamilyOpen);
    impl CatalogRowReader for OpenReads {
        fn row_error(&self, operation: &'static str, error: CatalogRowError) -> CatalogReadError {
            brokk_bifrost_store::analyzer::store::model_catalog::catalog_row_error(operation, error)
                .into()
        }
        fn owned_rows(
            &self,
            statement: &str,
            _: &[(&str, CatalogParam<'_>)],
            _: &CancellationToken,
        ) -> Result<OwnedCatalogRows, CatalogReadError> {
            let open = if statement == questions::SUMMARY_MEMBER {
                Some(self.0)
            } else if statement == questions::MEMBERS_BY_OWNER_NAME {
                Some(FamilyOpen::jvm("unrelated domain read failure"))
            } else {
                None
            };
            if let Some(open) = open {
                return Err(CatalogError::FamilyOpen(open).into());
            }
            Ok(OwnedCatalogRows {
                columns: Vec::new(),
                rows: Vec::new(),
            })
        }
    }

    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Ruby]);
    let original: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/ruby-member-domains.json"
    )))
    .unwrap();
    let mut instance = original.clone();
    instance["pack_id"] = json!("test.ruby.open-instance");
    instance["shards"][0]["payload"]["members"]
        .as_array_mut()
        .unwrap()
        .retain(|member| member["id"] != "m.mustache-class-render");
    let summaries = instance["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap();
    summaries.retain(|summary| summary["id"] != "summary.mustache-class-render");
    let summary = summaries
        .iter_mut()
        .find(|summary| summary["id"] == "summary.mustache-instance-render")
        .unwrap();
    summary["target"]["symbol"] = json!("Mustache.render");
    summary["target"]["formals"] = json!([]);
    let mut singleton = original;
    singleton["pack_id"] = json!("test.ruby.open-singleton");
    singleton["shards"][0]["payload"]["members"]
        .as_array_mut()
        .unwrap()
        .retain(|member| member["id"] != "m.mustache-instance-render");
    singleton["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap()
        .retain(|summary| summary["id"] != "summary.mustache-instance-render");
    let compile = |value: &Value| {
        compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(value).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap()
    };
    let (decoded, reader) = catalog_fixture_active(
        &[compile(&instance), compile(&singleton)],
        "ruby-summary-open-cause",
    );
    let rows = metadata_only_active(&decoded, &reader);
    let key = ProcedureSummaryMemberKey::new("ruby", "Mustache", "render", true, 2)
        .with_ruby_member_domain(Some(false));
    assert_eq!(
        rows.procedure_summaries_for_member(key).disposition,
        SemanticModelMatchDisposition::Conflict
    );
    let mut target = UnmaterializedExternalTarget::new_modeled(
        "Mustache",
        "render",
        SemanticLanguage::Standard(Language::Ruby),
        2,
        true,
    )
    .unwrap();
    target.ruby_is_static = Some(false);
    for expected in [
        FamilyOpen::jvm_stale_membership("stale summary"),
        FamilyOpen::jvm_cancelled(),
    ] {
        let active = rows.test_with_question_reader(Arc::new(OpenReads(expected)));
        for matched in [
            active.procedure_summaries_for_member(key),
            active.procedure_summaries_for_external_target(&target),
        ] {
            assert_eq!(
                matched.disposition,
                SemanticModelMatchDisposition::Open(expected)
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17742: an authored Ruby member alias crossed explicit method domains"
)]
fn ruby_explicit_member_aliases_stay_in_their_domain_for_both_backings() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Ruby]);
    let original: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/ruby-member-domains.json"
    )))
    .unwrap();
    for both in [false, true] {
        let mut source = original.clone();
        let members = source["shards"][0]["payload"]["members"]
            .as_array_mut()
            .unwrap();
        for member in members.iter_mut() {
            if member["id"] == "m.mustache-instance-render" {
                member["aliases"] = json!(["Mustache::render"]);
            } else if member["id"] == "m.mustache-class-render" {
                member["aliases"] = json!(["Mustache#render"]);
            }
        }
        if !both {
            members.retain(|member| member["id"] != "m.mustache-class-render");
            source["shards"][1]["payload"]["summaries"]
                .as_array_mut()
                .unwrap()
                .retain(|summary| summary["id"] != "summary.mustache-class-render");
        }
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, reader) = catalog_fixture_active(&[pack], "ruby-alias-domain");
        let rows = metadata_only_active(&decoded, &reader);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Ruby)));
        for active in [&decoded, &rows] {
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                active,
                &CancellationToken::new(),
                u64::MAX,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            for matched in [
                overlay.symbols_named("Mustache::render"),
                overlay.symbols_named_for("Mustache::render", "ruby"),
            ] {
                let methods = matched
                    .records
                    .iter()
                    .filter(|symbol| symbol.kind == SemanticModelSymbolKind::Method)
                    .collect::<Vec<_>>();
                if both {
                    assert_eq!(methods.len(), 1);
                    assert!(methods[0].is_static);
                } else {
                    assert!(methods.is_empty());
                }
            }
            let instance = overlay.symbols_named_for("Mustache#render", "ruby");
            let methods = instance
                .records
                .iter()
                .filter(|symbol| symbol.kind == SemanticModelSymbolKind::Method)
                .collect::<Vec<_>>();
            assert_eq!(methods.len(), 1);
            assert!(!methods[0].is_static);
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17742: Ruby curated and extracted members with the same signature merged across domains"
)]
fn ruby_composition_keeps_curated_and_extracted_domains_distinct() {
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, ArtifactExtractionKind, AuthoredSemanticModelPack, CompilerOptions,
        SourceFormat, compile_pack, compile_source,
    };
    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Ruby]);
    let original: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/ruby-member-domains.json"
    )))
    .unwrap();
    let original_members = original["shards"][0]["payload"]["members"]
        .as_array()
        .unwrap();
    let instance = original_members
        .iter()
        .find(|member| member["id"] == "m.mustache-instance-render")
        .unwrap()
        .clone();
    for extracted_static in [false, true] {
        let mut extracted = original.clone();
        extracted["pack_id"] = json!("test.ruby.composed-extracted");
        extracted["shards"].as_array_mut().unwrap().truncate(1);
        extracted["shards"][0]["payload"]["types"]
            .as_array_mut()
            .unwrap()
            .retain(|owner| owner["name"] == "Mustache");
        let mut member = instance.clone();
        member["id"] = json!("member.extracted.render");
        member["is_static"] = json!(extracted_static);
        member["receiver"] = json!({"pointer": false});
        extracted["shards"][0]["payload"]["members"] = json!([member]);
        let mut extracted: AuthoredSemanticModelPack = serde_json::from_value(extracted).unwrap();
        extracted.extraction = Some(ArtifactExtraction::single(
            ArtifactExtractionKind::RubyGemArchive,
            &"a".repeat(64),
        ));
        let extracted = compile_pack(&extracted, &CompilerOptions::default()).unwrap();

        let mut curated = original.clone();
        curated["pack_id"] = json!("test.ruby.composed-curated");
        curated["shards"].as_array_mut().unwrap().truncate(1);
        curated["shards"][0]["payload"]["types"]
            .as_array_mut()
            .unwrap()
            .retain(|owner| owner["name"] == "Mustache");
        let mut member = instance.clone();
        member["id"] = json!("member.curated.render");
        member["is_static"] = json!(!extracted_static);
        member["receiver"] = json!({"pointer": false});
        member["locator"]["symbol"] = json!(if extracted_static {
            "Mustache#render"
        } else {
            "Mustache::render"
        });
        curated["shards"][0]["payload"]["members"] = json!([member]);
        let curated = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&curated).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();

        let (decoded, reader) =
            catalog_fixture_active(&[extracted, curated], "ruby-composed-domains");
        let rows = metadata_only_active(&decoded, &reader);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Ruby)));
        for active in [&decoded, &rows] {
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                active,
                &CancellationToken::new(),
                u64::MAX,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let matched = overlay.symbols_named_for("Mustache.render", "ruby");
            let mut methods = matched
                .records
                .iter()
                .filter(|symbol| symbol.kind == SemanticModelSymbolKind::Method)
                .map(|symbol| (symbol.id.as_str(), symbol.is_static))
                .collect::<Vec<_>>();
            methods.sort_unstable();
            assert_eq!(
                methods,
                [
                    ("member.curated.render", !extracted_static),
                    ("member.extracted.render", extracted_static),
                ]
            );
        }
    }
}

#[cfg(test)]
#[test]
fn catalog_row_entries_for_rust_summary_families() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/procedure-summaries-v1.json"
    )))
    .unwrap();
    source["language"] = json!("rust");
    source["ecosystem"] = json!("cargo");
    source["compatibility"]["toolchains"] = json!([]);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    assert_pack_parity(&pack, "rust-summary-family-entries");
}

/// Search parity for explicitly test-only packs in a row-supported language.
pub fn assert_pack_search_parity(
    analyzer: &dyn IAnalyzer,
    packs: &[CompiledSemanticModelPack],
    pattern: &str,
) -> Vec<Arc<SemanticModelSymbol>> {
    let (active, reader) = catalog_fixture_active(packs, "exact-search-spelling");
    let rows = metadata_only_active(&active, &reader);
    assert!(
        rows.shards.iter().all(|s| s.decoded.is_none()),
        "the row search must run"
    );
    let before = SemanticModelOverlay::build(
        analyzer,
        &active,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let after = SemanticModelOverlay::build(
        analyzer,
        &rows,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let patterns =
        crate::analyzer::SearchSymbolPatternBatch::compile(vec![pattern.to_owned()], false, None);
    for limit in [0, 1, usize::MAX] {
        assert_eq!(
            before.search_with_limit(&patterns, limit, None),
            after.search_with_limit(&patterns, limit, None),
            "exact spelling {pattern}, limit {limit}"
        );
    }
    after.search_with_limit(&patterns, usize::MAX, None).0
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#6685: pre-composition candidates omitted a curated-only member's representative-qualified name"
)]
fn catalog_row_search_preserves_renamed_curated_only_member() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, ArtifactExtractionKind, CompilerOptions, SourceFormat, compile_source,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["language"] = json!("rust");
    source["ecosystem"] = json!("cargo");
    source["compatibility"]["toolchains"] = json!([]);
    let mut owner = source["shards"][0]["payload"]["types"][0].clone();
    owner["hierarchy"] = json!([]);
    owner["aliases"] = json!([]);
    let mut member = source["shards"][0]["payload"]["members"][0].clone();
    source["shards"][0]["payload"] = json!({ "kind":"declaration_facts", "types":[owner.clone()], "members":[], "relations":[] });
    source["pack_id"] = json!("fixture.search-artifact");
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["compatibility"]
        .as_object_mut()
        .unwrap()
        .remove("bifrost");
    let mut artifact: crate::analyzer::semantic_model::AuthoredSemanticModelPack =
        serde_json::from_value(source.clone()).unwrap();
    artifact.extraction = Some(ArtifactExtraction::single(
        ArtifactExtractionKind::RustdocJson,
        &"a".repeat(64),
    ));
    let artifact =
        crate::analyzer::semantic_model::compile_pack(&artifact, &CompilerOptions::default())
            .unwrap();
    source["pack_id"] = json!("fixture.search-curated");
    owner["id"] = json!("type.curated.widget");
    owner["name"] = json!("alias.Widget");
    owner["aliases"] = json!(["com.acme.Widget"]);
    member["id"] = json!("member.curated.only");
    member["owner"] = json!("type.curated.widget");
    member["name"] = json!("curated_only");
    member["aliases"] = json!([]);
    member["visibility"] = json!("public");
    source["shards"][0]["payload"]["types"] = json!([owner]);
    source["shards"][0]["payload"]["members"] = json!([member]);
    let curated = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    source["pack_id"] = json!("fixture.search-single");
    source["shards"][0]["payload"]["types"][0]["id"] = json!("type.single");
    source["shards"][0]["payload"]["types"][0]["name"] = json!("standalone.Widget");
    source["shards"][0]["payload"]["types"][0]["aliases"] = json!([]);
    source["shards"][0]["payload"]["members"][0]["id"] = json!("member.single.only");
    source["shards"][0]["payload"]["members"][0]["owner"] = json!("type.single");
    let single = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (active, reader) =
        catalog_fixture_active(&[artifact, curated, single], "renamed-curated-only-member");
    let rows = metadata_only_active(&active, &reader);
    assert!(
        rows.shards.iter().all(|s| s.decoded.is_none()),
        "the witness must use rows"
    );
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
    let before = SemanticModelOverlay::build(
        &analyzer,
        &active,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let mut after = SemanticModelOverlay::build(
        &analyzer,
        &rows,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
        &crate::retention_budget::RetentionBudget::for_tests(),
    );
    Arc::make_mut(after.row_source.as_mut().unwrap()).cache = Some(cache.clone());
    // Group the terminal identifier so sigil normalization preserves '$' as an anchor.
    let patterns = crate::analyzer::SearchSymbolPatternBatch::compile(
        vec!["^com[.]acme[.]Widget[.](?:curated_only)$".into()],
        false,
        None,
    );
    for limit in [0, 1, usize::MAX] {
        let expected = before.search_with_limit(&patterns, limit, None);
        let actual = after.search_with_limit(&patterns, limit, None);
        assert_eq!(expected, actual);
        assert_eq!(actual.1, 1, "the composed spelling must match");
        assert!(actual.2);
        if let Some(symbol) = actual.0.first() {
            assert_eq!(symbol.id, "member.curated.only");
            assert_eq!(symbol.qualified_name, "com.acme.Widget.curated_only");
            assert!(
                symbol
                    .aliases
                    .iter()
                    .any(|a| a == "alias.Widget.curated_only")
            );
        }
    }
    let mixed = crate::analyzer::SearchSymbolPatternBatch::compile(
        vec!["curated_only".into()],
        false,
        None,
    );
    for limit in [0, 1, 2, usize::MAX] {
        let expected = before.search_with_limit(&mixed, limit, None);
        let actual = after.search_with_limit(&mixed, limit, None);
        assert_eq!(expected, actual, "single/multi merge, limit {limit}");
        assert_eq!(actual.1, 2, "both matching groups ran");
        assert!(actual.2);
    }
    // Search composes symbols alone and no longer fills the composed-group
    // cache, whose entries carry relations. The merged answers above are the
    // proof that the matching groups composed.
    assert_eq!(
        cache.composition_cache_stats().group_misses,
        0,
        "pattern search composes symbols without the composed-group cache"
    );
    assert_overlay_entry_parity(
        &active,
        &rows,
        &before,
        &after,
        "renamed-curated-only-member",
    );
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#6685: a sole owner in an alias group still needs global raw-ID and guarded qualification"
)]
fn catalog_row_single_contributor_search_preserves_exceptional_qualification() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget;
    let mut alpha: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    alpha["schema_version"] = json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    alpha["language"] = json!("rust");
    alpha["ecosystem"] = json!("cargo");
    alpha["compatibility"] = json!({"toolchains":[]});
    alpha["pack_id"] = json!("fixture.single-alpha");
    let mut owner = alpha["shards"][0]["payload"]["types"][0].clone();
    owner["id"] = json!("shared.curated");
    owner["name"] = json!("Alpha");
    owner["aliases"] = json!([]);
    owner["hierarchy"] = json!([]);
    let mut member = alpha["shards"][0]["payload"]["members"][0].clone();
    member["id"] = json!("alpha.create");
    member["owner"] = json!("shared.curated");
    member["signature"] = json!({"parameters":[]});
    alpha["shards"][0]["payload"] =
        json!({"kind":"declaration_facts","types":[owner],"members":[member],"relations":[]});
    let mut beta = alpha.clone();
    beta["pack_id"] = json!("fixture.single-beta");
    beta["shards"][0]["payload"]["types"][0]["name"] = json!("Beta");
    beta["shards"][0]["payload"]["members"][0]["id"] = json!("beta.create");
    let mut guarded = alpha.clone();
    guarded["shards"][0]["payload"]["types"][0]["guard"] = json!({"required_targets":["windows"]});
    for (label, sources) in [("shared", vec![alpha, beta]), ("guarded", vec![guarded])] {
        let packs = sources
            .iter()
            .map(|source| {
                compile_source(
                    SourceFormat::Json,
                    &serde_json::to_vec(source).unwrap(),
                    &CompilerOptions::default(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let (mut active, reader) = catalog_fixture_active(&packs, label);
        let mutable = Arc::get_mut(&mut active).unwrap();
        for shard in &mut mutable.shards {
            Arc::get_mut(&mut Arc::get_mut(shard).unwrap().metadata)
                .unwrap()
                .matched_evidence
                .target = Some("linux".into());
        }
        mutable.indexes = MatcherIndexes::build(
            &mutable.shards,
            SemanticModelRuntimeLimits::default(),
            &CancellationToken::new(),
            &mut mutable.activation_report().clone(),
        )
        .unwrap();
        let rows = metadata_only_active(&active, &reader);
        assert!(rows.shards.iter().all(|s| s.decoded.is_none()));
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
        let before = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let mut after = SemanticModelOverlay::build(
            &analyzer,
            &rows,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let cache = SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        Arc::make_mut(after.row_source.as_mut().unwrap()).cache = Some(cache.clone());
        let patterns = crate::analyzer::SearchSymbolPatternBatch::compile(
            vec!["^shared[.]curated[.](?:create)$".into()],
            false,
            None,
        );
        for limit in [0, 1, usize::MAX] {
            let expected = before.search_with_limit(&patterns, limit, None);
            let actual = after.search_with_limit(&patterns, limit, None);
            assert_eq!(expected, actual, "{label}, limit {limit}");
            assert_eq!(actual.1, packs.len(), "positive matching path ran");
            assert!(actual.2);
            assert!(
                actual
                    .0
                    .iter()
                    .all(|s| s.qualified_name == "shared.curated.create")
            );
        }
        let stats = cache.composition_cache_stats();
        assert_eq!(
            stats.group_misses, 0,
            "single groups never compose: {label}"
        );
        assert!(stats.search_retained_bytes > 0, "row candidate stream ran");
    }
}

/// Entry parity on a live analyzer also checks generated facts and authored anchors.
pub fn assert_active_entry_parity(
    analyzer: &dyn IAnalyzer,
    active: &Arc<ResolvedActiveSemanticModels>,
) {
    let row_active = metadata_only_active_with_reader(
        active,
        active
            .source_reader
            .as_ref()
            .expect("activated catalog reader")
            .clone(),
    );
    let mut before = SemanticModelOverlay::build(
        analyzer,
        active,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let mut after = SemanticModelOverlay::build(
        analyzer,
        &row_active,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    assert!(
        active.shards.iter().all(|shard| shard.decoded.is_some()),
        "the accounting regression must exercise an all-decoded set"
    );
    assert!(before.row_source.is_none());
    let source = before
        .selected_source
        .take()
        .expect("selected original inputs");
    let [anchors, generated_symbols, generated_relations] = source.retained_owned_input_bytes();
    assert!(
        anchors > std::mem::size_of::<locations::SourceAnchors>(),
        "authored anchors must be retained"
    );
    assert!(
        generated_symbols > std::mem::size_of::<Vec<SemanticModelSymbol>>(),
        "generated symbols must be retained"
    );
    assert!(
        generated_relations > std::mem::size_of::<Vec<SemanticModelRelation>>(),
        "generated relations must be retained"
    );
    let without_copies = before.retained_bytes_lower_bound();
    before.selected_source = Some(source);
    let with_copies = before.retained_bytes_lower_bound();
    assert_eq!(
        with_copies - without_copies,
        (anchors + generated_symbols + generated_relations) as u64,
        "all-decoded overlay must charge exactly the retained anchors and generated vectors"
    );
    eprintln!(
        "D2_RETENTION live Rust generator/authored fixture: before={without_copies} after={with_copies} anchors={anchors} generated_symbols={generated_symbols} generated_relations={generated_relations}"
    );
    let both_sources = after.retained_bytes_lower_bound();
    let row_source = after.row_source.take().expect("row reader alias");
    assert!(Arc::ptr_eq(
        &row_source,
        after.selected_source.as_ref().unwrap()
    ));
    assert_eq!(
        after.retained_bytes_lower_bound(),
        both_sources,
        "aliased row and selected sources are charged once"
    );
    after.row_source = Some(row_source);
    assert_overlay_entry_parity(
        active,
        &row_active,
        &before,
        &after,
        "live-generated-and-authored-entry-parity",
    );
}

#[cfg(test)]
#[test]
fn catalog_row_cancelled_search_does_not_prove_guarded_emptiness() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["compatibility"]
        .as_object_mut()
        .unwrap()
        .remove("bifrost");
    source["language"] = json!("rust");
    source["ecosystem"] = json!("cargo");
    source["compatibility"]["toolchains"] = json!([]);
    for records in ["types", "members"] {
        for record in source["shards"][0]["payload"][records]
            .as_array_mut()
            .unwrap()
        {
            record["guard"] = json!({"required_targets":["windows"]});
        }
    }
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    catalog
        .register_compiled_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::EphemeralWorkspace,
                source_id: "guard-empty-cancellation".into(),
            },
        )
        .unwrap();
    let validated = validate_pack(&pack, &DecodeLimits::default()).unwrap();
    let mut shards = fixture_shards(&pack, validated.shards, "guard-empty-cancellation");
    for shard in &mut shards {
        Arc::get_mut(&mut shard.metadata)
            .unwrap()
            .matched_evidence
            .target = Some("linux".into());
    }
    let mut decoded = active(shards);
    let (reader, identities) = catalog
        .runtime_source_reader_with_shard_keys(decoded.shards.iter().map(|s| {
            (
                s.manifest.content_sha256.as_str(),
                s.descriptor.shard_id.as_str(),
                s.source_kind,
            )
        }))
        .unwrap();
    for (shard, identity) in decoded.shards.iter_mut().zip(identities) {
        Arc::get_mut(&mut Arc::get_mut(shard).unwrap().metadata)
            .unwrap()
            .row_store = Some(identity);
    }
    let decoded = Arc::new(decoded);
    let rows = metadata_only_active(&decoded, &reader);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
    let before = SemanticModelOverlay::build(
        &analyzer,
        &decoded,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let after = SemanticModelOverlay::build(
        &analyzer,
        &rows,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    assert!(
        complete_symbols(&before).is_empty(),
        "guards actually removed every symbol"
    );
    let patterns =
        crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    assert_eq!(
        before.search_with_limit(&patterns, 3, Some(&cancellation)),
        (Vec::new(), 0, true)
    );
    assert_eq!(
        after.search_with_limit(&patterns, 3, Some(&cancellation)),
        (Vec::new(), 0, false)
    );
    assert_overlay_entry_parity(
        &decoded,
        &rows,
        &before,
        &after,
        "guard-empty-cancelled-search",
    );
}

#[cfg(test)]
#[test]
fn catalog_row_entries_preserve_positive_companion_records() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] = json!(4);
    source["language"] = json!("rust");
    source["ecosystem"] = json!("cargo");
    source["compatibility"]["toolchains"] = json!([]);
    let types = ["map", "iter-handle", "key", "value"]
        .into_iter()
        .map(|id| {
            json!({
                "id":id,"name":format!("fixture.{id}"),"type_kind":"struct","visibility":"public",
                "locator":{"kind":"artifact","path":"fixture","symbol":id}
            })
        })
        .collect::<Vec<_>>();
    source["shards"][0]["payload"] = json!({"kind":"declaration_facts","types":types,"members":[
        {"id":"iter","owner":"map","name":"iter","member_kind":"method","visibility":"public","callable_family_complete":true,
         "signature":{"parameters":[],"returns":{"kind":"declared","id":"iter-handle"}},"receiver":{"pointer":false},
         "locator":{"kind":"artifact","path":"fixture","symbol":"iter"}},
        {"id":"next","owner":"iter-handle","name":"next","member_kind":"method","visibility":"public","callable_family_complete":true,
         "signature":{"parameters":[],"returns":{"kind":"tuple","elements":[
             {"kind":"by_ref","element":{"kind":"declared","id":"key"}},
             {"kind":"by_ref","element":{"kind":"declared","id":"value"}}
         ]}},"receiver":{"pointer":false},"locator":{"kind":"artifact","path":"fixture","symbol":"next"}},
        {"id":"is_key","owner":"map","name":"is_key","member_kind":"method","visibility":"public","callable_family_complete":true,
         "signature":{"parameters":[{"name":"input","type":{"kind":"declared","id":"key"}}],"returns":{"kind":"named","name":"bool"}},
         "receiver":{"pointer":false},"locator":{"kind":"artifact","path":"fixture","symbol":"is_key"}}
    ],"relations":[]});
    let mut deferred:Value = serde_json::from_slice(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/../bifrost-semantic-model/src/analyzer/semantic_model/csmi/profiles/deferred-yield-shared-entry.json"))).unwrap();
    let mut pending = vec![&mut deferred];
    while let Some(value) = pending.pop() {
        match value {
            Value::String(text) => {
                if let Some((_, replacement)) = [
                    ("Map", "map"),
                    ("Iter", "iter-handle"),
                    ("Key", "key"),
                    ("Value", "value"),
                ]
                .iter()
                .find(|(old, _)| old == text)
                {
                    *text = (*replacement).to_owned();
                }
            }
            Value::Array(values) => pending.extend(values.iter_mut()),
            Value::Object(values) => pending.extend(values.values_mut()),
            _ => {}
        }
    }
    source["shards"][0]["deferred_yields"] = json!({"yields":[{
        "factory":"iter","resume":"next","handleType":"iter-handle","payload":deferred,"coverage":"complete"
    }]});
    source["shards"][0]["collection_flows"] = json!({"flows":[{
        "callable":"iter","payload":{"kind":"collection-flow","callable":"iter","roots":[],"transfers":[],"invocations":[]},"coverage":"complete"
    }]});
    source["shards"][0]["conditional_type_refinements"] = json!({"refinements":[{
        "payload":{"kind":"conditional-type-refinement","callable":"is_key","subject":{"kind":"parameter","position":0},
            "outcome":{"kind":"supported","semantics":"biconditional","target":{"kind":"reference","symbol":"key"}}},"coverage":"complete"
    }]});
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let validated = validate_pack(&pack, &DecodeLimits::default()).unwrap();
    assert_eq!(
        validated.shards[0]
            .decoded
            .collection_flows()
            .unwrap()
            .flows
            .len(),
        1,
        "positive flow route ran"
    );
    assert_eq!(
        validated.shards[0]
            .decoded
            .conditional_type_refinements()
            .unwrap()
            .refinements
            .len(),
        1,
        "positive refinement route ran"
    );
    assert_eq!(
        validated.shards[0]
            .decoded
            .deferred_yields()
            .unwrap()
            .yields
            .len(),
        1,
        "positive deferred route ran"
    );
    assert_pack_parity(&pack, "positive-rust-companions");

    // Exercise the catalog/Rust boundary for all four signature families.
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["compatibility"]
        .as_object_mut()
        .unwrap()
        .remove("bifrost");
    source["shards"][0]["callable_values"] = json!({"facts": [{"payload": {
        "kind": "callback-invocation", "callable": "is_key",
        "callback": {"root": {"phase": "input", "role": "parameter", "position": 0}},
        "shape": {"parameters": 0, "results": 0}, "arguments": [],
        "timing": "during-call", "modality": "may"
    }}], "coverage": [{"family": "callback-invocations", "callable": "is_key", "status": "partial"}]});
    let contract_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (decoded_contracts, contract_reader) = catalog_fixture_active(
        std::slice::from_ref(&contract_pack),
        "contract-batch-parity",
    );
    let row_contracts = metadata_only_active(&decoded_contracts, &contract_reader);
    let row_reads = composition::RowCompositionReads::new(&row_contracts, &[], &[]);
    let scoped = composition::GroupInput::for_language(&row_reads, "rust");
    let ids = vec!["iter".to_owned(), "is_key".to_owned()];
    let plan = {
        let connection = contract_reader.connection.lock().unwrap();
        let sql = format!("EXPLAIN QUERY PLAN {}", composition::CONTRACTS);
        let mut statement = connection.prepare(&sql).unwrap();
        statement
            .query_map(
                rusqlite::named_params! { ":ids": serde_json::to_string(&ids).unwrap() },
                |row| row.get::<_, String>(3),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    for index in [
        "catalog_callable_value_returned_lookup",
        "catalog_callable_value_callback_lookup",
    ] {
        assert!(
            plan.iter()
                .any(|line| line.contains(index) && line.contains("callable=?")),
            "{index}: {plan:#?}"
        );
    }
    let signatures = scoped.contract_signatures(&ids).unwrap().unwrap();
    let provider = ModelProvider {
        pack_id: contract_pack.manifest.pack_id.clone(),
        pack_version: contract_pack.manifest.version.clone(),
        pack_digest: contract_pack.manifest.semantic_sha256.clone(),
    };
    for id in ids {
        let decoded = decoded_contracts
            .declaration_contract_signature(&id, &provider, &mut || {
                Ok::<_, std::convert::Infallible>(())
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            signatures.get(&(id.clone(), provider.clone())),
            Some(&decoded),
            "{id}: catalog batch retains every contract family"
        );
    }

    // A coverage claim is independent of the facts and must participate in
    // the same agreement decision for both backing stores.
    source["pack_id"] = json!("fixture.callable-coverage-other");
    source["shards"][0]["callable_values"]["coverage"][0]["status"] = json!("unknown");
    let other_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (coverage_decoded, coverage_reader) = catalog_fixture_active(
        &[contract_pack.clone(), other_pack.clone()],
        "callable-coverage-disagreement",
    );
    let coverage_rows = metadata_only_active(&coverage_decoded, &coverage_reader);
    let reads = composition::RowCompositionReads::new(&coverage_rows, &[], &[]);
    let scoped = composition::GroupInput::for_language(&reads, "rust");
    let row_signatures = scoped
        .contract_signatures(&["is_key".to_owned()])
        .unwrap()
        .unwrap();
    let providers = [&contract_pack, &other_pack].map(|pack| ModelProvider {
        pack_id: pack.manifest.pack_id.clone(),
        pack_version: pack.manifest.version.clone(),
        pack_digest: pack.manifest.semantic_sha256.clone(),
    });
    let mut decoded_signatures = Vec::new();
    for provider in &providers {
        let signature = coverage_decoded
            .declaration_contract_signature("is_key", provider, &mut || {
                Ok::<_, std::convert::Infallible>(())
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            row_signatures.get(&("is_key".to_owned(), provider.clone())),
            Some(&signature)
        );
        decoded_signatures.push(signature);
    }
    assert!(
        !brokk_bifrost_resolution_api::active_models::declaration_contracts_agree(
            &providers,
            |provider, _| Ok::<_, std::convert::Infallible>(
                row_signatures
                    .get(&("is_key".to_owned(), provider.clone()))
                    .cloned()
            ),
            &mut || Ok(())
        )
        .unwrap(),
        "different coverage cannot join"
    );
    assert_ne!(decoded_signatures[0], decoded_signatures[1]);

    // One provider may have both decoded and row-backed shards. Its decoded
    // postings must remain available while the batch reads the companion row.
    let mut mixed_source = source.clone();
    let mut companion = mixed_source["shards"][0].clone();
    companion["id"] = json!("row-only-flow");
    companion["payload"] =
        json!({"kind":"declaration_facts", "types":[], "members":[], "relations":[]});
    for family in [
        "conditional_type_refinements",
        "deferred_yields",
        "callable_values",
    ] {
        companion.as_object_mut().unwrap().remove(family);
    }
    mixed_source["shards"][0]
        .as_object_mut()
        .unwrap()
        .remove("collection_flows");
    mixed_source["shards"]
        .as_array_mut()
        .unwrap()
        .push(companion);
    let mixed_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&mixed_source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (full, mixed_reader) =
        catalog_fixture_active(std::slice::from_ref(&mixed_pack), "mixed-contract-batch");
    let mut mixed_shards = Vec::new();
    for shard in &full.shards {
        mixed_shards.push(ActiveSemanticModelShard {
            metadata: Arc::clone(&shard.metadata),
            decoded: if shard.descriptor.shard_id == "row-only-flow" {
                None
            } else {
                shard.decoded.clone()
            },
        });
    }
    let mut mixed = active(mixed_shards);
    mixed.active_model_set_hash = full.active_model_set_hash.clone();
    let reader: Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader> =
        Arc::new(mixed_reader);
    mixed
        .install_request_source(Some(Arc::new(
            crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                Arc::clone(&reader),
                &mixed.active_model_set_hash,
            ),
        )))
        .unwrap();
    mixed.source_reader = Some(reader);
    let reads = composition::RowCompositionReads::new(&mixed, &[], &[]);
    let scoped = composition::GroupInput::for_language(&reads, "rust");
    let ids = vec!["iter".to_owned(), "is_key".to_owned()];
    let signatures = scoped.contract_signatures(&ids).unwrap().unwrap();
    let provider = ModelProvider {
        pack_id: mixed_pack.manifest.pack_id.clone(),
        pack_version: mixed_pack.manifest.version.clone(),
        pack_digest: mixed_pack.manifest.semantic_sha256.clone(),
    };
    for id in ids {
        let decoded = full
            .declaration_contract_signature(&id, &provider, &mut || {
                Ok::<_, std::convert::Infallible>(())
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            signatures.get(&(id.clone(), provider.clone())),
            Some(&decoded),
            "{id}: mixed backing retains decoded and row facts"
        );
    }

    // Reuse the independent public CSMI runtime fixture on its own eligible
    // JavaScript publication. Its activation/profile binding remains exact.
    let document: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../bifrost-semantic-model/src/analyzer/semantic_model/csmi/profiles/runtime-values.fixture.json"
    )))
    .unwrap();
    let mut exposure = document["semanticModels"][0]["extensionFacts"][0]["payload"].clone();
    exposure.as_object_mut().unwrap().remove("kind");
    let mut behavior = document["semanticModels"][0]["extensionFacts"][1]["payload"].clone();
    behavior.as_object_mut().unwrap().remove("kind");
    source["language"] = json!("javascript");
    source["ecosystem"] = json!("npm");
    source["pack_id"] = json!("fixture.runtime-row-parity");
    for family in [
        "deferred_yields",
        "collection_flows",
        "conditional_type_refinements",
    ] {
        source["shards"][0].as_object_mut().unwrap().remove(family);
    }
    source["shards"][0]["activation"] = json!([{
        "package":{"name":exposure["runtime"]["runtimeArtifact"]},
        "artifact_sha256":exposure["runtime"]["runtimeArtifactDigest"],"configurations":[exposure["runtimeProfileDigest"]]
    }]);
    source["shards"][0]["runtime_values"] = json!({"exposures":[exposure],"behaviors":[behavior]});
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let validated = validate_pack(&pack, &DecodeLimits::default()).unwrap();
    assert_eq!(
        validated.shards[0]
            .decoded
            .runtime_values()
            .unwrap()
            .exposures
            .len(),
        1,
        "positive exposure route ran"
    );
    assert_pack_parity(&pack, "positive-javascript-runtime-values");
}

#[test]
#[ignore = "operator supplies BIFROST_PARITY_BUNDLE pointing at a copied release bundle"]
fn catalog_row_search_parity_for_real_bundle() {
    let packs = real_bundle_packs();
    let (active, reader) = catalog_fixture_active(&packs, "real-std-and-curated-search");
    let rows = metadata_only_active(&active, &reader);
    let owner_ids = active
        .shards
        .iter()
        .filter_map(|s| s.decoded().payload().declaration_facts())
        .flat_map(|(types, _, _)| types.iter().map(|t| t.id.clone()))
        .collect::<BTreeSet<_>>();
    let mut qualifications = HashMap::default();
    (&reader as &dyn brokk_bifrost_store_api::model_catalog::CatalogRowReader)
        .visit_owned_rows(
            questions::SEARCH_OWNER_QUALIFICATIONS,
            brokk_bifrost_store_api::catalog_params! { ":ids":serde_json::to_string(&owner_ids).unwrap() },
            None,
            |row| {
                super::row_entry_points::reduce_owner_qualification_row(&mut qualifications, row)?;
                Ok(true)
            },
        )
        .unwrap();
    let owner_records = qualifications
        .values()
        .map(|q| q.addresses.len())
        .sum::<usize>();
    let exceptional_records = qualifications
        .values()
        .filter(|q| q.addresses.len() != 1 || q.guarded)
        .map(|q| q.addresses.len())
        .sum::<usize>();
    let exceptional_ids = qualifications
        .iter()
        .filter(|(_, q)| q.addresses.len() != 1 || q.guarded)
        .map(|(id, _)| id)
        .collect::<Vec<_>>();
    eprintln!(
        "real corpus qualification: owner_records={owner_records}, exceptional_records={exceptional_records}, exceptional_ids={exceptional_ids:?}"
    );
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
    let started_cpu = process_cpu_seconds();
    let before = SemanticModelOverlay::build(
        &analyzer,
        &active,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    if let (Some(start), Some(end)) = (started_cpu, process_cpu_seconds()) {
        eprintln!(
            "release corpus decoded eager build CPU_ms={:.3}",
            (end - start) * 1000.0
        );
    }
    let mut after = SemanticModelOverlay::build(
        &analyzer,
        &rows,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
        &crate::retention_budget::RetentionBudget::for_tests(),
    );
    Arc::make_mut(after.row_source.as_mut().unwrap()).cache = Some(cache.clone());
    assert!(
        complete_symbols(&before).len() > 10_000,
        "real std corpus route ran"
    );
    for (pattern, limit) in [
        (".*", 17),
        ("File|Command|spawn", 3),
        ("^std::", 0),
        ("File|Command|spawn", 3),
    ] {
        let patterns = crate::analyzer::SearchSymbolPatternBatch::compile(
            vec![pattern.to_owned()],
            false,
            None,
        );
        let expected = before.search_with_limit(&patterns, limit, None);
        let _request = crate::cache_db::sql_profile::request_scope("real-std-row-search-parity");
        let started_cpu = process_cpu_seconds();
        let actual = after.search_with_limit(&patterns, limit, None);
        if let (Some(start), Some(end)) = (started_cpu, process_cpu_seconds()) {
            eprintln!(
                "release corpus row search {pattern} CPU_ms={:.3}",
                (end - start) * 1000.0
            );
        }
        eprintln!(
            "release corpus cache {pattern}: {:?}",
            cache.composition_cache_stats()
        );
        assert_eq!(expected.1, actual.1, "{pattern}: exact total");
        assert_eq!(expected.2, actual.2, "{pattern}: completeness");
        assert_eq!(expected.0.len(), actual.0.len(), "{pattern}: first-N count");
        for (index, (expected, actual)) in expected.0.iter().zip(&actual.0).enumerate() {
            assert_eq!(expected, actual, "{pattern}: first-N order at {index}");
        }
        eprintln!(
            "real std + curated: {pattern}, first-N={}, exact_total={}",
            actual.0.len(),
            actual.1
        );
    }
}

#[cfg(all(test, unix))]
fn process_cpu_seconds() -> Option<f64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage initializes this correctly sized output on success.
    let status = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    assert_eq!(
        status,
        0,
        "getrusage: {:?}",
        std::io::Error::last_os_error()
    );
    // SAFETY: the successful call above initialized every field.
    let usage = unsafe { usage.assume_init() };
    Some(
        usage.ru_utime.tv_sec as f64
            + usage.ru_utime.tv_usec as f64 / 1_000_000.0
            + usage.ru_stime.tv_sec as f64
            + usage.ru_stime.tv_usec as f64 / 1_000_000.0,
    )
}

#[cfg(all(test, not(unix)))]
fn process_cpu_seconds() -> Option<f64> {
    None
}

#[cfg(test)]
#[test]
fn catalog_row_composition_cache_eviction_preserves_answers() {
    let _languages = neutral_catalog_languages();
    use brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let packs = GOLDEN_PACKS
        .iter()
        .filter(|path| path.starts_with("semantic-packs/rust-codeql-parity/"))
        .map(|path| {
            crate::analyzer::semantic_model::compile_source(
                crate::analyzer::semantic_model::SourceFormat::Json,
                &std::fs::read(root.join(path)).unwrap(),
                &crate::analyzer::semantic_model::CompilerOptions::default(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    assert!(!packs.is_empty(), "public Rust packs exercised");
    let (active, reader) = catalog_fixture_active(&packs, "composition-cache-eviction");
    let rows = metadata_only_active(&active, &reader);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
    let before = SemanticModelOverlay::build(
        &analyzer,
        &active,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let mut after = SemanticModelOverlay::build(
        &analyzer,
        &rows,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let cache = SemanticCompositionCacheBudget::new(
        &crate::retention_budget::RetentionBudget::for_test_capacity(1),
    );
    Arc::make_mut(after.row_source.as_mut().unwrap()).cache = Some(cache.clone());
    assert_overlay_entry_parity(
        &active,
        &rows,
        &before,
        &after,
        "every cache entry oversized",
    );
    let first = cache.composition_cache_stats();
    assert!(first.group_misses > 0, "composition actually ran");
    assert_overlay_entry_parity(&active, &rows, &before, &after, "all groups must be reread");
    let second = cache.composition_cache_stats();
    assert!(second.group_misses > first.group_misses);
    assert_eq!(second.group_hits, 0);
    assert_eq!(second.discovery_hits, 0);
    assert_eq!(second.search_hits, 0);
    assert!(second.search_misses > first.search_misses);
    assert_eq!(second.retained_bytes, 0);

    let shared =
        SemanticCompositionCacheBudget::new(&crate::retention_budget::RetentionBudget::for_tests());
    Arc::make_mut(after.row_source.as_mut().unwrap()).cache = Some(shared.clone());
    assert_overlay_entry_parity(&active, &rows, &before, &after, "retained groups");
    assert_overlay_entry_parity(&active, &rows, &before, &after, "retained search stream");
    let retained = shared.composition_cache_stats();
    assert!(retained.search_hits > 0, "immutable stream reused");
    assert!(
        retained.search_retained_bytes > 0,
        "stream charged to shared budget"
    );
    let mut changed = self::active(
        active
            .shards
            .iter()
            .map(|shard| {
                let mut metadata = (*shard.metadata).clone();
                metadata.source_id.push_str("-republished");
                ActiveSemanticModelShard {
                    metadata: Arc::new(metadata),
                    decoded: shard.decoded.clone(),
                }
            })
            .collect(),
    );
    changed.active_model_set_hash = active.active_model_set_hash.clone();
    let changed = Arc::new(changed);
    let changed_rows = metadata_only_active(&changed, &reader);
    let expected = SemanticModelOverlay::build(
        &analyzer,
        &changed,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let mut actual = SemanticModelOverlay::build(
        &analyzer,
        &changed_rows,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    Arc::make_mut(actual.row_source.as_mut().unwrap()).cache = Some(shared.clone());
    assert_ne!(
        complete_symbols(&before),
        complete_symbols(&expected),
        "provenance-only publication change ran"
    );
    assert_eq!(
        active.active_model_set_hash(),
        changed.active_model_set_hash()
    );
    assert_overlay_entry_parity(
        &changed,
        &changed_rows,
        &expected,
        &actual,
        "same semantic hash, different publication",
    );
    assert!(
        shared.composition_cache_stats().group_hits > 0,
        "cross-question reuse ran"
    );
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#7560: G1 selected composition folded owners across providers"
)]
fn model_declarations_preserve_folded_provider_owner() {
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, ArtifactExtractionKind, AuthoredSemanticModelPack, CompilerOptions,
        compile_pack,
    };
    // Test-only extracted releases with identical owner structure. Activation
    // deliberately has no exact artifact evidence to distinguish the releases.
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["pack_id"] = json!("fixture.provider-folding");
    source["language"] = json!("rust");
    source["ecosystem"] = json!("cargo");
    source["compatibility"]["toolchains"] = json!([]);
    source["compatibility"]
        .as_object_mut()
        .unwrap()
        .remove("bifrost");
    let mut owner = source["shards"][0]["payload"]["types"][0].clone();
    owner["hierarchy"] = json!([]);
    owner["aliases"] = json!([]);
    source["shards"][0]["payload"] = json!({
        "kind": "declaration_facts", "types": [owner], "members": [], "relations": []
    });
    let mut authored: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
    authored.extraction = Some(ArtifactExtraction::single(
        ArtifactExtractionKind::RustdocJson,
        &"a".repeat(64),
    ));
    let mut packs = Vec::new();
    for version in ["1.0.0", "2.0.0"] {
        authored.version = version.into();
        let pack = compile_pack(&authored, &CompilerOptions::default()).unwrap();
        packs.push(pack);
    }
    let (mut active, reader) = catalog_fixture_active(&packs, "provider-folding");
    let selected = Arc::get_mut(&mut active).unwrap();
    let reader = Arc::new(reader);
    {
        let installed_source: Option<
            Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
        > = Some(Arc::new(
            crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                Arc::clone(&reader)
                    as Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
                &selected.active_model_set_hash,
            ),
        ));
        selected.install_request_source(installed_source).unwrap();
    };
    selected.source_reader = Some(reader);
    for shard in &mut selected.shards {
        Arc::get_mut(shard).unwrap().decoded = None;
    }
    assert_eq!(active.shards.len(), 2, "both extracted releases are active");
    assert!(active.shards.iter().all(|shard| {
        shard.manifest.extraction.is_some()
            && shard.matched_evidence.verified_raw_artifacts.is_empty()
    }));
    let providers = active
        .shards
        .iter()
        .map(|shard| ModelProvider {
            pack_id: shard.manifest.pack_id.clone(),
            pack_version: shard.manifest.version.clone(),
            pack_digest: shard.manifest.semantic_sha256.clone(),
        })
        .collect::<Vec<_>>();
    assert_ne!(providers[0], providers[1]);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
    let overlay = SemanticModelOverlay::build(
        &analyzer,
        &active,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let composed = overlay.symbols_with_id("type.widget").records;
    assert!(!composed.is_empty(), "fixture must publish the owner");
    let representative = ModelProvider::from(&composed[0].provenance);
    let provider = providers
        .into_iter()
        .find(|provider| provider != &representative)
        .unwrap();
    let selection = ModelProviderSelection::new([provider.clone()]);
    let owner = ModelSymbolRef {
        symbol_id: "type.widget".into(),
        provider,
    };
    assert!(
        matches!(overlay.model_member_declarations(&owner, &selection, &crate::CancellationToken::new()).unwrap(), Some(ModelOwnerAnswer::Declared(answer)) if answer.owner == owner),
        "non-representative provider must retain its own owner: {owner}"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#7560: G1 selected composition folded owners across providers"
)]
fn model_selected_composition_keeps_member_surfaces_per_provider() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, ArtifactExtractionKind, AuthoredSemanticModelPack, CompilerOptions,
        compile_pack,
    };
    for (language, extracted) in [("rust", false), ("rust", true), ("go", false), ("go", true)] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        source["schema_version"] =
            json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
        source["pack_id"] = json!("fixture.selected-providers");
        source["language"] = json!(language);
        source["ecosystem"] = json!(if language == "rust" {
            "cargo"
        } else {
            "go-module"
        });
        source["compatibility"] = json!({});
        let mut owner = source["shards"][0]["payload"]["types"][0].clone();
        owner["hierarchy"] = json!([]);
        owner["aliases"] = json!([]);
        let template = source["shards"][0]["payload"]["members"][0].clone();
        let mut packs = Vec::new();
        for (version, name, result) in [
            (
                "1.0.0",
                "First",
                json!({"kind": "tuple", "elements": [
                    {"kind": "unknown"}, {"kind": "named", "name": "example.Result"}
                ]}),
            ),
            ("2.0.0", "Second", Value::Null),
        ] {
            let mut member = template.clone();
            member["id"] = json!("member.shared");
            member["name"] = json!(name);
            member["signature"]["returns"] = result;
            source["version"] = json!(version);
            source["shards"][0]["payload"] = json!({
                "kind": "declaration_facts", "types": [owner.clone()],
                "members": [member], "relations": []
            });
            let mut authored: AuthoredSemanticModelPack =
                serde_json::from_value(source.clone()).unwrap();
            authored.extraction = extracted.then(|| {
                ArtifactExtraction::single(ArtifactExtractionKind::RustdocJson, &"a".repeat(64))
            });
            packs.push(compile_pack(&authored, &CompilerOptions::default()).unwrap());
        }
        let (mut active, reader) = catalog_fixture_active(&packs, "selected-providers");
        let providers = active.model_provider_selection();
        let scope = Arc::get_mut(&mut active).unwrap();
        let reader = Arc::new(reader);
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(
                crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                    Arc::clone(&reader)
                        as Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
                    &scope.active_model_set_hash,
                ),
            ));
            scope.install_request_source(installed_source).unwrap();
        };
        scope.source_reader = Some(reader);
        if language == "rust" {
            for shard in &mut scope.shards {
                Arc::get_mut(shard).unwrap().decoded = None;
            }
        }
        let directory = TempDir::new().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
            directory.path(),
            if language == "rust" {
                Language::Rust
            } else {
                Language::Go
            },
        )));
        let mut overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        // Exercise hits and distinct selection contexts through the shared byte cap.
        // Row and selected views share the source; mutate before installing either view.
        let mut source = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        source.cache = Some(
            brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
                &crate::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024),
            ),
        );
        overlay.selected_source = Some(Arc::new(source));
        let mut selected_owners = Vec::new();
        for (index, expected) in ["First", "Second"].into_iter().enumerate() {
            let shard = &active.shards[index];
            let provider = ModelProvider {
                pack_id: shard.manifest.pack_id.clone(),
                pack_version: shard.manifest.version.clone(),
                pack_digest: shard.manifest.semantic_sha256.clone(),
            };
            let owner = ModelSymbolRef {
                symbol_id: "type.widget".into(),
                provider: provider.clone(),
            };
            let selection = ModelProviderSelection::new([provider.clone()]);
            for selected in [&selection, &providers, &selection] {
                let Some(ModelOwnerAnswer::Declared(answer)) = overlay
                    .model_member_declarations(&owner, selected, &crate::CancellationToken::new())
                    .unwrap()
                else {
                    panic!("{language}: selected owner {owner}");
                };
                // Selecting both authored providers joins their owner; the
                // conflicting member rows retain both declarations. Extracted
                // facets and one-provider selections remain provider-local.
                if !extracted && selected.digest() == providers.digest() {
                    assert_eq!(answer.owner.symbol_id, owner.symbol_id);
                    let names = answer
                        .members
                        .iter()
                        .map(|member| member.declaration.name.as_str())
                        .collect::<std::collections::BTreeSet<_>>();
                    assert_eq!(names, BTreeSet::from(["First", "Second"]));
                    assert!(
                        answer
                            .members
                            .iter()
                            .all(|member| member.declaration.provenance.ambiguous)
                    );
                    continue;
                }
                assert_eq!(answer.owner, owner);
                assert_eq!(
                    answer
                        .members
                        .iter()
                        .map(|m| m.declaration.name.as_str())
                        .collect::<Vec<_>>(),
                    vec![expected],
                    "{language}: provider must keep its own surface"
                );
                assert_eq!(answer.members[0].member.provider, provider);
                let callable = ModelSymbolRef {
                    symbol_id: "member.shared".into(),
                    provider: provider.clone(),
                };
                let results = overlay
                    .model_callable_results(&callable, selected, &crate::CancellationToken::new())
                    .unwrap()
                    .unwrap();
                if index == 0 {
                    assert_eq!(results.len(), 2);
                    assert_eq!(results[0], None);
                    assert!(
                        matches!(&results[1], Some(TypeRef::Named { name, .. }) if name == "example.Result")
                    );
                } else {
                    assert!(results.is_empty());
                }
            }
            assert!(
                overlay
                    .model_member_declarations(
                        &owner,
                        &ModelProviderSelection::new([]),
                        &crate::CancellationToken::new()
                    )
                    .unwrap()
                    .is_none()
            );
            selected_owners.push(owner);
        }
        assert_ne!(selected_owners[0], selected_owners[1]);
        let reference = TypeRef::Named {
            name: "com.acme.Widget".into(),
            arguments: Vec::new(),
            nullable: false,
        };
        let groups = overlay
            .model_selected_groups(
                language,
                &reference,
                &providers,
                &crate::CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(
            groups[0].iter().filter(|s| s.owner_id.is_none()).count(),
            if extracted { 2 } else { 1 }
        );
        let authority: &dyn brokk_bifrost_store::analyzer::store::resolution_operation::SelectedModelAuthority =
            &overlay;
        assert_eq!(
            authority
                .model_selected_groups(
                    language,
                    &reference,
                    &providers,
                    &crate::CancellationToken::new()
                )
                .unwrap()
                .len(),
            1
        );

        let cache = overlay
            .selected_source
            .as_ref()
            .unwrap()
            .cache
            .as_ref()
            .unwrap();
        assert!(
            cache.composition_cache_stats().group_hits > 0,
            "selected group cache was exercised"
        );
        // D3: the ordinary view retains its original fold and member union.
        let ordinary = overlay.symbols_with_id("type.widget").records;
        assert_eq!(
            ordinary.len(),
            1,
            "{language}: unselected owner still folds"
        );
        let members = overlay.members_of("type.widget").records;
        assert!(members.iter().any(|m| m.name == "First"));
        assert!(members.iter().any(|m| m.name == "Second"));
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#7560: selected Go groups inherited whole-set promotion marks"
)]
fn model_selected_go_group_recomputes_promotion_state() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{
        AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["language"] = json!("go");
    source["ecosystem"] = json!("go-module");
    source["compatibility"] = json!({});
    let mut owner = source["shards"][0]["payload"]["types"][0].clone();
    owner["type_kind"] = json!("struct");
    owner["hierarchy"] = json!([]);
    owner["type_parameters"] = json!([]);
    owner["aliases"] = json!([]);
    owner["extension_surfaces"] = json!([]);
    let mut member = source["shards"][0]["payload"]["members"][0].clone();
    member["name"] = json!("Ping");
    member["receiver"] = json!({"pointer": false});
    member["signature"] = json!({"parameters": [], "returns": null});
    // Identical Artifact declaring coordinates identify the producer's copy.
    member["locator"] =
        json!({"kind": "artifact", "path": "base.go", "symbol": "example.Base.Ping"});
    let mut packs = Vec::new();
    for (pack_id, id, name) in [
        ("fixture.go.outer", "type.outer", "example.Outer"),
        ("fixture.go.base", "type.base", "example.Base"),
    ] {
        source["pack_id"] = json!(pack_id);
        owner["id"] = json!(id);
        owner["name"] = json!(name);
        owner["embedded_types"] = if id == "type.outer" {
            json!([{"target": {"kind": "named", "name": "example.Base"}, "pointer": false}])
        } else {
            json!([])
        };
        member["id"] = json!(format!("{id}.ping"));
        member["owner"] = json!(id);
        source["shards"][0]["payload"] = json!({
            "kind": "declaration_facts", "types": [owner.clone()],
            "members": [member.clone()], "relations": []
        });
        let authored: AuthoredSemanticModelPack = serde_json::from_value(source.clone()).unwrap();
        packs.push(compile_pack(&authored, &CompilerOptions::default()).unwrap());
    }
    let (active, _reader) = catalog_fixture_active(&packs, "go-selected-promotion");
    assert!(active.shards.iter().all(|s| s.decoded.is_some()));
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Go)));
    let overlay = SemanticModelOverlay::build(
        &analyzer,
        &active,
        &CancellationToken::new(),
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let owner = overlay.symbols_with_id("type.outer").records[0].clone();
    let provider = ModelProvider::from(&owner.provenance);
    assert_eq!(
        owner.members_state,
        ModelMembersState::Exact,
        "whole-set Go surface is exact"
    );
    let owner = ModelSymbolRef {
        symbol_id: owner.id.clone(),
        provider: provider.clone(),
    };
    let all = active.model_provider_selection();
    let narrow = ModelProviderSelection::new([provider]);
    let Some(ModelOwnerAnswer::Declared(broad)) = overlay
        .model_member_declarations(&owner, &all, &crate::CancellationToken::new())
        .unwrap()
    else {
        panic!("broad owner exists");
    };
    let Some(ModelOwnerAnswer::Declared(narrow)) = overlay
        .model_member_declarations(&owner, &narrow, &crate::CancellationToken::new())
        .unwrap()
    else {
        panic!("narrow owner exists");
    };
    // Cross-provider declaring sites cannot prove this authored member is a
    // copy: both selections retain it, but only the full selection closes Base.
    assert_eq!(broad.members_state, ModelMembersState::Exact);
    assert_eq!(
        narrow.members_state,
        ModelMembersState::MayIncludePromotionCopies
    );
    assert_eq!(broad.members.len(), 1);
    assert_eq!(narrow.members.len(), 1);
    assert!(broad.members[0].declaration.promoted_from.is_none());
}

#[test]
fn selected_go_embedding_bound_returns_an_error_and_preserves_cancellation() {
    use crate::analyzer::semantic_model::{
        AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["pack_id"] = json!("fixture.go.embedding-bound");
    source["language"] = json!("go");
    source["ecosystem"] = json!("go-module");
    source["compatibility"] = json!({});
    source["shards"][0]["activation"] = json!([{}]);
    // Walking the reachable embeddings for all 2002 owners exceeds the
    // shared hook's two-million-step bound without a large pack payload.
    let types = (0..2002)
        .map(|index| {
            json!({
                "id": format!("type.node.{index}"),
                "name": format!("fixture.Node{index}"),
                "type_kind": "struct", "visibility": "public",
                "embedded_types": if index < 2001 {
                    json!([{"target": {"kind": "declared",
                        "id": format!("type.node.{}", index + 1), "arguments": [],
                        "nullable": false}, "pointer": false}])
                } else { json!([]) },
                "locator": {"kind": "artifact", "path": "embedding.go",
                    "symbol": format!("fixture.Node{index}")}
            })
        })
        .collect::<Vec<_>>();
    source["shards"][0]["payload"] = json!({
        "kind": "declaration_facts", "types": types, "members": [], "relations": []
    });
    let authored: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
    let pack = compile_pack(&authored, &CompilerOptions::default()).unwrap();
    let (active, _reader) = catalog_fixture_active(&[pack], "go-selected-embedding-bound");
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Go)));
    // Install the selected source directly: ordinary eager construction would
    // reject this pack at its own traversal gate before a selected request.
    let mut overlay = test_support::overlay(Vec::new(), Vec::new());
    overlay.active_model_set_hash = active.active_model_set_hash().to_owned();
    overlay.selected_source = Some(Arc::new(row_entry_points::RowOverlay::new(
        &analyzer,
        &active,
        Vec::new(),
        Vec::new(),
        None,
        &[],
    )));
    let selection = active.model_provider_selection();
    let owner = ModelSymbolRef {
        symbol_id: "type.node.0".into(),
        provider: ModelProvider {
            pack_id: active.shards[0].manifest.pack_id.clone(),
            pack_version: active.shards[0].manifest.version.clone(),
            pack_digest: active.shards[0].manifest.semantic_sha256.clone(),
        },
    };
    assert!(matches!(
        overlay.model_member_declarations(&owner, &selection, &CancellationToken::new()),
        Err(SemanticModelOverlayBuildError::GoSurfaceTraversalExceeded)
    ));
    assert!(
        overlay
            .model_member_cache
            .get_ready(
                &overlay
                    .model_declaration_request(&owner, &selection)
                    .unwrap(),
                &CancellationToken::new()
            )
            .is_none()
    );
    // Closure materialization polls fewer than 5000 times. This token reaches
    // the shared Go walk before it cancels, so a fresh hook token would fail.
    let cancellation = CancellationToken::cancel_after_checks_for_test(10_000);
    let authority: &dyn brokk_bifrost_store::analyzer::store::resolution_operation::SelectedModelAuthority =
        &overlay;
    assert!(matches!(
        authority.model_member_declarations(&owner, &selection, &cancellation),
        Err(SemanticModelOverlayBuildError::Cancelled)
    ));
    assert!(cancellation.is_cancelled());
    assert!(matches!(
        overlay.model_selected_groups(
            "go",
            &TypeRef::Declared {
                id: owner.symbol_id.clone(),
                arguments: Vec::new(),
                nullable: false,
            },
            &selection,
            &cancellation
        ),
        Err(SemanticModelOverlayBuildError::Cancelled)
    ));
    assert!(matches!(
        authority.model_callable_results(&owner, &selection, &cancellation),
        Err(SemanticModelOverlayBuildError::Cancelled)
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16490: ambiguous curated annotations invalidated an exact extracted JVM declaration"
)]
fn extracted_jvm_identity_survives_ambiguous_curated_contributors() {
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, ArtifactExtractionKind, AuthoredSemanticModelPack, CompilerOptions,
        compile_pack,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["compatibility"] = json!({});
    source["shards"][0]["activation"] = json!([{}]);
    let mut owner = source["shards"][0]["payload"]["types"][0].clone();
    owner["hierarchy"] = json!([]);
    owner["aliases"] = json!([]);
    owner["id"] = json!("artifact.widget");
    source["pack_id"] = json!("fixture.jvm-artifact-identity");
    source["shards"][0]["payload"] = json!({
        "kind":"declaration_facts", "types":[owner], "members":[], "relations":[]
    });
    let mut artifact: AuthoredSemanticModelPack = serde_json::from_value(source.clone()).unwrap();
    artifact.extraction = Some(ArtifactExtraction::single(
        ArtifactExtractionKind::JavaClassJar,
        &"a".repeat(64),
    ));
    let mut packs = vec![compile_pack(&artifact, &CompilerOptions::default()).unwrap()];
    for suffix in ["first", "second"] {
        source["pack_id"] = json!(format!("fixture.jvm-curated-{suffix}"));
        source["shards"][0]["payload"]["types"][0]["id"] = json!("curated.widget");
        source["shards"][0]["payload"]["types"][0]["aliases"] =
            json!([format!("curated.{suffix}.Widget")]);
        let authored = serde_json::from_value(source.clone()).unwrap();
        packs.push(compile_pack(&authored, &CompilerOptions::default()).unwrap());
    }
    let (active, reader) = catalog_fixture_active(&packs, "artifact-curated-ambiguity");
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
    for active in [Arc::clone(&active), metadata_only_active(&active, &reader)] {
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let matched = overlay.symbols_named_for("com.acme.Widget", "java");
        let [owner] = matched.records.as_slice() else {
            panic!("curated annotation rows fold onto the artifact: {matched:#?}");
        };
        assert_eq!(owner.id, "artifact.widget");
        assert!(owner.provenance.extraction.is_some());
        assert_eq!(owner.semantic_contributors.len(), 2, "{owner:#?}");
        assert!(
            owner
                .semantic_contributors
                .iter()
                .all(|contributor| contributor.ambiguous),
            "the raw curated ID conflict must be exercised: {owner:#?}"
        );
        assert!(!owner.composed_identity().ambiguous, "{owner:#?}");
        // This provider contributes curated.widget, not artifact.widget. Its
        // annotation must not make an unrelated same-spelled local record ID
        // resolve to the artifact declaration.
        let wrong_ref = ModelSymbolRef {
            symbol_id: owner.id.clone(),
            provider: ModelProvider::from(&owner.semantic_contributors[0]),
        };
        assert!(!SemanticModelOverlay::model_symbol_resolves_ref(
            owner, &wrong_ref
        ));
        assert!(matches!(
            overlay
                .model_canonical_ref(
                    &wrong_ref,
                    &active.model_provider_selection(),
                    &CancellationToken::new()
                )
                .unwrap(),
            ModelRefMapping::Unmapped(_)
        ));
        assert!(
            overlay
                .model_member_declarations(
                    &wrong_ref,
                    &active.model_provider_selection(),
                    &CancellationToken::new()
                )
                .unwrap()
                .is_none()
        );
        let authority: &dyn brokk_bifrost_store::analyzer::store::resolution_operation::SelectedModelAuthority = &overlay;
        let resolved = authority
            .declared_jvm_owner("com.acme.Widget")
            .expect("annotation ambiguity cannot reject the artifact identity");
        assert_eq!(&*resolved.provider_id,
            brokk_bifrost_store::analyzer::store::jvm_external_publication::jvm_external_provider_id(&owner.provenance.pack_digest));
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16490: refused Python joins ranked eagerly but became ambiguous in the row projection"
)]
fn refused_python_owner_join_has_ranked_backing_parity_in_both_digest_orders() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["language"] = json!("python");
    source["ecosystem"] = json!("python");
    source["compatibility"] = json!({});
    source["shards"][0]["activation"] = json!([{}]);
    let owner = json!({"id":"type.ranked.widget", "name":"pkg.Widget", "type_kind":"class",
        "visibility":"public", "locator":{"kind":"artifact", "path":"low.pyi", "symbol":"pkg.Widget"}});
    source["shards"][0]["payload"] =
        json!({"kind":"declaration_facts", "types":[owner], "members":[], "relations":[]});
    source["pack_id"] = json!("fixture.python.ranked-low");
    let low = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let mut orders = [false; 2];
    for suffix in 0..128 {
        let high_id = format!("fixture.python.ranked-high-{suffix}");
        source["pack_id"] = json!(high_id);
        source["shards"][0]["payload"]["types"][0]["locator"]["path"] = json!("high.pyi");
        let high = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let side = usize::from(high.manifest.semantic_sha256 > low.manifest.semantic_sha256);
        if orders[side] {
            continue;
        }
        let (mut active, _reader) =
            catalog_fixture_active(&[low.clone(), high], "refused-python-ranked");
        for shard in &mut Arc::get_mut(&mut active).unwrap().shards {
            let shard = Arc::get_mut(shard).unwrap();
            let rank = if shard.manifest.pack_id == high_id {
                EvidenceRank::VersionedCoordinate
            } else {
                EvidenceRank::Language
            };
            Arc::make_mut(&mut shard.metadata).evidence_rank = rank;
        }
        let directory = TempDir::new().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
            directory.path(),
            Language::Python,
        )));
        let eager = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let eager = eager
            .symbols
            .iter()
            .filter(|symbol| symbol.id == "type.ranked.widget")
            .map(|symbol| (**symbol).clone())
            .collect::<Vec<_>>();
        // The row composition driver reads the catalog even when Python's
        // production activation also retains decoded payloads. RowOverlay's
        // public lookup intentionally excludes those decoded-owned symbols.
        let reads = composition::RowCompositionReads::new(&active, &[], &[]);
        let composed = reads
            .compose_group(
                &analyzer,
                &composition::CompositionGroupKey {
                    language: "python".into(),
                    module_namespace: false,
                    identity: "pkg.Widget".into(),
                },
            )
            .unwrap();
        let row = composed
            .symbols
            .into_iter()
            .filter(|symbol| symbol.id == "type.ranked.widget")
            .collect::<Vec<_>>();
        assert_eq!(row.len(), 1, "{row:#?}");
        assert_eq!(row[0].provenance.pack_id, high_id);
        assert_eq!(eager.len(), 1, "{eager:#?}");
        assert_eq!(eager[0].provenance.pack_id, high_id);
        assert!(!row[0].composed_identity().ambiguous, "{row:#?}");
        assert_eq!(
            canonical(&eager),
            canonical(&row),
            "ranked eager/row publication must agree"
        );
        orders[side] = true;
        if orders.iter().all(|order| *order) {
            break;
        }
    }
    assert_eq!(orders, [true, true]);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16490: pack-local member IDs were partitioned before their unrelated owners joined"
)]
fn unjoined_python_member_ids_keep_ranked_backing_parity_in_both_digest_orders() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["language"] = json!("python");
    source["ecosystem"] = json!("python");
    source["compatibility"] = json!({});
    source["shards"][0]["activation"] = json!([{}]);
    let owner = json!({"id":"type.ranked.low", "name":"pkg.Widget", "type_kind":"class",
        "visibility":"public", "locator":{"kind":"artifact", "path":"low.pyi", "symbol":"pkg.Widget"}});
    source["shards"][0]["payload"] = json!({"kind":"declaration_facts", "types":[owner], "members":[{
            "id":"member.ranked.make", "owner":"type.ranked.low", "name":"make", "member_kind":"method", "visibility":"public",
            "signature":{"parameters":[]}, "locator":{"kind":"artifact", "path":"low.pyi", "symbol":"pkg.Widget.make"}
        }], "relations":[]});
    source["pack_id"] = json!("fixture.python.ranked-low");
    let low = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let mut orders = [false; 2];
    for suffix in 0..128 {
        let high_id = format!("fixture.python.ranked-high-{suffix}");
        source["pack_id"] = json!(high_id);
        source["shards"][0]["payload"]["types"][0]["id"] = json!("type.ranked.high");
        source["shards"][0]["payload"]["types"][0]["name"] = json!("pkg.Other");
        source["shards"][0]["payload"]["types"][0]["locator"]["symbol"] = json!("pkg.Other");
        source["shards"][0]["payload"]["members"][0]["owner"] = json!("type.ranked.high");
        source["shards"][0]["payload"]["members"][0]["locator"]["symbol"] = json!("pkg.Other.make");
        let high = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let side = usize::from(high.manifest.semantic_sha256 > low.manifest.semantic_sha256);
        if orders[side] {
            continue;
        }
        let (mut active, _reader) =
            catalog_fixture_active(&[low.clone(), high], "unjoined-python-member-ranked");
        for shard in &mut Arc::get_mut(&mut active).unwrap().shards {
            let shard = Arc::get_mut(shard).unwrap();
            let rank = if shard.manifest.pack_id == high_id {
                EvidenceRank::VersionedCoordinate
            } else {
                EvidenceRank::Language
            };
            Arc::make_mut(&mut shard.metadata).evidence_rank = rank;
        }
        let directory = TempDir::new().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
            directory.path(),
            Language::Python,
        )));
        let eager = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let eager = eager
            .symbols
            .iter()
            .filter(|symbol| symbol.id == "member.ranked.make")
            .map(|symbol| (**symbol).clone())
            .collect::<Vec<_>>();
        // The row composition driver reads the catalog even when Python's
        // production activation also retains decoded payloads. RowOverlay's
        // public lookup intentionally excludes those decoded-owned symbols.
        let reads = composition::RowCompositionReads::new(&active, &[], &[]);
        let composed = reads
            .compose_group(
                &analyzer,
                &composition::CompositionGroupKey {
                    language: "python".into(),
                    module_namespace: false,
                    identity: "pkg.Other".into(),
                },
            )
            .unwrap();
        let row = composed
            .symbols
            .into_iter()
            .filter(|symbol| symbol.id == "member.ranked.make")
            .collect::<Vec<_>>();
        assert_eq!(row.len(), 1, "{row:#?}");
        assert_eq!(row[0].provenance.pack_id, high_id);
        assert_eq!(row[0].owner_id.as_deref(), Some("type.ranked.high"));
        assert_eq!(eager.len(), 1, "{eager:#?}");
        assert_eq!(eager[0].provenance.pack_id, high_id);
        assert!(!row[0].composed_identity().ambiguous, "{row:#?}");
        assert_eq!(
            canonical(&eager),
            canonical(&row),
            "ranked eager/row publication must agree"
        );
        orders[side] = true;
        if orders.iter().all(|order| *order) {
            break;
        }
    }
    assert_eq!(orders, [true, true]);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16490: selected different-ID Python owners paid a discarded combined composition before baseline facets"
)]
fn selected_different_owner_ids_skip_combined_composition_and_keep_facets() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    for shared_id in [true, false] {
        let packs = ["first", "second"].map(|provider| {
            let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/testdata/semantic-model-packs/declarations-v1.json"
            )))
            .unwrap();
            source["schema_version"] =
                json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
            source["pack_id"] = json!(format!("fixture.python.selected-{provider}"));
            source["language"] = json!("python");
            source["ecosystem"] = json!("pypi");
            source["compatibility"] = json!({});
            source["shards"][0]["activation"] = json!([{}]);
            let id = if shared_id {
                "type.shared".to_owned()
            } else {
                format!("type.{provider}")
            };
            source["shards"][0]["payload"] = json!({"kind":"declaration_facts", "types":[{
                "id":id,"name":"example.Shared","type_kind":"class","visibility":"public",
                "locator":{"kind":"artifact","path":"shared.pyi","symbol":"example.Shared"}
            }], "members":[], "relations":[]});
            compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap()
        });
        let (active, _reader) = catalog_fixture_active(&packs, "selected-owner-precondition");
        let directory = TempDir::new().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
            directory.path(),
            Language::Python,
        )));
        let rows = row_entry_points::RowOverlay::new(&analyzer, &active, vec![], vec![], None, &[]);
        let reference = TypeRef::Named {
            name: "example.Shared".into(),
            arguments: vec![],
            nullable: false,
        };
        let selection = active.model_provider_selection();
        let cancellation = CancellationToken::new();
        assert_eq!(
            row_entry_points::take_selected_combined_compositions_for_test(),
            0
        );
        let groups = rows
            .selected_groups("python", &reference, &selection, &cancellation)
            .unwrap();
        assert_eq!(groups.len(), 1, "expected one selected group");
        let group = &groups[0];
        assert!(
            group
                .symbols
                .iter()
                .all(|symbol| !symbol.composed_identity().ambiguous),
            "{:#?}",
            group.symbols
        );
        assert_eq!(
            row_entry_points::take_selected_combined_compositions_for_test(),
            usize::from(shared_id)
        );
        if shared_id {
            assert_eq!(group.symbols.len(), 1, "{:#?}", group.symbols);
            assert_eq!(group.symbols[0].id, "type.shared");
            assert_eq!(group.symbols[0].composed_identity().contributors.len(), 1);
            assert!(
                group
                    .sidecar
                    .iter()
                    .any(|entry| matches!(entry, composition::GroupSidecar::JoinedOwner(_)))
            );
        } else {
            let mut ids = group
                .symbols
                .iter()
                .map(|symbol| symbol.id.as_str())
                .collect::<Vec<_>>();
            ids.sort_unstable();
            assert_eq!(ids, ["type.first", "type.second"]);
            assert!(
                !group
                    .sidecar
                    .iter()
                    .any(|entry| matches!(entry, composition::GroupSidecar::JoinedOwner(_)))
            );
            let mut expected = Vec::new();
            for pack in &packs {
                let facet = ModelProviderSelection::new([ModelProvider {
                    pack_id: pack.manifest.pack_id.clone(),
                    pack_version: pack.manifest.version.clone(),
                    pack_digest: pack.manifest.semantic_sha256.clone(),
                }]);
                let facets = rows
                    .selected_groups("python", &reference, &facet, &cancellation)
                    .unwrap();
                assert_eq!(facets.len(), 1);
                assert_eq!(facets[0].symbols.len(), 1);
                expected.extend(facets[0].symbols.iter().cloned());
            }
            assert_eq!(
                row_entry_points::take_selected_combined_compositions_for_test(),
                0
            );
            composition::freeze_symbol_order(&mut expected);
            let mut actual = group.symbols.clone();
            composition::freeze_symbol_order(&mut actual);
            assert_eq!(
                canonical(&actual),
                canonical(&expected),
                "baseline provider facets must be unchanged"
            );
        }
    }
}

/// Two versions of one pack declare the same Java class, and both are selected.
/// The unselected folded lookup and selected composition agree on the
/// representative; selected composition retains contributor provenance.
#[test]
fn jvm_folded_owner_and_selected_type_owner_keep_their_contracts() {
    use crate::analyzer::semantic_model::{
        AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["pack_id"] = json!("fixture.jvm-owner-contracts");
    source["compatibility"] = json!({});
    source["shards"][0]["activation"] = json!([{}]);
    let mut owner = source["shards"][0]["payload"]["types"][0].clone();
    owner["hierarchy"] = json!([]);
    owner["aliases"] = json!([]);
    source["shards"][0]["payload"] = json!({
        "kind": "declaration_facts", "types": [owner], "members": [], "relations": []
    });
    let mut packs = Vec::new();
    for version in ["1.0.0", "2.0.0"] {
        source["version"] = json!(version);
        let authored: AuthoredSemanticModelPack = serde_json::from_value(source.clone()).unwrap();
        packs.push(compile_pack(&authored, &CompilerOptions::default()).unwrap());
    }
    let (mut active, reader) = catalog_fixture_active(&packs, "jvm-owner-contracts");
    let reader = Arc::new(reader);
    {
        let installed_source: Option<
            Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
        > = Some(Arc::new(
            crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                Arc::clone(&reader)
                    as Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
                &active.active_model_set_hash,
            ),
        ));
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(installed_source)
            .unwrap();
    };
    Arc::get_mut(&mut active).unwrap().source_reader = Some(reader);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
    let cancellation = CancellationToken::new();
    let overlay = SemanticModelOverlay::build(
        &analyzer,
        &active,
        &cancellation,
        u64::MAX,
        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
    )
    .unwrap();
    let fqn = "com.acme.Widget";

    let selected = overlay
        .model_type_owner(
            "java",
            &TypeRef::Named {
                name: fqn.into(),
                arguments: Vec::new(),
                nullable: false,
            },
            &active.model_provider_selection(),
            &cancellation,
        )
        .unwrap();
    // Same-ID authored owners now join; preserve both provider coordinates.
    let ModelTypeOwnerAnswer::Unique { owner, declaration } = selected else {
        panic!("same-ID selected owners must join: {selected:?}");
    };
    let composed = declaration.composed_identity();
    assert_eq!(composed.representative, owner);
    assert_eq!(composed.contributors.len(), 1);
    let versions = [
        owner.provider.pack_version.as_str(),
        composed.contributors[0].provider.pack_version.as_str(),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    assert_eq!(versions, BTreeSet::from(["1.0.0", "2.0.0"]));

    // The JVM's folded lookup, reached through the shared authority trait.
    let authority: &dyn brokk_bifrost_store::analyzer::store::resolution_operation::SelectedModelAuthority =
        &overlay;
    let folded = authority
        .declared_jvm_owner(fqn)
        .expect("the unselected view folds both versions into one owner (#7605)");
    assert_eq!(
        &*folded.provider_id,
        brokk_bifrost_store::analyzer::store::jvm_external_publication::jvm_external_provider_id(
            &owner.provider.pack_digest,
        )
    );
    assert_eq!(&*folded.owner_fqn, fqn);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16723: single row-backed group ranked owners before loading their contracts"
)]
fn row_group_single_and_batch_agree_across_evidence_ranks() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["language"] = json!("python");
    source["ecosystem"] = json!("python");
    source["compatibility"] = json!({});
    source["shards"][0]["activation"] = json!([{}]);
    let mut owner = source["shards"][0]["payload"]["types"][0].clone();
    owner["hierarchy"] = json!([]);
    owner["aliases"] = json!([]);
    let member = source["shards"][0]["payload"]["members"][0].clone();
    source["shards"][0]["payload"] =
        json!({"kind":"declaration_facts", "types":[owner], "members":[member], "relations":[]});
    let packs = ["fixture.rank.low", "fixture.rank.high"].map(|id| {
        source["pack_id"] = json!(id);
        compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap()
    });
    let (mut active, reader) = catalog_fixture_active(&packs, "single-batch-ranks");
    for shard in &mut Arc::get_mut(&mut active).unwrap().shards {
        let shard = Arc::get_mut(shard).unwrap();
        Arc::make_mut(&mut shard.metadata).evidence_rank =
            if shard.manifest.pack_id == "fixture.rank.high" {
                EvidenceRank::VersionedCoordinate
            } else {
                EvidenceRank::Language
            };
    }
    let active = metadata_only_active(&active, &reader);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
        directory.path(),
        Language::Python,
    )));
    let reads = composition::RowCompositionReads::new(&active, &[], &[]);
    let key = composition::CompositionGroupKey {
        language: "python".into(),
        module_namespace: false,
        identity: "com.acme.Widget".into(),
    };
    let single = reads.projection().group_symbols(&analyzer, &key).unwrap();
    let projection = reads.projection();
    projection
        .prepare_group_keys(&analyzer, std::slice::from_ref(&key))
        .unwrap();
    let batch = projection.group_symbols(&analyzer, &key).unwrap();
    assert_eq!(format!("{single:?}"), format!("{batch:?}"));
    assert_eq!(
        single.iter().filter(|s| s.owner_id.is_none()).count(),
        2,
        "both providers must survive ranking: {single:?}"
    );
}

#[test]
fn authored_same_id_owners_reconcile_across_languages() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{
        AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    for (language, ecosystem, analyzer_language) in [
        ("java", "maven", Language::Java),
        ("go", "go-module", Language::Go),
        ("rust", "cargo", Language::Rust),
        ("python", "pypi", Language::Python),
    ] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        source["schema_version"] =
            json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
        source["pack_id"] = json!("fixture.universal-same-id");
        source["language"] = json!(language);
        source["ecosystem"] = json!(ecosystem);
        source["compatibility"] = json!({});
        source["shards"][0]["activation"] = json!([{}]);
        let mut owner = source["shards"][0]["payload"]["types"][0].clone();
        owner["hierarchy"] = json!([]);
        owner["aliases"] = json!([]);
        let member = source["shards"][0]["payload"]["members"][0].clone();
        source["shards"][0]["payload"] = json!({
            "kind": "declaration_facts", "types": [owner], "members": [member], "relations": []
        });
        let mut packs = Vec::new();
        for version in ["1.0.0", "2.0.0"] {
            source["version"] = json!(version);
            if language == "go" {
                let mut extra = member.clone();
                extra["id"] = json!(format!("member.extra.{version}"));
                extra["name"] = json!(format!("Extra{}", version.replace('.', "")));
                source["shards"][0]["payload"]["members"] = json!([member, extra]);
            }
            let authored: AuthoredSemanticModelPack =
                serde_json::from_value(source.clone()).unwrap();
            packs.push(compile_pack(&authored, &CompilerOptions::default()).unwrap());
        }
        let (mut active, reader) = catalog_fixture_active(&packs, "universal-same-id");
        let reader = Arc::new(reader);
        let selected = Arc::get_mut(&mut active).unwrap();
        selected
            .install_request_source(Some(Arc::new(
                crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                    Arc::clone(&reader)
                        as Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
                    &selected.active_model_set_hash,
                ),
            )))
            .unwrap();
        selected.source_reader = Some(reader.clone());
        let row_active = metadata_only_active(&active, &reader);
        let directory = TempDir::new().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
            directory.path(),
            analyzer_language,
        )));
        let token = CancellationToken::new();
        for active in [&active, &row_active] {
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                active,
                &token,
                u64::MAX,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let answer = overlay
                .model_type_owner(
                    language,
                    &TypeRef::Named {
                        name: "com.acme.Widget".into(),
                        arguments: Vec::new(),
                        nullable: false,
                    },
                    &active.model_provider_selection(),
                    &token,
                )
                .unwrap();
            let ModelTypeOwnerAnswer::Unique { owner, declaration } = answer else {
                panic!("{language}: same-ID owners must join: {answer:?}");
            };
            let composed = declaration.composed_identity();
            assert_eq!(composed.representative, owner);
            assert_eq!(composed.contributors.len(), 1, "{language}");
            assert!(
                matches!(overlay.model_canonical_ref(&composed.contributors[0], &active.model_provider_selection(), &token).unwrap(),
            ModelRefMapping::Mapped(mapped) if mapped == owner)
            );
            let Some(ModelOwnerAnswer::Declared(declarations)) = overlay
                .model_member_declarations(
                    &composed.contributors[0],
                    &active.model_provider_selection(),
                    &token,
                )
                .unwrap()
            else {
                panic!("{language}: contributor must resolve to the joined owner")
            };
            assert_eq!(declarations.owner, owner);
            if language == "go" {
                assert!(
                    !declarations.joined_member_inventory_complete(),
                    "disagreeing complete contributor inventories remain incomplete"
                );
                assert_eq!(declarations.members.len(), 3);
            } else {
                assert_eq!(declarations.members.len(), 1);
            }
            let member = declarations
                .members
                .iter()
                .find(|member| member.declaration.name == "create")
                .unwrap();
            assert_eq!(member.declaration.name, "create");
            let member_identity = member.declaration.composed_identity();
            assert_eq!(
                member_identity.contributors.len(),
                1,
                "{language}: member provenance"
            );
            assert!(
                matches!(overlay.model_canonical_ref(&member_identity.contributors[0], &active.model_provider_selection(), &token).unwrap(),
                ModelRefMapping::Mapped(mapped) if mapped == member_identity.representative)
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16723: a partial contributor's extra member cannot certify joined Go inventory"
)]
fn joined_go_partial_contributor_inventory_stays_incomplete() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{
        AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["language"] = json!("go");
    source["ecosystem"] = json!("go-module");
    source["compatibility"] = json!({});
    source["shards"][0]["activation"] = json!([{}]);
    let mut owner = source["shards"][0]["payload"]["types"][0].clone();
    owner["hierarchy"] = json!([]);
    owner["aliases"] = json!([]);
    let member = source["shards"][0]["payload"]["members"][0].clone();
    let mut extra = member.clone();
    extra["id"] = json!("member.partial.extra");
    extra["name"] = json!("PartialExtra");
    let mut packs = Vec::new();
    for (pack, completeness, members) in [
        ("fixture.complete", "complete", json!([member])),
        ("fixture.partial", "partial", json!([member, extra])),
    ] {
        source["pack_id"] = json!(pack);
        source["completeness"] = json!(completeness);
        source["shards"][0]["payload"] =
            json!({"kind":"declaration_facts", "types":[owner], "members":members, "relations":[]});
        let authored: AuthoredSemanticModelPack = serde_json::from_value(source.clone()).unwrap();
        packs.push(compile_pack(&authored, &CompilerOptions::default()).unwrap());
    }
    let (mut active, reader) = catalog_fixture_active(&packs, "go-partial-contributor");
    let reader = Arc::new(reader);
    let model_hash = active.active_model_set_hash.clone();
    Arc::get_mut(&mut active)
        .unwrap()
        .install_request_source(Some(Arc::new(
            crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                Arc::clone(&reader)
                    as Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
                &model_hash,
            ),
        )))
        .unwrap();
    let row_active = metadata_only_active(&active, &reader);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Go)));
    let token = CancellationToken::new();
    for active in [&active, &row_active] {
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            active,
            &token,
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let selection = active.model_provider_selection();
        let ModelTypeOwnerAnswer::Unique { owner, declaration } = overlay
            .model_type_owner(
                "go",
                &TypeRef::Named {
                    name: "com.acme.Widget".into(),
                    arguments: Vec::new(),
                    nullable: false,
                },
                &selection,
                &token,
            )
            .unwrap()
        else {
            panic!("joined Go owner")
        };
        assert_eq!(declaration.provenance.pack_id, "fixture.complete");
        let Some(ModelOwnerAnswer::Declared(declarations)) = overlay
            .model_member_declarations(&owner, &selection, &token)
            .unwrap()
        else {
            panic!("Go owner inventory")
        };
        assert!(
            declarations
                .members
                .iter()
                .any(|member| member.declaration.name == "PartialExtra"
                    && member.member.provider.pack_id == "fixture.partial")
        );
        assert!(!declarations.joined_member_inventory_complete());
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16723: conflicting complete Go package inventories remain incomplete"
)]
fn joined_go_package_conflicting_complete_inventories_are_incomplete() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{
        AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["language"] = json!("go");
    source["ecosystem"] = json!("go-module");
    source["compatibility"] = json!({});
    source["shards"][0]["activation"] = json!([{}]);
    let mut owner = source["shards"][0]["payload"]["types"][0].clone();
    owner["type_kind"] = json!("module");
    owner["hierarchy"] = json!([]);
    owner["aliases"] = json!([]);
    let member = source["shards"][0]["payload"]["members"][0].clone();
    let mut extra = member.clone();
    extra["id"] = json!("member.partial.extra");
    extra["name"] = json!("PartialExtra");
    let mut packs = Vec::new();
    for (pack, completeness, members) in [
        ("fixture.complete", "complete", json!([member])),
        ("fixture.partial", "complete", json!([member, extra])),
    ] {
        source["pack_id"] = json!(pack);
        source["completeness"] = json!(completeness);
        source["shards"][0]["payload"] =
            json!({"kind":"declaration_facts", "types":[owner], "members":members, "relations":[]});
        let authored: AuthoredSemanticModelPack = serde_json::from_value(source.clone()).unwrap();
        packs.push(compile_pack(&authored, &CompilerOptions::default()).unwrap());
    }
    let (mut active, reader) = catalog_fixture_active(&packs, "go-partial-contributor");
    let reader = Arc::new(reader);
    let model_hash = active.active_model_set_hash.clone();
    Arc::get_mut(&mut active)
        .unwrap()
        .install_request_source(Some(Arc::new(
            crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                Arc::clone(&reader)
                    as Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
                &model_hash,
            ),
        )))
        .unwrap();
    let row_active = metadata_only_active(&active, &reader);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Go)));
    let token = CancellationToken::new();
    for active in [&active, &row_active] {
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            active,
            &token,
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let selection = active.model_provider_selection();
        let groups = overlay
            .model_selected_groups(
                "go",
                &TypeRef::Declared {
                    id: "type.widget".into(),
                    arguments: Vec::new(),
                    nullable: false,
                },
                &selection,
                &token,
            )
            .unwrap();
        let declaration = groups
            .iter()
            .flatten()
            .find(|symbol| symbol.id == "type.widget" && symbol.owner_id.is_none())
            .expect("joined package");
        let owner = ModelSymbolRef {
            symbol_id: declaration.id.clone(),
            provider: ModelProvider::from(&declaration.provenance),
        };
        let Some(ModelOwnerAnswer::Declared(declarations)) = overlay
            .model_member_declarations(&owner, &selection, &token)
            .unwrap()
        else {
            panic!("Go owner inventory")
        };
        assert!(
            declarations
                .members
                .iter()
                .any(|member| member.declaration.name == "PartialExtra"
                    && member.member.provider.pack_id == "fixture.partial")
        );
        assert!(!declarations.joined_member_inventory_complete());
        assert!(
            !declarations
                .members
                .iter()
                .any(|member| member.declaration.name == "Misspelled")
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "9388fcd7df45: joined inventory completeness depended on provider order of folded members"
)]
fn joined_go_folded_member_inventory_is_independent_of_provider_order() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{
        AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["language"] = json!("go");
    source["ecosystem"] = json!("go-module");
    source["compatibility"] = json!({});
    source["shards"][0]["activation"] = json!([{}]);
    let mut owner = source["shards"][0]["payload"]["types"][0].clone();
    owner["hierarchy"] = json!([]);
    owner["aliases"] = json!([]);
    let member = source["shards"][0]["payload"]["members"][0].clone();
    for (complete_pack, partial_pack) in [("fixture.b", "fixture.c"), ("fixture.c", "fixture.b")] {
        let mut packs = Vec::new();
        for (pack, completeness, members) in [
            ("fixture.a", "complete", json!([])),
            (complete_pack, "complete", json!([member])),
            (partial_pack, "partial", json!([member])),
        ] {
            source["pack_id"] = json!(pack);
            source["completeness"] = json!(completeness);
            source["shards"][0]["payload"] = json!({"kind":"declaration_facts", "types":[owner], "members":members, "relations":[]});
            let authored: AuthoredSemanticModelPack =
                serde_json::from_value(source.clone()).unwrap();
            packs.push(compile_pack(&authored, &CompilerOptions::default()).unwrap());
        }
        let (mut active, reader) = catalog_fixture_active(&packs, "go-partial-contributor");
        let reader = Arc::new(reader);
        let model_hash = active.active_model_set_hash.clone();
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(Some(Arc::new(
                crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                    Arc::clone(&reader)
                        as Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
                    &model_hash,
                ),
            )))
            .unwrap();
        let row_active = metadata_only_active(&active, &reader);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Go)));
        let token = CancellationToken::new();
        for active in [&active, &row_active] {
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                active,
                &token,
                u64::MAX,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let selection = active.model_provider_selection();
            let ModelTypeOwnerAnswer::Unique { owner, declaration } = overlay
                .model_type_owner(
                    "go",
                    &TypeRef::Named {
                        name: "com.acme.Widget".into(),
                        arguments: Vec::new(),
                        nullable: false,
                    },
                    &selection,
                    &token,
                )
                .unwrap()
            else {
                panic!("joined Go owner")
            };
            assert_eq!(declaration.provenance.pack_id, "fixture.a");
            let Some(ModelOwnerAnswer::Declared(declarations)) = overlay
                .model_member_declarations(&owner, &selection, &token)
                .unwrap()
            else {
                panic!("Go owner inventory")
            };
            assert_eq!(declarations.members.len(), 1);
            let folded = &declarations.members[0];
            assert_eq!(folded.member.provider.pack_id, "fixture.b");
            assert_eq!(folded.declaration.semantic_contributors.len(), 1);
            assert_eq!(
                folded.declaration.semantic_contributors[0].pack_id,
                "fixture.c"
            );
            // Another complete provider omits the member, regardless of its representative.
            assert!(!declarations.joined_member_inventory_complete());
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "e80e95999a14: a shared representative member must not enlarge the joined inventory"
)]
fn joined_go_shared_representative_member_inventory_is_complete_in_both_orders() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{
        AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["language"] = json!("go");
    source["ecosystem"] = json!("go-module");
    source["compatibility"] = json!({});
    source["shards"][0]["activation"] = json!([{}]);
    let mut owner = source["shards"][0]["payload"]["types"][0].clone();
    owner["hierarchy"] = json!([]);
    owner["aliases"] = json!([]);
    let member = source["shards"][0]["payload"]["members"][0].clone();
    for (complete_pack, partial_pack) in [("fixture.a", "fixture.b"), ("fixture.b", "fixture.a")] {
        let mut packs = Vec::new();
        for (pack, completeness, members) in [
            (complete_pack, "complete", json!([member])),
            (partial_pack, "partial", json!([member])),
        ] {
            source["pack_id"] = json!(pack);
            source["completeness"] = json!(completeness);
            source["shards"][0]["payload"] = json!({"kind":"declaration_facts", "types":[owner], "members":members, "relations":[]});
            let authored: AuthoredSemanticModelPack =
                serde_json::from_value(source.clone()).unwrap();
            packs.push(compile_pack(&authored, &CompilerOptions::default()).unwrap());
        }
        let (mut active, reader) = catalog_fixture_active(&packs, "go-partial-contributor");
        let reader = Arc::new(reader);
        let model_hash = active.active_model_set_hash.clone();
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(Some(Arc::new(
                crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                    Arc::clone(&reader)
                        as Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
                    &model_hash,
                ),
            )))
            .unwrap();
        let row_active = metadata_only_active(&active, &reader);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Go)));
        let token = CancellationToken::new();
        for active in [&active, &row_active] {
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                active,
                &token,
                u64::MAX,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let selection = active.model_provider_selection();
            let ModelTypeOwnerAnswer::Unique { owner, declaration } = overlay
                .model_type_owner(
                    "go",
                    &TypeRef::Named {
                        name: "com.acme.Widget".into(),
                        arguments: Vec::new(),
                        nullable: false,
                    },
                    &selection,
                    &token,
                )
                .unwrap()
            else {
                panic!("joined Go owner")
            };
            assert_eq!(declaration.provenance.pack_id, "fixture.a");
            let Some(ModelOwnerAnswer::Declared(declarations)) = overlay
                .model_member_declarations(&owner, &selection, &token)
                .unwrap()
            else {
                panic!("Go owner inventory")
            };
            assert_eq!(declarations.members.len(), 1);
            let folded = &declarations.members[0];
            assert_eq!(folded.member.provider.pack_id, "fixture.a");
            assert_eq!(folded.declaration.semantic_contributors.len(), 1);
            assert_eq!(
                folded.declaration.semantic_contributors[0].pack_id,
                "fixture.b"
            );
            assert!(declarations.joined_member_inventory_complete());
        }
    }
}

#[test]
fn relation_ranking_includes_other_origins_before_filtering() {
    use crate::analyzer::semantic_model::{
        AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] =
        json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
    source["language"] = json!("rust");
    source["ecosystem"] = json!("cargo");
    source["compatibility"] = json!({});
    let template = source["shards"][0]["payload"]["types"][0].clone();
    let mut packs = Vec::new();
    for name in ["first", "second"] {
        source["pack_id"] = json!(format!("fixture.relation-{name}"));
        let mut owner = template.clone();
        owner["id"] = json!(name);
        owner["name"] = json!(format!("example.{name}"));
        owner["hierarchy"] = json!([]);
        owner["aliases"] = json!([]);
        source["shards"][0]["payload"] = json!({
            "kind": "declaration_facts", "types": [owner], "members": [],
            "relations": [{"id": "shared", "relation_kind": "navigates_to", "from": name, "to": name}]
        });
        let authored: AuthoredSemanticModelPack = serde_json::from_value(source.clone()).unwrap();
        packs.push(compile_pack(&authored, &CompilerOptions::default()).unwrap());
    }
    let (active, reader) = catalog_fixture_active(&packs, "relation-origin-ranking");
    let active = metadata_only_active(&active, &reader);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
    let reads = composition::RowCompositionReads::new(&active, &[], &[]);
    let origins = HashSet::from_iter(["first".to_owned()]);
    let relations = reads.relations_for_origins(&analyzer, &origins).unwrap();
    assert_eq!(relations.len(), 1);
    assert_eq!(relations[0].from, "first");
    assert!(
        relations[0].provenance.ambiguous,
        "same-id records from both origins must participate in ranking: {relations:?}"
    );
    let mut batched_origins = origins;
    batched_origins.extend((0..257).map(|i| format!("missing.{i}")));
    let batched = reads
        .relations_for_origins(&analyzer, &batched_origins)
        .unwrap();
    assert_eq!(
        batched, relations,
        "batch boundaries and missing origins preserve ranking"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10045: authored family certification was lost when a partial generated std member survived composition"
)]
fn rust_authored_free_function_family_precedence_requires_exact_defining_member() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, ArtifactExtractionKind, AuthoredSemanticModelPack, CompilerOptions,
        compile_pack,
    };
    for (case, certified, defining_path, extra_sibling, expected) in [
        ("matched", true, true, false, true),
        ("reexport", true, false, false, false),
        ("sibling", true, true, true, false),
        ("uncertified", false, true, false, false),
    ] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        source["schema_version"] =
            json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
        source["language"] = json!("rust");
        source["ecosystem"] = json!("cargo");
        source["compatibility"] = json!({});
        source["shards"][0]["activation"] = json!([{}]);
        source["shards"][0]["payload"]["types"] = json!([{
            "id": "owner.core.panicking", "name": "core.panicking",
            "type_kind": "module", "visibility": "public",
            "locator": {"kind": "artifact", "path": "library/core/src/panicking.rs", "symbol": "core.panicking"}
        }]);
        let member = json!({
            "id": "member.panic", "owner": "owner.core.panicking", "name": "panic_fmt",
            "member_kind": "function", "visibility": "public",
            "signature": {"parameters": [{"name":"fmt", "type":{"kind":"named", "name":"core.fmt.Arguments"}}]},
            "locator": {"kind":"artifact", "path":"library/core/src/panicking.rs", "symbol":"core.panicking.panic_fmt"}
        });
        source["shards"][0]["payload"]["members"] = json!([member.clone()]);
        source["shards"][0]["payload"]["relations"] = json!([]);
        let mut authored_source = source.clone();
        authored_source["pack_id"] = json!(format!("fixture.authored.{case}"));
        authored_source["completeness"] = json!("partial");
        authored_source["shards"][0]["payload"]["members"][0]["callable_family_complete"] =
            json!(certified);
        if !defining_path {
            authored_source["shards"][0]["payload"]["types"][0]["name"] = json!("std.panicking");
            authored_source["shards"][0]["payload"]["members"][0]["locator"]["symbol"] =
                json!("std.panicking.panic_fmt");
        }
        let authored: AuthoredSemanticModelPack = serde_json::from_value(authored_source).unwrap();
        let authored = compile_pack(&authored, &CompilerOptions::default()).unwrap();
        source["pack_id"] = json!(format!("fixture.generated.{case}"));
        source["completeness"] = json!("partial");
        source["shards"][0]["payload"]["members"][0]["id"] = json!("member.generated.panic");
        if extra_sibling {
            let mut sibling = member;
            sibling["id"] = json!("member.generated.sibling");
            sibling["signature"]["parameters"][0]["type"]["name"] = json!("core.fmt.Other");
            source["shards"][0]["payload"]["members"]
                .as_array_mut()
                .unwrap()
                .push(sibling);
        }
        let mut generated: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
        generated.extraction = Some(ArtifactExtraction::single(
            ArtifactExtractionKind::RustdocJson,
            &"a".repeat(64),
        ));
        let generated = compile_pack(&generated, &CompilerOptions::default()).unwrap();
        let (active, _reader) = catalog_fixture_active(&[authored, generated], case);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let family = if defining_path {
            overlay.symbols_named("core.panicking.panic_fmt")
        } else {
            overlay.symbols_with_id("member.generated.panic")
        };
        assert_eq!(
            family.records.len(),
            if extra_sibling { 2 } else { 1 },
            "{case}: {family:?}"
        );
        assert!(
            family
                .records
                .iter()
                .all(|record| record.callable_family_complete == expected),
            "{case}: {family:?}"
        );
    }
}

#[cfg(test)]
fn target_independence_fixture(
    case: &str,
    authored_claim: bool,
    generated_claim: bool,
) -> (
    Result<
        crate::analyzer::semantic_model::CompiledSemanticModelPack,
        Vec<crate::analyzer::semantic_model::Diagnostic>,
    >,
    Result<
        crate::analyzer::semantic_model::CompiledSemanticModelPack,
        Vec<crate::analyzer::semantic_model::Diagnostic>,
    >,
) {
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, ArtifactExtractionKind, AuthoredSemanticModelPack, CompilerOptions,
        TARGET_INDEPENDENT_CLAIM_MIN_SCHEMA_VERSION, compile_pack,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["language"] = json!("rust");
    source["ecosystem"] = json!("cargo");
    source["compatibility"] = json!({});
    source["completeness"] = json!("partial");
    source["shards"][0]["activation"] = json!([{}]);
    source["shards"][0]["payload"]["types"] = json!([{
        "id": "owner.core.panicking", "name": "core.panicking",
        "type_kind": "module", "visibility": "public",
        "locator": {"kind": "artifact", "path": "library/core/src/panicking.rs", "symbol": "core.panicking"}
    }]);
    source["shards"][0]["payload"]["members"] = json!([{
        "id": "member.panic", "owner": "owner.core.panicking", "name": "panic_fmt",
        "member_kind": "function", "visibility": "public",
        "signature": {"parameters": [{"name":"fmt", "type":{"kind":"named", "name":"core.fmt.Arguments"}}]},
        "locator": {"kind":"artifact", "path":"library/core/src/panicking.rs", "symbol":"core.panicking.panic_fmt"}
    }]);
    source["shards"][0]["payload"]["relations"] = json!([]);
    let mut authored_source = source.clone();
    authored_source["schema_version"] = json!(TARGET_INDEPENDENT_CLAIM_MIN_SCHEMA_VERSION);
    authored_source["pack_id"] = json!(format!("fixture.authored.{case}"));
    authored_source["shards"][0]["payload"]["members"][0]["callable_family_complete"] = json!(true);
    if authored_claim {
        authored_source["shards"][0]["payload"]["members"][0]["target_independent"] = json!(true);
    }
    let authored: AuthoredSemanticModelPack = serde_json::from_value(authored_source).unwrap();
    let authored = compile_pack(&authored, &CompilerOptions::default());
    source["schema_version"] = json!(TARGET_INDEPENDENT_CLAIM_MIN_SCHEMA_VERSION);
    source["pack_id"] = json!(format!("fixture.generated.{case}"));
    source["shards"][0]["payload"]["members"][0]["id"] = json!("member.generated.panic");
    source["shards"][0]["payload"]["members"][0]["callable_family_complete"] = json!(true);
    if generated_claim {
        source["shards"][0]["payload"]["members"][0]["target_independent"] = json!(true);
    }
    let mut generated: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
    generated.extraction = Some(ArtifactExtraction::single(
        ArtifactExtractionKind::RustdocJson,
        &"a".repeat(64),
    ));
    (
        authored,
        compile_pack(&generated, &CompilerOptions::default()),
    )
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13674: an authored target-independent family claim must survive an approximate activation whose only uncertainty is the target"
)]
fn authored_target_independent_family_survives_only_target_unknown_activation() {
    let _languages = neutral_catalog_languages();
    use brokk_bifrost_semantic_model::analyzer::semantic_model::{
        ApproximationReason::{
            DependencyVersionApproximate, StdlibBuildUnverified, TargetUnknown,
            ToolchainVersionUnknown,
        },
        ApproximationReasons,
    };
    let only = ApproximationReasons::only;
    for (case, claim, approximation, expected) in [
        ("exact-claim", true, None, true),
        ("exact-no-claim", false, None, true),
        ("target-claim", true, Some(only(TargetUnknown)), true),
        ("target-no-claim", false, Some(only(TargetUnknown)), false),
        (
            "target-and-version",
            true,
            Some(only(TargetUnknown).with(ToolchainVersionUnknown)),
            false,
        ),
        ("version", true, Some(only(ToolchainVersionUnknown)), false),
        (
            "build-unverified",
            true,
            Some(only(TargetUnknown).with(StdlibBuildUnverified)),
            false,
        ),
        (
            "dependency-version",
            true,
            Some(only(DependencyVersionApproximate)),
            false,
        ),
    ] {
        // Discovery can activate the authored companion approximately too.
        // Exercise that path as well as an exact authored companion.
        for approximate_authored in [false, true] {
            let (authored, generated) = target_independence_fixture(case, claim, false);
            let (mut active, _reader) =
                catalog_fixture_active(&[authored.unwrap(), generated.unwrap()], case);
            for shard in Arc::get_mut(&mut active).unwrap().shards.iter_mut() {
                if shard.manifest.extraction.is_some() || approximate_authored {
                    Arc::get_mut(&mut Arc::get_mut(shard).unwrap().metadata)
                        .unwrap()
                        .approximation = approximation;
                }
            }
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &CancellationToken::new(),
                u64::MAX,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let family = overlay.symbols_named("core.panicking.panic_fmt");
            assert_eq!(
                family.records.len(),
                1,
                "{case}, approximate_authored={approximate_authored}: {family:?}"
            );
            assert_eq!(
                family.records[0].callable_family_complete, expected,
                "{case}, approximate_authored={approximate_authored}: {family:?}"
            );
            assert_eq!(
                family.records[0].provenance.activation.approximate,
                approximation.is_some(),
                "{case}: the serialized bit is the view of the typed reasons"
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13674: generated and extraction packs must not be able to carry an authored target-independence claim"
)]
fn generated_pack_target_independent_claim_is_rejected_and_never_honored() {
    let _languages = neutral_catalog_languages();
    // Validation refuses the field in an extraction pack.
    let (_, generated) = target_independence_fixture("forged", true, true);
    let error = generated.expect_err("an extraction pack cannot carry target_independent");
    assert!(
        format!("{error:?}").contains("declaration.target_independent_on_generated_pack"),
        "{error:?}"
    );
    // Without a schema that admits the field, even an authored pack is refused.
    {
        use crate::analyzer::semantic_model::{
            AuthoredSemanticModelPack, CompilerOptions, compile_pack,
        };
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        source["shards"][0]["payload"]["members"][0]["callable_family_complete"] = json!(true);
        source["shards"][0]["payload"]["members"][0]["target_independent"] = json!(true);
        let pack: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
        let error = compile_pack(&pack, &CompilerOptions::default()).unwrap_err();
        assert!(
            format!("{error:?}").contains("declaration.target_independent_schema_version"),
            "{error:?}"
        );
    }
    // A shard of Generated/WorkspaceProduced source kind never sets the overlay flag.
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let pack = compile_source(
        SourceFormat::Json,
        include_bytes!("../../../../testdata/semantic-model-packs/declarations-v1.json"),
        &CompilerOptions::default(),
    )
    .unwrap();
    let validated = validate_pack(&pack, &DecodeLimits::default()).unwrap();
    let mut shards = fixture_shards(&pack, validated.shards, "forged flag");
    let mut shard = shards.remove(0);
    let mut record = shard.decoded().payload().declaration_facts().unwrap().1[0]
        .as_ref()
        .clone();
    record.callable_family_complete = true;
    let mut wire = serde_json::to_value(&record).unwrap();
    wire["target_independent"] = json!(true);
    record = serde_json::from_value(wire).unwrap();
    let active = active(Vec::new());
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
    for (kind, honored) in [
        (CatalogPackSourceKind::Generated, false),
        (CatalogPackSourceKind::WorkspaceProduced, false),
        (CatalogPackSourceKind::Installed, true),
    ] {
        Arc::get_mut(&mut shard.metadata).unwrap().source_kind = kind;
        let member = super::member_symbol(
            &analyzer,
            &active,
            &shard,
            &record,
            Some("com.acme.Widget"),
            false,
        );
        assert_eq!(
            member.callable_family_target_independent, honored,
            "{kind:?}"
        );
    }
}

fn complete_symbols(overlay: &SemanticModelOverlay) -> Vec<std::sync::Arc<SemanticModelSymbol>> {
    let (symbols, complete) = overlay.symbols();
    assert!(complete, "test requires complete symbol enumeration");
    symbols
}

#[cfg(test)]
mod partition_tests {
    use super::*;
    use crate::analyzer::semantic_model::catalog::CatalogError;
    use crate::analyzer::semantic_model::runtime::FamilyOpen;
    use crate::analyzer::store::model_catalog::{RequestRowReader, RequestRowReaderSource};
    use brokk_bifrost_store_api::model_catalog::ReaderBinding;
    use brokk_bifrost_store_api::model_catalog::{CatalogRowReader, OwnedCatalogRows};

    fn request_reader(
        reader: &crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader,
        activation: &ResolvedActiveSemanticModels,
    ) -> Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader> {
        Arc::new(
            reader
                .reopen_with_shard_keys(
                    activation
                        .shards
                        .iter()
                        .filter(|shard| {
                            brokk_bifrost_store::analyzer::store::active_models::shard_owner_index(
                                shard,
                                Some(0),
                                Some(1),
                            ) == Some(1)
                        })
                        .filter_map(|shard| shard.row_store),
                )
                .unwrap(),
        )
    }

    #[derive(Debug)]
    struct DistinctSource {
        reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
        empty: bool,
    }

    struct DistinctReader {
        reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
        empty: bool,
    }

    impl CatalogRowReader for DistinctReader {
        fn row_error(
            &self,
            operation: &'static str,
            error: brokk_bifrost_store_api::model_catalog::CatalogRowError,
        ) -> brokk_bifrost_store_api::model_catalog::CatalogReadError {
            brokk_bifrost_store::analyzer::store::model_catalog::catalog_row_error(operation, error)
                .into()
        }

        fn owned_rows(
            &self,
            statement: &str,
            bindings: &[(
                &str,
                brokk_bifrost_store_api::model_catalog::CatalogParam<'_>,
            )],
            cancellation: &CancellationToken,
        ) -> std::result::Result<
            OwnedCatalogRows,
            brokk_bifrost_store_api::model_catalog::CatalogReadError,
        > {
            let result: Result<OwnedCatalogRows, CatalogError> = {
                let mut rows = self.reader.owned_rows(statement, bindings, cancellation)?;
                if self.empty {
                    rows.rows.clear();
                }
                Ok(rows)
            };
            result.map_err(Into::into)
        }
    }

    impl RequestRowReaderSource for DistinctSource {
        fn jvm_reader(
            &self,
            activation: &ResolvedActiveSemanticModels,
        ) -> Result<RequestRowReader, FamilyOpen> {
            Ok(RequestRowReader {
                derivation_extension: Default::default(),
                certified_providers: Default::default(),
                uncertified_providers: Default::default(),
                inventory_generation: None,
                inventory_clock: None,
                reader: Arc::new(DistinctReader {
                    reader: request_reader(&self.reader, activation),
                    empty: self.empty,
                }),
                binding: ReaderBinding([1; 32]),
            })
        }
    }

    #[derive(Debug, Default)]
    struct FillTableReads {
        actual: std::sync::Mutex<std::collections::BTreeSet<String>>,
        prepared: std::sync::Mutex<std::collections::BTreeSet<String>>,
    }
    type ObservedTables = Arc<FillTableReads>;

    fn observe_fill_tables(
        reader: &crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader,
        observed: &ObservedTables,
    ) {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements as q;
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        let connection = reader.connection.lock().unwrap();
        connection.flush_prepared_statement_cache();
        let tables = observed.clone();
        let preparing = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let in_prepare = preparing.clone();
        connection
            .authorizer(Some(move |context: AuthContext<'_>| {
                if let AuthAction::Read { table_name, .. } = context.action {
                    let tables = if in_prepare.load(std::sync::atomic::Ordering::Relaxed) {
                        &tables.prepared
                    } else {
                        &tables.actual
                    };
                    tables.lock().unwrap().insert(table_name.to_owned());
                }
                Authorization::Allow
            }))
            .unwrap();
        // PREPARE observes even branches that the fixture's real fill never
        // executes. Keep owner qualification, group composition and relation
        // rewrites here as well as the candidate stream and anchor inventory.
        for statement in [
            q::SEARCH_ORDERED_CANDIDATES,
            q::SEARCH_TYPE_IDENTITIES,
            q::TYPES_BY_IDS,
            q::MEMBERS_BY_IDS,
            q::TYPES_BY_ID,
            q::MEMBERS_BY_ID,
            q::TYPES_BY_IDENTITY_NAME,
            q::GROUP_OWNER_IDS,
            q::MEMBER_IDS_BY_OWNERS,
            q::OVERLAY_RELATIONS_FROM,
            q::RELATIONS_BY_ID,
            q::SOURCE_TYPES,
            q::SOURCE_MEMBERS,
            composition::SEARCH_OWNER_IDS_FOR_GROUPS,
        ] {
            connection.prepare(statement).unwrap();
        }
        preparing.store(false, std::sync::atomic::Ordering::Relaxed);
    }

    #[derive(Debug)]
    struct ObservedSource {
        reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
        tables: ObservedTables,
    }

    impl RequestRowReaderSource for ObservedSource {
        fn jvm_reader(
            &self,
            active: &ResolvedActiveSemanticModels,
        ) -> Result<RequestRowReader, FamilyOpen> {
            let reader = request_reader(&self.reader, active);
            observe_fill_tables(&reader, &self.tables);
            Ok(RequestRowReader {
                derivation_extension: Default::default(),
                certified_providers: Default::default(),
                uncertified_providers: Default::default(),
                inventory_generation: None,
                inventory_clock: None,
                reader,
                binding: ReaderBinding([1; 32]),
            })
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: request-owned source anchors were never read when one reader filled both slots"
    )]
    fn source_anchors_read_each_owning_connection_once() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::Mutex;

        #[derive(Debug)]
        struct Source(Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>);
        impl RequestRowReaderSource for Source {
            fn jvm_reader(
                &self,
                _: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                Ok(RequestRowReader {
                    derivation_extension: Default::default(),
                    certified_providers: Default::default(),
                    uncertified_providers: Default::default(),
                    inventory_generation: None,
                    inventory_clock: None,
                    reader: self.0.clone(),
                    binding: ReaderBinding([7; 32]),
                })
            }
        }
        for mixed in [false, true] {
            let (mut active, _fixture_reader) =
                mixed_active_edited(false, true, |source, version| {
                    if mixed && version == "1.0.0" {
                        source["language"] = json!("python");
                    }
                });
            let active = Arc::get_mut(&mut active).unwrap();
            active.install_request_source(None).unwrap();
            if !mixed {
                for shard in &mut active.shards {
                    Arc::get_mut(&mut Arc::get_mut(shard).unwrap().metadata)
                        .unwrap()
                        .source_kind = CatalogPackSourceKind::Generated;
                }
            }
            let request = request_reader(&_fixture_reader.current(), active);
            active
                .install_request_source(Some(Arc::new(Source(request.clone()))))
                .unwrap();
            let activation = _fixture_reader.current();
            let request_sql = Arc::new(Mutex::new(Vec::new()));
            let activation_sql = Arc::new(Mutex::new(Vec::new()));
            let capture = |sqls: Arc<Mutex<Vec<String>>>| {
                Arc::new(move |event: ListenerEvent<'_>| {
                    if let ListenerEvent::Statement { sql: Some(sql), .. } = event {
                        sqls.lock().unwrap().push(sql.to_owned());
                    }
                })
            };
            let _request_trace = attach_listener(
                &request.connection.lock().unwrap(),
                capture(request_sql.clone()),
            );
            let _activation_trace = attach_listener(
                &activation.connection.lock().unwrap(),
                capture(activation_sql.clone()),
            );
            let reads = composition::RowCompositionReads::new(active, &[], &[]);
            let anchors = reads.request_source_anchors().unwrap();
            assert!(
                !anchors.ids_at_path("com/acme/Widget.java").is_empty(),
                "{anchors:?}"
            );
            for question in [questions::SOURCE_TYPES, questions::SOURCE_MEMBERS] {
                assert_eq!(
                    request_sql
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|sql| sql.as_str() == question)
                        .count(),
                    1
                );
            }
            assert!(activation_sql.lock().unwrap().is_empty());
            request_sql.lock().unwrap().clear();
            if mixed {
                let directory = TempDir::new().unwrap();
                let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
                    directory.path(),
                    Language::Python,
                )));
                let anchors = reads.activation_source_anchors(&analyzer).unwrap();
                assert!(request_sql.lock().unwrap().is_empty());
                let shard = active
                    .shards
                    .iter()
                    .find(|shard| !shard.request_owned())
                    .unwrap();
                assert_eq!(shard.manifest.language, "python");
                assert!(
                    !anchors.ids_at_path("com/acme/Widget.java").is_empty(),
                    "{anchors:?}"
                );
                for question in [questions::SOURCE_TYPES, questions::SOURCE_MEMBERS] {
                    assert_eq!(
                        activation_sql
                            .lock()
                            .unwrap()
                            .iter()
                            .filter(|sql| sql.as_str() == question)
                            .count(),
                        1
                    );
                }
            } else {
                assert!(activation_sql.lock().unwrap().is_empty());
            }
        }
    }
    #[test]
    fn search_fill_actual_and_prepared_reads_stay_in_relevance_registry() {
        let _languages = neutral_catalog_languages();
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::rows::SEARCH_FILL_TABLES;
        let (mut active, _fixture_reader) = mixed_active(false, false);
        let reader = _fixture_reader.current();
        let observed = ObservedTables::default();
        observe_fill_tables(&reader, &observed);
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(Some(Arc::new(ObservedSource {
                reader: reader.clone(),
                tables: observed.clone(),
            })))
            .unwrap();
        observe_fill_tables(&_fixture_reader.current(), &observed);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache),
            &[],
        );
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        let (symbols, complete) = overlay.search_symbols(&patterns, None, None);
        assert!(complete);
        assert!(!symbols.is_empty(), "must execute a real search fill");
        let actual = observed.actual.lock().unwrap();
        assert!(
            actual.contains("catalog_declaration_types"),
            "observer did not see actual fill reads: {actual:?}"
        );
        let prepared = observed.prepared.lock().unwrap();
        let tables = actual
            .union(&prepared)
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        assert!(
            tables.contains("catalog_declaration_types"),
            "observer did not see physical reads: {tables:?}"
        );
        // These tables describe catalog membership/index availability, never
        // declaration fill rows. Views are checked through their base names.
        const METADATA_EXCLUSIONS: &[(&str, &str)] = &[
            (
                "active_shards",
                "connection-local activation membership only",
            ),
            (
                "catalog_semantic_rows_indexed_shards",
                "projection version and physical shard bookkeeping only",
            ),
            (
                "sqlite_master",
                "SQLite's schema catalog, not semantic rows",
            ),
            (
                "sqlite_schema",
                "SQLite's schema catalog, not semantic rows",
            ),
            (
                "json_each",
                "virtual expansion of SQL parameters, not shard content",
            ),
        ];
        let unexpected = tables
            .iter()
            .filter(|table| {
                let base = table.strip_prefix("active_").unwrap_or(table);
                !SEARCH_FILL_TABLES.contains(&base)
                    && !METADATA_EXCLUSIONS.iter().any(|(name, reason)| {
                        assert!(!reason.is_empty());
                        table.as_str() == *name || base == *name
                    })
            })
            .collect::<Vec<_>>();
        assert!(
            unexpected.is_empty(),
            "unregistered fill reads: {unexpected:?}; all reads: {tables:?}"
        );
    }

    fn python_pack(source: &mut Value, version: &str, relevant: bool) {
        if version == "1.0.0" {
            source["pack_id"] = json!("acme.widget.py");
            source["language"] = json!("python");
            source["ecosystem"] = json!("pypi");
            if !relevant {
                source["shards"][0]["payload"] = generator_shard()["payload"].clone();
            }
        }
    }

    #[test]
    fn superseded_search_inputs_private_warm_hit_replays_reads() {
        use brokk_bifrost_core::budgeted_value_cache::GenerationLineage;
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Debug)]
        struct SelectionSource {
            reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
            record: Arc<AtomicBool>,
        }
        impl RequestRowReaderSource for SelectionSource {
            fn jvm_reader(
                &self,
                _: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                if self.record.load(Ordering::Relaxed) {
                    crate::analyzer::i_analyzer::record_request_row_selection_read(selection_key());
                }
                Ok(RequestRowReader {
                    reader: self.reader.clone(),
                    binding: ReaderBinding([1; 32]),
                    derivation_extension: Default::default(),
                    certified_providers: Default::default(),
                    uncertified_providers: Default::default(),
                    inventory_generation: None,
                    inventory_clock: None,
                })
            }
        }
        fn selection_key() -> crate::analyzer::ReadKey {
            crate::analyzer::ReadKey::Models(crate::analyzer::semantic::ids::StableDigest::sha256(
                "private-search-selection",
            ))
        }

        let _languages = neutral_catalog_languages();
        let (mut active, fixture_reader) = mixed_active(false, false);
        let selected = Arc::get_mut(&mut active).unwrap();
        selected.install_request_source(None).unwrap();
        let reader = request_reader(&fixture_reader.current(), selected);
        let record = Arc::new(AtomicBool::new(true));
        selected
            .install_request_source(Some(Arc::new(SelectionSource {
                reader,
                record: record.clone(),
            })))
            .unwrap();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        let owner = active
            .request_source()
            .unwrap()
            .jvm_reader(&active)
            .unwrap();
        let key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
            realm: None,
            build: overlay.build_identity,
            jvm_binding: Some(owner.binding),
        };
        let digest = overlay.effective_search_inputs(&key).digest();
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        let token = CancellationToken::new();
        let lineage = GenerationLineage::default();
        let snapshot = cache.composed_search_inputs.install_generation(&lineage);
        let request = crate::analyzer::OuterRequest::new();
        let _scope =
            crate::analyzer::AnalyzerQueryScope::with_outer_request(&analyzer, request.clone());
        let context = Arc::new(
            crate::analyzer::AnalyzerQueryContext::with_generation_snapshot(Some(snapshot.clone())),
        );
        let _generation = context.enter();

        let (fresh, fresh_reads) = crate::analyzer::capture_query_reads(&analyzer, || {
            overlay.search_symbols(&patterns, Some(&token), None)
        });
        assert!(fresh.1 && !fresh.0.is_empty());
        assert!(
            cache
                .composed_search_inputs
                .get_ready_in_generation(&digest, &snapshot, &token)
                .is_some()
        );
        let shared_hits = cache.composed_search_inputs.observations().0;
        record.store(false, Ordering::Relaxed);
        let (shared_hit, shared_reads) = crate::analyzer::capture_query_reads(&analyzer, || {
            overlay.search_symbols(&patterns, Some(&token), None)
        });
        assert_eq!(
            cache.composed_search_inputs.observations().0,
            shared_hits + 1
        );
        assert_eq!(fresh, shared_hit);
        let shared_keys = fresh_reads.keys();
        assert!(shared_keys.contains(&selection_key()));
        assert_eq!(shared_keys, shared_reads.keys());
        record.store(true, Ordering::Relaxed);
        cache.composed_search_inputs.install_generation(&lineage);
        cache.composed_search_inputs.install_generation(&lineage);
        assert!(
            cache
                .composed_search_inputs
                .acquire_in_generation(&digest, &snapshot, &token)
                .is_none()
        );

        let (fill, fill_reads) = crate::analyzer::capture_query_reads(&analyzer, || {
            overlay.search_symbols(&patterns, Some(&token), None)
        });
        let (private, hits_before) =
            row_entry_points::private_search_inputs_for_test(&cache, &digest, &token)
                .expect("private entry at complete-input digest");
        record.store(false, Ordering::Relaxed);
        let (hit, hit_reads) = crate::analyzer::capture_query_reads(&analyzer, || {
            overlay.search_symbols(&patterns, Some(&token), None)
        });
        let (after, hits_after) =
            row_entry_points::private_search_inputs_for_test(&cache, &digest, &token).unwrap();
        assert_eq!(
            hits_after,
            hits_before + 2,
            "search and inspection each hit the private cache"
        );
        assert!(std::ptr::eq(&*private, &*after));
        assert_eq!(fresh, fill);
        assert_eq!(fill, hit);
        let keys = fill_reads.keys();
        assert!(keys.contains(&selection_key()));
        assert_eq!(keys, hit_reads.keys());
        request.close();
    }

    #[test]
    fn search_fill_ignores_empty_python_shards_but_selects_declarations_and_generated_facts() {
        let _languages = neutral_catalog_languages();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let (active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            python_pack(source, version, false)
        });
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        let key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
            realm: None,
            build: overlay.build_identity,
            jvm_binding: Some(ReaderBinding([1; 32])),
        };
        let jvm = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
            realm: Some("jvm".into()),
            ..key.clone()
        };
        let digest = overlay.effective_search_inputs(&key).digest();
        assert_eq!(digest, overlay.effective_search_inputs(&jvm).digest());
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        let first = overlay.search_symbols(&patterns, None, None);
        assert!(first.1);
        let token = CancellationToken::new();
        let before = cache
            .composed_search_inputs
            .get_ready(&digest, &token)
            .unwrap();
        let charge = cache
            .composed_search_inputs
            .region()
            .stats()
            .accounted_bytes;
        assert_eq!(cache.composed_search_inputs.region().stats().entries, 1);

        assert_eq!(first, overlay.search_symbols(&patterns, None, Some("jvm")));
        let after = cache
            .composed_search_inputs
            .get_ready(&digest, &token)
            .unwrap();
        assert!(
            std::ptr::eq(&*before, &*after),
            "one backing and one charge"
        );

        assert_eq!(cache.composed_search_inputs.region().stats().entries, 1);
        assert_eq!(
            cache
                .composed_search_inputs
                .region()
                .stats()
                .accounted_bytes,
            charge
        );
        let mut generated = first.0[0].as_ref().clone();
        generated.language = "python".into();
        let generated_overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            vec![generated],
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        assert_ne!(
            generated_overlay.effective_search_inputs(&key).digest(),
            generated_overlay.effective_search_inputs(&jvm).digest(),
            "Python generated facts are selected even without declaration rows"
        );
        let (declared, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            python_pack(source, version, true)
        });
        let declared_overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &declared,
            Vec::new(),
            Vec::new(),
            Some(cache),
            &[],
        );
        assert_ne!(
            declared_overlay.effective_search_inputs(&key).digest(),
            declared_overlay.effective_search_inputs(&jvm).digest()
        );
    }

    #[test]
    fn decoded_python_candidates_do_not_split_search_backing() {
        let _languages = neutral_catalog_languages();
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        python_pack(&mut source, "1.0.0", true);
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, _) = catalog_fixture_active(&[pack], "decoded-python-search");
        let python = decoded.shards[0].decoded.clone().unwrap();
        assert!(
            matches!(python.payload(), CompiledPayload::DeclarationFacts { types, .. } if !types.is_empty())
        );
        let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            python_pack(source, version, true)
        });
        let active_mut = Arc::get_mut(&mut active).unwrap();
        let shard = active_mut
            .shards
            .iter_mut()
            .find(|s| s.manifest.language == "python")
            .unwrap();
        Arc::get_mut(shard).unwrap().decoded = Some(python);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        let reads = composition::RowCompositionReads::new(&active, &[], &[])
            .for_search()
            .unwrap();
        for shard in &active.shards {
            assert_eq!(reads.selects_active_shard(shard), shard.decoded.is_none());
        }
        let key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
            realm: None,
            build: overlay.build_identity,
            jvm_binding: Some(ReaderBinding([1; 32])),
        };
        let jvm = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
            realm: Some("jvm".into()),
            ..key.clone()
        };
        assert_eq!(
            overlay.effective_search_inputs(&key).digest(),
            overlay.effective_search_inputs(&jvm).digest()
        );
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        let first = overlay.search_symbols(&patterns, None, None);
        assert!(first.1);
        let before = cache.composed_search_inputs.region().stats();
        assert_eq!(before.entries, 1);
        assert_eq!(first, overlay.search_symbols(&patterns, None, Some("jvm")));
        let after = cache.composed_search_inputs.region().stats();
        assert_eq!(after.entries, 1);
        assert_eq!(before.accounted_bytes, after.accounted_bytes);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: search retention dropped generated relations from rule-only shards"
    )]
    fn search_backing_preserves_rule_only_generated_relations() {
        let _languages = neutral_catalog_languages();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let (working, _fixture_reader) = mixed_active(false, false);
        let working_source = row_entry_points::RowOverlay::new(
            &analyzer,
            &working,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        let (symbols, open) = working_source.symbols_with_id_scoped("type.widget", Some("jvm"));
        assert!(open.is_none());
        let mut owner = symbols[0].as_ref().clone();
        let (relations, open) =
            working_source.relations_from_scoped("member.widget.create", Some("jvm"));
        assert!(open.is_none());
        let mut relation = relations[0].as_ref().clone();
        let (active, _fixture_reader) = mixed_active_edited(false, false, |source, _| {
            source["shards"][0]["payload"] = generator_shard()["payload"].clone();
        });
        let digest = active.shards[0].manifest.semantic_sha256.clone();
        owner.provenance.pack_digest = digest.clone();
        relation.provenance.pack_digest = digest;
        owner.id = "generated.owner".into();
        relation.id = "generated.relation".into();
        relation.from = owner.id.clone();
        relation.to = owner.id.clone();
        relation.pre_composition_endpoints = None;
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            vec![owner],
            vec![relation],
            Some(cache.clone()),
            &[],
        );
        let before_from = overlay.relations_from_scoped("generated.owner", Some("jvm"));
        let before_to = overlay.relations_to_scoped("generated.owner", Some("jvm"));
        assert!(before_from.1.is_none());
        assert!(before_to.1.is_none());
        assert_eq!(before_from.0.len(), 1);
        assert_eq!(before_to.0.len(), 1);
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        assert!(overlay.search_symbols(&patterns, None, Some("jvm")).1);
        assert_eq!(cache.composed_search_inputs.region().stats().entries, 1);
        assert_eq!(
            before_from,
            overlay.relations_from_scoped("generated.owner", Some("jvm"))
        );
        assert_eq!(
            before_to,
            overlay.relations_to_scoped("generated.owner", Some("jvm"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: warm row answers duplicated relations already owned by the decoded overlay"
    )]
    fn search_backing_excludes_decoded_generated_relations() {
        let _languages = neutral_catalog_languages();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let (working, _fixture_reader) = mixed_active(false, false);
        let working_source = row_entry_points::RowOverlay::new(
            &analyzer,
            &working,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        let (symbols, open) = working_source.symbols_with_id_scoped("type.widget", Some("jvm"));
        assert!(open.is_none());
        let mut owner = symbols[0].as_ref().clone();
        let (relations, open) =
            working_source.relations_from_scoped("member.widget.create", Some("jvm"));
        assert!(open.is_none());
        let mut relation = relations[0].as_ref().clone();
        let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, _| {
            source["shards"][0]["payload"] = generator_shard()["payload"].clone();
        });
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        source["shards"][0]["payload"] = generator_shard()["payload"].clone();
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, _) = catalog_fixture_active(&[pack], "decoded-generated-search");
        let state = Arc::get_mut(&mut active).unwrap();
        Arc::get_mut(&mut state.shards[0]).unwrap().decoded = decoded.shards[0].decoded.clone();
        assert!(active.shards[0].decoded.is_some());
        assert!(active.shards[1].decoded.is_none());
        let digest = active.shards[0].manifest.semantic_sha256.clone();
        owner.provenance.pack_digest = digest.clone();
        relation.provenance.pack_digest = digest;
        owner.id = "generated.owner".into();
        relation.id = "generated.relation".into();
        relation.from = owner.id.clone();
        relation.to = owner.id.clone();
        relation.pre_composition_endpoints = None;
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            vec![owner],
            vec![relation],
            Some(cache.clone()),
            &[],
        );
        let before_from = overlay.relations_from_scoped("generated.owner", Some("jvm"));
        let before_to = overlay.relations_to_scoped("generated.owner", Some("jvm"));
        assert!(before_from.1.is_none());
        assert!(before_to.1.is_none());
        assert!(before_from.0.is_empty());
        assert!(before_to.0.is_empty());
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        assert!(overlay.search_symbols(&patterns, None, Some("jvm")).1);
        assert_eq!(cache.composed_search_inputs.region().stats().entries, 1);
        assert_eq!(
            before_from,
            overlay.relations_from_scoped("generated.owner", Some("jvm"))
        );
        assert_eq!(
            before_to,
            overlay.relations_to_scoped("generated.owner", Some("jvm"))
        );
    }

    #[test]
    fn search_fill_relevance_new_sha_within_activation_gets_a_fresh_backing() {
        let _languages = neutral_catalog_languages();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            python_pack(source, version, false)
        });
        let activation_address = Arc::as_ptr(&active);
        let relevance = active.search_fill_relevance.clone();
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        let token = CancellationToken::new();
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        let key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
            realm: None,
            build: overlay.build_identity,
            jvm_binding: Some(ReaderBinding([1; 32])),
        };
        let old_digest = overlay.effective_search_inputs(&key).digest();
        let old_symbols = overlay.search_symbols(&patterns, None, None);
        assert!(old_symbols.1);
        assert!(
            old_symbols
                .0
                .iter()
                .all(|symbol| symbol.language != "python")
        );
        let old_backing = cache
            .composed_search_inputs
            .get_ready(&old_digest, &token)
            .unwrap();
        let old_sha = active.shards[0].descriptor.semantic_sha256.clone();
        assert_eq!(relevance.lock().unwrap().get(&old_sha), Some(&false));
        drop(overlay);

        // Republish the same logical Python shard with declaration content.
        // Keep this activation object and its relevance memo alive across the
        // publication, replacing only the fixture's physical view and metadata.
        let (published, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            python_pack(source, version, true)
        });
        let state = Arc::get_mut(&mut active).expect("no request still holds the activation");
        assert_eq!(
            state.shards[0].descriptor.shard_id,
            published.shards[0].descriptor.shard_id
        );
        state.shards = published.shards.clone();
        state.source_reader = published.source_reader.clone();
        state.active_model_set_hash = published.active_model_set_hash.clone();
        state.set_report_for_test(published.activation_report().clone());
        state
            .install_request_source(published.request_source().cloned())
            .unwrap();
        assert_eq!(activation_address, Arc::as_ptr(&active));
        assert!(Arc::ptr_eq(&relevance, &active.search_fill_relevance));
        let new_sha = active.shards[0].descriptor.semantic_sha256.clone();
        assert_ne!(old_sha, new_sha);

        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        // Pin build and binding to isolate the relevance selection itself.
        assert_ne!(old_digest, overlay.effective_search_inputs(&key).digest());
        assert_eq!(relevance.lock().unwrap().get(&new_sha), Some(&true));
        let new_key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
            build: overlay.build_identity,
            ..key
        };
        let new_digest = overlay.effective_search_inputs(&new_key).digest();
        assert!(
            cache
                .composed_search_inputs
                .get_ready(&new_digest, &token)
                .is_none()
        );
        let new_symbols = overlay.search_symbols(&patterns, None, None);
        assert!(new_symbols.1);
        assert!(
            new_symbols
                .0
                .iter()
                .any(|symbol| symbol.language == "python")
        );
        let new_backing = cache
            .composed_search_inputs
            .get_ready(&new_digest, &token)
            .unwrap();
        assert!(
            !std::ptr::eq(&*old_backing, &*new_backing),
            "new content must fill a fresh backing"
        );
        assert_eq!(
            relevance.lock().unwrap().get(&old_sha),
            Some(&false),
            "old content's bit was not overwritten"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: relevance cached by pack digest hid later declaration shards in the same pack"
    )]
    fn search_fill_relevance_distinguishes_sibling_shards() {
        for empty_first in [true, false] {
            let (active, _fixture_reader) = mixed_active_edited(false, false, |source, _| {
                let mut empty = source["shards"][0].clone();
                empty["id"] = json!(if empty_first {
                    "a.empty.generator"
                } else {
                    "z.empty.generator"
                });
                empty["payload"] = generator_shard()["payload"].clone();
                let shards = source["shards"].as_array_mut().unwrap();
                shards.insert(if empty_first { 0 } else { 1 }, empty);
            });
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let overlay = row_entry_points::RowOverlay::new(
                &analyzer,
                &active,
                Vec::new(),
                Vec::new(),
                None,
                &[],
            );
            let key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
                realm: None,
                build: overlay.build_identity,
                jvm_binding: None,
            };
            overlay.effective_search_inputs(&key);
            let bits = active.search_fill_relevance.lock().unwrap();
            for shard in &active.shards {
                assert_eq!(
                    bits.get(&shard.descriptor.semantic_sha256),
                    Some(
                        &(shard.descriptor.payload_kind
                            != crate::analyzer::semantic_model::PayloadKind::GeneratorRules)
                    )
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: closing the request owner during relevance selection panicked and poisoned the activation memo"
    )]
    fn search_fill_relevance_owner_closure_is_open_and_does_not_poison_the_activation() {
        let _languages = neutral_catalog_languages();
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        #[derive(Debug)]
        struct ClosingSource {
            reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
            calls: AtomicUsize,
            closing: AtomicBool,
        }
        impl RequestRowReaderSource for ClosingSource {
            fn jvm_reader(
                &self,
                active: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                if self.calls.fetch_add(1, Ordering::Relaxed) != 0
                    && self.closing.load(Ordering::Relaxed)
                {
                    return Err(FamilyOpen::jvm_cancelled());
                }
                Ok(RequestRowReader {
                    derivation_extension: Default::default(),
                    certified_providers: Default::default(),
                    uncertified_providers: Default::default(),
                    inventory_generation: None,
                    inventory_clock: None,
                    reader: request_reader(&self.reader, active),
                    binding: ReaderBinding([1; 32]),
                })
            }
        }
        let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            if version == "1.0.0" {
                source["shards"][0]["payload"] = generator_shard()["payload"].clone();
            }
        });
        let source = Arc::new(ClosingSource {
            reader: _fixture_reader.current(),
            calls: AtomicUsize::new(0),
            closing: AtomicBool::new(true),
        });
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(Some(source.clone()))
            .unwrap();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        let failed = overlay.search_symbols(&patterns, None, None);
        assert!(!failed.1, "owner closure must report an incomplete search");
        assert_eq!(cache.composed_search_inputs.region().stats().entries, 0);
        assert!(!active.search_fill_relevance.is_poisoned());
        source.closing.store(false, Ordering::Relaxed);
        let recovered = overlay.search_symbols(&patterns, None, None);
        assert!(recovered.1);
        assert!(!recovered.0.is_empty());
        assert_eq!(cache.composed_search_inputs.region().stats().entries, 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: cancelled relevance selection probed the remaining shards with an uncancelled token"
    )]
    fn search_fill_relevance_stops_before_or_during_cancelled_selection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct CancellingReader {
            reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
            token: CancellationToken,
            probes: Arc<AtomicUsize>,
        }
        impl CatalogRowReader for CancellingReader {
            fn row_error(
                &self,
                operation: &'static str,
                error: brokk_bifrost_store_api::model_catalog::CatalogRowError,
            ) -> brokk_bifrost_store_api::model_catalog::CatalogReadError {
                brokk_bifrost_store::analyzer::store::model_catalog::catalog_row_error(
                    operation, error,
                )
                .into()
            }

            fn owned_rows(
                &self,
                statement: &str,
                bindings: &[(
                    &str,
                    brokk_bifrost_store_api::model_catalog::CatalogParam<'_>,
                )],
                cancellation: &CancellationToken,
            ) -> std::result::Result<
                OwnedCatalogRows,
                brokk_bifrost_store_api::model_catalog::CatalogReadError,
            > {
                let result: Result<OwnedCatalogRows, CatalogError> = {
                    let rows = self.reader.owned_rows(statement, bindings, cancellation)?;
                    if statement == brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::rows::search_fill_relevance_statement() {
                    self.probes.fetch_add(1, Ordering::Relaxed);
                    self.token.cancel();
                    assert!(cancellation.is_cancelled(), "relevance read must use the caller's token");
                }
                    Ok(rows)
                };
                result.map_err(Into::into)
            }
        }
        #[derive(Debug)]
        struct Source {
            reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
            token: CancellationToken,
            probes: Arc<AtomicUsize>,
        }
        impl RequestRowReaderSource for Source {
            fn jvm_reader(
                &self,
                active: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                Ok(RequestRowReader {
                    derivation_extension: Default::default(),
                    certified_providers: Default::default(),
                    uncertified_providers: Default::default(),
                    inventory_generation: None,
                    inventory_clock: None,
                    reader: Arc::new(CancellingReader {
                        reader: request_reader(&self.reader, active),
                        token: self.token.clone(),
                        probes: self.probes.clone(),
                    }),
                    binding: ReaderBinding([1; 32]),
                })
            }
        }
        for cancelled_before in [true, false] {
            let (mut active, _fixture_reader) =
                mixed_active_edited(false, false, |source, version| {
                    if version == "1.0.0" {
                        source["shards"][0]["payload"] = generator_shard()["payload"].clone();
                    } else {
                        let mut sibling = source["shards"][0].clone();
                        sibling["id"] = json!("z.later.declarations");
                        sibling["payload"]["types"][0]["id"] = json!("type.later");
                        sibling["payload"]["types"][0]["name"] = json!("com.acme.Later");
                        sibling["payload"]["members"] = json!([]);
                        sibling["payload"]["relations"] = json!([]);
                        source["shards"].as_array_mut().unwrap().push(sibling);
                    }
                });
            let token = CancellationToken::new();
            let probes = Arc::new(AtomicUsize::new(0));
            let source = Arc::new(Source {
                reader: _fixture_reader.current(),
                token: token.clone(),
                probes: probes.clone(),
            });
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(Some(source))
                .unwrap();
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let cache =
                brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
                    &crate::retention_budget::RetentionBudget::for_tests(),
                );
            let overlay = row_entry_points::RowOverlay::new(
                &analyzer,
                &active,
                Vec::new(),
                Vec::new(),
                Some(cache.clone()),
                &[],
            );
            let patterns =
                crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
            if cancelled_before {
                token.cancel();
            }
            let answer = overlay.search_symbols(&patterns, Some(&token), None);
            assert!(!answer.1);
            assert_eq!(
                probes.load(Ordering::Relaxed),
                usize::from(!cancelled_before)
            );
            assert_eq!(cache.composed_search_inputs.region().stats().entries, 0);
            let bits = active.search_fill_relevance.lock().unwrap();
            for shard in active.shards.iter().filter(|shard| shard.request_owned()) {
                assert!(
                    !bits.contains_key(&shard.descriptor.semantic_sha256),
                    "cancelled probes must not publish a bit"
                );
            }
        }
    }

    #[test]
    fn scoped_selection_identity_tracks_each_fill_input_class() {
        let _languages = neutral_catalog_languages();
        let (active, _fixture_reader) = mixed_active(false, false);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let original = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        let symbol = original.search_symbols(&patterns, None, Some("jvm")).0[0]
            .as_ref()
            .clone();
        // Hold the whole-build component constant to isolate the selection's
        // contribution; production also retains that component in the key.
        let key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
            realm: Some("jvm".into()),
            build: original.build_identity,
            jvm_binding: None,
        };
        let identity = |active: &Arc<ResolvedActiveSemanticModels>,
                        generated,
                        relations,
                        anchors: &[SemanticModelSymbol]| {
            row_entry_points::RowOverlay::new(
                &analyzer, active, generated, relations, None, anchors,
            )
            .effective_search_inputs(&key)
            .digest()
        };
        let base = identity(&active, vec![symbol.clone()], Vec::new(), &[]);
        let mut changed = symbol.clone();
        changed.name.push_str("Changed");
        assert_ne!(
            base,
            identity(&active, vec![changed], Vec::new(), &[]),
            "generated fact"
        );
        let mut changed = symbol.clone();
        changed.language = "python".into();
        assert_ne!(
            base,
            identity(&active, vec![changed], Vec::new(), &[]),
            "generated language"
        );
        let relation = SemanticModelRelation {
            pre_composition_endpoints: None,
            id: "selection-test".into(),
            kind: "extends".into(),
            from: symbol.id.clone(),
            to: symbol.id.clone(),
            declaration_ordinal: None,
            provenance: symbol.provenance.clone(),
        };
        assert_ne!(
            base,
            identity(&active, vec![symbol.clone()], vec![relation], &[]),
            "relation"
        );
        let mut anchor = symbol.clone();
        anchor.location = SemanticModelLocation::Authored(
            brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::SemanticModelAuthoredAnchor {
                path: "Selection.java".into(), symbol: symbol.qualified_name.clone(),
                range: brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::SemanticModelRange {
                    start_byte: 0, end_byte: 1, start_line: 1, end_line: 1,
                },
            },
        );
        assert_ne!(
            base,
            identity(&active, vec![symbol.clone()], Vec::new(), &[anchor]),
            "anchor"
        );
        let (changed, _fixture_reader) = mixed_active_edited(false, false, |source, _| {
            source["shards"][0]["payload"]["types"][0]["name"] = json!("Changed");
        });
        assert_ne!(
            base,
            identity(&changed, vec![symbol], Vec::new(), &[]),
            "selected shard"
        );
        let bound = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
            jvm_binding: Some(ReaderBinding([99; 32])),
            ..key.clone()
        };
        assert_ne!(
            original.effective_search_inputs(&key).digest(),
            original.effective_search_inputs(&bound).digest(),
            "binding"
        );
    }

    #[test]
    fn equal_scope_contents_share_one_search_backing() {
        let _languages = neutral_catalog_languages();
        let (active, _fixture_reader) = mixed_active(false, false);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        let token = CancellationToken::new();
        let first = overlay.search_symbols(&patterns, Some(&token), None);
        assert!(first.1);
        assert!(!first.0.is_empty());
        let key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
            realm: None,
            build: overlay.build_identity,
            jvm_binding: Some(
                active
                    .request_source()
                    .unwrap()
                    .jvm_reader(&active)
                    .unwrap()
                    .binding,
            ),
        };
        let digest = overlay.effective_search_inputs(&key).digest();
        let before = cache
            .composed_search_inputs
            .get_ready(&digest, &token)
            .unwrap();
        let scoped_key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
            realm: Some("jvm".into()),
            ..key
        };
        assert_eq!(
            digest,
            overlay.effective_search_inputs(&scoped_key).digest()
        );
        assert_eq!(
            first,
            overlay.search_symbols(&patterns, Some(&token), Some("jvm"))
        );
        let after = cache
            .composed_search_inputs
            .get_ready(&digest, &token)
            .unwrap();
        assert!(std::ptr::eq(&*before, &*after));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: hierarchy lookups derived the same backing key 15994 times per request"
    )]
    fn backing_key_derivation_is_constant_at_ten_and_thousand_lookups() {
        let (active, _fixture_reader) = mixed_active(false, false);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let owner = active
            .request_source()
            .unwrap()
            .jvm_reader(&active)
            .unwrap();
        let request = brokk_bifrost_core::analyzer::outer_request::OuterRequest::new();
        let _scope =
            crate::analyzer::i_analyzer::AnalyzerQueryScope::with_outer_request(&analyzer, request);
        let (first, first_receipt) =
            crate::analyzer::common::capture_current_query_cache_build(|| {
                overlay
                    .row_source
                    .as_ref()
                    .unwrap()
                    .memoized_search_digest(&owner, Some("jvm"))
            });
        for count in [10, 1000] {
            for _ in 0..count {
                assert_eq!(
                    overlay
                        .row_source
                        .as_ref()
                        .unwrap()
                        .memoized_search_digest(&owner, Some("jvm")),
                    first
                );
            }
            assert_eq!(
                crate::analyzer::semantic_model::overlay::row_entry_points::RowOverlay::backing_key_fills(&owner),
                1
            );
        }
        let (_, late_receipt) = crate::analyzer::common::capture_current_query_cache_build(|| {
            overlay
                .row_source
                .as_ref()
                .unwrap()
                .memoized_search_digest(&owner, Some("jvm"))
        });
        assert_eq!(format!("{first_receipt:?}"), format!("{late_receipt:?}"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: every row owner re-read all active shards and discarded the rows it did not own"
    )]
    fn installing_distinct_owner_preserves_earlier_reader_view() {
        let (mut active, _fixture_reader) = mixed_active(false, false);
        let active = Arc::get_mut(&mut active).unwrap();
        let source = active.request_source().unwrap().clone();
        active.install_request_source(None).unwrap();
        let earlier = _fixture_reader.current();
        let membership =
            |reader: &crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader| {
                reader
                    .owned_rows(
                        "SELECT source_db, shard_key FROM temp.active_shards",
                        &[],
                        &CancellationToken::new(),
                    )
                    .unwrap()
                    .rows
                    .len()
            };
        assert_eq!(membership(&earlier), 2);
        active.install_request_source(Some(source)).unwrap();
        assert_eq!(membership(&_fixture_reader.current()), 1);
        assert_eq!(membership(&earlier), 2);

        // Give every shard to the request owner, so activation must execute
        // no statements even while the JVM part is unavailable.
        active.install_request_source(None).unwrap();
        for shard in &mut active.shards {
            Arc::get_mut(&mut Arc::get_mut(shard).unwrap().metadata)
                .unwrap()
                .source_kind = CatalogPackSourceKind::Generated;
        }
        #[derive(Debug)]
        struct Source(Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>);
        impl RequestRowReaderSource for Source {
            fn jvm_reader(
                &self,
                _: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                Ok(RequestRowReader {
                    derivation_extension: Default::default(),
                    certified_providers: Default::default(),
                    uncertified_providers: Default::default(),
                    inventory_generation: None,
                    inventory_clock: None,
                    reader: self.0.clone(),
                    binding: ReaderBinding([7; 32]),
                })
            }
        }
        let request = request_reader(&earlier, active);
        let source = Arc::new(Source(request.clone()));
        active.install_request_source(Some(source)).unwrap();
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let activation_calls = Arc::new(AtomicUsize::new(0));
        let request_calls = Arc::new(AtomicUsize::new(0));
        let count = |calls: Arc<AtomicUsize>| {
            Arc::new(move |event: ListenerEvent<'_>| {
                if matches!(event, ListenerEvent::Statement { .. }) {
                    calls.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        let _request_trace = attach_listener(
            &request.connection.lock().unwrap(),
            count(request_calls.clone()),
        );
        let activation_reader = _fixture_reader.current();
        let _activation_trace = attach_listener(
            &activation_reader.connection.lock().unwrap(),
            count(activation_calls.clone()),
        );
        {
            let rows = active.all_type_records_named("com.acme.Widget");
            assert_eq!(rows.rows.count(), 2);
        }
        assert!(request_calls.load(Ordering::Relaxed) > 0);
        assert_eq!(activation_calls.load(Ordering::Relaxed), 0);

        active
            .install_request_source(Some(Arc::new(OpenSource)))
            .unwrap();
        let open_reader = _fixture_reader.current();
        let _open_trace = attach_listener(
            &open_reader.connection.lock().unwrap(),
            count(activation_calls.clone()),
        );
        activation_calls.store(0, Ordering::Relaxed);
        request_calls.store(0, Ordering::Relaxed);
        let rows = active.all_type_records_named("com.acme.Widget");
        assert!(rows.jvm_open.is_some());
        assert_eq!(rows.rows.count(), 0);
        assert_eq!(activation_calls.load(Ordering::Relaxed), 0);
        assert_eq!(request_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11811: package activation ignored nonrepresentative matching evidence"
    )]
    fn package_active_requires_declarations_in_all_matching_evidence() {
        for kind in [
            "declaration_facts",
            "procedure_summaries",
            "generator_rules",
        ] {
            let payload: Value = serde_json::from_slice(match kind {
                "procedure_summaries" => include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/testdata/semantic-model-packs/procedure-summaries-v1.json"
                ))
                .as_slice(),
                "generator_rules" => include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/testdata/semantic-model-packs/generator-rules-v1.json"
                ))
                .as_slice(),
                _ => include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/testdata/semantic-model-packs/declarations-v1.json"
                ))
                .as_slice(),
            })
            .unwrap();
            let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, _| {
                source["shards"][0]["payload"] = payload["shards"][0]["payload"].clone();
                source["safety"] = payload["safety"].clone();
            });
            let shard = Arc::get_mut(&mut Arc::get_mut(&mut active).unwrap().shards[0]).unwrap();
            let metadata = Arc::make_mut(&mut shard.metadata);
            let mut evidence = metadata.matched_evidence.clone();
            evidence.language = "ruby".into();
            evidence.ecosystem = "rubygems".into();
            evidence.package = Some(
                crate::analyzer::semantic_model::catalog::CatalogCoordinate {
                    name: "second-gem".into(),
                    version: None,
                },
            );
            metadata.matching_evidence.push(evidence);
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &crate::CancellationToken::default(),
                u64::MAX,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            assert_eq!(
                overlay.package_active("ruby", "rubygems", "second-gem"),
                kind == "declaration_facts",
                "{kind}"
            );
            assert!(!overlay.package_active("ruby", "rubygems", "missing-gem"));
        }
    }

    // Installation reopens the activation reader. Keep the concrete handle to
    // that exact snapshot so SQL tampering and listeners still observe it.
    #[derive(Clone)]
    struct FixtureReader {
        current: Arc<
            std::sync::Mutex<
                Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
            >,
        >,
    }

    impl FixtureReader {
        fn current(
            &self,
        ) -> Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader> {
            self.current.lock().unwrap().clone()
        }
    }

    struct TrackedActivationReader {
        reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
        fixture: FixtureReader,
    }

    impl CatalogRowReader for TrackedActivationReader {
        fn row_error(
            &self,
            operation: &'static str,
            error: brokk_bifrost_store_api::model_catalog::CatalogRowError,
        ) -> brokk_bifrost_store_api::model_catalog::CatalogReadError {
            self.reader.row_error(operation, error)
        }
        fn jvm_dependency_gaps(
            &self,
        ) -> &[brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::JvmDependencyGap]
        {
            self.reader.jvm_dependency_gaps()
        }
        fn owned_rows(
            &self,
            statement: &str,
            bindings: &[(
                &str,
                brokk_bifrost_store_api::model_catalog::CatalogParam<'_>,
            )],
            cancellation: &CancellationToken,
        ) -> Result<OwnedCatalogRows, brokk_bifrost_store_api::model_catalog::CatalogReadError>
        {
            self.reader.owned_rows(statement, bindings, cancellation)
        }
    }

    impl crate::analyzer::store::model_catalog::ActivationCatalogReader for TrackedActivationReader {
        fn reopen_with_shard_keys(
            &self,
            shards: &[brokk_bifrost_store::analyzer::store::active_models::CatalogShardRowIdentity],
        ) -> Result<
            Arc<dyn crate::analyzer::store::model_catalog::ActivationCatalogReader>,
            CatalogError,
        > {
            let reader = Arc::new(self.reader.reopen_with_shard_keys(shards.iter().copied())?);
            *self.fixture.current.lock().unwrap() = reader.clone();
            Ok(Arc::new(Self {
                reader,
                fixture: self.fixture.clone(),
            }))
        }
        fn query_callable_values(
            &self,
            query: &brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::CatalogCallableValuesQuery<'_>,
            limits: brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::CatalogCallableValuesQueryLimits,
            cancellation: &CancellationToken,
        ) -> Result<
            brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::CatalogCallableValuesQueryResult,
            CatalogError,
        >{
            self.reader
                .query_callable_values(query, limits, cancellation)
        }
        fn read_go_source(
            &self,
            request: &brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::CatalogGoSourceRequest<'_>,
            limits: brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::CatalogGoSourceReadLimits,
            cancellation: &CancellationToken,
        ) -> Result<
            Option<
                brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::CatalogExactGoSourceSet,
            >,
            CatalogError,
        >{
            self.reader.read_go_source(request, limits, cancellation)
        }
    }

    fn mixed_active(
        empty: bool,
        carried: bool,
    ) -> (Arc<ResolvedActiveSemanticModels>, FixtureReader) {
        mixed_active_edited(empty, carried, |_, _| {})
    }

    /// `mixed_active` with each pack's source edited by version before it
    /// compiles: 1.0.0 becomes the activation-owned shard, 1.1.0 the JVM one.
    fn mixed_active_edited(
        empty: bool,
        carried: bool,
        edit: impl Fn(&mut Value, &str),
    ) -> (Arc<ResolvedActiveSemanticModels>, FixtureReader) {
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        let source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        let packs = ["1.0.0", "1.1.0"].map(|version| {
            let mut source = source.clone();
            source["version"] = json!(version);
            edit(&mut source, version);
            if carried {
                source["carried_sources"] = json!(["com/acme/Widget.java"]);
                source["shards"][0]["payload"]["types"][0]["locator"] = json!({
                    "kind": "source", "path": "com/acme/Widget.java", "symbol": "com.acme.Widget"
                });
            }
            compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap()
        });
        let (mut active, reader) = catalog_fixture_active(&packs, "mixed-row-owners");
        let active = Arc::get_mut(&mut active).unwrap();
        active.indexes = MatcherIndexes::default();
        for (index, shard) in active.shards.iter_mut().enumerate() {
            let shard = Arc::get_mut(shard).unwrap();
            Arc::get_mut(&mut shard.metadata).unwrap().source_kind = if index == 0 {
                CatalogPackSourceKind::WorkspaceProduced
            } else {
                CatalogPackSourceKind::Generated
            };
            shard.decoded = None;
        }
        let reader = Arc::new(reader);
        let fixture = FixtureReader {
            current: Arc::new(std::sync::Mutex::new(reader.clone())),
        };
        active.source_reader = Some(Arc::new(TrackedActivationReader {
            reader: reader.clone(),
            fixture: fixture.clone(),
        }));
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(DistinctSource {
                reader: Arc::clone(&reader),
                empty,
            }));
            active.install_request_source(installed_source).unwrap();
        };
        (Arc::new(std::mem::take(active)), fixture)
    }

    struct CountingSource {
        calls: std::sync::atomic::AtomicUsize,
        reader: Option<Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>>,
    }

    impl std::fmt::Debug for CountingSource {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("CountingSource").finish_non_exhaustive()
        }
    }

    impl RequestRowReaderSource for CountingSource {
        fn jvm_reader(
            &self,
            activation: &ResolvedActiveSemanticModels,
        ) -> Result<RequestRowReader, FamilyOpen> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            crate::analyzer::i_analyzer::refuse_request_row_read_reuse();
            Ok(RequestRowReader {
                derivation_extension: Default::default(),
                certified_providers: Default::default(),
                uncertified_providers: Default::default(),
                inventory_generation: None,
                inventory_clock: None,
                reader: request_reader(
                    self.reader
                        .as_ref()
                        .ok_or(FamilyOpen::jvm("test unavailable"))?,
                    activation,
                ),
                binding: ReaderBinding([9; 32]),
            })
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: ordinary row composition ignored request cancellation and held queued work"
    )]
    fn cancelled_composition_releases_serial_analyzer_capacity() {
        use crate::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::{Mutex, mpsc};
        use std::time::Duration;
        let (active, _fixture_reader) = mixed_active(false, false);
        let capacity = Arc::new(Mutex::new(()));
        let token = crate::CancellationToken::new();
        let (entered_tx, entered_rx) = mpsc::channel();
        let release = Arc::new(std::sync::Barrier::new(2));
        let (queued_tx, queued_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = {
            let active = active.clone();
            let _fixture_reader = _fixture_reader.clone();
            let capacity = capacity.clone();
            let token = token.clone();
            let done = done_tx.clone();
            let release = release.clone();
            std::thread::spawn(move || {
                let _permit = capacity.lock().unwrap();
                let analyzer = crate::analyzer::MultiAnalyzer::default();
                let _scope = AnalyzerQueryScope::with_cancellation(&analyzer, &token);
                let reads = composition::RowCompositionReads::new(&active, &[], &[]);
                let first = std::sync::atomic::AtomicBool::new(true);
                let listener = Arc::new(move |event: ListenerEvent<'_>| {
                    if matches!(event, ListenerEvent::Statement { .. }) {
                        if first.swap(false, std::sync::atomic::Ordering::Relaxed) {
                            entered_tx.send(()).unwrap();
                            release.wait();
                        }
                        token.cancel();
                    }
                });
                let _trace = attach_listener(
                    &_fixture_reader.current().connection.lock().unwrap(),
                    listener,
                );
                let result = reads
                    .projection()
                    .prepare_groups(&locations::CarriedSourceLocations, &["type.widget".into()]);
                assert!(matches!(result, Err(CatalogError::Cancelled)));
                done.send("cancelled").unwrap();
            })
        };
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let queued = std::thread::spawn(move || {
            queued_tx.send(()).unwrap();
            let _permit = capacity.lock().unwrap();
            let reads = composition::RowCompositionReads::new(&active, &[], &[]);
            assert!(
                !reads
                    .owner_symbols(&locations::CarriedSourceLocations, "type.widget")
                    .unwrap()
                    .is_empty()
            );
            done_tx.send("queued").unwrap();
        });
        queued_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        release.wait();
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            "cancelled"
        );
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            "queued"
        );
        worker.join().unwrap();
        queued.join().unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: batch preparation traversed unrelated generated owners and ignored cancellation"
    )]
    fn batch_preparation_limits_generated_closure_and_checks_cancellation() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (active, _fixture_reader) = mixed_active(false, false);
        let reads = composition::RowCompositionReads::new(&active, &[], &[]);
        let resolver = &locations::CarriedSourceLocations;
        let mut generated = reads
            .owner_symbols(resolver, "type.widget")
            .unwrap()
            .remove(0);
        generated.id = "generated.owner".into();
        generated.qualified_name = "generated.Owner".into();
        generated.aliases = vec!["com.acme.Widget".into()];
        let generated = [generated];
        let calls = Arc::new(AtomicUsize::new(0));
        let listener = {
            let calls = calls.clone();
            Arc::new(move |event: ListenerEvent<'_>| {
                if matches!(event, ListenerEvent::Statement { .. }) {
                    calls.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        let _trace = attach_listener(
            &_fixture_reader.current().connection.lock().unwrap(),
            listener,
        );
        reads.projection().prepare_groups(resolver, &[]).unwrap();
        let empty_calls = calls.swap(0, Ordering::Relaxed);
        let mut reads = composition::RowCompositionReads::new(&active, &generated, &[]);
        reads.projection().prepare_groups(resolver, &[]).unwrap();
        assert_eq!(calls.swap(0, Ordering::Relaxed), empty_calls);
        let projection = reads.projection();
        projection
            .prepare_groups(resolver, &["generated.owner".into()])
            .unwrap();
        let owners = projection
            .group_owners(
                resolver,
                &composition::CompositionGroupKey {
                    language: "java".into(),
                    module_namespace: false,
                    identity: "generated.Owner".into(),
                },
            )
            .unwrap();
        assert!(owners.iter().any(|owner| owner.id == "type.widget"));
        drop(projection);
        let cancelled = crate::CancellationToken::new();
        cancelled.cancel();
        reads.cancellation = Some(cancelled.clone());
        calls.store(0, Ordering::Relaxed);
        assert!(matches!(
            reads.projection().prepare_groups(resolver, &[]),
            Err(CatalogError::Cancelled)
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: indexed incoming relations omitted member-origin edges in composed groups"
    )]
    fn indexed_binding_questions_match_ordinary_rows() {
        let _languages = neutral_catalog_languages();
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget;
        use brokk_bifrost_store_api::cache_budget::RetainedBytes;
        use brokk_bifrost_store_api::semantic_composition::SearchCandidateKey;
        use std::sync::atomic::{AtomicUsize, Ordering};
        #[derive(Debug)]
        struct Source(Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>);
        impl RequestRowReaderSource for Source {
            fn jvm_reader(
                &self,
                _: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                Ok(RequestRowReader {
                    derivation_extension: Default::default(),
                    reader: self.0.clone(),
                    binding: ReaderBinding([1; 32]),
                    certified_providers: Default::default(),
                    uncertified_providers: Default::default(),
                    inventory_generation: None,
                    inventory_clock: None,
                })
            }
        }
        use crate::analyzer::semantic_model::{
            ArtifactExtraction, ArtifactExtractionKind, AuthoredSemanticModelPack, CompilerOptions,
            compile_pack,
        };
        let packs = ["1.0.0", "1.1.0"].map(|version| {
            let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/testdata/semantic-model-packs/declarations-v1.json"
            )))
            .unwrap();
            source["version"] = json!(version);
            source["schema_version"] =
                json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
            source["compatibility"]
                .as_object_mut()
                .unwrap()
                .remove("bifrost");
            if version == "1.1.0" {
                source["pack_id"] = json!("fixture.curated-member-relations");
                let payload = &mut source["shards"][0]["payload"];
                payload["types"][0]["id"] = json!("type.curated.widget");
                payload["types"][0]["hierarchy"] = json!([]);
                payload["members"][0]["owner"] = json!("type.curated.widget");
                payload["members"][0]["id"] = json!("member.curated.create");
                payload["relations"][0]["id"] = json!("relation.curated.navigation");
                payload["relations"][0]["from"] = json!("member.curated.create");
                payload["relations"][0]["to"] = json!("type.curated.widget");
            }
            if version == "1.0.0" {
                let payload = &mut source["shards"][0]["payload"];
                let template = payload["types"][0].clone();
                for name in ["Base", "Left", "Right", "Top"] {
                    let mut ty = template.clone();
                    ty["id"] = json!(format!("type.{}", name.to_ascii_lowercase()));
                    ty["name"] = json!(format!("com.acme.{name}"));
                    if name != "Base" {
                        ty["type_kind"] = json!("interface");
                    }
                    ty["aliases"] = json!([]);
                    ty["hierarchy"] = json!([]);
                    payload["types"].as_array_mut().unwrap().push(ty);
                }
                payload["types"][0]["hierarchy"] = json!([]);
                for (from, to) in [
                    ("widget", "Base"),
                    ("Base", "Left"),
                    ("Base", "Right"),
                    ("Left", "Top"),
                    ("Right", "Top"),
                ] {
                    let owner = payload["types"]
                        .as_array_mut()
                        .unwrap()
                        .iter_mut()
                        .find(|ty| ty["id"] == format!("type.{}", from.to_ascii_lowercase()))
                        .unwrap();
                    owner["hierarchy"].as_array_mut().unwrap().push(json!({
                        "hierarchy_kind": if from == "Base" { "implements" } else { "extends" },
                        "target": { "kind": "named", "name": format!("com.acme.{to}") }
                    }));
                }
            }
            let mut authored: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
            if version == "1.0.0" {
                authored.extraction = Some(ArtifactExtraction::single(
                    ArtifactExtractionKind::JavaClassJar,
                    &"a".repeat(64),
                ));
            }
            compile_pack(&authored, &CompilerOptions::default()).unwrap()
        });
        let (mut active, reader) = catalog_fixture_active(&packs, "absorbed-member-relations");
        let _fixture_reader = FixtureReader {
            current: Arc::new(std::sync::Mutex::new(Arc::new(reader))),
        };
        let selected = Arc::get_mut(&mut active).unwrap();
        selected.source_reader = Some(Arc::new(TrackedActivationReader {
            reader: _fixture_reader.current(),
            fixture: _fixture_reader.clone(),
        }));
        selected.indexes = MatcherIndexes::default();
        for (index, shard) in selected.shards.iter_mut().enumerate() {
            let shard = Arc::get_mut(shard).unwrap();
            Arc::get_mut(&mut shard.metadata).unwrap().source_kind = if index == 0 {
                CatalogPackSourceKind::WorkspaceProduced
            } else {
                CatalogPackSourceKind::Generated
            };
            shard.decoded = None;
        }
        selected.install_request_source(None).unwrap();
        let request_reader = request_reader(&_fixture_reader.current(), selected);
        selected
            .install_request_source(Some(Arc::new(Source(request_reader.clone()))))
            .unwrap();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let token = CancellationToken::new();
        let budget = crate::retention_budget::RetentionBudget::for_tests();
        let mut published =
            SemanticModelOverlay::build(&analyzer, &active, &token, u64::MAX, &budget).unwrap();
        let cache = SemanticCompositionCacheBudget::new(&budget);
        Arc::make_mut(published.row_source.as_mut().unwrap()).cache = Some(cache.clone());
        let overlay = published.row_source.as_ref().unwrap();
        let mut ordinary = overlay.as_ref().clone();
        ordinary.cache = None;
        let rows = Arc::new(AtomicUsize::new(0));
        let listener = {
            let rows = rows.clone();
            Arc::new(move |event: ListenerEvent<'_>| {
                if matches!(event, ListenerEvent::Row { .. }) {
                    rows.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        let _trace = attach_listener(
            &_fixture_reader.current().connection.lock().unwrap(),
            listener.clone(),
        );
        let _request_trace = attach_listener(&request_reader.connection.lock().unwrap(), listener);
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        for realm in [None, Some("jvm")] {
            let (symbols, complete) = overlay.search_symbols(&patterns, Some(&token), realm);
            assert!(complete);
            assert!(
                symbols
                    .iter()
                    .any(|symbol| symbol.id != "member.curated.create"
                        && symbol
                            .semantic_contributors
                            .iter()
                            .any(|contributor| contributor.record_id == "member.curated.create")),
                "fixture must absorb the curated member identity: {symbols:?}"
            );
            let key = SearchCandidateKey {
                realm: realm.map(str::to_owned),
                build: overlay.build_identity,
                jvm_binding: Some(ReaderBinding([1; 32])),
            };
            let entry = cache
                .composed_search_inputs
                .get_ready(&overlay.effective_search_inputs(&key).digest(), &token)
                .expect("complete entry");
            eprintln!(
                "realm={realm:?} base_bytes={} index_bytes={}",
                entry.retained_bytes() - entry.index.retained_bytes(),
                entry.index.retained_bytes()
            );
            let mut changed = key.clone();
            changed.jvm_binding = Some(ReaderBinding([8; 32]));
            assert!(
                cache
                    .composed_search_inputs
                    .get_ready(&overlay.effective_search_inputs(&changed).digest(), &token)
                    .is_none()
            );
            // Follow the same relation and endpoint APIs as the hierarchy consumer.
            // The diamond must visit Top once, after traversing multiple levels.
            let closure = |source: &row_entry_points::RowOverlay| {
                let mut pending = vec!["type.widget".to_owned()];
                let mut visited = std::collections::BTreeSet::new();
                while let Some(id) = pending.pop() {
                    let relations = source.relations_from_scoped(&id, realm);
                    assert!(relations.1.is_none());
                    for relation in relations.0 {
                        if !matches!(relation.kind.as_str(), "extends" | "implements") {
                            continue;
                        }
                        let mut endpoints = source.symbols_with_id_scoped(&relation.to, realm);
                        assert!(endpoints.1.is_none());
                        if endpoints.0.is_empty() {
                            endpoints = source.symbols_named_scoped(&relation.to, realm);
                            assert!(endpoints.1.is_none());
                        }
                        assert_eq!(endpoints.0.len(), 1);
                        let endpoint = endpoints.0[0].id.clone();
                        if visited.insert(endpoint.clone()) {
                            pending.push(endpoint);
                        }
                    }
                }
                visited
            };
            let expected = closure(&ordinary);
            assert_eq!(
                expected,
                ["type.base", "type.left", "type.right", "type.top"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            );
            // Relations are read per owner from the rows, not from the fill, so
            // the closure reads rows; the symbol lookups below must not.
            assert_eq!(closure(overlay), expected);
            super::super::test_support::assert_indexed_binding_questions(
                &published,
                realm,
                Some(&rows),
            );
        }
    }

    #[test]
    fn open_binding_does_not_publish_indexed_questions() {
        let _languages = neutral_catalog_languages();
        use brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget;
        use brokk_bifrost_store_api::semantic_composition::SearchCandidateKey;
        #[derive(Debug)]
        struct UncertifiedSource;
        impl RequestRowReaderSource for UncertifiedSource {
            fn jvm_reader(
                &self,
                _: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                Err(FamilyOpen::jvm("selection has no certified provider"))
            }
        }
        for request_only in [false, true] {
            let (mut active, _fixture_reader) = mixed_active_edited(false, true, |source, _| {
                if request_only {
                    source["language"] = json!("python");
                    source["ecosystem"] = json!("pypi");
                }
            });
            if request_only {
                assert!(!active.shards.iter().any(|shard| shard.request_owned()));
            }
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(Some(Arc::new(UncertifiedSource)))
                .unwrap();
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let token = CancellationToken::new();
            let budget = crate::retention_budget::RetentionBudget::for_tests();
            let mut published =
                SemanticModelOverlay::build(&analyzer, &active, &token, u64::MAX, &budget).unwrap();
            let cache = SemanticCompositionCacheBudget::new(&budget);
            Arc::make_mut(published.row_source.as_mut().unwrap()).cache = Some(cache.clone());
            let overlay = published.row_source.as_ref().unwrap();
            let mut ordinary = overlay.as_ref().clone();
            ordinary.cache = None;
            let patterns =
                crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
            for realm in [None, Some("jvm")] {
                assert!(!overlay.search_symbols(&patterns, Some(&token), realm).1);
                let key = SearchCandidateKey {
                    realm: realm.map(str::to_owned),
                    build: overlay.build_identity,
                    jvm_binding: Some(ReaderBinding([1; 32])),
                };
                assert!(
                    cache
                        .composed_search_inputs
                        .get_ready(&overlay.effective_search_inputs(&key).digest(), &token)
                        .is_none()
                );
                let expected = ordinary.symbols_named_scoped("Widget", realm);
                assert!(expected.1.is_some());
                assert_eq!(overlay.symbols_named_scoped("Widget", realm), expected);
                assert_eq!(
                    overlay.symbols_with_id_scoped("type.widget", realm),
                    ordinary.symbols_with_id_scoped("type.widget", realm)
                );
                assert_eq!(
                    overlay.members_of_scoped("type.widget", realm),
                    ordinary.members_of_scoped("type.widget", realm)
                );
                assert_eq!(
                    overlay.relations_from_scoped("type.widget", realm),
                    ordinary.relations_from_scoped("type.widget", realm)
                );
                assert_eq!(
                    overlay.relations_to_scoped("type.widget", realm),
                    ordinary.relations_to_scoped("type.widget", realm)
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: request-owned search recomposed the whole JDK on every request"
    )]
    fn request_search_first_and_warm_statement_counts_are_inventory_independent() {
        let _languages = neutral_catalog_languages();
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        use std::sync::atomic::{AtomicUsize, Ordering};
        #[derive(Debug)]
        struct Source(
            Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
            Arc<std::sync::atomic::AtomicBool>,
            Arc<std::sync::atomic::AtomicU8>,
            Arc<std::sync::Mutex<Vec<u64>>>,
        );
        impl RequestRowReaderSource for Source {
            fn jvm_reader(
                &self,
                _: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                if let Some(request) = crate::analyzer::current_outer_request() {
                    self.3.lock().unwrap().push(request.id());
                }
                if self.1.load(Ordering::Relaxed) {
                    crate::analyzer::i_analyzer::record_request_row_selection_read(
                        crate::analyzer::ReadKey::Models(
                            crate::analyzer::semantic::ids::StableDigest::sha256(
                                "search-test-selection",
                            ),
                        ),
                    );
                }
                Ok(RequestRowReader {
                    derivation_extension: Default::default(),
                    reader: self.0.clone(),
                    binding: ReaderBinding([self.2.load(Ordering::Relaxed); 32]),
                    certified_providers: Default::default(),
                    uncertified_providers: Default::default(),
                    inventory_generation: None,
                    inventory_clock: None,
                })
            }
        }
        let mut measurements = Vec::new();
        for size in [8, 128] {
            let (mut active, _fixture_reader) = mixed_active_edited(false, true, |source, _| {
                let payload = &mut source["shards"][0]["payload"];
                let owner = payload["types"][0].clone();
                let member = payload["members"][0].clone();
                payload["types"] = json!(
                    (0..1)
                        .map(|index| {
                            let mut owner = owner.clone();
                            owner["id"] = json!(format!("type.{index}"));
                            owner["name"] = json!(format!("com.acme.Widget{index}"));
                            owner["aliases"] = json!([]);
                            owner
                        })
                        .collect::<Vec<_>>()
                );
                payload["members"] = json!(
                    (0..size)
                        .map(|index| {
                            let mut member = member.clone();
                            member["id"] = json!(format!("member.{index}"));
                            member["owner"] = json!("type.0");
                            member["locator"] = json!({
                                "kind": "source", "path": "com/acme/Widget.java", "symbol": "create"
                            });
                            member
                        })
                        .collect::<Vec<_>>()
                );
                payload["relations"] = json!([]);
            });
            let selected = Arc::get_mut(&mut active).unwrap();
            selected.install_request_source(None).unwrap();
            let request = request_reader(&_fixture_reader.current(), selected);
            let record_selection = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let binding = Arc::new(std::sync::atomic::AtomicU8::new(7));
            let observed_requests = Arc::new(std::sync::Mutex::new(Vec::new()));
            selected
                .install_request_source(Some(Arc::new(Source(
                    request.clone(),
                    record_selection.clone(),
                    binding.clone(),
                    observed_requests.clone(),
                ))))
                .unwrap();
            let statements = Arc::new(AtomicUsize::new(0));
            let rows = Arc::new(AtomicUsize::new(0));
            let anchor_reads = Arc::new(AtomicUsize::new(0));
            let pause = Arc::new((
                std::sync::Mutex::new((false, false, false)),
                std::sync::Condvar::new(),
            ));
            let listener = {
                let statements = statements.clone();
                let rows = rows.clone();
                let anchor_reads = anchor_reads.clone();
                let pause = pause.clone();
                Arc::new(move |event: ListenerEvent<'_>| match event {
                    ListenerEvent::Statement { sql, .. } => {
                        if sql.is_some_and(|sql| {
                            [questions::SOURCE_TYPES, questions::SOURCE_MEMBERS]
                                .iter()
                                .any(|statement| {
                                    sql.contains(statement.trim_end().trim_end_matches(';'))
                                })
                        }) {
                            anchor_reads.fetch_add(1, Ordering::Relaxed);
                            let (lock, ready) = &*pause;
                            let mut state = lock.lock().unwrap();
                            if state.0 {
                                state.0 = false;
                                state.1 = true;
                                ready.notify_all();
                                while !state.2 {
                                    state = ready.wait(state).unwrap();
                                }
                            }
                        }
                        statements.fetch_add(1, Ordering::Relaxed);
                    }
                    ListenerEvent::Row { .. } => {
                        rows.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                })
            };
            let _request_trace =
                attach_listener(&request.connection.lock().unwrap(), listener.clone());
            let _activation_trace = attach_listener(
                &_fixture_reader.current().connection.lock().unwrap(),
                listener,
            );
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let token = CancellationToken::new();
            let mut published = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &token,
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let cache =
                brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
                    &crate::retention_budget::RetentionBudget::for_tests(),
                );
            Arc::make_mut(published.row_source.as_mut().unwrap()).cache = Some(cache.clone());
            let caller = crate::analyzer::OuterRequest::new();
            let caller_id = caller.id();
            let key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
                realm: None,
                build: published.row_source.as_ref().unwrap().build_identity,
                jvm_binding: Some(ReaderBinding([7; 32])),
            };
            // Resolve test probes before observing the isolated prefill binding.
            let backing_key = published
                .row_source
                .as_ref()
                .unwrap()
                .effective_search_inputs(&key)
                .digest();
            let mut jvm_key = key.clone();
            jvm_key.realm = Some("jvm".into());
            let jvm_backing_key = published
                .row_source
                .as_ref()
                .unwrap()
                .effective_search_inputs(&jvm_key)
                .digest();
            let caller_scope =
                crate::analyzer::AnalyzerQueryScope::with_outer_request(&analyzer, caller.clone());
            // Hold the real fill at its first source-anchor query. Cancellation
            // must abandon it without publishing either realm's entry.
            *pause.0.lock().unwrap() = (true, false, false);
            let cancelled = CancellationToken::new();
            std::thread::scope(|threads| {
                let warmer = threads.spawn(|| {
                    let _languages = neutral_catalog_languages();
                    published.prefill_search_inputs(&analyzer, &cancelled)
                });
                let mut state = pause.0.lock().unwrap();
                while !state.1 {
                    let (next, timeout) = pause
                        .1
                        .wait_timeout(state, std::time::Duration::from_secs(30))
                        .unwrap();
                    assert!(!timeout.timed_out(), "warm fill did not start");
                    state = next;
                }
                cancelled.cancel();
                state.2 = true;
                pause.1.notify_all();
                drop(state);
                assert!(warmer.join().unwrap().is_err());
            });
            assert!(
                cache
                    .composed_search_inputs
                    .get_ready(&backing_key, &token)
                    .is_none()
            );
            assert!(
                cache
                    .composed_search_inputs
                    .get_ready(&jvm_backing_key, &token)
                    .is_none()
            );
            // A caller arriving during a real prefill must wait on its flight,
            // rather than doing a second inventory read or composition.
            *pause.0.lock().unwrap() = (true, false, false);
            std::thread::scope(|threads| {
                let warmer = threads.spawn(|| {
                    let _languages = neutral_catalog_languages();
                    let _caller = crate::analyzer::AnalyzerQueryScope::with_outer_request(
                        &analyzer,
                        caller.clone(),
                    );
                    published.prefill_search_inputs(&analyzer, &token)
                });
                let mut state = pause.0.lock().unwrap();
                while !state.1 {
                    let (next, timeout) = pause
                        .1
                        .wait_timeout(state, std::time::Duration::from_secs(30))
                        .unwrap();
                    assert!(!timeout.timed_out(), "warm fill did not start");
                    state = next;
                }
                drop(state);
                let follower = threads.spawn(|| {
                    let _languages = neutral_catalog_languages();
                    let request = crate::analyzer::OuterRequest::new();
                    let _scope = crate::analyzer::AnalyzerQueryScope::with_outer_request(
                        &analyzer,
                        request.clone(),
                    );
                    let patterns = crate::analyzer::SearchSymbolPatternBatch::compile(
                        vec![".*".into()],
                        false,
                        None,
                    );
                    let result = published.row_source.as_ref().unwrap().search_symbols(
                        &patterns,
                        Some(&token),
                        None,
                    );
                    request.close();
                    result
                });
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                while cache.composed_search_inputs.waiters_for_test(&backing_key) == 0 {
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::yield_now();
                }
                let joined = cache.composed_search_inputs.waiters_for_test(&backing_key) > 0;
                let mut state = pause.0.lock().unwrap();
                state.2 = true;
                pause.1.notify_all();
                drop(state);
                warmer.join().unwrap().unwrap();
                let (symbols, complete) = follower.join().unwrap();
                assert!(joined, "real request did not join prefill");
                assert!(complete);
                assert!(!symbols.is_empty());
            });
            assert_eq!(
                crate::analyzer::current_outer_request().unwrap().id(),
                caller_id
            );
            assert!(!caller.is_closed());
            let observed = observed_requests.lock().unwrap();
            assert!(!observed.is_empty());
            assert!(
                observed.iter().all(|id| *id != caller_id),
                "prefill used caller binding"
            );
            drop(observed);
            drop(caller_scope);
            caller.close();
            assert!(crate::analyzer::current_outer_request().is_none());
            let overlay = published.row_source.as_ref().unwrap();
            let patterns =
                crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
            let mut counts = Vec::new();
            let mut fill_answer = None;
            let mut fill_keys = None;
            for request_index in 0..2 {
                let request = crate::analyzer::OuterRequest::new();
                let scope = crate::analyzer::AnalyzerQueryScope::with_outer_request(
                    &analyzer,
                    request.clone(),
                );
                statements.store(0, Ordering::Relaxed);
                rows.store(0, Ordering::Relaxed);
                anchor_reads.store(0, Ordering::Relaxed);
                super::super::SEARCH_RESULT_CLONES.with(|count| count.set(0));
                let ((symbols, total, complete), reads) =
                    crate::analyzer::capture_query_reads(&analyzer, || {
                        published.search_with_limit(&patterns, 20, None)
                    });
                assert!(total >= symbols.len());
                assert!(symbols.len() <= 20);
                super::super::SEARCH_RESULT_CLONES.with(|count| {
                    assert_eq!(
                        count.get(),
                        symbols.len(),
                        "only emitted symbols are cloned"
                    );
                });
                assert_eq!(
                    rows.load(Ordering::Relaxed),
                    0,
                    "prefilled real request read rows"
                );
                let before_parity = (
                    statements.load(Ordering::Relaxed),
                    rows.load(Ordering::Relaxed),
                    anchor_reads.load(Ordering::Relaxed),
                );
                // Exercise every spelling, identity, and owner from the same
                // resident arena against the ordinary row implementation.
                let mut ordinary = overlay.as_ref().clone();
                ordinary.cache = None;
                for symbol in &symbols {
                    for realm in [None, Some("jvm")] {
                        // Only the exact warmed scope may hit.
                        if realm.is_some() {
                            continue;
                        }
                        for name in std::iter::once(&symbol.name)
                            .chain(std::iter::once(&symbol.qualified_name))
                            .chain(&symbol.aliases)
                        {
                            let expected = ordinary.symbols_named_scoped(name, realm);
                            assert!(expected.1.is_none());
                            rows.store(0, Ordering::Relaxed);
                            let actual = overlay.symbols_named_scoped(name, realm);
                            assert_eq!(actual, expected);
                            assert_eq!(rows.load(Ordering::Relaxed), 0, "indexed name read rows");
                        }
                        let expected = ordinary.symbols_with_id_scoped(&symbol.id, realm);
                        assert!(expected.1.is_none());
                        rows.store(0, Ordering::Relaxed);
                        assert_eq!(overlay.symbols_with_id_scoped(&symbol.id, realm), expected);
                        assert_eq!(rows.load(Ordering::Relaxed), 0, "indexed id read rows");
                        let expected = ordinary.members_of_scoped(&symbol.id, realm);
                        assert!(expected.1.is_none());
                        rows.store(0, Ordering::Relaxed);
                        assert_eq!(overlay.members_of_scoped(&symbol.id, realm), expected);
                        assert_eq!(rows.load(Ordering::Relaxed), 0, "indexed owner read rows");
                    }
                }
                statements.store(before_parity.0, Ordering::Relaxed);
                rows.store(before_parity.1, Ordering::Relaxed);
                anchor_reads.store(before_parity.2, Ordering::Relaxed);
                let _provenance = published.symbols_named_in_family(
                    "Widget",
                    "java",
                    SemanticModelNamespace::Unknown,
                );
                assert_eq!(
                    anchor_reads.load(Ordering::Relaxed),
                    0,
                    "rendering reloaded anchors"
                );
                rows.store(0, Ordering::Relaxed);
                drop(scope);
                request.close();
                let bytes = serde_json::to_vec(&symbols).unwrap();
                let keys = reads.keys();
                let entry = cache
                    .composed_search_inputs
                    .get_ready(&backing_key, &token)
                    .unwrap();
                let (_, receipt_reads) = crate::analyzer::capture_query_reads(&analyzer, || {
                    entry
                        .receipt
                        .as_any()
                        .downcast_ref::<crate::analyzer::common::QueryCacheBuildReceipt>()
                        .unwrap()
                        .replay();
                });
                assert!(
                    receipt_reads
                        .keys()
                        .contains(&crate::analyzer::ReadKey::Models(
                            crate::analyzer::semantic::ids::StableDigest::sha256(
                                active.active_model_set_hash()
                            ),
                        )),
                    "first and warm backing receipts retain the active-set read"
                );

                if request_index == 0 {
                    fill_answer = Some(bytes);
                    assert!(!keys.is_empty(), "fill captured selection reads");
                    fill_keys = Some(keys);
                    // The hit must supply the fill's keys from its retained
                    // receipt even when the source does not re-emit them.
                    record_selection.store(false, Ordering::Relaxed);
                } else {
                    assert_eq!(fill_answer.as_ref().unwrap(), &bytes);
                    assert_eq!(fill_keys.as_ref().unwrap(), &keys);
                    assert_eq!(
                        rows.load(Ordering::Relaxed),
                        0,
                        "warm family read catalog rows"
                    );
                }
                assert!(complete);
                assert!(!symbols.is_empty());
                let count = statements.load(Ordering::Relaxed);
                let row_count = rows.load(Ordering::Relaxed);
                eprintln!("size={size} statements={count} rows={row_count}");
                assert!(
                    row_count <= size * 150 + 1000,
                    "size={size} rows={row_count}"
                );
                counts.push(count);
            }
            // A changed certified binding must not consume the prefilled entry.
            binding.store(8, Ordering::Relaxed);
            rows.store(0, Ordering::Relaxed);
            let (_, complete) = overlay.search_symbols(&patterns, None, None);
            assert!(complete);
            assert!(
                rows.load(Ordering::Relaxed) > 0,
                "changed binding must miss"
            );
            measurements.push(counts);
        }
        assert_eq!(measurements[0], measurements[1], "{measurements:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: the first search fill composed each multi-contributor group alone, about 22 statements per group and 105k for the JDK"
    )]
    fn search_fill_statements_do_not_grow_with_group_count() {
        let _languages = neutral_catalog_languages();
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        #[derive(Debug)]
        struct Source(Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>);
        impl RequestRowReaderSource for Source {
            fn jvm_reader(
                &self,
                _: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                Ok(RequestRowReader {
                    derivation_extension: Default::default(),
                    reader: self.0.clone(),
                    binding: ReaderBinding([7; 32]),
                    certified_providers: Default::default(),
                    uncertified_providers: Default::default(),
                    inventory_generation: None,
                    inventory_clock: None,
                })
            }
        }
        let mut measurements = Vec::new();
        // Both packs of the fixture define every owner, so each is a
        // two-contributor group, as the JDK's classes are.
        for groups in [4, 40] {
            let (mut active, _fixture_reader) = mixed_active_edited(false, true, |source, _| {
                let payload = &mut source["shards"][0]["payload"];
                let owner = payload["types"][0].clone();
                let member = payload["members"][0].clone();
                payload["types"] = json!(
                    (0..groups)
                        .map(|index| {
                            let mut owner = owner.clone();
                            owner["id"] = json!(format!("type.{index}"));
                            owner["name"] = json!(format!("com.acme.Widget{index}"));
                            owner["aliases"] = json!([]);
                            owner
                        })
                        .collect::<Vec<_>>()
                );
                payload["members"] = json!(
                    (0..groups * 3)
                        .map(|index| {
                            let mut member = member.clone();
                            member["id"] = json!(format!("member.{index}"));
                            member["owner"] = json!(format!("type.{}", index / 3));
                            member["locator"] = json!({
                                "kind": "source", "path": "com/acme/Widget.java", "symbol": "create"
                            });
                            member
                        })
                        .collect::<Vec<_>>()
                );
                payload["relations"] = json!([]);
            });
            let selected = Arc::get_mut(&mut active).unwrap();
            selected.install_request_source(None).unwrap();
            let request = request_reader(&_fixture_reader.current(), selected);
            selected
                .install_request_source(Some(Arc::new(Source(request.clone()))))
                .unwrap();
            let statements = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let listener = {
                let statements = statements.clone();
                Arc::new(move |event: ListenerEvent<'_>| {
                    if let ListenerEvent::Statement { sql, .. } = event {
                        statements
                            .lock()
                            .unwrap()
                            .push(sql.unwrap_or_default().to_owned());
                    }
                })
            };
            let _request_trace =
                attach_listener(&request.connection.lock().unwrap(), listener.clone());
            let _activation_trace = attach_listener(
                &_fixture_reader.current().connection.lock().unwrap(),
                listener,
            );
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let token = CancellationToken::new();
            let mut published = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &token,
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let cache =
                brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
                    &crate::retention_budget::RetentionBudget::for_tests(),
                );
            Arc::make_mut(published.row_source.as_mut().unwrap()).cache = Some(cache);
            statements.lock().unwrap().clear();
            published.prefill_search_inputs(&analyzer, &token).unwrap();
            let statements = std::mem::take(&mut *statements.lock().unwrap());
            let patterns =
                crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
            let (symbols, _, complete) = published.search_with_limit(&patterns, usize::MAX, None);
            assert!(complete);
            assert!(
                symbols.len() >= groups * 4,
                "{groups} groups: owners and members of both contributors, composed: {}",
                symbols.len()
            );
            let mut histogram = std::collections::BTreeMap::<String, usize>::new();
            for sql in &statements {
                *histogram
                    .entry(
                        sql.split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                            .chars()
                            .take(160)
                            .collect(),
                    )
                    .or_default() += 1;
            }
            eprintln!(
                "groups={groups} fill statements={} {histogram:#?}",
                statements.len()
            );
            assert!(
                statements
                    .iter()
                    .all(|sql| !sql.contains("from_id=owners.value")
                        && !sql.contains("r.origin='relation_fact'")),
                "search composes symbols only; no relation is read: {statements:#?}"
            );
            measurements.push(statements.len());
        }
        assert_eq!(measurements[0], measurements[1], "{measurements:?}");
    }

    /// A row-backed activation whose JVM reader binding is either request
    /// pinned (a selection no later request can verify) or certifiable. The
    /// SQL listener and reader-call counter prove which production steps ran.
    struct PrefillFixture {
        published: SemanticModelOverlay,
        cache: brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget,
        statements: Arc<std::sync::Mutex<Vec<String>>>,
        reader_calls: Arc<std::sync::atomic::AtomicUsize>,
        analyzer: EmptyAnalyzer,
        _traces: [brokk_bifrost_core::cache_db::sql_profile::ListenerGuard; 2],
        _directory: TempDir,
    }

    #[derive(Debug)]
    struct PrefillSource {
        reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
        request_owned: bool,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl RequestRowReaderSource for PrefillSource {
        fn jvm_reader(
            &self,
            _: &ResolvedActiveSemanticModels,
        ) -> Result<RequestRowReader, FamilyOpen> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if self.request_owned {
                crate::analyzer::i_analyzer::record_request_pinned_input();
            } else {
                crate::analyzer::i_analyzer::record_request_row_selection_read(
                    crate::analyzer::ReadKey::Models(
                        crate::analyzer::semantic::ids::StableDigest::sha256(
                            "17037-prefill-selection",
                        ),
                    ),
                );
            }
            Ok(RequestRowReader {
                derivation_extension: Default::default(),
                reader: self.reader.clone(),
                binding: ReaderBinding([7; 32]),
                certified_providers: Default::default(),
                uncertified_providers: Default::default(),
                inventory_generation: None,
                inventory_clock: None,
            })
        }
    }

    impl PrefillFixture {
        fn new(types: usize, request_owned: bool) -> Self {
            use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
            let reader_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (mut active, fixture_reader) = mixed_active_edited(false, true, |source, _| {
                let payload = &mut source["shards"][0]["payload"];
                let owner = payload["types"][0].clone();
                let member = payload["members"][0].clone();
                payload["types"] = json!(
                    (0..types)
                        .map(|index| {
                            let mut owner = owner.clone();
                            owner["id"] = json!(format!("type.{index}"));
                            owner["name"] = json!(format!("com.acme.Widget{index}"));
                            owner["aliases"] = json!([]);
                            owner
                        })
                        .collect::<Vec<_>>()
                );
                payload["members"] = json!(
                    (0..types)
                        .map(|index| {
                            let mut member = member.clone();
                            member["id"] = json!(format!("member.{index}"));
                            member["owner"] = json!(format!("type.{index}"));
                            member["locator"] = json!({
                                "kind": "source", "path": "com/acme/Widget.java", "symbol": "create"
                            });
                            member
                        })
                        .collect::<Vec<_>>()
                );
                payload["relations"] = json!([]);
            });
            let selected = Arc::get_mut(&mut active).unwrap();
            selected.install_request_source(None).unwrap();
            let request = request_reader(&fixture_reader.current(), selected);
            selected
                .install_request_source(Some(Arc::new(PrefillSource {
                    reader: request.clone(),
                    request_owned,
                    calls: Arc::clone(&reader_calls),
                })))
                .unwrap();
            let statements = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let listener = {
                let statements = statements.clone();
                Arc::new(move |event: ListenerEvent<'_>| {
                    if let ListenerEvent::Statement { sql, .. } = event {
                        statements
                            .lock()
                            .unwrap()
                            .push(sql.unwrap_or_default().to_owned());
                    }
                })
            };
            let traces = [
                attach_listener(&request.connection.lock().unwrap(), listener.clone()),
                attach_listener(
                    &fixture_reader.current().connection.lock().unwrap(),
                    listener,
                ),
            ];
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let mut published = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &CancellationToken::new(),
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let cache =
                brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
                    &crate::retention_budget::RetentionBudget::for_tests(),
                );
            Arc::make_mut(published.row_source.as_mut().unwrap()).cache = Some(cache.clone());
            Self {
                published,
                cache,
                statements,
                reader_calls,
                analyzer,
                _traces: traces,
                _directory: directory,
            }
        }

        /// Run one activation prefill; return the SQL statements it issued and
        /// the JVM reader bindings it performed.
        fn prefill(&self) -> (usize, usize) {
            self.statements.lock().unwrap().clear();
            let before = self.reader_calls.load(std::sync::atomic::Ordering::Relaxed);
            self.published
                .prefill_search_inputs(&self.analyzer, &CancellationToken::new())
                .unwrap();
            let statements = std::mem::take(&mut *self.statements.lock().unwrap()).len();
            let calls = self.reader_calls.load(std::sync::atomic::Ordering::Relaxed) - before;
            (statements, calls)
        }

        /// The realms whose generation-cache entry a later request can read,
        /// with the same key derivation the publisher uses.
        fn warmed_realms(&self) -> Vec<Option<String>> {
            let request = crate::analyzer::OuterRequest::new();
            let _scope = crate::analyzer::AnalyzerQueryScope::with_outer_request(
                &self.analyzer,
                request.clone(),
            );
            let row = self.published.row_source.as_ref().unwrap();
            let token = CancellationToken::new();
            let mut warmed = Vec::new();
            for realm in [None, Some("jvm")] {
                let key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
                    realm: realm.map(str::to_owned),
                    build: row.build_identity,
                    jvm_binding: Some(ReaderBinding([7; 32])),
                };
                if self
                    .cache
                    .composed_search_inputs
                    .get_ready(&row.effective_search_inputs(&key).digest(), &token)
                    .is_some()
                {
                    warmed.push(realm.map(str::to_owned));
                }
            }
            request.close();
            warmed
        }

        /// One real search request after the prefill: the sorted answer and the
        /// SQL statements the request itself issued.
        fn search(&self) -> (Vec<String>, usize, bool, usize) {
            self.statements.lock().unwrap().clear();
            let request = crate::analyzer::OuterRequest::new();
            let _scope = crate::analyzer::AnalyzerQueryScope::with_outer_request(
                &self.analyzer,
                request.clone(),
            );
            let patterns =
                crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
            let (symbols, total, complete) = self.published.search_with_limit(&patterns, 64, None);
            request.close();
            let statements = std::mem::take(&mut *self.statements.lock().unwrap()).len();
            let mut answer = symbols
                .iter()
                .map(|symbol| format!("{}|{}", symbol.id, symbol.qualified_name))
                .collect::<Vec<_>>();
            answer.sort();
            (answer, total, complete, statements)
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17037: the activation search prefill composed and then dropped a request-owned inventory on every activation"
    )]
    fn request_owned_prefill_skips_composition_and_a_publishable_prefill_warms_search() {
        let _languages = neutral_catalog_languages();
        let request_owned = PrefillFixture::new(16, true);
        let (statements, bindings) = request_owned.prefill();
        assert_eq!(
            bindings, 1,
            "the prefill must bind the request's JVM reader before deciding"
        );
        assert_eq!(
            statements, 0,
            "a prefill that can only publish request-owned must not compose the inventory"
        );
        assert!(
            request_owned.warmed_realms().is_empty(),
            "a request-owned prefill published an entry a later request can read"
        );
        // A later activation repeats the decision without retrying or spinning
        // through the composition.
        let (statements, bindings) = request_owned.prefill();
        assert_eq!(bindings, 1);
        assert_eq!(statements, 0);
        assert!(request_owned.warmed_realms().is_empty());
        // The skipped prefill changes no answer: a real request still fills on
        // demand and returns the complete inventory.
        let (request_owned_answer, request_owned_total, complete, statements) =
            request_owned.search();
        assert!(complete, "a skipped prefill must not hide the demand fill");
        assert!(
            statements > 0,
            "the search must run the production demand fill"
        );
        assert!(!request_owned_answer.is_empty());

        let publishable = PrefillFixture::new(16, false);
        let (statements, bindings) = publishable.prefill();
        // The real source memoizes one derivation per request; this fake sees
        // every bind, and a fill that proceeds binds once per realm.
        assert!(
            bindings >= 1,
            "the publishable prefill must bind the request's reader"
        );
        assert!(
            statements > 0,
            "a prefill whose binding can serve later requests must still compose"
        );
        assert!(
            !publishable.warmed_realms().is_empty(),
            "a publishable prefill must publish to the generation cache"
        );
        let (publishable_answer, publishable_total, complete, statements) = publishable.search();
        assert!(complete);
        assert_eq!(
            statements, 0,
            "a later request must read the prefilled inventory without catalog composition"
        );
        assert_eq!(
            request_owned_answer, publishable_answer,
            "skipping the prefill must not change the search answer"
        );
        assert_eq!(request_owned_total, publishable_total);
    }

    /// `types` two-contributor groups, each with one member and an `extends`
    /// edge, over a request-owned reader whose statements are recorded.
    struct HierarchyFixture {
        published: SemanticModelOverlay,
        cache: brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget,
        statements: Arc<std::sync::Mutex<Vec<String>>>,
        ids: Vec<String>,
        _traces: [brokk_bifrost_core::cache_db::sql_profile::ListenerGuard; 2],
        _analyzer: EmptyAnalyzer,
        _directory: TempDir,
    }

    impl HierarchyFixture {
        fn new(types: usize) -> Self {
            use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
            #[derive(Debug)]
            struct Source(
                Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
            );
            impl RequestRowReaderSource for Source {
                fn jvm_reader(
                    &self,
                    _: &ResolvedActiveSemanticModels,
                ) -> Result<RequestRowReader, FamilyOpen> {
                    Ok(RequestRowReader {
                        derivation_extension: Default::default(),
                        reader: self.0.clone(),
                        binding: ReaderBinding([7; 32]),
                        certified_providers: Default::default(),
                        uncertified_providers: Default::default(),
                        inventory_generation: None,
                        inventory_clock: None,
                    })
                }
            }
            let (mut active, _fixture_reader) = mixed_active_edited(false, true, |source, _| {
                let payload = &mut source["shards"][0]["payload"];
                let owner = payload["types"][0].clone();
                let member = payload["members"][0].clone();
                payload["types"] = json!(
                    (0..types)
                        .map(|index| {
                            let mut owner = owner.clone();
                            owner["id"] = json!(format!("type.{index}"));
                            owner["name"] = json!(format!("com.acme.Widget{index}"));
                            owner["aliases"] = json!([]);
                            owner
                        })
                        .collect::<Vec<_>>()
                );
                payload["members"] = json!(
                    (0..types)
                        .map(|index| {
                            let mut member = member.clone();
                            member["id"] = json!(format!("member.{index}"));
                            member["owner"] = json!(format!("type.{index}"));
                            member["locator"] = json!({
                                "kind": "source", "path": "com/acme/Widget.java", "symbol": "create"
                            });
                            member
                        })
                        .collect::<Vec<_>>()
                );
                payload["relations"] = json!([]);
            });
            let selected = Arc::get_mut(&mut active).unwrap();
            selected.install_request_source(None).unwrap();
            let request = request_reader(&_fixture_reader.current(), selected);
            selected
                .install_request_source(Some(Arc::new(Source(request.clone()))))
                .unwrap();
            let statements = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let listener = {
                let statements = statements.clone();
                Arc::new(move |event: ListenerEvent<'_>| {
                    if let ListenerEvent::Statement { sql, .. } = event {
                        statements
                            .lock()
                            .unwrap()
                            .push(sql.unwrap_or_default().to_owned());
                    }
                })
            };
            let traces = [
                attach_listener(&request.connection.lock().unwrap(), listener.clone()),
                attach_listener(
                    &_fixture_reader.current().connection.lock().unwrap(),
                    listener,
                ),
            ];
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let token = CancellationToken::new();
            let mut published = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &token,
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let cache =
                brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
                    &crate::retention_budget::RetentionBudget::for_tests(),
                );
            Arc::make_mut(published.row_source.as_mut().unwrap()).cache = Some(cache.clone());
            Self {
                published,
                cache,
                statements,
                ids: (0..types).map(|index| format!("type.{index}")).collect(),
                _traces: traces,
                _analyzer: analyzer,
                _directory: directory,
            }
        }

        fn overlay(&self) -> &row_entry_points::RowOverlay {
            self.published.row_source.as_ref().unwrap()
        }

        /// The statements issued since the last call.
        fn take_statements(&self) -> Vec<String> {
            std::mem::take(&mut *self.statements.lock().unwrap())
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: a hierarchy query read one type, one owner and one group per root, about 12 statements per class and 58k for the JDK"
    )]
    fn hierarchy_relations_statements_follow_chunks_not_roots() {
        let _languages = neutral_catalog_languages();
        // Three 256-ID chunks: 600 roots.
        let fixture = HierarchyFixture::new(600);
        let chunks = fixture.ids.len().div_ceil(256);
        let cold = fixture.overlay().relations_from_many(&fixture.ids, None);
        let cold_statements = fixture.take_statements();
        for (id, (relations, open)) in fixture.ids.iter().zip(&cold) {
            assert!(open.is_none());
            assert!(
                relations
                    .iter()
                    .any(|r| r.kind == "extends" && r.from == *id),
                "{id}: {relations:?}"
            );
        }
        let warm = fixture.overlay().relations_from_many(&fixture.ids, None);
        let warm_statements = fixture.take_statements();
        assert_eq!(cold, warm);
        let mut histogram = std::collections::BTreeMap::<String, usize>::new();
        for sql in &cold_statements {
            *histogram
                .entry(
                    sql.split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .chars()
                        .take(120)
                        .collect(),
                )
                .or_default() += 1;
        }
        eprintln!(
            "cold={} warm={} {histogram:#?}",
            cold_statements.len(),
            warm_statements.len()
        );
        // Per chunk: discovery (records, owners, their alias groups), the groups'
        // members and relations, and the endpoint owners, each a set read.
        const STATEMENTS_PER_CHUNK: usize = 40;
        assert!(
            cold_statements.len() <= STATEMENTS_PER_CHUNK * chunks,
            "{} statements for {} roots in {chunks} chunks: {histogram:#?}",
            cold_statements.len(),
            fixture.ids.len()
        );
        assert!(
            warm_statements
                .iter()
                .all(|sql| !sql.contains("t.record_id=:id")),
            "a warm hierarchy read asked the catalog for one type: {warm_statements:#?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11884: one standalone endpoint failure discarded unrelated origins in a union batch"
    )]
    fn standalone_batch_endpoint_failure_keeps_other_origin_complete() {
        let _languages = neutral_catalog_languages();
        use brokk_bifrost_store::analyzer::store::semantic_composition::RepresentativeIdentity;
        use row_entry_points::{LookupOpen, rewrite_standalone_relation_sets};
        let fixture = HierarchyFixture::new(2);
        let answers = fixture.overlay().relations_from_many(&fixture.ids, None);
        let relations = answers
            .iter()
            .flat_map(|(records, open)| {
                assert!(open.is_none());
                records.iter().map(|relation| (**relation).clone())
            })
            .collect::<Vec<_>>();
        let sets = fixture
            .ids
            .iter()
            .map(|id| HashSet::from_iter([id.clone()]))
            .collect::<Vec<_>>();
        let opens = [LookupOpen::default(), LookupOpen::default()];
        let mut calls = HashMap::<String, usize>::default();
        let results = rewrite_standalone_relation_sets(
            &sets,
            relations.clone(),
            &opens.iter().collect::<Vec<_>>(),
            |_, id| {
                *calls.entry(id.to_owned()).or_default() += 1;
                if id == fixture.ids[0] {
                    return Err(FamilyOpen::jvm("test endpoint unavailable"));
                }
                Ok((
                    RepresentativeIdentity {
                        representative_id: None,
                        replacements: Vec::new(),
                        composed: false,
                        disagreement: false,
                    },
                    composition::OriginRewrites::default(),
                ))
            },
        );
        assert!(results[0].is_empty());
        assert_eq!(
            opens[0].get(),
            Some(FamilyOpen::jvm("test endpoint unavailable"))
        );
        assert_eq!(opens[1].get(), None);
        assert_eq!(
            results[1],
            relations
                .into_iter()
                .filter(|r| r.from == fixture.ids[1])
                .collect::<Vec<_>>()
        );
        assert!(!results[1].is_empty());
        assert!(calls.values().all(|count| *count == 1), "{calls:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11884: decoded hierarchy origins caused discarded per-ID catalog reads"
    )]
    fn hierarchy_decoded_origins_do_not_read_relations() {
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        python_pack(&mut source, "1.0.0", true);
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, _) = catalog_fixture_active(&[pack], "decoded-python-search");
        let python = decoded.shards[0].decoded.clone().unwrap();
        assert!(
            matches!(python.payload(), CompiledPayload::DeclarationFacts { types, .. } if !types.is_empty())
        );
        let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            python_pack(source, version, true)
        });
        let active_mut = Arc::get_mut(&mut active).unwrap();
        let shard = active_mut
            .shards
            .iter_mut()
            .find(|s| s.manifest.language == "python")
            .unwrap();
        let ids = match python.payload() {
            CompiledPayload::DeclarationFacts { types, .. } => {
                types.iter().map(|ty| ty.id.clone()).collect::<Vec<_>>()
            }
            _ => unreachable!(),
        };
        assert!(!ids.is_empty());
        Arc::get_mut(shard).unwrap().decoded = Some(python);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
        let statements = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = statements.clone();
        let _trace = attach_listener(
            &_fixture_reader.current().connection.lock().unwrap(),
            Arc::new(move |event| {
                if let ListenerEvent::Statement { sql, .. } = event {
                    captured
                        .lock()
                        .unwrap()
                        .push(sql.unwrap_or_default().to_owned());
                }
            }),
        );
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        statements.lock().unwrap().clear();
        let answers = overlay.relations_from_many(&ids, Some("python"));
        let sql = statements.lock().unwrap();
        eprintln!("decoded hierarchy statements={}", sql.len());
        assert!(
            answers
                .iter()
                .all(|(records, open)| records.is_empty() && open.is_none())
        );
        assert!(
            sql.is_empty(),
            "decoded-only realm must read no rows: {sql:#?}"
        );
    }

    #[test]
    fn hierarchy_relations_do_not_depend_on_chunking() {
        let _languages = neutral_catalog_languages();
        // A group's content and its retained size depend only on its key: the
        // same roots one by one, in one batch, and in reverse give the same
        // relations and charge the composed-group region the same bytes.
        let alone = HierarchyFixture::new(300);
        let one_by_one = alone
            .ids
            .iter()
            .map(|id| alone.overlay().relations_from_scoped(id, None))
            .collect::<Vec<_>>();
        let chunked = HierarchyFixture::new(300);
        let together = chunked.overlay().relations_from_many(&chunked.ids, None);
        let reversed = HierarchyFixture::new(300);
        let reverse_ids = reversed.ids.iter().rev().cloned().collect::<Vec<_>>();
        let mut backwards = reversed.overlay().relations_from_many(&reverse_ids, None);
        backwards.reverse();
        assert_eq!(one_by_one, together);
        assert_eq!(one_by_one, backwards);
        let charged = |fixture: &HierarchyFixture| {
            fixture
                .cache
                .region_stats()
                .into_iter()
                .find(|(name, _)| *name == "store.composed-groups")
                .unwrap()
                .1
        };
        let (alone, chunked, reversed) = (charged(&alone), charged(&chunked), charged(&reversed));
        assert!(alone.entries >= 300);
        assert_eq!(
            (alone.entries, alone.accounted_bytes),
            (chunked.entries, chunked.accounted_bytes)
        );
        assert_eq!(
            (alone.entries, alone.accounted_bytes),
            (reversed.entries, reversed.accounted_bytes)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: row composition bound the JVM request owner for non-JVM groups, recording a JVM read and an open part they never used"
    )]
    fn composition_binds_request_owner_only_for_jvm_reads() {
        for available in [false, true] {
            let (mut active, _fixture_reader) = mixed_active(false, false);
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(None)
                .unwrap();
            let source = Arc::new(CountingSource {
                calls: std::sync::atomic::AtomicUsize::new(0),
                reader: available.then(|| Arc::clone(&_fixture_reader.current())),
            });
            {
                let installed_source: Option<
                    Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
                > = Some(source.clone());
                Arc::get_mut(&mut active)
                    .unwrap()
                    .install_request_source(installed_source)
                    .unwrap();
            };
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let ledger = Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
            let _capture = crate::analyzer::i_analyzer::AnalyzerQueryScope::with_read_ledger(
                &analyzer,
                Arc::clone(&ledger),
            );
            let reads = composition::RowCompositionReads::new(&active, &[], &[]);
            // The fixture has JVM shards only: a Rust-scoped scalar question
            // uses the activation alone, even when the JVM owner is unavailable.
            let rust = reads.for_language("rust");
            let rows = rust
                .scalar_question("SELECT 1", &[], |row| row.get::<_, i64>(0))
                .unwrap();
            assert_eq!(rows, vec![1]);
            assert_eq!(source.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
            assert!(!ledger.reuse_refused());
            assert_eq!(rust.open_part(), None);
            let java = reads.for_language("java");
            for _ in 0..2 {
                let result = java.scalar_question("SELECT 1", &[], |row| row.get::<_, i64>(0));
                assert_eq!(result.is_ok(), available);
            }
            assert_eq!(source.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
            assert!(ledger.reuse_refused());
        }
    }

    #[test]
    fn distinct_request_reader_keeps_workspace_jvm_rows_on_activation_owner() {
        let (active, _fixture_reader) = mixed_active(true, false);
        let owners = active.question_row_owners(Some("jvm"));
        assert_eq!(owners.readers.len(), 2);
        assert!(!active.shards[0].request_owned());
        assert!(active.shards[1].request_owned());
        let rows = active.all_type_records_named("com.acme.Widget");
        assert_eq!(rows.rows.count(), 1);
    }

    #[test]
    fn distinct_request_reader_merges_realm_scoped_jvm_rows_once() {
        let (active, _fixture_reader) = mixed_active(false, false);
        let rows = active.all_type_records_named("com.acme.Widget");
        assert_eq!(rows.rows.count(), 2);
    }

    /// The generator-rule shard of the fixture pack. Its id sorts before
    /// "declarations.widget", so in a pack with both it is the first shard.
    fn generator_shard() -> Value {
        let generators: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/generator-rules-v1.json"
        )))
        .unwrap();
        let mut shard = generators["shards"][0].clone();
        shard["id"] = json!("a.generators");
        shard
    }

    /// One Generated JVM pack with `shards`, row-backed, with `source` as its
    /// request owner. Returns the activation and each shard's payload kind and
    /// request ownership, in activation order.
    fn row_backed_jvm_pack(
        shards: Vec<Value>,
        source: impl FnOnce(
            crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader,
        ) -> Arc<dyn RequestRowReaderSource>,
    ) -> (
        Arc<ResolvedActiveSemanticModels>,
        Vec<(crate::analyzer::semantic_model::PayloadKind, bool)>,
    ) {
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        let mut pack: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        pack["shards"] = Value::Array(shards);
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&pack).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (mut active, reader) = catalog_fixture_active(&[pack], "row-backed-jvm-pack");
        let fixture = Arc::get_mut(&mut active).unwrap();
        // Row-backed shards have no decoded matcher postings.
        fixture.indexes = MatcherIndexes::default();
        for shard in &mut fixture.shards {
            let shard = Arc::get_mut(shard).unwrap();
            Arc::get_mut(&mut shard.metadata).unwrap().source_kind =
                CatalogPackSourceKind::Generated;
            shard.decoded = None;
        }
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(source(reader));
            fixture.install_request_source(installed_source).unwrap();
        };
        let owners = active
            .shards
            .iter()
            .map(|shard| (shard.descriptor.payload_kind, shard.request_owned()))
            .collect();
        (active, owners)
    }

    fn declarations_and_generator_shards() -> Vec<Value> {
        let declarations: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        vec![declarations["shards"][0].clone(), generator_shard()]
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: cached declarations of a JVM pack whose first or only shard was a generator-rule shard carried no JVM reader binding, though composing them read the request owner"
    )]
    fn every_jvm_provider_binds_its_cached_declarations_to_the_request_owner() {
        use crate::analyzer::semantic_model::PayloadKind::{DeclarationFacts, GeneratorRules};
        for (shards, expected) in [
            (
                declarations_and_generator_shards(),
                vec![(GeneratorRules, false), (DeclarationFacts, true)],
            ),
            (vec![generator_shard()], vec![(GeneratorRules, false)]),
        ] {
            let (active, owners) = row_backed_jvm_pack(shards, |reader| {
                Arc::new(DistinctSource {
                    reader: Arc::new(reader),
                    empty: false,
                })
            });
            assert_eq!(owners, expected);
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &CancellationToken::new(),
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let manifest = &active.shards[0].manifest;
            assert!(
                overlay.provider_reads_request_owner(&ModelProvider {
                    pack_id: manifest.pack_id.clone(),
                    pack_version: manifest.version.clone(),
                    pack_digest: manifest.semantic_sha256.clone(),
                }),
                "{owners:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: with the JVM request owner unavailable, rule lookups by ID, trigger or call still asked it and came back open, so activation-owned rules looked unmapped"
    )]
    fn rule_questions_answer_on_the_activation_owner_while_the_request_owner_is_open() {
        let (active, owners) = row_backed_jvm_pack(declarations_and_generator_shards(), |_| {
            Arc::new(OpenSource)
        });
        assert_eq!(
            owners,
            [
                (
                    crate::analyzer::semantic_model::PayloadKind::GeneratorRules,
                    false
                ),
                (
                    crate::analyzer::semantic_model::PayloadKind::DeclarationFacts,
                    true
                ),
            ]
        );
        assert_eq!(
            active.rules_with_id("rule.builder").disposition,
            SemanticModelMatchDisposition::Unique
        );
        assert_eq!(
            active
                .rules_for(
                    "jvm",
                    crate::analyzer::semantic_model::runtime::RuleTriggerKey::Annotation(
                        "com.acme.GenerateBuilder"
                    )
                )
                .disposition,
            SemanticModelMatchDisposition::Unique
        );
        assert_eq!(
            read_unique_active_rules(&active, |_| true).unwrap().len(),
            1
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14922: a failed generator rule lookup aborted the unmapped-site scan"
    )]
    fn unmapped_scan_reports_an_open_generator_rule_lookup() {
        struct UnavailableRuleReader;

        impl CatalogRowReader for UnavailableRuleReader {
            fn row_error(
                &self,
                operation: &'static str,
                error: brokk_bifrost_store_api::model_catalog::CatalogRowError,
            ) -> brokk_bifrost_store_api::model_catalog::CatalogReadError {
                brokk_bifrost_store::analyzer::store::model_catalog::catalog_row_error(
                    operation, error,
                )
                .into()
            }

            fn owned_rows(
                &self,
                statement: &str,
                _bindings: &[(
                    &str,
                    brokk_bifrost_store_api::model_catalog::CatalogParam<'_>,
                )],
                _cancellation: &CancellationToken,
            ) -> std::result::Result<
                OwnedCatalogRows,
                brokk_bifrost_store_api::model_catalog::CatalogReadError,
            > {
                let result: Result<OwnedCatalogRows, CatalogError> = {
                    assert_eq!(statement, statements::RULES_BY_ID);
                    Err(CatalogError::FamilyOpen(FamilyOpen::jvm(
                        "rule read failed",
                    )))
                };
                result.map_err(Into::into)
            }
        }

        let (active, _) = row_backed_jvm_pack(vec![generator_shard()], |_| Arc::new(OpenSource));
        let active = active.test_with_question_reader(Arc::new(UnavailableRuleReader));
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let report = scan_unmapped_semantic_model_sites(
            &analyzer,
            &active,
            &[SemanticModelGeneratorSelector {
                language: "java".into(),
                trigger: RuleTrigger::Annotation {
                    name: "com.acme.GenerateBuilder".into(),
                },
                site_kind: SemanticModelGeneratorSiteKind::ModelEligibleGenerator,
            }],
            SemanticModelUnmappedScanLimits::default(),
            &CancellationToken::new(),
        );
        assert!(!report.complete);
        assert!(report.sites.is_empty());
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.contains("rule read failed"))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14922: a generator catalog query error unwound an interactive update"
    )]
    fn generator_rule_query_error_refuses_overlay_carry() {
        struct FailedRuleReader;

        impl CatalogRowReader for FailedRuleReader {
            fn row_error(
                &self,
                operation: &'static str,
                error: brokk_bifrost_store_api::model_catalog::CatalogRowError,
            ) -> brokk_bifrost_store_api::model_catalog::CatalogReadError {
                brokk_bifrost_store::analyzer::store::model_catalog::catalog_row_error(
                    operation, error,
                )
                .into()
            }

            fn owned_rows(
                &self,
                statement: &str,
                _bindings: &[(
                    &str,
                    brokk_bifrost_store_api::model_catalog::CatalogParam<'_>,
                )],
                _cancellation: &CancellationToken,
            ) -> std::result::Result<
                OwnedCatalogRows,
                brokk_bifrost_store_api::model_catalog::CatalogReadError,
            > {
                let result: Result<OwnedCatalogRows, CatalogError> = {
                    assert_eq!(statement, statements::RULES_BY_ID);
                    Err(CatalogError::sqlite(
                        "read test generator rule",
                        rusqlite::Error::QueryReturnedNoRows,
                    ))
                };
                result.map_err(Into::into)
            }
        }

        let (active, _) = row_backed_jvm_pack(vec![generator_shard()], |_| Arc::new(OpenSource));
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let cancellation = CancellationToken::new();
        let mut overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &cancellation,
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        overlay.active_models = Some(Arc::new(
            active.test_with_question_reader(Arc::new(FailedRuleReader)),
        ));
        let changes = |path| BTreeSet::from([ProjectFile::new(directory.path(), path)]);
        assert!(overlay.generated_facts_unchanged(
            &analyzer,
            &analyzer,
            &changes("unrelated.rs"),
            &BTreeMap::new(),
            &cancellation,
        ));
        assert!(!overlay.generated_facts_unchanged(
            &analyzer,
            &analyzer,
            &changes("Input.java"),
            &BTreeMap::new(),
            &cancellation,
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: request relation lookup panicked on an open JVM owner"
    )]
    fn open_jvm_owner_does_not_break_overlay_build_and_reports_open() {
        let (mut active, _fixture_reader) = mixed_active(false, false);
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(None)
            .unwrap();
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(
                crate::analyzer::store::model_catalog::RefusingRowReaderSource {
                    reason: FamilyOpen::jvm("test JVM owner open"),
                },
            ));
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        assert_eq!(
            overlay.relations_to("com.acme.Widget").1,
            Some(FamilyOpen::jvm("test JVM owner open")),
        );
    }

    #[test]
    fn carried_request_source_and_uncarried_model_locations() {
        let _languages = neutral_catalog_languages();
        use locations::SemanticModelLocations;
        let (active, _fixture_reader) = mixed_active(false, true);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let source = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        let (rows, open) = source.symbols_at_authored_path("com/acme/Widget.java");
        assert!(open.is_none());
        assert_eq!(rows.len(), 1, "same-ID pack rows compose to one symbol");
        assert!(rows.iter().all(|row| matches!(&row.location, SemanticModelLocation::Authored(anchor) if anchor.path == "com/acme/Widget.java")));

        let (uncarried, _fixture_reader) = mixed_active(false, false);
        let shard = &uncarried.shards[1];
        assert!(shard.manifest.carried_sources.is_empty());
        let locator = Locator::Source {
            path: "com/acme/Missing.java".into(),
            symbol: Some("com.acme.Missing".into()),
        };
        assert_eq!(
            locations::CarriedSourceLocations.record_location(
                shard,
                &locator,
                "com.acme.Missing",
                "type",
                "missing"
            ),
            model_location(shard, "type", "missing"),
            "a request-owned JMOD-like record without carried source keeps its model URI",
        );
    }

    /// A real-like request owner whose binding the test moves between requests.
    #[derive(Debug)]
    struct BindingSource {
        reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
        binding: std::sync::atomic::AtomicU8,
    }

    impl RequestRowReaderSource for BindingSource {
        fn jvm_reader(
            &self,
            activation: &ResolvedActiveSemanticModels,
        ) -> Result<RequestRowReader, FamilyOpen> {
            use crate::analyzer::read_ledger::{LookupKind, LookupQuestion, ReadKey};
            for tag in [1, 2] {
                crate::analyzer::i_analyzer::record_request_row_selection_read(ReadKey::lookup(
                    LookupKind::ExternalSelection,
                    LookupQuestion::ExternalSelection {
                        question_digest: [tag; 32],
                    },
                    crate::analyzer::semantic::ids::StableDigest::from_array(
                        [self.binding.load(std::sync::atomic::Ordering::Relaxed); 32],
                    ),
                ));
            }
            Ok(RequestRowReader {
                derivation_extension: Default::default(),
                certified_providers: Default::default(),
                uncertified_providers: Default::default(),
                inventory_generation: None,
                inventory_clock: None,
                reader: Arc::new(DistinctReader {
                    reader: request_reader(&self.reader, activation),
                    empty: false,
                }),
                binding: ReaderBinding(
                    [self.binding.load(std::sync::atomic::Ordering::Relaxed); 32],
                ),
            })
        }
    }

    #[test]
    fn receiverless_presence_memo_bypasses_jvm_request_owner() {
        use brokk_bifrost_resolution_api::active_models::FamilyPresence;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct CountingReader {
            inner: Arc<dyn CatalogRowReader + Send + Sync>,
            statements: Arc<AtomicUsize>,
        }
        impl CatalogRowReader for CountingReader {
            fn row_error(
                &self,
                operation: &'static str,
                error: brokk_bifrost_store_api::model_catalog::CatalogRowError,
            ) -> brokk_bifrost_store_api::model_catalog::CatalogReadError {
                self.inner.row_error(operation, error)
            }
            fn owned_rows(
                &self,
                statement: &str,
                bindings: &[(
                    &str,
                    brokk_bifrost_store_api::model_catalog::CatalogParam<'_>,
                )],
                cancellation: &CancellationToken,
            ) -> Result<OwnedCatalogRows, brokk_bifrost_store_api::model_catalog::CatalogReadError>
            {
                self.statements.fetch_add(1, Ordering::Relaxed);
                self.inner.owned_rows(statement, bindings, cancellation)
            }
        }
        #[derive(Debug)]
        struct CountingBinding {
            inner: BindingSource,
            binds: AtomicUsize,
            fail: AtomicBool,
            statements: Arc<AtomicUsize>,
        }
        impl RequestRowReaderSource for CountingBinding {
            fn jvm_reader(
                &self,
                active: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                self.binds.fetch_add(1, Ordering::Relaxed);
                if self.fail.load(Ordering::Relaxed) {
                    return Err(FamilyOpen::jvm("test unavailable"));
                }
                let mut request = self.inner.jvm_reader(active)?;
                request.reader = Arc::new(CountingReader {
                    inner: request.reader,
                    statements: self.statements.clone(),
                });
                Ok(request)
            }
        }
        let _languages = neutral_catalog_languages();
        let mut handle = None;
        let declarations: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        let (mut active, owners) =
            row_backed_jvm_pack(vec![declarations["shards"][0].clone()], |reader| {
                let source = Arc::new(CountingBinding {
                    inner: BindingSource {
                        reader: Arc::new(reader),
                        binding: std::sync::atomic::AtomicU8::new(7),
                    },
                    binds: AtomicUsize::new(0),
                    fail: AtomicBool::new(false),
                    statements: Arc::new(AtomicUsize::new(0)),
                });
                handle = Some(source.clone());
                source
            });
        assert!(owners.iter().any(|(_, request_owned)| *request_owned));
        let source = handle.unwrap();
        let budget =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(65536);
        let region = budget.region("semantic_models.presence_memo", None);
        Arc::get_mut(&mut active)
            .unwrap()
            .attach_presence_memo(&region);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let mut cold_keys = None;
        for _ in 0..2 {
            let before = source.statements.load(Ordering::Relaxed);
            let binds = source.binds.load(Ordering::Relaxed);
            let scope =
                crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let (answer, reads) = crate::analyzer::capture_query_reads(&analyzer, || {
                active.has_receiverless_procedure_summary_member("java", "missing.Owner", "missing")
            });
            assert_eq!(answer, FamilyPresence::Absent);
            assert_eq!(source.binds.load(Ordering::Relaxed), binds + 1);
            // The request reader guards currentness on each row read, so
            // every call reads through it rather than a memoized answer.
            assert_eq!(source.statements.load(Ordering::Relaxed) - before, 1);
            assert!(scope.captured_read_incompleteness().is_empty());
            let keys = reads.keys();
            assert!(!keys.is_empty(), "bind records selection receipts");
            if let Some(cold) = &cold_keys {
                assert_eq!(&keys, cold);
            } else {
                cold_keys = Some(keys);
            }
        }
        assert_eq!(region.stats().entries, 0);
        source.fail.store(true, Ordering::Relaxed);
        for _ in 0..2 {
            let binds = source.binds.load(Ordering::Relaxed);
            assert!(matches!(
                active.has_receiverless_procedure_summary_member(
                    "java",
                    "missing.Owner",
                    "missing"
                ),
                FamilyPresence::Open(_)
            ));
            assert_eq!(source.binds.load(Ordering::Relaxed), binds + 1);
            assert_eq!(region.stats().entries, 0);
        }
    }

    #[test]
    fn composed_search_inputs_share_only_equal_realms_and_release_independently() {
        let _languages = neutral_catalog_languages();
        for mixed in [false, true] {
            let (mut active, _fixture_reader) =
                mixed_active_edited(false, true, |source, version| {
                    if mixed && version == "1.0.0" {
                        source["pack_id"] = json!("acme.widget.py");
                        source["language"] = json!("python");
                        source["ecosystem"] = json!("pypi");
                        source["shards"][0]["payload"]["types"][0]["hierarchy"] = json!([]);
                        source["shards"][0]["payload"]["relations"] = json!([]);
                    }
                });
            let reader = _fixture_reader.current();
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(Some(Arc::new(BindingSource {
                    reader,
                    binding: std::sync::atomic::AtomicU8::new(7),
                })))
                .unwrap();
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let token = CancellationToken::new();
            let mut published = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &token,
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let cache =
                brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
                    &crate::retention_budget::RetentionBudget::for_tests(),
                );
            Arc::make_mut(published.row_source.as_mut().unwrap()).cache = Some(cache.clone());
            let inputs = &cache.composed_search_inputs;
            let (_, all_key) = super::super::test_support::assert_indexed_binding_questions(
                &published, None, None,
            );
            let all = inputs.get_ready(&all_key, &token).unwrap();
            let first_charge = inputs.region().stats().accounted_bytes;
            assert!(first_charge > 0);
            let (_, jvm_key) = super::super::test_support::assert_indexed_binding_questions(
                &published,
                Some("jvm"),
                None,
            );
            let jvm = inputs.get_ready(&jvm_key, &token).unwrap();
            let both_charge = inputs.region().stats().accounted_bytes;
            assert_eq!(std::ptr::eq(&*all, &*jvm), !mixed);
            if mixed {
                assert_ne!(all_key, jvm_key);
                assert!(both_charge > first_charge);
            } else {
                assert_eq!(all_key, jvm_key);
                assert_eq!(both_charge, first_charge, "second realm charges zero bytes");
            }
            inputs.invalidate(&all_key);
            drop(all);
            if mixed {
                assert_eq!(
                    inputs.region().stats().accounted_bytes,
                    both_charge - first_charge
                );
                assert!(inputs.get_ready(&all_key, &token).is_none());
                let survivor = inputs.get_ready(&jvm_key, &token).unwrap();
                assert!(std::ptr::eq(&*survivor, &*jvm));
                super::super::test_support::assert_indexed_binding_questions(
                    &published,
                    Some("jvm"),
                    None,
                );
                assert_eq!(
                    inputs.region().stats().accounted_bytes,
                    both_charge - first_charge
                );
                drop(survivor);
                inputs.invalidate(&jvm_key);
            } else {
                assert_eq!(
                    inputs.region().stats().accounted_bytes,
                    first_charge,
                    "held shared backing stays charged"
                );
            }
            drop(jvm);
            assert_eq!(
                inputs.region().stats().accounted_bytes,
                0,
                "last drop releases each backing once"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10689: cross-family ranking rejected an admitted type declaration"
    )]
    fn type_declaration_admission_ignores_other_families() {
        let (active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            if version == "1.0.0" {
                source["pack_id"] = json!("acme.widget.py");
                source["language"] = json!("python");
                source["ecosystem"] = json!("pypi");
                source["shards"][0]["payload"]["types"][0]["name"] = json!("python.Widget");
            }
        });
        let candidates = active.all_type_records_with_id("type.widget");
        let mut visited = 0;
        for candidate in candidates.rows {
            assert!(
                active
                    .type_declaration_admitted::<FamilyOpen>(&candidate, &mut || {
                        visited += 1;
                        Ok(())
                    })
                    .unwrap()
            );
        }
        assert!(visited > 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: a Python model search returned no rows while the JVM request owner was open"
    )]
    fn failed_jvm_read_keeps_python_search_complete() {
        let _languages = neutral_catalog_languages();
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            if version == "1.0.0" {
                source["pack_id"] = json!("acme.widget.py");
                source["language"] = json!("python");
                source["ecosystem"] = json!("pypi");
            }
        });
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(None)
            .unwrap();
        let reader = _fixture_reader.current();
        let counting = Arc::new(CountingSource {
            calls: std::sync::atomic::AtomicUsize::new(0),
            reader: None,
        });
        let sources: Vec<Arc<dyn RequestRowReaderSource>> = vec![
            Arc::new(OpenSource),
            Arc::new(LaterOpenSource {
                reader,
                statement: statements::SEARCH_ORDERED_CANDIDATES,
            }),
            counting.clone(),
        ];
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        for source in sources {
            {
                let installed_source: Option<
                    Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
                > = Some(source);
                Arc::get_mut(&mut active)
                    .unwrap()
                    .install_request_source(installed_source)
                    .unwrap();
            };
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &CancellationToken::new(),
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let (rows, _, complete) = overlay.search_with_limit_filter_in_family(
                &patterns,
                usize::MAX,
                None,
                "python",
                |_| true,
            );
            assert!(complete);
            assert!(!rows.is_empty());
            assert!(rows.iter().all(|row| row.language == "python"));
            assert_eq!(counting.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
            for answer in [
                overlay.search_with_limit_filter(&patterns, usize::MAX, None, |_| true),
                overlay.search_with_limit_filter_in_family(
                    &patterns,
                    usize::MAX,
                    None,
                    "java",
                    |_| true,
                ),
            ] {
                assert!(!answer.2);
                assert!(answer.0.is_empty());
            }
        }
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(CountingSource {
                calls: std::sync::atomic::AtomicUsize::new(0),
                reader: Some({
                    Arc::get_mut(&mut active)
                        .unwrap()
                        .install_request_source(None)
                        .unwrap();
                    _fixture_reader.current()
                }),
            }));
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let mut overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        Arc::make_mut(overlay.row_source.as_mut().unwrap()).cache = Some(cache);
        for _ in 0..2 {
            let scoped = overlay.search_with_limit_filter_in_family(
                &patterns,
                usize::MAX,
                None,
                "python",
                |_| true,
            );
            let unscoped = overlay.search_with_limit_filter(&patterns, usize::MAX, None, |_| true);
            assert!(scoped.2 && unscoped.2);
            assert!(scoped.0.iter().all(|row| row.language == "python"));
            assert!(unscoped.0.iter().any(|row| row.language == "java"));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: skipping a request owner with no request-owned activation shard answered a request-only JVM selection as complete"
    )]
    fn request_owner_is_consulted_without_request_owned_shards() {
        let _languages = neutral_catalog_languages();
        // Both packs are Python, so the activation holds no request-owned
        // shard. The request owner's bind is still the check that the
        // request's JVM selection matches the activation; when it refuses,
        // an unscoped answer is Open, not complete.
        let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            source["pack_id"] = json!(format!("acme.widget.py.{version}"));
            source["language"] = json!("python");
            source["ecosystem"] = json!("pypi");
        });
        assert!(!active.shards.iter().any(|shard| shard.request_owned()));
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(Some(Arc::new(OpenSource)))
            .unwrap();
        // The store's question owners (`question_row_owners`) and the overlay's
        // composition reads each decide the request owner.
        assert!(matches!(
            active.types_with_id("type.widget").disposition,
            SemanticModelMatchDisposition::Open(_)
        ));
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert!(
            matches!(
                overlay.symbols_with_id("type.widget").disposition,
                SemanticModelOverlayDisposition::Open(_)
            ),
            "an unscoped answer read past a refused request owner"
        );
        // A Python-scoped answer never consults the JVM owner.
        assert!(!matches!(
            overlay
                .symbols_with_id_for("type.widget", "python")
                .disposition,
            SemanticModelOverlayDisposition::Open(_)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: a Python *_for lookup bound and waited on the JVM request owner; scoped Python reads are now unaffected"
    )]
    fn failed_jvm_read_keeps_python_questions_complete() {
        let _languages = neutral_catalog_languages();
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            if version == "1.0.0" {
                source["pack_id"] = json!("acme.widget.py");
                source["language"] = json!("python");
                source["ecosystem"] = json!("pypi");
            }
        });
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(None)
            .unwrap();
        let reader = _fixture_reader.current();
        let counting = Arc::new(CountingSource {
            calls: std::sync::atomic::AtomicUsize::new(0),
            reader: None,
        });
        let sources: Vec<Arc<dyn RequestRowReaderSource>> = vec![
            Arc::new(OpenSource),
            Arc::new(LaterOpenSource {
                reader: reader.clone(),
                statement: statements::TYPES_BY_IDS,
            }),
            Arc::new(LaterOpenSource {
                reader: reader.clone(),
                statement: statements::MEMBERS_BY_OWNERS,
            }),
            Arc::new(LaterOpenSource {
                reader,
                statement: statements::TYPE_SPELLINGS,
            }),
            counting.clone(),
        ];
        for (index, source) in sources.into_iter().enumerate() {
            {
                let installed_source: Option<
                    Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
                > = Some(source);
                Arc::get_mut(&mut active)
                    .unwrap()
                    .install_request_source(installed_source)
                    .unwrap();
            };
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &CancellationToken::new(),
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            for answer in [
                overlay.symbols_with_id_for("type.widget", "python"),
                overlay.symbols_named_for("com.acme.Widget", "python"),
                overlay.members_of_for("type.widget", "python"),
            ] {
                assert!(
                    !matches!(answer.disposition, SemanticModelOverlayDisposition::Open(_)),
                    "{answer:?}"
                );
                assert!(!answer.records.is_empty());
            }
            assert_eq!(counting.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
            // Statement failures affect only queries that execute that statement.
            // Bind failures affect all three JVM entry points.
            let answers = match index {
                1 => vec![overlay.symbols_with_id_for("type.widget", "java")],
                2 => vec![overlay.members_of_for("type.widget", "java")],
                3 => vec![overlay.symbols_named_for("com.acme.Widget", "java")],
                _ => vec![
                    overlay.symbols_with_id_for("type.widget", "java"),
                    overlay.symbols_named_for("com.acme.Widget", "java"),
                    overlay.members_of_for("type.widget", "java"),
                ],
            };
            for answer in answers {
                assert!(
                    matches!(answer.disposition, SemanticModelOverlayDisposition::Open(_)),
                    "{answer:?}"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: a Python relations_to lookup composed a generated Java owner and opened on the JVM request owner"
    )]
    fn scoped_relations_to_skips_other_family_generated_owners() {
        let _languages = neutral_catalog_languages();
        let python_pack = |source: &mut Value, version: &str| {
            if version == "1.0.0" {
                source["pack_id"] = json!("acme.widget.py");
                source["language"] = json!("python");
                source["ecosystem"] = json!("pypi");
            }
        };
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        // A real Java symbol and relation, re-identified as generated facts
        // whose relation targets the shared type ID.
        let (working, _fixture_reader) = mixed_active_edited(false, false, python_pack);
        let working_source = row_entry_points::RowOverlay::new(
            &analyzer,
            &working,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        let (symbols, _) = working_source.symbols_with_id_scoped("type.widget", Some("jvm"));
        let mut generated_owner = (*symbols
            .into_iter()
            .find(|symbol| symbol.language == "java")
            .expect("the Java pack declares the type"))
        .clone();
        generated_owner.id = "generated.java.owner".into();
        let (relations, _) =
            working_source.relations_from_scoped("member.widget.create", Some("jvm"));
        let mut generated_relation = (*relations
            .into_iter()
            .next()
            .expect("the Java pack declares the relation"))
        .clone();
        generated_relation.id = "generated.java.relation".into();
        generated_relation.from = generated_owner.id.clone();
        generated_relation.to = "type.widget".into();
        generated_relation.pre_composition_endpoints = None;

        let (mut active, _fixture_reader) = mixed_active_edited(false, false, python_pack);
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(OpenSource));
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let source = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            vec![generated_owner],
            vec![generated_relation],
            None,
            &[],
        );
        let (_, open) = source.relations_to_scoped("type.widget", Some("python"));
        assert!(open.is_none(), "{open:?}");
        let (_, open) = source.relations_to_scoped("type.widget", Some("jvm"));
        assert!(open.is_some());
    }

    /// Decoded Java and Python packs compiled from one source, so they
    /// publish the same declaration and relation IDs.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: a child capture omitted the active model set from its receipt"
    )]
    fn changed_active_set_records_own_models_key_with_equal_jvm_inputs() {
        let _languages = neutral_catalog_languages();
        let (mixed, _reader, directory) = decoded_family_overlay();
        let original = mixed.active_models.as_ref().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let mut digests = Vec::new();
        let mut scoped_digests = Vec::new();
        for (hash, shards) in [
            (
                "java-only",
                original
                    .shards
                    .iter()
                    .filter(|s| s.manifest.language == "java")
                    .cloned()
                    .collect(),
            ),
            ("java-and-python", original.shards.clone()),
        ] {
            let mut selected = resolved_active_models_fixture(hash, shards);
            selected.source_reader = original.source_reader.clone();
            selected
                .install_request_source(original.request_source().cloned())
                .unwrap();
            let row = super::super::row_entry_points::RowOverlay::new(
                &analyzer,
                &Arc::new(selected),
                Vec::new(),
                Vec::new(),
                None,
                &[],
            );
            let mut key = brokk_bifrost_store_api::semantic_composition::SearchCandidateKey {
                realm: Some("jvm".into()),
                build: row.build_identity,
                jvm_binding: None,
            };
            let (digest, reads) = crate::analyzer::capture_query_reads(&analyzer, || {
                row.effective_search_inputs(&key).digest()
            });
            let own = crate::analyzer::ReadKey::Models(
                crate::analyzer::semantic::ids::StableDigest::sha256(hash),
            );
            assert!(reads.keys().contains(&own));
            let other = if hash == "java-only" {
                "java-and-python"
            } else {
                "java-only"
            };
            assert!(!reads.keys().contains(&crate::analyzer::ReadKey::Models(
                crate::analyzer::semantic::ids::StableDigest::sha256(other)
            )));
            digests.push(digest);
            key.build = brokk_bifrost_store_api::semantic_composition::SemanticOverlayBuildIdentity(
                [0; 32],
            );
            scoped_digests.push(row.effective_search_inputs(&key).digest());
        }
        assert_eq!(
            scoped_digests[0], scoped_digests[1],
            "JVM effective inputs are unchanged"
        );
        assert_ne!(
            digests[0], digests[1],
            "full active set remains in build identity"
        );
    }

    fn decoded_family_overlay() -> (
        SemanticModelOverlay,
        crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader,
        TempDir,
    ) {
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        let source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        let packs = [
            ("java", "maven", "acme.widget"),
            ("python", "pypi", "acme.widget.py"),
        ]
        .map(|(language, ecosystem, pack_id)| {
            let mut source = source.clone();
            source["language"] = json!(language);
            source["ecosystem"] = json!(ecosystem);
            source["pack_id"] = json!(pack_id);
            if language == "python" {
                source["shards"][0]["payload"]["types"][0]["name"] = json!("python.Widget");
            }
            source["shards"]
                .as_array_mut()
                .unwrap()
                .push(generator_shard());
            compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap()
        });
        assert_pack_set_parity(&packs, "cross-family-shared-ids");
        let (mut active, reader) = catalog_fixture_active(&packs, "decoded-families");
        for shard in &mut Arc::get_mut(&mut active).unwrap().shards {
            let shard = Arc::get_mut(shard).unwrap();
            Arc::make_mut(&mut shard.metadata).source_rank = if shard.manifest.language == "java" {
                2
            } else {
                1
            };
        }
        // Equal extraction contributors remain equivalent, while equal records
        // from distinct JDK artifacts retain their artifact ambiguity (#10689).
        let mut equivalent = active.members_with_id("member.widget.create");
        equivalent
            .records
            .retain(|record| record.shard.manifest.language == "java");
        equivalent.records.push(equivalent.records[0].clone());
        assert_eq!(
            matches_by_family(SemanticModelMatch {
                disposition: equivalent.disposition,
                records: equivalent.records.clone(),
                candidates_examined: equivalent.candidates_examined,
                fallback_candidates_examined: equivalent.fallback_candidates_examined
            })[0]
                .1
                .disposition,
            SemanticModelMatchDisposition::Unique
        );
        for (index, record) in equivalent.records.iter_mut().enumerate() {
            let mut metadata = (*record.shard.metadata).clone();
            metadata.matched_evidence.ecosystem = "jdk".into();
            metadata.matched_evidence.verified_raw_artifacts = vec![
                brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::VerifiedRawArtifact::from_sha256(
                    brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::DependencyArtifactRole::Reference,
                    brokk_bifrost_semantic_model::analyzer::semantic_model::ExternalArtifactKind::JavaClassJar,
                    &format!("{index:064x}"),
                ),
            ];
            *record = crate::analyzer::store::active_models::ActivatedSemanticModelRecord::new(
                Arc::clone(&record.record),
                Arc::new(ActiveSemanticModelShard {
                    metadata: Arc::new(metadata),
                    decoded: record.shard.decoded.clone(),
                }),
            );
        }
        assert_eq!(
            matches_by_family(equivalent)[0].1.disposition,
            SemanticModelMatchDisposition::Conflict
        );
        let rows = metadata_only_active(&active, &reader);
        for backing in [&active, &rows] {
            assert_eq!(
                read_unique_active_rules(backing, |_| true).unwrap().len(),
                2,
                "shared rule IDs remain active in both families"
            );
        }
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        (overlay, reader, directory)
    }

    fn packs_of<T>(
        matched: SemanticModelOverlayMatch<T>,
        pack_id: impl Fn(&T) -> &str,
    ) -> Vec<String> {
        let mut packs = matched
            .records
            .iter()
            .map(|record| pack_id(record).to_owned())
            .collect::<Vec<_>>();
        packs.sort();
        packs.dedup();
        packs
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: a family-scoped relation lookup returned another family's decoded relations for a shared declaration ID"
    )]
    fn scoped_relation_lookups_keep_only_their_family_decoded_relations() {
        let _languages = neutral_catalog_languages();
        let (overlay, _reader, _directory) = decoded_family_overlay();
        let relation_packs = |matched: SemanticModelOverlayMatch<SemanticModelRelation>| {
            packs_of(matched, |relation| &relation.provenance.pack_id)
        };
        for python in [
            overlay.relations_from_for("member.widget.create", "python"),
            overlay.relations_to_for("type.widget", "python"),
        ] {
            assert!(
                relation_packs(python) == ["acme.widget.py"],
                "a Python lookup must preserve its family's relation"
            );
        }
        assert_eq!(
            relation_packs(overlay.relations_from_for("member.widget.create", "java")),
            ["acme.widget"]
        );
        assert_eq!(
            relation_packs(overlay.relations_to_for("type.widget", "java")),
            ["acme.widget"]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#10689: a Java pack hid Python records with the same ID")]
    fn decoded_packs_of_different_families_keep_their_own_records_for_a_shared_id() {
        let _languages = neutral_catalog_languages();
        let (overlay, _reader, _directory) = decoded_family_overlay();
        let relations = overlay.relations_from("member.widget.create").records;
        let rewritten = composition::rewrite_relations(
            relations
                .iter()
                .enumerate()
                .map(|(index, relation)| (index, (**relation).clone()))
                .collect(),
            &[(
                ("jvm".to_owned(), "type.widget".to_owned()),
                "java.representative".to_owned(),
            )]
            .into_iter()
            .collect(),
            &HashSet::default(),
            &composition::OriginRewrites::default(),
        );
        for (_, relation) in rewritten {
            assert_eq!(
                relation.to,
                if relation.provenance.pack_id == "acme.widget.py" {
                    "type.widget"
                } else {
                    "java.representative"
                }
            );
        }
        let python_members = overlay.symbols_with_id_for("member.widget.create", "python");
        assert_eq!(
            python_members.records[0].qualified_name,
            "python.Widget.create"
        );
        let symbol_packs = |matched: SemanticModelOverlayMatch<SemanticModelSymbol>| {
            packs_of(matched, |symbol| &symbol.provenance.pack_id)
        };
        let relation_packs = |matched: SemanticModelOverlayMatch<SemanticModelRelation>| {
            packs_of(matched, |relation| &relation.provenance.pack_id)
        };
        assert_eq!(
            symbol_packs(overlay.symbols_with_id_for("type.widget", "python")),
            ["acme.widget.py"]
        );
        assert_eq!(
            relation_packs(overlay.relations_from_for("member.widget.create", "python")),
            ["acme.widget.py"]
        );
        assert_eq!(
            relation_packs(overlay.relations_from("member.widget.create")),
            ["acme.widget", "acme.widget.py"]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: a Python relation and owner-surface read waited on the JVM request owner"
    )]
    fn failed_jvm_read_keeps_python_relations_complete() {
        let _languages = neutral_catalog_languages();
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            if version == "1.0.0" {
                source["pack_id"] = json!("acme.widget.py");
                source["language"] = json!("python");
                source["ecosystem"] = json!("pypi");
            }
        });
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(None)
            .unwrap();
        let reader = _fixture_reader.current();
        let counting = Arc::new(CountingSource {
            calls: std::sync::atomic::AtomicUsize::new(0),
            reader: None,
        });
        let sources: Vec<Arc<dyn RequestRowReaderSource>> = vec![
            Arc::new(OpenSource),
            Arc::new(LaterOpenSource {
                reader: reader.clone(),
                statement: statements::TYPES_BY_IDS,
            }),
            Arc::new(LaterOpenSource {
                reader: reader.clone(),
                statement: statements::OVERLAY_RELATIONS_FROM,
            }),
            Arc::new(LaterOpenSource {
                reader,
                statement: statements::OVERLAY_RELATIONS_TO,
            }),
            Arc::new(LaterOpenSource {
                reader: {
                    Arc::get_mut(&mut active)
                        .unwrap()
                        .install_request_source(None)
                        .unwrap();
                    _fixture_reader.current()
                },
                statement: statements::RELATIONS_BY_ID,
            }),
            counting.clone(),
        ];
        for (index, source) in sources.into_iter().enumerate() {
            {
                let installed_source: Option<
                    Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
                > = Some(source);
                Arc::get_mut(&mut active)
                    .unwrap()
                    .install_request_source(installed_source)
                    .unwrap();
            };
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &CancellationToken::new(),
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            for answer in [
                overlay.relations_from_for("member.widget.create", "python"),
                overlay.relations_to_for("type.widget", "python"),
            ] {
                assert!(
                    !matches!(answer.disposition, SemanticModelOverlayDisposition::Open(_)),
                    "{answer:?}"
                );
                assert!(!answer.records.is_empty(), "{answer:?}");
            }
            assert_eq!(counting.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
            // Statement failures affect only queries that execute that statement.
            let answers = match index {
                3 => vec![overlay.relations_to_for("type.widget", "java")],
                _ => vec![
                    overlay.relations_from_for("member.widget.create", "java"),
                    overlay.relations_to_for("type.widget", "java"),
                ],
            };
            for answer in answers {
                assert!(
                    matches!(answer.disposition, SemanticModelOverlayDisposition::Open(_)),
                    "{answer:?}"
                );
            }
        }
    }

    #[test]
    fn overlay_build_never_consults_the_request_owner() {
        let (mut active, _fixture_reader) = mixed_active(false, false);
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(None)
            .unwrap();
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(OpenSource));
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .expect("overlay construction reads only the activation owner");
        // At request time the JVM part is still open.
        assert!(matches!(
            overlay.symbols_named("com.acme.Widget").disposition,
            SemanticModelOverlayDisposition::Open(_)
        ));
    }

    #[test]
    fn declared_type_name_memo_follows_the_request_binding() {
        let (mut active, _fixture_reader) = mixed_active(false, false);
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(None)
            .unwrap();
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(None)
            .unwrap();
        let reader = Arc::clone(&_fixture_reader.current());
        let source = Arc::new(BindingSource {
            reader,
            binding: std::sync::atomic::AtomicU8::new(1),
        });
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(source.clone());
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let binding_of =
            |overlay: &SemanticModelOverlay| overlay.declared_type_names.lock().unwrap()["java"].0;
        let first = overlay
            .model_declared_types_named("java", &["Widget"])
            .unwrap();
        assert_eq!(binding_of(&overlay), Some(ReaderBinding([1; 32])));
        // A later request with another binding never sees the first entry.
        source
            .binding
            .store(2, std::sync::atomic::Ordering::Relaxed);
        let ledger = Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
        let second = {
            let _capture = crate::analyzer::i_analyzer::AnalyzerQueryScope::with_read_ledger(
                &analyzer,
                Arc::clone(&ledger),
            );
            overlay
                .model_declared_types_named("java", &["Widget"])
                .unwrap()
        };
        assert_eq!(binding_of(&overlay), Some(ReaderBinding([2; 32])));
        assert_eq!(first, second);
        assert!(!Arc::ptr_eq(&first, &second));
        // Fills and memo hits retain both selection keys and the active set.
        assert!(!ledger.reuse_refused());
        assert_eq!(ledger.len(), 3);
        assert!(ledger.keys().contains(&crate::analyzer::ReadKey::Models(
            crate::analyzer::semantic::ids::StableDigest::sha256(active.active_model_set_hash()),
        )));
        let hit_ledger = Arc::new(crate::analyzer::read_ledger::ReadLedger::new());
        let third = {
            let _capture = crate::analyzer::i_analyzer::AnalyzerQueryScope::with_read_ledger(
                &analyzer,
                Arc::clone(&hit_ledger),
            );
            overlay
                .model_declared_types_named("java", &["Widget"])
                .unwrap()
        };
        assert!(Arc::ptr_eq(&second, &third));
        assert!(!hit_ledger.reuse_refused());
        assert_eq!(ledger.keys(), hit_ledger.keys());
    }

    /// Like the real JVM owner, answers only inside a request scope.
    #[derive(Debug)]
    struct RequestScopedSource {
        reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
    }

    impl RequestRowReaderSource for RequestScopedSource {
        fn jvm_reader(
            &self,
            activation: &ResolvedActiveSemanticModels,
        ) -> Result<RequestRowReader, FamilyOpen> {
            crate::analyzer::i_analyzer::current_outer_request()
                .ok_or(FamilyOpen::jvm("no request scope"))?;
            Ok(RequestRowReader {
                derivation_extension: Default::default(),
                certified_providers: Default::default(),
                uncertified_providers: Default::default(),
                inventory_generation: None,
                inventory_clock: None,
                reader: Arc::new(DistinctReader {
                    reader: request_reader(&self.reader, activation),
                    empty: false,
                }),
                binding: ReaderBinding([7; 32]),
            })
        }
    }

    #[test]
    fn carried_helper_threads_see_the_request_owner_and_uncarried_ones_are_open() {
        let (mut active, _fixture_reader) = mixed_active(false, false);
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(None)
            .unwrap();
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(None)
            .unwrap();
        let reader = Arc::clone(&_fixture_reader.current());
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(RequestScopedSource { reader }));
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let request = brokk_bifrost_core::analyzer::outer_request::OuterRequest::new();
        let _scope =
            crate::analyzer::i_analyzer::AnalyzerQueryScope::with_outer_request(&analyzer, request);
        let carried = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        std::thread::scope(|scope| {
            let seen = scope
                .spawn(|| {
                    let _languages = neutral_catalog_languages();
                    carried.run(|| overlay.symbols_named("com.acme.Widget"))
                })
                .join()
                .unwrap();
            assert!(!matches!(
                seen.disposition,
                SemanticModelOverlayDisposition::Open(_)
            ));
            // Same-ID pack rows compose to one symbol, so the request owner's
            // part shows as a complete answer rather than as a second record.
            assert!(!seen.records.is_empty());
            // Without the carried request the JVM part is open: possible
            // candidates only, never an empty complete answer.
            let uncarried = scope
                .spawn(|| {
                    let _languages = neutral_catalog_languages();
                    overlay.symbols_named("com.acme.Widget")
                })
                .join()
                .unwrap();
            assert!(matches!(
                uncarried.disposition,
                SemanticModelOverlayDisposition::Open(_)
            ));
        });
    }

    #[derive(Debug)]
    struct LaterOpenSource {
        reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
        statement: &'static str,
    }

    impl CatalogRowReader for LaterOpenSource {
        fn row_error(
            &self,
            operation: &'static str,
            error: brokk_bifrost_store_api::model_catalog::CatalogRowError,
        ) -> brokk_bifrost_store_api::model_catalog::CatalogReadError {
            brokk_bifrost_store::analyzer::store::model_catalog::catalog_row_error(operation, error)
                .into()
        }

        fn owned_rows(
            &self,
            statement: &str,
            bindings: &[(
                &str,
                brokk_bifrost_store_api::model_catalog::CatalogParam<'_>,
            )],
            cancellation: &CancellationToken,
        ) -> std::result::Result<
            OwnedCatalogRows,
            brokk_bifrost_store_api::model_catalog::CatalogReadError,
        > {
            let result: Result<OwnedCatalogRows, CatalogError> = 'catalog_read: {
                if statement.contains(self.statement.trim_end().trim_end_matches(';')) {
                    break 'catalog_read Err(CatalogError::FamilyOpen(FamilyOpen::jvm(
                        "JVM catalog busy",
                    )));
                }
                Ok(self.reader.owned_rows(statement, bindings, cancellation)?)
            };
            result.map_err(Into::into)
        }
    }

    impl RequestRowReaderSource for LaterOpenSource {
        fn jvm_reader(
            &self,
            activation: &ResolvedActiveSemanticModels,
        ) -> Result<RequestRowReader, FamilyOpen> {
            Ok(RequestRowReader {
                derivation_extension: Default::default(),
                certified_providers: Default::default(),
                uncertified_providers: Default::default(),
                inventory_generation: None,
                inventory_clock: None,
                reader: Arc::new(Self {
                    reader: request_reader(&self.reader, activation),
                    statement: self.statement,
                }),
                binding: ReaderBinding([19; 32]),
            })
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: a JVM statement that failed after binding discarded the activation owner's rows of the same read"
    )]
    fn failed_jvm_statement_keeps_activation_rows() {
        let _languages = neutral_catalog_languages();
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        // The activation-owned pack is Python, the JVM-owned one Java: an
        // unscoped read spans both families.
        let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            if version == "1.0.0" {
                source["pack_id"] = json!("acme.widget.py");
                source["language"] = json!("python");
                source["ecosystem"] = json!("pypi");
            }
        });
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(None)
            .unwrap();
        let reader = _fixture_reader.current();
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(LaterOpenSource {
                reader,
                statement: statements::TYPES_BY_IDS,
            }));
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let source = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        // The Python shard's rows stand next to the JVM owner's failed part,
        // as candidates; before, the failed statement discarded them too.
        let (records, open) = source.symbols_with_id("type.widget");
        assert!(open.is_some());
        assert!(
            records
                .iter()
                .any(|record| record.id == "type.widget" && record.language == "python"),
            "{records:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14073: operational catalog openness admitted a retained Rust owner as complete"
    )]
    fn rust_owner_admission_preserves_operational_open_and_recovers() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let _languages = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            Language::Java,
            Language::Rust,
        ]);
        // Fail real statements after binding, while the activation owner's
        // positive rows remain readable. Rebinding keeps the same identity.
        #[derive(Debug)]
        struct RecoveringSource {
            reader: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
            failing: Arc<AtomicBool>,
            probes: Arc<[AtomicUsize; 3]>,
            cancelled: bool,
        }
        impl CatalogRowReader for RecoveringSource {
            fn row_error(
                &self,
                operation: &'static str,
                error: brokk_bifrost_store_api::model_catalog::CatalogRowError,
            ) -> brokk_bifrost_store_api::model_catalog::CatalogReadError {
                brokk_bifrost_store::analyzer::store::model_catalog::catalog_row_error(
                    operation, error,
                )
                .into()
            }

            fn owned_rows(
                &self,
                statement: &str,
                bindings: &[(
                    &str,
                    brokk_bifrost_store_api::model_catalog::CatalogParam<'_>,
                )],
                cancellation: &CancellationToken,
            ) -> std::result::Result<
                OwnedCatalogRows,
                brokk_bifrost_store_api::model_catalog::CatalogReadError,
            > {
                let result: Result<OwnedCatalogRows, CatalogError> = 'catalog_read: {
                    for (index, target) in [
                        statements::TYPES_BY_ID,
                        statements::TYPES_BY_NAME,
                        statements::TYPES_BY_IDS,
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        if statement.contains(target.trim_end().trim_end_matches(';')) {
                            self.probes[index].fetch_add(1, Ordering::Relaxed);
                            if self.failing.load(Ordering::Relaxed) {
                                break 'catalog_read Err(if self.cancelled {
                                    CatalogError::Cancelled
                                } else {
                                    CatalogError::FamilyOpen(FamilyOpen::jvm("owner read failed"))
                                });
                            }
                        }
                    }
                    Ok(self.reader.owned_rows(statement, bindings, cancellation)?)
                };
                result.map_err(Into::into)
            }
        }
        impl RequestRowReaderSource for RecoveringSource {
            fn jvm_reader(
                &self,
                active: &ResolvedActiveSemanticModels,
            ) -> Result<RequestRowReader, FamilyOpen> {
                Ok(RequestRowReader {
                    derivation_extension: Default::default(),
                    certified_providers: Default::default(),
                    uncertified_providers: Default::default(),
                    inventory_generation: None,
                    inventory_clock: None,
                    reader: Arc::new(Self {
                        reader: request_reader(&self.reader, active),
                        failing: self.failing.clone(),
                        probes: self.probes.clone(),
                        cancelled: self.cancelled,
                    }),
                    binding: ReaderBinding([73; 32]),
                })
            }
        }

        for cancelled in [false, true] {
            let (mut active, _fixture_reader) =
                mixed_active_edited(false, false, |source, version| {
                    if version == "1.0.0" {
                        source["pack_id"] = json!("acme.widget.rust");
                        source["language"] = json!("rust");
                        source["ecosystem"] = json!("cargo");
                        source["compatibility"]["toolchains"] = json!([]);
                        source["shards"][0]["payload"]["types"][0]["name"] = json!("rust::Widget");
                    }
                });
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(None)
                .unwrap();
            let source = Arc::new(RecoveringSource {
                reader: _fixture_reader.current(),
                failing: Arc::new(AtomicBool::new(true)),
                probes: Arc::new(std::array::from_fn(|_| AtomicUsize::new(0))),
                cancelled,
            });
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(Some(source.clone()))
                .unwrap();
            let expected = if cancelled {
                FamilyOpen::jvm_cancelled()
            } else {
                FamilyOpen::jvm("owner read failed")
            };

            let mut raw = active.all_type_records_with_id("type.widget");
            assert_eq!(source.probes[0].load(Ordering::Relaxed), 1);
            assert_eq!(raw.jvm_open, Some(expected));
            let retained = raw
                .rows
                .find(|candidate| candidate.shard.manifest.language == "rust")
                .expect("failed extra owner must preserve the Rust declaration");
            let mut visits = 0;
            assert_eq!(
                active.type_declaration_admitted::<FamilyOpen>(&retained, &mut || {
                    visits += 1;
                    Ok(())
                }),
                Err(expected),
                "an incomplete owner question must not admit the retained positive"
            );
            assert_eq!(visits, 0);
            assert_eq!(source.probes[0].load(Ordering::Relaxed), 2);
            for expected_probes in [1, 2] {
                let matched = active.types_named("rust::Widget");
                assert_eq!(
                    matched.disposition,
                    SemanticModelMatchDisposition::Open(expected)
                );
                assert!(
                    matched
                        .records
                        .iter()
                        .any(|record| record.record.id == "type.widget")
                );
                assert_eq!(source.probes[1].load(Ordering::Relaxed), expected_probes);
            }
            // Absence is also unproved, even with no retained positive.
            let missing = active.types_named("rust::Missing");
            assert!(missing.records.is_empty());
            assert_eq!(
                missing.disposition,
                SemanticModelMatchDisposition::Open(expected)
            );
            assert_eq!(source.probes[1].load(Ordering::Relaxed), 3);

            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
            let cache =
                brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
                    &crate::retention_budget::RetentionBudget::for_tests(),
                );
            let overlay = row_entry_points::RowOverlay::new(
                &analyzer,
                &active,
                Vec::new(),
                Vec::new(),
                Some(cache.clone()),
                &[],
            );
            let (symbols, open) = overlay.symbols_with_id("type.widget");
            assert_eq!(open, Some(expected));
            let owner = symbols
                .iter()
                .find(|symbol| symbol.language == "rust")
                .expect("the retained Rust owner remains a possible candidate");
            let ((), receipt) = crate::analyzer::common::capture_query_cache_build(
                &analyzer,
                || {
                    let proof =
                        crate::analyzer::i_analyzer::AnalyzerQueryScope::capturing_proof_completion(
                            &analyzer,
                        );
                    assert!(super::super::owner_declaration(&active, owner).is_none());
                    let reasons = proof.captured_read_incompleteness();
                    let cause = if cancelled {
                        crate::analyzer::read_ledger::DerivationExecutionCause::Cancelled
                    } else {
                        crate::analyzer::read_ledger::DerivationExecutionCause::Provider
                    };
                    assert!(
                        reasons.iter().any(|reason| matches!(reason.base_cause(),
                    crate::analyzer::QueryReadIncomplete::ProofStopped {
                        stop: actual, ..
                    } if actual.reason() == "model_owner_declaration" && actual.cause() == Some(cause))),
                        "{reasons:?}"
                    );
                },
            );
            assert!(receipt.has_execution_dependences());
            assert!(!receipt.request_memo_admissible());
            let published = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &CancellationToken::new(),
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let ((), receipt) = crate::analyzer::common::capture_query_cache_build(
                &analyzer,
                || {
                    let proof =
                        crate::analyzer::i_analyzer::AnalyzerQueryScope::capturing_proof_completion(
                            &analyzer,
                        );
                    let matched = published.symbols_with_id("type.widget");
                    assert_eq!(
                        matched.disposition,
                        SemanticModelOverlayDisposition::Open(expected)
                    );
                    assert!(!matched.records.is_empty());
                    assert!(matched.unique().is_none());
                    let reasons = proof.captured_read_incompleteness();
                    let cause = if cancelled {
                        crate::analyzer::read_ledger::DerivationExecutionCause::Cancelled
                    } else {
                        crate::analyzer::read_ledger::DerivationExecutionCause::Provider
                    };
                    assert!(
                        reasons.iter().any(|reason| matches!(reason.base_cause(),
                    crate::analyzer::QueryReadIncomplete::ProofStopped {
                        stop: actual, ..
                    } if actual.reason() == "semantic_model_lookup_open" && actual.cause() == Some(cause))),
                        "{reasons:?}"
                    );
                },
            );
            assert!(receipt.has_execution_dependences());
            assert!(!receipt.request_memo_admissible());
            assert!(source.probes[2].load(Ordering::Relaxed) > 0);
            let discovery = cache
                .region_stats()
                .into_iter()
                .find(|(name, _)| *name == "store.composition-discovery")
                .unwrap();
            assert_eq!(
                discovery.1.entries, 0,
                "Open lookup must not publish complete discovery"
            );

            // Same catalogs, source, binding, lookup and cache; only the fault
            // clears. Neither a cached positive nor a cached refusal may win.
            source.failing.store(false, Ordering::Relaxed);
            let before_id = source.probes[0].load(Ordering::Relaxed);
            let before_name = source.probes[1].load(Ordering::Relaxed);
            assert!(
                active
                    .type_declaration_admitted::<FamilyOpen>(&retained, &mut || Ok(()))
                    .unwrap()
            );
            assert_eq!(source.probes[0].load(Ordering::Relaxed), before_id + 1);
            let recovered = active.types_named("rust::Widget");
            assert_eq!(recovered.disposition, SemanticModelMatchDisposition::Unique);
            assert_eq!(source.probes[1].load(Ordering::Relaxed), before_name + 1);
            let before = source.probes[2].load(Ordering::Relaxed);
            let (symbols, open) = overlay.symbols_with_id("type.widget");
            assert!(symbols.iter().any(|symbol| symbol.language == "rust"));
            assert_eq!(open, None);
            assert!(source.probes[2].load(Ordering::Relaxed) > before);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14073: JVM-only filtering lost operational and C# content openness"
    )]
    fn catalog_open_language_fences_distinguish_content_from_operations() {
        use brokk_bifrost_store::analyzer::store::active_models::FamilyRows;
        let csharp = FamilyOpen::content("C# callable surface incomplete", &["csharp"]);
        let java = FamilyOpen::content("Java content incomplete", &["java"]);
        let operational = FamilyOpen::jvm("catalog read failed");
        let cancelled = FamilyOpen::jvm_cancelled();
        // Explicit expected coverage, including a non-JVM declared content fence.
        for (language, csharp_open, java_open) in [
            ("rust", false, false),
            ("go", false, false),
            ("java", false, true),
            ("kotlin", false, false),
            ("scala", false, false),
            ("csharp", true, false),
            ("python", false, false),
        ] {
            for (open, expected) in [
                (operational, true),
                (cancelled, true),
                (csharp, csharp_open),
                (java, java_open),
            ] {
                let rows = FamilyRows {
                    rows: (),
                    jvm_open: Some(open),
                };
                assert_eq!(
                    rows.open_for_language(language),
                    expected.then_some(open),
                    "{language}: {open:?}"
                );
            }
            assert_eq!(FamilyRows::complete(()).open_for_language(language), None);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: relation and search hydration panicked when a bound JVM reader opened"
    )]
    fn bound_reader_open_is_incomplete() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        for statement in [
            statements::OVERLAY_RELATIONS_TO,
            statements::TYPES_BY_IDS,
            statements::MEMBER_IDS_BY_OWNERS,
        ] {
            let (mut active, _fixture_reader) = mixed_active(false, false);
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(None)
                .unwrap();
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(None)
                .unwrap();
            let reader = _fixture_reader.current();
            {
                let installed_source: Option<
                    Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
                > = Some(Arc::new(LaterOpenSource { reader, statement }));
                Arc::get_mut(&mut active)
                    .unwrap()
                    .install_request_source(installed_source)
                    .unwrap();
            };
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let source = row_entry_points::RowOverlay::new(
                &analyzer,
                &active,
                Vec::new(),
                Vec::new(),
                None,
                &[],
            );
            if statement == statements::OVERLAY_RELATIONS_TO {
                assert!(source.relations_to("widget").1.is_some());
            } else if statement == statements::TYPES_BY_IDS {
                assert!(source.relations_from("widget").1.is_some());
            } else {
                let patterns = crate::analyzer::SearchSymbolPatternBatch::compile(
                    vec![".*".into()],
                    false,
                    None,
                );
                assert!(!source.search_symbols(&patterns, None, None).1);
            }
        }
    }

    #[derive(Debug)]
    struct OpenSource;

    impl RequestRowReaderSource for OpenSource {
        fn jvm_reader(
            &self,
            _activation: &ResolvedActiveSemanticModels,
        ) -> Result<RequestRowReader, FamilyOpen> {
            Err(FamilyOpen::jvm("request source unavailable"))
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18698: JS summary census read an unrelated failed JVM shard"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#18936: summary owner spellings read an unrelated failed JVM shard, so JS/Ruby procedure-summary lookups returned FamilyOpen"
    )]
    fn javascript_summary_census_skips_open_jvm_shards() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let _languages = neutral_catalog_languages();
        let (mut models, _reader) = mixed_active_edited(false, false, |source, version| {
            let javascript = version == "1.0.0";
            source["schema_version"] = json!(5);
            source["pack_id"] = json!(if javascript {
                "test.js.census"
            } else {
                "test.java.census"
            });
            source["language"] = json!(if javascript { "javascript" } else { "java" });
            source["ecosystem"] = json!(if javascript { "npm" } else { "maven" });
            source["compatibility"] = json!({"bifrost": ">=0.12.0, <1.0.0", "toolchains": []});
            source["shards"][0]["activation"] = json!([{}]);
            // A synthetic summary carries no reviewed pack content, so this
            // regression stays in the public crate instead of reading the
            // private repository-root fixture corpus.
            source["shards"][0]["payload"] = json!({
                "kind": "procedure_summaries",
                "summaries": [{
                    "id": "summary.javascript.string.trim",
                    "target": {
                        "path": "ecma-262",
                        "symbol": "String.trim()",
                        "has_receiver": true,
                        "parameter_count": 0
                    },
                    "completeness": "complete",
                    "transfers": [{
                        "input": {"kind": "receiver"},
                        "exit_kind": "normal",
                        "output": {"kind": "normal_return"}
                    }]
                }]
            });
        });
        let failing = Arc::new(CountingSource {
            calls: AtomicUsize::new(0),
            reader: None,
        });
        Arc::get_mut(&mut models)
            .unwrap()
            .install_request_source(Some(failing.clone()))
            .unwrap();
        assert_eq!(
            models
                .procedure_summary_owner_spellings("javascript", "String")
                .unwrap(),
            ["String"]
        );
        let mut members = Vec::new();
        models
            .visit_procedure_summary_targets_for_language("javascript", |_, language, targets| {
                assert_eq!(language, "javascript");
                members.extend(targets.map(|(_, target)| target.symbol.clone()));
            })
            .unwrap();
        assert!(
            members.iter().any(|member| member == "String.trim()"),
            "{members:?}"
        );
        let key = crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
            "javascript",
            "String",
            "trim",
            true,
            0,
        );
        let matched = models.procedure_summaries_for_member(key);
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Unique);
        assert_eq!(matched.records.len(), 1);
        assert_eq!(failing.calls.load(Ordering::Relaxed), 0);
        let jvm = crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
            "java", "String", "trim", true, 0,
        );
        assert!(matches!(
            models.procedure_summaries_for_member(jvm).disposition,
            SemanticModelMatchDisposition::Open(_)
        ));
        assert!(
            models
                .visit_procedure_summary_targets_for_language("java", |_, _, _| {})
                .is_err()
        );
        assert!(failing.calls.load(Ordering::Relaxed) > 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18936: Ruby member-domain reads used every realm's row owners, so an unavailable JVM reader opened Ruby summary lookups"
    )]
    fn ruby_summary_member_domains_skip_open_jvm_shards() {
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        let _languages =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Ruby]);
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/ruby-member-domains.json"
        )))
        .unwrap();
        source["shards"][0]["payload"]["members"]
            .as_array_mut()
            .unwrap()
            .retain(|member| member["id"] != "m.mustache-class-render");
        let summaries = source["shards"][1]["payload"]["summaries"]
            .as_array_mut()
            .unwrap();
        summaries.retain(|summary| summary["id"] != "summary.mustache-class-render");
        summaries
            .iter_mut()
            .find(|summary| summary["id"] == "summary.mustache-instance-render")
            .unwrap()["target"]["symbol"] = json!("Mustache.render");
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, reader) = catalog_fixture_active(&[pack], "ruby-summary-realm");
        let mut rows = metadata_only_active(&decoded, &reader);
        let key = crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
            "ruby", "Mustache", "render", true, 2,
        )
        .with_ruby_member_domain(Some(false))
        .with_ruby_workspace_domains(
            crate::analyzer::semantic_model::RubyWorkspaceMemberDomains::Empty,
        );
        let healthy = rows.procedure_summaries_for_member(key);
        assert_eq!(healthy.disposition, SemanticModelMatchDisposition::Unique);
        assert_eq!(healthy.records.len(), 1);
        Arc::get_mut(&mut rows)
            .unwrap()
            .install_request_source(Some(Arc::new(OpenSource)))
            .unwrap();
        let failed_jvm = rows.procedure_summaries_for_member(key);
        assert_eq!(failed_jvm.disposition, healthy.disposition);
        assert_eq!(failed_jvm.records.len(), healthy.records.len());
        assert_eq!(
            failed_jvm.records[0].record.target.symbol,
            healthy.records[0].record.target.symbol
        );
    }

    #[test]
    fn kotlin_summary_resolves_java_extracted_owner_alias() {
        use crate::analyzer::semantic_model::{
            ArtifactExtraction, ArtifactExtractionKind, AuthoredSemanticModelPack, CompilerOptions,
            SourceFormat, compile_pack, compile_source,
        };
        let _languages = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            Language::Java,
            Language::Kotlin,
        ]);
        let mut java: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut java);
        let mut java: AuthoredSemanticModelPack = serde_json::from_value(java).unwrap();
        java.extraction = Some(ArtifactExtraction::single(
            ArtifactExtractionKind::JavaClassJar,
            &"a".repeat(64),
        ));
        let java = compile_pack(&java, &CompilerOptions::default()).unwrap();
        let mut kotlin: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/procedure-summaries-v1.json"
        )))
        .unwrap();
        kotlin["pack_id"] = json!("test.kotlin.summary.realm");
        kotlin["language"] = json!("kotlin");
        kotlin["ecosystem"] = json!("maven");
        kotlin["shards"][0]["activation"] = json!([{}]);
        kotlin["shards"][0]["payload"]["summaries"] = json!([{
            "id": "summary.widget.trim",
            "target": {
                "path": "com/acme/Widget.class",
                "symbol": "com.acme.Widget.trim()",
                "has_receiver": true,
                "parameter_count": 0
            },
            "completeness": "complete",
            "transfers": []
        }]);
        let kotlin = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&kotlin).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, reader) =
            catalog_fixture_active(&[java, kotlin], "jvm-cross-language-summary");
        let rows = metadata_only_active(&decoded, &reader);
        let key = crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
            "kotlin",
            "com.acme.LegacyWidget",
            "trim",
            true,
            0,
        );
        let matched = rows.procedure_summaries_for_member(key);
        assert_eq!(matched.disposition, SemanticModelMatchDisposition::Unique);
        assert_eq!(matched.records.len(), 1);
        assert_eq!(
            matched.records[0].record.target.symbol,
            "com.acme.Widget.trim()"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18364: selected provider answers ignored refused JVM rows and empty activations skipped request admission"
    )]
    fn selected_provider_refusal_and_realm_isolation() {
        use brokk_bifrost_resolution_api::active_models::{
            external_member_identity_of_record, owner_provider_members, provider_hierarchy_owners,
            selected_external_descriptor,
        };
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        use std::sync::atomic::Ordering;
        let _languages = neutral_catalog_languages();
        let (mut models, fixture) = mixed_active_edited(false, false, |source, version| {
            if version == "1.0.0" {
                source["pack_id"] = json!("acme.widget.rust");
                source["language"] = json!("rust");
                source["ecosystem"] = json!("cargo");
            }
        });
        let rust_pack = models.shards[0].manifest.semantic_sha256.clone();
        let java_pack = models.shards[1].manifest.semantic_sha256.clone();
        let record = "member.widget.create";
        let owner = "com.acme.Widget";
        let mut identities = Vec::new();
        for (language, pack) in [("rust", &rust_pack), ("java", &java_pack)] {
            let realm = brokk_bifrost_core::analyzer::model::semantic_pack_realm(language);
            let unscoped = models
                .all_type_records_named(owner)
                .rows
                .filter(|row| {
                    brokk_bifrost_core::analyzer::model::semantic_pack_realm(
                        &row.shard.manifest.language,
                    ) == realm
                })
                .map(|row| {
                    (
                        row.shard.manifest.semantic_sha256.clone(),
                        row.record.id.clone(),
                    )
                })
                .collect::<Vec<_>>();
            let scoped = models
                .all_type_records_named_in_family(owner, language)
                .rows
                .map(|row| {
                    (
                        row.shard.manifest.semantic_sha256.clone(),
                        row.record.id.clone(),
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(scoped, unscoped);
            let identity =
                external_member_identity_of_record(&models, owner, pack, record, language)
                    .unwrap()
                    .expect("fixture has selected member");
            assert_eq!(
                selected_external_descriptor(&models, &identity, language).unwrap(),
                Some((pack.clone(), record.into()))
            );
            identities.push(identity);
        }
        let rust_owner = models
            .all_type_records_named_in_family(owner, "rust")
            .rows
            .next()
            .unwrap();
        let members = owner_provider_members(&models, &rust_owner).unwrap();
        let counter = Arc::new(CountingSource {
            calls: std::sync::atomic::AtomicUsize::new(0),
            reader: None,
        });
        Arc::get_mut(&mut models)
            .unwrap()
            .install_request_source(Some(counter.clone()))
            .unwrap();
        assert_eq!(
            external_member_identity_of_record(&models, owner, &rust_pack, record, "rust").unwrap(),
            Some(identities[0].clone())
        );
        assert_eq!(
            selected_external_descriptor(&models, &identities[0], "rust").unwrap(),
            Some((rust_pack, record.into()))
        );
        assert_eq!(counter.calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            owner_provider_members(&models, &rust_owner).unwrap(),
            members
        );
        assert!(selected_external_descriptor(&models, &identities[1], "java").is_err());
        let mut absent = identities[1].clone();
        absent.owner.provider_id = "missing-provider".into();
        assert!(selected_external_descriptor(&models, &absent, "java").is_err());
        assert!(
            external_member_identity_of_record(&models, owner, &java_pack, record, "java").is_err()
        );
        assert!(
            external_member_identity_of_record(&models, owner, "missing-pack", record, "java")
                .is_err()
        );
        assert!(provider_hierarchy_owners(&models, "missing-provider", "missing", "java").is_err());
        Arc::get_mut(&mut models)
            .unwrap()
            .install_request_source(Some(Arc::new(LaterOpenSource {
                reader: fixture.current(),
                statement: statements::TYPES_BY_NAME,
            })))
            .unwrap();
        assert!(selected_external_descriptor(&models, &identities[1], "java").is_err());
        assert!(selected_external_descriptor(&models, &absent, "java").is_err());
        assert!(
            external_member_identity_of_record(&models, owner, &java_pack, record, "java").is_err()
        );
        assert!(
            external_member_identity_of_record(&models, owner, "missing-pack", record, "java")
                .is_err()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18364: decoded provider selection returned before a row-backed JVM owner refusal"
    )]
    fn decoded_selected_provider_does_not_outrank_open() {
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        use brokk_bifrost_resolution_api::active_models::{
            external_member_identity_of_record, owner_provider_members,
            selected_external_descriptor,
        };
        let _languages = neutral_catalog_languages();
        let (mut models, _) = mixed_active(false, false);
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        source["version"] = json!("1.0.0");
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, _) = catalog_fixture_active(&[pack], "18364-decoded");
        let models_mut = Arc::get_mut(&mut models).unwrap();
        Arc::get_mut(&mut models_mut.shards[0]).unwrap().decoded =
            decoded.shards[0].decoded.clone();
        models_mut.indexes = MatcherIndexes::build(
            &models_mut.shards,
            SemanticModelRuntimeLimits::default(),
            &CancellationToken::new(),
            &mut models_mut.activation_report().clone(),
        )
        .unwrap();
        let digest = models.shards[0].manifest.semantic_sha256.clone();
        let identity = external_member_identity_of_record(
            &models,
            "com.acme.Widget",
            &digest,
            "member.widget.create",
            "java",
        )
        .unwrap()
        .unwrap();
        let owner = models
            .all_type_records_named_in_family("com.acme.Widget", "java")
            .rows
            .find(|owner| owner.shard.manifest.semantic_sha256 == digest)
            .unwrap();
        let before = owner_provider_members(&models, &owner).unwrap();
        Arc::get_mut(&mut models)
            .unwrap()
            .install_request_source(Some(Arc::new(OpenSource)))
            .unwrap();
        assert!(selected_external_descriptor(&models, &identity, "java").is_err());
        assert!(
            external_member_identity_of_record(
                &models,
                "com.acme.Widget",
                &digest,
                "member.widget.create",
                "java"
            )
            .is_err()
        );
        assert_eq!(owner_provider_members(&models, &owner).unwrap(), before);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18364: empty activation skipped a refused JVM request source"
    )]
    fn empty_activation_request_binding_is_realm_scoped() {
        use std::sync::atomic::Ordering;
        let _languages = neutral_catalog_languages();
        let counter = Arc::new(CountingSource {
            calls: std::sync::atomic::AtomicUsize::new(0),
            reader: None,
        });
        let mut models = active(Vec::new());
        models
            .install_request_source(Some(counter.clone()))
            .unwrap();
        let models = Arc::new(models);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            &models,
            &CancellationToken::new(),
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let reference = TypeRef::Named {
            name: "com.acme.Widget".into(),
            arguments: Vec::new(),
            nullable: false,
        };
        let selection = ModelProviderSelection::new([]);
        assert!(
            overlay
                .model_selected_groups("rust", &reference, &selection, &CancellationToken::new())
                .unwrap()
                .is_empty()
        );
        assert_eq!(counter.calls.load(Ordering::Relaxed), 0);
        assert!(
            overlay
                .model_selected_groups("java", &reference, &selection, &CancellationToken::new())
                .is_err()
        );
        assert_eq!(counter.calls.load(Ordering::Relaxed), 1);
        // The descriptor and its inverse skip row questions on an empty
        // activation, so they must ask the request owner directly.
        use crate::analyzer::resolution::{ExternalMemberIdentity, ExternalOwnerIdentity};
        use brokk_bifrost_resolution_api::active_models::{
            external_member_identity_of_record, selected_external_descriptor,
        };
        let selected = ExternalMemberIdentity {
            owner: ExternalOwnerIdentity {
                provider_id: "provider".into(),
                owner_fqn: "com.acme.Widget".into(),
            },
            hidden_owner_record_id: None,
            hidden_visible_lookup: None,
            ordinal: 0,
        };
        assert_eq!(
            selected_external_descriptor(&models, &selected, "rust").unwrap(),
            None
        );
        assert_eq!(
            external_member_identity_of_record(&models, "com.acme.Widget", "pack", "m", "rust")
                .unwrap(),
            None
        );
        assert_eq!(counter.calls.load(Ordering::Relaxed), 1);
        assert!(selected_external_descriptor(&models, &selected, "java").is_err());
        assert!(
            external_member_identity_of_record(&models, "com.acme.Widget", "pack", "m", "java")
                .is_err()
        );
        assert_eq!(counter.calls.load(Ordering::Relaxed), 3);

        // A clean empty activation makes one JVM admission;
        // a non-JVM question never acquires that source.
        let (_, fixture) = mixed_active(false, false);
        let clean = Arc::new(CountingSource {
            calls: std::sync::atomic::AtomicUsize::new(0),
            reader: Some(fixture.current()),
        });
        let mut empty = active(Vec::new());
        empty.install_request_source(Some(clean.clone())).unwrap();
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            &Arc::new(empty),
            &CancellationToken::new(),
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert!(
            overlay
                .model_selected_groups("rust", &reference, &selection, &CancellationToken::new())
                .unwrap()
                .is_empty()
        );
        assert_eq!(clean.calls.load(Ordering::Relaxed), 0);
        assert!(
            overlay
                .model_selected_groups("java", &reference, &selection, &CancellationToken::new())
                .unwrap()
                .is_empty()
        );
        assert_eq!(clean.calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16490: Python contract agreement incorrectly depended on the JVM request reader"
    )]
    fn python_join_ignores_unrelated_open_jvm_reader() {
        let _languages = neutral_catalog_languages();
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        source["schema_version"] =
            json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
        source["compatibility"] = json!({});
        source["shards"][0]["activation"] = json!([{}]);
        let mut packs = Vec::new();
        for (id, language) in [
            ("fixture.py.join-a", "python"),
            ("fixture.py.join-b", "python"),
            ("fixture.jvm.unrelated", "java"),
        ] {
            source["pack_id"] = json!(id);
            source["language"] = json!(language);
            source["ecosystem"] = json!(if language == "python" {
                "pypi"
            } else {
                "maven"
            });
            source["shards"][0]["payload"] = json!({"kind":"declaration_facts", "types":[{
                "id":"type.widget", "name":"pkg.Widget", "type_kind":"class", "visibility":"public",
                "runtime_bases":[], "locator":{"kind":"artifact", "path":"widget.pyi", "symbol":"pkg.Widget"}
            }], "members":[]});
            if language != "python" {
                source["shards"][0]["payload"]["types"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("runtime_bases");
            }
            packs.push(
                compile_source(
                    SourceFormat::Json,
                    &serde_json::to_vec(&source).unwrap(),
                    &CompilerOptions::default(),
                )
                .unwrap(),
            );
        }
        let (original, reader) = catalog_fixture_active(&packs, "python-join-open-jvm");
        let mut mixed = active(
            original
                .shards
                .iter()
                .map(|shard| ActiveSemanticModelShard {
                    metadata: Arc::clone(&shard.metadata),
                    decoded: None,
                })
                .collect(),
        );
        mixed.source_reader = Some(Arc::new(reader));
        mixed
            .install_request_source(Some(Arc::new(OpenSource)))
            .unwrap();
        let active = Arc::new(mixed);
        let directory = TempDir::new().unwrap();
        let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
            directory.path(),
            Language::Python,
        )));
        // Bind the request owner and prove that the unrelated JVM side is open.
        let posting = active.all_type_records_with_id("type.widget");
        assert!(posting.open_for_language("jvm").is_some());
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        let (candidates, open) = overlay.symbols_with_id("type.widget");
        assert!(open.is_some());
        assert!(
            candidates.iter().any(|symbol| symbol.language == "python"),
            "{candidates:?}"
        );
        let reads = composition::RowCompositionReads::new(&active, &[], &[]);
        let composed = reads
            .compose_group(
                &analyzer,
                &composition::CompositionGroupKey {
                    language: "python".into(),
                    module_namespace: false,
                    identity: "pkg.Widget".into(),
                },
            )
            .unwrap();
        let symbols = composed.symbols;
        assert_eq!(symbols.len(), 1, "{symbols:#?}");
        let identity = symbols[0].composed_identity();
        assert!(!identity.ambiguous, "{symbols:#?}");
        assert_eq!(identity.contributors.len(), 1, "{identity:#?}");
    }

    #[test]
    fn open_split_question_is_not_retained() {
        let (mut active, _fixture_reader) = mixed_active(false, true);
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(Some(Arc::new(OpenSource)))
            .unwrap();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let source = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        // The dot-boundary split questions run even when the request-owned JVM
        // reader is open. Their openness must reach the lookup disposition.
        let (_, open) = source.symbols_named("com.acme.Widget.Missing");
        assert_eq!(open, Some(FamilyOpen::jvm("request source unavailable")));
        let discovery = cache
            .region_stats()
            .into_iter()
            .find(|(name, _)| *name == "store.composition-discovery")
            .unwrap();
        assert_eq!(discovery.1.entries, 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: conformance panicked when relation origins failed after complete symbols"
    )]
    fn conformance_reports_a_late_relation_read_failure() {
        let _languages = neutral_catalog_languages();
        use brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::statements;
        let (mut active, _fixture_reader) = mixed_active(false, true);
        let reader = _fixture_reader.current();
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(Some(Arc::new(LaterOpenSource {
                reader,
                statement: statements::RELATION_ORIGINS,
            })))
            .unwrap();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let fixture = serde_json::from_value(json!({"schema_version": 1})).unwrap();
        let report = run_semantic_model_conformance(
            &analyzer,
            &active,
            &fixture,
            &CancellationToken::new(),
            128,
            &RetentionBudget::for_tests(),
        );
        assert!(!report.complete);
        assert!(!report.passed);
        assert_eq!(report.checked_assertions, 0);
        assert_eq!(report.failures, ["relation enumeration is incomplete"]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: conformance enumerated relations after an open symbol read and panicked"
    )]
    fn conformance_stops_before_relations_when_symbols_are_incomplete() {
        let (mut active, _fixture_reader) = mixed_active(false, true);
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(Some(Arc::new(OpenSource)))
            .unwrap();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let fixture = serde_json::from_value(json!({"schema_version": 1})).unwrap();
        let report = run_semantic_model_conformance(
            &analyzer,
            &active,
            &fixture,
            &CancellationToken::new(),
            128,
            &RetentionBudget::for_tests(),
        );
        assert!(!report.complete);
        assert!(!report.passed);
        assert_eq!(report.checked_assertions, 0);
        assert_eq!(report.failures, ["symbol enumeration is incomplete"]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: search panicked on an open JVM part instead of reporting an incomplete answer"
    )]
    fn open_request_search_and_enumeration_are_incomplete() {
        let (mut active, _fixture_reader) = mixed_active(false, true);
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(OpenSource));
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let source = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        assert!(!source.search_symbols(&patterns, None, None).1);
        assert!(!source.symbols(None).1);
        assert!(!source.groups(None).2);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13064: row-source failure became an empty trait competitor set after discovery was considered complete"
    )]
    fn trait_nomination_failure_is_not_an_empty_competitor_set() {
        use crate::analyzer::i_analyzer::AnalyzerQueryScope;
        // The mixed catalog has Java rows beside the Rust trait; the #14062
        // callable-family hook resolves support for both languages.
        let _languages = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
            Language::Java,
            Language::Rust,
        ]);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let (mut active, _fixture_reader) = mixed_active_edited(false, false, |source, version| {
            if version == "1.0.0" {
                source["language"] = json!("rust");
                source["ecosystem"] = json!("cargo");
                source["compatibility"]["toolchains"] = json!([]);
                source["shards"][0]["activation"] = json!([{}]);
                source["shards"][0]["payload"] = json!({
                    "kind": "declaration_facts",
                    "types": [{
                        "id": "type.rust_trait", "name": "rust.Trait",
                        "type_kind": "trait", "visibility": "public",
                        "locator": {"kind": "artifact", "path": "trait.rs",
                            "symbol": "rust.Trait"}
                    }],
                    "members": [{
                        "id": "member.rust_trait.m", "owner": "type.rust_trait",
                        "name": "m", "member_kind": "method", "visibility": "public",
                        "signature": {"parameters": []},
                        "locator": {"kind": "artifact", "path": "trait.rs", "symbol": "m"}
                    }],
                    "relations": []
                });
            }
        });
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(Some(Arc::new(OpenSource)))
            .unwrap();
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            &active,
            &CancellationToken::new(),
            u64::MAX,
            &crate::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        // The unrelated JVM request reader is unavailable; Rust's activation
        // reader is still complete and must certify the empty Rust answer.
        assert!(
            overlay
                .trait_owners_with_callable_member("missing")
                .unwrap()
                .is_empty()
        );
        let memo = <super::super::ModeledTraitOwnersMemo as brokk_bifrost_core::domain_memo::DomainMemo>::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1 << 20),
        );
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        for _ in 0..2 {
            assert!(
                memo.owners(&overlay, &analyzer, "missing")
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(scope.captured_read_incompleteness().is_empty());
        // Both row families and the overlay come from one selected publication.
        // A synthetic overlay with this row source would record a different
        // Models key and violate the composition read-ledger contract.
        let mut cold_keys = None;
        for _ in 0..2 {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let (owners, receipt) = crate::analyzer::capture_query_reads(&analyzer, || {
                memo.owners(&overlay, &analyzer, "m")
            });
            let owners = owners.unwrap();
            assert_eq!(
                owners
                    .iter()
                    .map(|owner| owner.qualified_name.as_str())
                    .collect::<Vec<_>>(),
                vec!["rust.Trait"]
            );
            let keys = receipt.keys();
            assert!(keys.contains(&crate::analyzer::ReadKey::Models(
                crate::analyzer::semantic::StableDigest::sha256(overlay.active_model_set_hash()),
            )));
            if let Some(cold_keys) = &cold_keys {
                assert_eq!(&keys, cold_keys);
            } else {
                cold_keys = Some(keys);
            }
            assert!(scope.captured_read_incompleteness().is_empty());
        }
        // Inject the row reader's typed incomplete result at each acquisition
        // boundary; lost immutable storage deliberately has no recovery path.
        let open = FamilyOpen::jvm("injected incomplete nomination rows");
        let failed = || SemanticModelOverlayMatch {
            records: Vec::new(),
            disposition: SemanticModelOverlayDisposition::Open(open),
        };
        assert_eq!(
            SemanticModelOverlay::trait_owners_from_rows("m", failed(), |_| unreachable!()),
            Err(open)
        );
        let mut member = super::super::test_support::class("rust.Trait.m", "rust");
        member.kind = SemanticModelSymbolKind::Method;
        member.name = "m".into();
        member.owner_id = Some("rust.Trait".into());
        let members = SemanticModelOverlayMatch {
            records: vec![Arc::new(member)],
            disposition: SemanticModelOverlayDisposition::Unique,
        };
        assert_eq!(
            SemanticModelOverlay::trait_owners_from_rows("m", members, |_| failed()),
            Err(open)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22647: exact spelling lookup copied and sorted every sibling of a matching member"
    )]
    fn exact_member_projection_preserves_collisions_order_and_open_reads() {
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        let _languages = neutral_catalog_languages();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        let members = source["shards"][0]["payload"]["members"]
            .as_array_mut()
            .unwrap();
        for index in 0..128 {
            let mut sibling = members[0].clone();
            sibling["id"] = json!(format!("member.widget.other{index}"));
            sibling["name"] = json!(format!("other{index}"));
            sibling["locator"]["symbol"] = json!(format!("other{index}(java.lang.String)"));
            if index == 0 {
                sibling["aliases"] = json!(["create", "construct"]);
            }
            members.push(sibling);
        }
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, reader) = catalog_fixture_active(&[pack], "member-projection");
        let build = |active: &Arc<ResolvedActiveSemanticModels>| {
            SemanticModelOverlay::build(
                &analyzer,
                active,
                &CancellationToken::new(),
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap()
        };
        let oracle = build(&decoded);
        let mut rows = build(&metadata_only_active(&decoded, &reader));
        Arc::make_mut(rows.row_source.as_mut().unwrap()).cache = Some(
            brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
                &crate::retention_budget::RetentionBudget::for_tests(),
            ),
        );
        let observe = |overlay: &SemanticModelOverlay, name: &str| {
            let scope =
                crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let (answer, receipt) =
                crate::analyzer::capture_query_reads(&analyzer, || overlay.symbols_named(name));
            (answer, receipt.keys(), scope.captured_read_incompleteness())
        };
        let named = oracle.symbols_named("create");
        let qualified = &named
            .records
            .iter()
            .find(|s| s.name == "create")
            .unwrap()
            .qualified_name;
        for (name, count) in [
            ("create", 2),
            (qualified.as_str(), 1),
            ("other0", 1),
            ("construct", 1),
            ("Create", 0),
        ] {
            let expected = oracle.symbols_named(name);
            assert_eq!(expected.records.len(), count, "{name}");
            let (cold, keys, reasons) = observe(&rows, name);
            let (warm, replay, repeated) = observe(&rows, name);
            assert_eq!(keys, replay, "{name}");
            assert_eq!(reasons, repeated, "{name}");
            assert!(reasons.is_empty(), "{name}: {reasons:?}");
            for actual in [cold, warm] {
                assert_eq!(actual.disposition, expected.disposition, "{name}");
                assert_eq!(actual.records, expected.records, "{name}");
            }
        }

        let (mut active, _reader) = mixed_active(false, false);
        Arc::get_mut(&mut active)
            .unwrap()
            .install_request_source(Some(Arc::new(OpenSource)))
            .unwrap();
        let open = build(&active);
        let (first, keys, reasons) = observe(&open, "create");
        let (second, replay, repeated) = observe(&open, "create");
        assert!(matches!(
            first.disposition,
            SemanticModelOverlayDisposition::Open(_)
        ));
        assert_eq!(first.disposition, second.disposition);
        assert_eq!(first.records, second.records);
        assert_eq!(keys, replay);
        assert!(!reasons.is_empty());
        assert_eq!(reasons, repeated);
    }

    fn trait_fixture_pack(
        label: &str,
        owners: &[(&str, &str, &str, &[&str])],
        members: &[&str],
    ) -> CompiledSemanticModelPack {
        use crate::analyzer::semantic_model::{
            ArtifactExtraction, ArtifactExtractionKind, AuthoredSemanticModelPack, CompilerOptions,
            SEMANTIC_MODEL_SCHEMA_VERSION, compile_pack,
        };
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        source["schema_version"] = json!(SEMANTIC_MODEL_SCHEMA_VERSION);
        source["compatibility"] = json!({"toolchains": []});
        source["pack_id"] = json!(format!("fixture.{label}"));
        source["language"] = json!("rust");
        source["ecosystem"] = json!("cargo");
        source["shards"][0]["activation"] = json!([{}]);
        let types = owners
            .iter()
            .map(|(id, name, kind, aliases)| {
                json!({
                    "id": id, "name": name, "type_kind": kind, "aliases": aliases,
                    "visibility": "public",
                    "locator": {"kind":"artifact", "path":"lib.rs", "symbol":name}
                })
            })
            .collect::<Vec<_>>();
        let methods = members.iter().map(|owner| json!({
            "id": format!("member.{owner}"), "owner": owner, "name": "clone",
            "member_kind":"method", "visibility":"public", "signature":{"parameters":[]},
            "locator":{"kind":"artifact", "path":"lib.rs", "symbol":format!("{owner}.clone")}
        })).collect::<Vec<_>>();
        source["shards"][0]["payload"] = json!({
            "kind":"declaration_facts", "types":types, "members":methods, "relations":[]
        });
        let mut pack: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
        if label == "artifact" {
            pack.extraction = Some(ArtifactExtraction::single(
                ArtifactExtractionKind::RustdocJson,
                &"a".repeat(64),
            ));
        }
        compile_pack(&pack, &CompilerOptions::default()).unwrap()
    }

    fn full_clone_owners(overlay: &SemanticModelOverlay) -> Vec<Arc<SemanticModelSymbol>> {
        SemanticModelOverlay::trait_owners_from_rows(
            "clone",
            overlay.symbols_named_in_family("clone", "rust", SemanticModelNamespace::Unknown),
            |id| overlay.symbols_with_id_in_family(id, "rust"),
        )
        .unwrap()
    }

    #[test]
    fn closed_trait_groups_preserve_rewrites_disconnected_ids_and_orphans() {
        use super::super::test_support::{class, method};
        use brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget;
        let _languages = neutral_catalog_languages();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
        let packs = [
            trait_fixture_pack(
                "curated",
                &[
                    ("type.entry", "rust.Entry", "struct", &[]),
                    ("type.shared", "rust.Shared", "struct", &[]),
                    ("type.decoded", "rust.Stored", "enum", &[]),
                    ("type.path", "rust.Path", "module", &[]),
                    ("type.pair", "rust.Pair", "struct", &[]),
                ],
                &[
                    "type.entry",
                    "type.shared",
                    "type.decoded",
                    "type.path",
                    "type.pair",
                ],
            ),
            trait_fixture_pack(
                "incoming",
                &[
                    ("type.middle", "rust.Middle", "struct", &["rust.Entry"]),
                    ("type.shared", "rust.Disconnected", "trait", &[]),
                    ("type.partner", "rust.Partner", "enum", &["rust.Pair"]),
                ],
                &[],
            ),
            trait_fixture_pack(
                "artifact",
                &[
                    (
                        "type.published",
                        "rust.Published",
                        "trait",
                        &["rust.Middle"],
                    ),
                    ("type.namespace", "rust.Path", "trait", &[]),
                ],
                &[],
            ),
        ];
        let (decoded, reader) = catalog_fixture_active(&packs, "closed-groups");
        let active = metadata_only_active(&decoded, &reader);
        let build = || {
            let budget = crate::retention_budget::RetentionBudget::for_tests();
            let mut overlay = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &CancellationToken::new(),
                u64::MAX,
                &budget,
            )
            .unwrap();
            let mut generated = class("rust.Generated", "rust");
            generated.kind = SemanticModelSymbolKind::Trait;
            let mut orphan = class("rust.Orphan", "rust");
            orphan.kind = SemanticModelSymbolKind::Trait;
            let extra = vec![
                method(&orphan, "member.orphan", "clone", None),
                method(&generated, "member.generated", "clone", None),
                generated,
            ];
            let mut competitor = class("rust.Decoded", "rust");
            competitor.id = "type.decoded".into();
            competitor.kind = SemanticModelSymbolKind::Trait;
            for owner in [orphan, competitor] {
                overlay
                    .symbols_by_id
                    .entry(owner.id.clone())
                    .or_default()
                    .push(overlay.symbols.len());
                overlay.symbols.push(Arc::new(owner));
            }
            overlay.row_source = Some(Arc::new(row_entry_points::RowOverlay::new(
                &analyzer,
                &active,
                extra,
                Vec::new(),
                Some(SemanticCompositionCacheBudget::new(&budget)),
                &[],
            )));
            overlay
        };
        let oracle = build();
        let expected = full_clone_owners(&oracle);
        let ids = expected
            .iter()
            .map(|s| s.id.as_str())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            ids,
            BTreeSet::from([
                "type.published",
                "type.shared",
                "type.decoded",
                "type.rust.Generated",
                "type.rust.Orphan",
            ])
        );
        let all = oracle.symbols_named("clone").records;
        assert!(all.iter().any(
            |s| s.id == "member.type.entry" && s.owner_id.as_deref() == Some("type.published")
        ));
        for general_first in [false, true] {
            let overlay = build();
            if general_first {
                assert_eq!(overlay.symbols_named("clone").records, all);
            }
            for _ in 0..2 {
                assert_eq!(
                    overlay.trait_owners_with_callable_member("clone").unwrap(),
                    expected
                );
            }
            assert_eq!(overlay.symbols_named("clone").records, all);
            assert_eq!(full_clone_owners(&overlay), expected);
        }
    }

    #[test]
    fn rust_trait_pruning_bounds_hydration_replays_reads_and_propagates_open() {
        use crate::analyzer::semantic_model::catalog as cat;
        use crate::analyzer::store::model_catalog::ActivationCatalogReader;
        use brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget;
        use brokk_bifrost_store::analyzer::store::active_models::CatalogShardRowIdentity;
        use brokk_bifrost_store_api::model_catalog::{
            CatalogParam, CatalogReadError, CatalogRowError,
        };
        use std::sync::Mutex;

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Phase {
            Discovery,
            Closure,
            Composition,
            Owner,
        }
        #[derive(Default)]
        struct Trace {
            fail: Option<Phase>,
            cancel: bool,
            choice_groups: usize,
            group_queries: Vec<String>,
            owners: Vec<String>,
        }
        struct Reader {
            inner: Arc<cat::CatalogRuntimeSourceReader>,
            trace: Arc<Mutex<Trace>>,
        }
        impl CatalogRowReader for Reader {
            fn row_error(&self, op: &'static str, error: CatalogRowError) -> CatalogReadError {
                self.inner.row_error(op, error)
            }

            fn owned_rows(
                &self,
                sql: &str,
                params: &[(&str, CatalogParam<'_>)],
                token: &CancellationToken,
            ) -> Result<OwnedCatalogRows, CatalogReadError> {
                let matches = |query: &str| sql.contains(query.trim_end().trim_end_matches(';'));
                let mut trace = self.trace.lock().unwrap();
                let mut phase = None;
                for &(key, param) in params {
                    let CatalogParam::Text(value) = param else {
                        continue;
                    };
                    match key {
                        ":name" if value == "clone" => phase = Some(Phase::Discovery),
                        ":groups" => {
                            trace.group_queries.push(value.to_owned());
                            // Discovery canonicalization asks for the canonical seed
                            // "rust.Choice" once; the second request is pruning closure.
                            if value.contains("rust.Choice") {
                                trace.choice_groups += 1;
                                if trace.choice_groups == 2 {
                                    phase = Some(Phase::Closure);
                                }
                            }
                        }
                        ":owner_ids" if matches(questions::MEMBER_IDS_BY_OWNERS) => {
                            trace
                                .owners
                                .extend(serde_json::from_str::<Vec<String>>(value).unwrap());
                            phase = Some(Phase::Composition);
                        }
                        // The fresh ID projection for the final owner starts with
                        // MEMBERS_BY_IDS after the surviving group has been hydrated.
                        ":ids"
                            if matches(questions::MEMBERS_BY_IDS)
                                && !trace.owners.is_empty()
                                && value == r#"["type.real"]"# =>
                        {
                            phase = Some(Phase::Owner);
                        }
                        _ => {}
                    }
                }
                if phase.is_some() && phase == trace.fail {
                    if trace.cancel {
                        return Err(CatalogReadError::Cancelled);
                    }
                    return Err(CatalogError::FamilyOpen(FamilyOpen::jvm("probe failed")).into());
                }
                drop(trace);
                self.inner.owned_rows(sql, params, token)
            }
        }
        impl ActivationCatalogReader for Reader {
            fn reopen_with_shard_keys(
                &self,
                shards: &[CatalogShardRowIdentity],
            ) -> Result<Arc<dyn ActivationCatalogReader>, CatalogError> {
                Ok(Arc::new(Self {
                    inner: Arc::new(self.inner.reopen_with_shard_keys(shards.iter().copied())?),
                    trace: self.trace.clone(),
                }))
            }
            fn query_callable_values(
                &self,
                query: &cat::CatalogCallableValuesQuery<'_>,
                limits: cat::CatalogCallableValuesQueryLimits,
                token: &CancellationToken,
            ) -> Result<cat::CatalogCallableValuesQueryResult, CatalogError> {
                self.inner.query_callable_values(query, limits, token)
            }
            fn read_go_source(
                &self,
                query: &cat::CatalogGoSourceRequest<'_>,
                limits: cat::CatalogGoSourceReadLimits,
                token: &CancellationToken,
            ) -> Result<Option<cat::CatalogExactGoSourceSet>, CatalogError> {
                self.inner.read_go_source(query, limits, token)
            }
        }

        let _languages = neutral_catalog_languages();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
        let pack = trait_fixture_pack(
            "plain",
            &[
                ("type.plain", "rust.Plain", "struct", &[]),
                ("type.choice", "rust.Choice", "enum", &[]),
                ("type.real", "rust.Real", "trait", &[]),
            ],
            &["type.plain", "type.choice", "type.real"],
        );
        let (decoded, reader) = catalog_fixture_active(&[pack], "pruning");
        let trace = Arc::new(Mutex::new(Trace::default()));
        let active = metadata_only_active_with_reader(
            &decoded,
            Arc::new(Reader {
                inner: Arc::new(reader),
                trace: trace.clone(),
            }),
        );
        let build = |models: &Arc<ResolvedActiveSemanticModels>| {
            let budget = crate::retention_budget::RetentionBudget::for_tests();
            let mut overlay = SemanticModelOverlay::build(
                &analyzer,
                models,
                &CancellationToken::new(),
                u64::MAX,
                &budget,
            )
            .unwrap();
            if let Some(rows) = overlay.row_source.as_mut() {
                Arc::make_mut(rows).cache = Some(SemanticCompositionCacheBudget::new(&budget));
            }
            overlay
        };
        let oracle = build(&decoded);
        let expected = oracle.trait_owners_with_callable_member("clone").unwrap();
        assert_eq!(expected.len(), 1);
        assert_eq!(expected[0].id, "type.real");
        let overlay = build(&active);
        *trace.lock().unwrap() = Trace::default();
        use brokk_bifrost_core::domain_memo::DomainMemo;
        let memo = super::super::ModeledTraitOwnersMemo::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let observe = || {
            let scope =
                crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let (answer, reads) = crate::analyzer::capture_query_reads(&analyzer, || {
                memo.owners(&overlay, &analyzer, "clone")
            });
            assert_eq!(answer.unwrap(), expected);
            let keys = reads.keys();
            assert!(keys.contains(&crate::analyzer::ReadKey::Models(
                crate::analyzer::semantic::StableDigest::sha256(overlay.active_model_set_hash()),
            )));
            assert!(scope.captured_read_incompleteness().is_empty());
            (keys, reads.channels())
        };
        let cold = observe();
        assert_eq!(trace.lock().unwrap().owners, ["type.real"]);
        *trace.lock().unwrap() = Trace::default();
        assert_eq!(observe(), cold);
        assert!(trace.lock().unwrap().owners.is_empty());
        let all = overlay.symbols_named("clone").records;
        assert_eq!(all, oracle.symbols_named("clone").records);
        assert_eq!(all.len(), 3);
        assert_eq!(trace.lock().unwrap().owners, ["type.choice", "type.plain"]);
        *trace.lock().unwrap() = Trace::default();
        let (warm_rows, warm_open) = overlay
            .row_source
            .as_ref()
            .unwrap()
            .rust_trait_candidates("clone", |_| false);
        assert!(warm_open.is_none());
        assert_eq!(warm_rows.len(), 3);
        assert!(trace.lock().unwrap().group_queries.is_empty());
        assert!(trace.lock().unwrap().owners.is_empty());
        *trace.lock().unwrap() = Trace::default();
        assert_eq!(
            overlay.trait_owners_with_callable_member("clone").unwrap(),
            expected
        );
        assert!(trace.lock().unwrap().owners.is_empty());
        *trace.lock().unwrap() = Trace::default();
        assert_eq!(
            overlay.trait_owners_with_callable_member("clone").unwrap(),
            expected
        );
        assert!(trace.lock().unwrap().group_queries.is_empty());
        assert!(trace.lock().unwrap().owners.is_empty());

        for (phase, cancel) in [
            (Phase::Discovery, false),
            (Phase::Closure, false),
            (Phase::Closure, true),
            (Phase::Composition, false),
            (Phase::Owner, false),
        ] {
            let overlay = build(&active);
            *trace.lock().unwrap() = Trace {
                fail: Some(phase),
                cancel,
                ..Trace::default()
            };
            let scope =
                crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            assert_eq!(
                overlay.trait_owners_with_callable_member("clone"),
                Err(if cancel {
                    FamilyOpen::jvm_cancelled()
                } else {
                    FamilyOpen::jvm("probe failed")
                }),
                "{phase:?}"
            );
            assert!(!scope.captured_read_incompleteness().is_empty());
            *trace.lock().unwrap() = Trace::default();
            assert_eq!(
                overlay.trait_owners_with_callable_member("clone").unwrap(),
                expected
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: relation lookups, ancestry and search read an open JVM part without recording the query incomplete, so product callers and member-absence proofs treated partial answers as complete"
    )]
    fn open_request_lookups_record_the_query_incomplete_and_refuse_absence_proofs() {
        let _languages = neutral_catalog_languages();
        use crate::analyzer::QueryReadIncomplete;
        use crate::analyzer::i_analyzer::AnalyzerQueryScope;
        use crate::analyzer::semantic_model::overlay::{
            SemanticModelEdgeDefect, SemanticModelSurfaceGap,
        };
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let build = |active: &Arc<ResolvedActiveSemanticModels>| {
            SemanticModelOverlay::build(
                &analyzer,
                active,
                &CancellationToken::new(),
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap()
        };
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        // The owner symbol is read with a working owner; the open overlay
        // below must still not prove anything about it.
        let (working, _fixture_reader) = mixed_active(false, false);
        let owner = build(&working)
            .search(&patterns)
            .into_iter()
            .find(|symbol| symbol.kind.is_type_declaration())
            .expect("the fixture declares a type");

        let (mut open, _fixture_reader) = mixed_active(false, false);
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(OpenSource));
            Arc::get_mut(&mut open)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let overlay = build(&open);
        let incomplete = |run: &dyn Fn()| {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            run();
            let reasons = scope.captured_read_incompleteness();
            assert!(
                reasons.iter().any(|reason| matches!(
                    reason,
                    QueryReadIncomplete::SemanticEvidenceUnavailable(_)
                )),
                "{reasons:?}"
            );
        };
        incomplete(&|| {
            let matched = overlay.relations_from(&owner.id);
            assert!(matches!(
                matched.disposition,
                SemanticModelOverlayDisposition::Open(_)
            ));
        });
        incomplete(&|| {
            let matched = overlay.relations_to(&owner.id);
            assert!(matches!(
                matched.disposition,
                SemanticModelOverlayDisposition::Open(_)
            ));
        });
        incomplete(&|| {
            let (_, _, complete) = overlay.search_with_limit(&patterns, usize::MAX, None);
            assert!(!complete);
        });
        incomplete(&|| {
            let surface = overlay.owner_surface(&owner);
            assert!(
                surface.gaps.iter().any(|gap| matches!(
                    gap,
                    SemanticModelSurfaceGap::UnresolvedEdge(edge)
                        if edge.defect == SemanticModelEdgeDefect::RelationsOpen
                )),
                "{:?}",
                surface.gaps
            );
            assert!(
                overlay
                    .callable_owners_on_surface(&open, &owner, "create")
                    .is_none()
            );
            let answer = overlay.ancestry_answer(&owner);
            assert!(
                !answer.missing.is_empty(),
                "an open relation read must not read as a type with no base"
            );
            // Bases read next to an open part are candidates, never definite.
            assert!(answer.records.is_empty(), "{:?}", answer.records);
            assert!(matches!(
                overlay.ancestors_of(&owner).disposition,
                SemanticModelOverlayDisposition::Open(_)
            ));
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9559: an open owner reused a retained search stream with no binding"
    )]
    fn open_request_search_refuses_retained_placeholder_stream() {
        let _languages = neutral_catalog_languages();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let patterns =
            crate::analyzer::SearchSymbolPatternBatch::compile(vec![".*".into()], false, None);
        let (mut active, _fixture_reader) = mixed_active(false, true);
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = None;
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let source = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        assert!(source.search_symbols(&patterns, None, None).1);
        let before = cache.region_stats();
        let (mut active, _fixture_reader) = mixed_active(false, true);
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(OpenSource));
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let source = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        assert!(!source.search_symbols(&patterns, None, None).1);
        assert_eq!(
            format!("{:?}", before),
            format!("{:?}", cache.region_stats())
        );
    }

    #[test]
    fn open_request_anchors_are_not_retained() {
        let (mut active, _fixture_reader) = mixed_active(false, true);
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(OpenSource));
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let cache = brokk_bifrost_resolution_api::cache_budget::SemanticCompositionCacheBudget::new(
            &crate::retention_budget::RetentionBudget::for_tests(),
        );
        let source = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            Some(cache.clone()),
            &[],
        );
        let (_, open) = source.symbols_at_authored_path("com/acme/Widget.java");
        assert_eq!(open, Some(FamilyOpen::jvm("request source unavailable")));
        let stats = cache.region_stats();
        let anchors = stats
            .iter()
            .find(|(name, _)| *name == "store.request-source-anchors")
            .unwrap();
        assert_eq!(anchors.1.entries, 0);
    }

    #[test]
    fn declared_type_names_open_under_a_real_request_owner() {
        let (mut active, _fixture_reader) = mixed_active(false, true);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        // With no request owner (as with the placeholder, which reads through
        // the activation) the activation owns every shard and the names are
        // complete.
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = None;
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let placeholder = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        assert!(placeholder.declaration_type_names("java").is_ok());
        // The overlay holds a clone of the activation; release it before the swap.
        drop(placeholder);
        // A real owner whose JVM part is open answers Java names Open, while a
        // non-JVM language's activation-owned names stay complete.
        {
            let installed_source: Option<
                Arc<dyn crate::analyzer::store::model_catalog::RequestRowReaderSource>,
            > = Some(Arc::new(OpenSource));
            Arc::get_mut(&mut active)
                .unwrap()
                .install_request_source(installed_source)
                .unwrap();
        };
        let owned = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        assert!(matches!(
            owned.declaration_type_names("java"),
            Err(SemanticModelOverlayBuildError::Open(_))
        ));
        assert!(owned.declaration_type_names("python").is_ok());
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10497: external intermediate hierarchy ignored row-backed JVM inventories"
)]
fn java_direct_hierarchy_reads_row_backed_inventory() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    for exhaustive in [true, false] {
        let mut document: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        document["shards"][0]["payload"]["types"][0]["hierarchy"] = json!([{"hierarchy_kind": "extends", "target": {"kind": "named", "name": "java.lang.Object"}}]);
        document["shards"][0]["payload"]["types"][0]["jvm_inventory"] = if exhaustive {
            json!({
                "callables_complete": true, "values_complete": true, "types_complete": true,
                "supertypes_complete": true,
                "supertypes": [{"hierarchy_kind": "extends", "target": {"kind": "named", "name": "java.lang.Object"}}],
                "nested_types": [], "additional_members": []
            })
        } else {
            Value::Null
        };
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&document).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let mut results = Vec::new();
        for row_backed in [false, true] {
            let (mut active, _reader) =
                catalog_fixture_active(std::slice::from_ref(&pack), "10497-row-hierarchy");
            if row_backed {
                let fixture = Arc::get_mut(&mut active).unwrap();
                fixture.indexes = MatcherIndexes::default();
                for shard in &mut fixture.shards {
                    Arc::get_mut(shard).unwrap().decoded = None;
                }
            }
            let directory = TempDir::new().unwrap();
            let analyzer =
                EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                &active,
                &CancellationToken::new(),
                u64::MAX,
                &crate::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let matched = overlay.symbols_with_id("type.widget");
            let [symbol] = matched.records.as_slice() else {
                panic!("{matched:?}")
            };
            let (parents, complete) = overlay.java_direct_hierarchy(symbol).unwrap();
            assert_eq!(complete, exhaustive);
            assert_eq!(parents.len(), 1);
            assert_eq!(parents[0].target, TypeRef::named("java.lang.Object"));
            let mut closure = brokk_bifrost_jvm::ExternalSupertypeClosure::default();
            let mut visited = 0;
            let answer = closure
                .reaches_root(
                    "Owner",
                    "java.lang.Object",
                    &mut visited,
                    2,
                    None,
                    |raw| Some(raw.into()),
                    |identity| {
                        assert_eq!(identity, "Owner");
                        Some(brokk_bifrost_jvm::ExternalSupertypeFacts {
                            supertypes: parents
                                .iter()
                                .map(|edge| {
                                    let TypeRef::Named { name, .. } = &edge.target else {
                                        panic!("fixture parent: {edge:?}")
                                    };
                                    name.clone()
                                })
                                .collect(),
                            complete,
                        })
                    },
                )
                .unwrap();
            assert!(answer.reaches_root);
            assert_eq!(answer.unresolved_supertype.is_none(), exhaustive);
            assert_eq!(visited, 2);
            results.push((answer, visited));
        }
        assert_eq!(results[0], results[1]);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12360: approximate activation projected exact family completeness and generated origin"
)]
fn approximate_activation_withholds_exact_declaration_claims() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let pack = compile_source(
        SourceFormat::Json,
        include_bytes!("../../../../testdata/semantic-model-packs/declarations-v1.json"),
        &CompilerOptions::default(),
    )
    .unwrap();
    let validated = validate_pack(&pack, &DecodeLimits::default()).unwrap();
    let mut shards = fixture_shards(&pack, validated.shards, "approximate identity guard");
    let mut shard = shards.remove(0);
    let record = &shard.decoded().payload().declaration_facts().unwrap().1[0];
    let mut record = record.as_ref().clone();
    record.callable_family_complete = true;
    let active = active(Vec::new());
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
    Arc::get_mut(&mut shard.metadata).unwrap().source_kind = CatalogPackSourceKind::Generated;
    for approximate in [false, true] {
        Arc::get_mut(&mut shard.metadata).unwrap().approximation = approximate.then_some(
            brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReasons::only(
                brokk_bifrost_semantic_model::analyzer::semantic_model::ApproximationReason::TargetUnknown,
            ),
        );
        let member = super::member_symbol(
            &analyzer,
            &active,
            &shard,
            &record,
            Some("com.acme.Widget"),
            false,
        );
        assert_eq!(member.callable_family_complete, !approximate);
        assert_eq!(
            member.provenance.origin == SemanticModelOriginKind::ExactGeneratedOutput,
            !approximate
        );
        assert_eq!(member.provenance.activation.approximate, approximate);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#13869: approximate std aliases duplicated contributors and raw member inventories certified receiver adjustments"
)]
fn approximate_std_view_shares_aliases_and_withdraws_receiver_inventory() {
    use crate::analyzer::semantic_model::{
        ApproximateStandardLibrarySelection, ApproximationReason, ApproximationReasons,
        CompilerOptions, ReceiverAdjustment, ReceiverAdjustmentModelExt, SourceFormat,
        compile_source,
    };
    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    source["schema_version"] = json!(50);
    source["compatibility"]
        .as_object_mut()
        .unwrap()
        .remove("bifrost");
    source["language"] = json!("rust");
    source["ecosystem"] = json!("cargo");
    source["compatibility"]["toolchains"] = json!([]);
    source["shards"][0]["activation"] = json!([{}]);
    let owner = &mut source["shards"][0]["payload"]["types"][0];
    owner["type_kind"] = json!("struct");
    owner["aliases"] = json!([owner["name"].clone()]);
    owner["implemented_traits_complete"] = json!(true);
    owner["type_parameters"] = json!(["T"]);
    owner["declaration_type_parameter_bounds"] = json!([{ "parameter": "T", "bounds": [] }]);
    owner["value_semantics"] = json!({
        "interior_mutability": {"kind":"absent"},
        "storage_exclusivity": {"kind":"exclusive"}
    });

    source["shards"][0]["payload"]["members"][0]["callable_family_complete"] = json!(true);
    source["shards"][0]["payload"]["members"][0]["exact_return_classes"] =
        json!([{"kind":"named","name":"com.acme.Widget"}]);
    let declarations = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let summaries = compile_source(
        SourceFormat::Json,
        include_bytes!(
            "../../../../../bifrost-semantic-model/tests/fixtures/semantic-model-packs/receiver-adjustment.json"
        ),
        &CompilerOptions::default(),
    )
    .unwrap();
    for decoded_declarations in [false, true] {
        for reason in [
            None,
            Some(ApproximationReason::ToolchainVersionUnknown),
            Some(ApproximationReason::StdlibReleaseDiffers),
        ] {
            let approximate = reason.is_some();
            let (original, reader) = catalog_fixture_active(
                &[declarations.clone(), summaries.clone()],
                "approx-std-view",
            );
            let mut mixed = active(
                original
                    .shards
                    .iter()
                    .map(|shard| {
                        let mut metadata = (*shard.metadata).clone();
                        if metadata.manifest.pack_id == declarations.manifest.pack_id {
                            metadata.standard_library_selection =
                                Some(ApproximateStandardLibrarySelection::Pack(
                                    metadata.manifest.pack_id.clone(),
                                ));
                            metadata.approximation = reason.map(ApproximationReasons::only);
                        }
                        ActiveSemanticModelShard {
                            metadata: Arc::new(metadata),
                            decoded: (decoded_declarations
                                && shard.manifest.pack_id == declarations.manifest.pack_id)
                                .then(|| shard.decoded.clone().unwrap()),
                        }
                    })
                    .collect(),
            );
            let reader = Arc::new(reader);
            mixed.source_reader = Some(reader.clone());
            mixed
                .install_request_source(Some(Arc::new(
                    crate::analyzer::store::model_catalog::ActivationRowReaderSource::new(
                        reader,
                        &mixed.active_model_set_hash,
                    ),
                )))
                .unwrap();
            let owners = mixed.all_type_records_named("com.acme.Widget");
            let owners = owners.rows.collect::<Vec<_>>();
            assert_eq!(
                owners.len(),
                1,
                "decoded={decoded_declarations}, approximate={approximate}"
            );
            let original_shard = original
                .shards
                .iter()
                .find(|shard| shard.manifest.pack_id == declarations.manifest.pack_id)
                .unwrap();
            assert!(Arc::ptr_eq(
                &owners[0].shard.manifest,
                &original_shard.manifest
            ));
            assert_eq!(
                owners[0].shard.completeness(),
                if approximate {
                    crate::analyzer::semantic_model::Completeness::Partial
                } else {
                    original_shard.manifest.completeness
                },
            );
            let declaration_shard = mixed
                .shards
                .iter()
                .find(|shard| shard.manifest.pack_id == declarations.manifest.pack_id)
                .unwrap();
            if decoded_declarations {
                let (types, _, _) = declaration_shard
                    .decoded()
                    .payload()
                    .declaration_facts()
                    .unwrap();
                assert_eq!(
                    types[0].declaration_type_parameter_bounds.is_none(),
                    approximate,
                    "decoded activation: {reason:?}"
                );
            } else {
                assert!(declaration_shard.decoded.is_none(), "row-backed activation");
            }
            assert_eq!(
                owners[0].record.declaration_type_parameter_bounds.is_none(),
                approximate,
                "activated record: decoded={decoded_declarations}, reason={reason:?}"
            );
            let original_types = original_shard
                .decoded()
                .payload()
                .declaration_facts()
                .unwrap()
                .0;
            assert!(
                original_types[0]
                    .declaration_type_parameter_bounds
                    .is_some(),
                "shared catalog fact stays known"
            );
            assert_eq!(owners[0].record.implemented_traits_complete, !approximate);
            let semantics = owners[0].record.value_semantics.as_ref().unwrap();
            assert_eq!(semantics.interior_mutability.is_some(), !approximate);
            assert_eq!(semantics.storage_exclusivity.is_some(), !approximate);

            let provider_members =
                crate::analyzer::store::active_models::owner_provider_members(&mixed, &owners[0])
                    .unwrap();
            assert_eq!(provider_members[0].callable_family_complete, !approximate);
            assert_eq!(
                provider_members[0].exact_return_classes.is_empty(),
                approximate
            );
            let mut members = mixed.all_member_records_with_id("member.widget.create");
            let member = members.rows.next().unwrap().into_record();
            let summary_shard = original
                .shards
                .iter()
                .find(|shard| shard.manifest.pack_id == summaries.manifest.pack_id)
                .unwrap();
            let mut summary = (**summary_shard
                .decoded()
                .payload()
                .procedure_summaries()
                .unwrap()
                .first()
                .unwrap())
            .clone();
            let crate::analyzer::semantic_model::Locator::Artifact { path, symbol } =
                &member.locator
            else {
                panic!("artifact fixture")
            };
            summary.target.path = path.clone();
            summary.target.symbol = symbol.clone();
            assert_eq!(
                ReceiverAdjustment::from_selected(&member, &summary).is_some(),
                !approximate
            );
        }
    }
}

#[cfg(test)]
mod identity_conflict_tests {
    use super::*;
    use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};
    use std::sync::Mutex;

    /// Two Rust releases whose `type.widget` declarations differ (the row
    /// reader marks those ambiguous), beside one Python pack that stays
    /// decoded. The Rust shards are row-backed. Their member is also named
    /// `type.widget`: the owner and the member are separate stored symbols the
    /// row reader marks unambiguous, and only the identity rule, which sees
    /// both under one raw ID, marks them.
    fn identity_conflict_active() -> (
        Arc<ResolvedActiveSemanticModels>,
        crate::analyzer::store::model_catalog::CatalogRuntimeSourceReader,
    ) {
        use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
        let source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        let packs = [
            ("rust", "1.0.0", "public", "owners"),
            ("rust", "2.0.0", "private", "owners"),
            ("rust", "1.0.0", "public", "members"),
            ("python", "1.0.0", "public", "owners"),
        ]
        .map(|(language, version, visibility, role)| {
            let mut source = source.clone();
            source["schema_version"] =
                json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
            source["pack_id"] = json!(format!("fixture.identity-conflicts.{language}.{role}"));
            source["version"] = json!(version);
            source["language"] = json!(language);
            source["ecosystem"] = json!(if language == "rust" { "cargo" } else { "pypi" });
            source["compatibility"]["toolchains"] = json!([]);
            source["compatibility"]
                .as_object_mut()
                .unwrap()
                .remove("bifrost");
            if language == "rust" {
                source["shards"][0]["payload"]["types"][0]["visibility"] = json!(visibility);
            }
            if role == "members" {
                // A member whose raw ID is the owner's: a separate stored
                // symbol, in its own pack and shard.
                let payload = &mut source["shards"][0]["payload"];
                payload["types"][0]["id"] = json!("type.other");
                payload["members"][0]["id"] = json!("type.widget");
                payload["members"][0]["owner"] = json!("type.other");
                payload["relations"][0]["from"] = json!("type.widget");
                payload["relations"][0]["to"] = json!("type.other");
            }
            compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap()
        });
        let (mut active, reader) = catalog_fixture_active(&packs, "identity-conflicts");
        for shard in &mut Arc::get_mut(&mut active).unwrap().shards {
            if shard.manifest.language == "rust" {
                Arc::get_mut(shard).unwrap().decoded = None;
            }
        }
        (active, reader)
    }

    fn statement_counts(
        reader: &crate::analyzer::store::model_catalog::CatalogRuntimeSourceReader,
    ) -> (
        Arc<Mutex<Vec<String>>>,
        brokk_bifrost_core::cache_db::sql_profile::ListenerGuard,
    ) {
        let sql = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&sql);
        let guard = attach_listener(
            &reader.connection.lock().unwrap(),
            Arc::new(move |event: ListenerEvent<'_>| {
                if let ListenerEvent::Statement {
                    sql: Some(text), ..
                } = event
                {
                    sink.lock().unwrap().push(text.to_owned());
                }
            }),
        );
        (sql, guard)
    }

    fn count(sql: &Mutex<Vec<String>>, statement: &str) -> usize {
        sql.lock()
            .unwrap()
            .iter()
            .filter(|s| s.as_str() == statement)
            .count()
    }

    #[test]
    fn identity_conflict_marking_by_set_reads_equals_the_per_id_reads() {
        let _languages = neutral_catalog_languages();
        let (active, reader) = identity_conflict_active();
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
        let stored = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            Vec::new(),
            Vec::new(),
            None,
            &[],
        );
        // The stored symbols keep the provenance the row reader gave them, as
        // in the overlay build, so the stored contributors of their IDs match
        // them and drive their flags.
        let mut symbols = stored.symbols_with_id_reference("type.widget");
        assert!(
            symbols.iter().any(|s| s.language == "rust"
                && s.kind == SemanticModelSymbolKind::Method
                && !s.provenance.ambiguous),
            "the stored Rust member is unambiguous until the identity rule: {symbols:?}"
        );
        let rust_owner = symbols
            .iter()
            .find(|s| s.language == "rust" && s.kind == SemanticModelSymbolKind::Class)
            .expect("the Rust owner is stored")
            .clone();
        // A generated symbol shares the ID of the stored Python one, as the
        // generated facts of a build do. Its realm is not Rust, so only the
        // stored Rust contributors can flip the Rust symbols.
        let mut generated = symbols
            .iter()
            .find(|s| s.language == "python")
            .expect("the Python owner is stored")
            .clone();
        generated.provenance.rule_id = Some("fixture-rule".into());
        generated.provenance.pack_digest = "generated".into();
        generated.provenance.ambiguous = false;
        let overlay = row_entry_points::RowOverlay::new(
            &analyzer,
            &active,
            vec![generated.clone()],
            Vec::new(),
            None,
            &[],
        );
        symbols.push(generated);
        // A symbol of the decoded Python pack: its ID is stored too, but its
        // provenance is not a stored one, so no stored record matches it.
        let mut decoded = rust_owner.clone();
        decoded.language = "python".into();
        decoded.provenance.pack_digest = "decoded".into();
        decoded.provenance.ambiguous = false;
        symbols.push(decoded);
        // IDs no row declares, in both a row language and a decoded one.
        for index in 0..10 {
            let mut absent = rust_owner.clone();
            absent.id = format!("absent.{index}");
            absent.provenance.pack_digest = "absent".into();
            absent.provenance.ambiguous = false;
            if index % 2 == 1 {
                absent.language = "python".into();
            }
            symbols.push(absent);
        }
        let distinct = symbols
            .iter()
            .map(|s| s.id.as_str())
            .collect::<HashSet<_>>()
            .len();
        assert!(distinct >= 11, "{distinct} distinct IDs");

        let (sql, trace) = statement_counts(&reader);
        let mut expected = symbols.clone();
        overlay.mark_identity_conflicts_reference(&mut expected);
        // The reference reads each ID independently, hydrating contracts first.
        assert!(count(&sql, questions::TYPES_BY_IDS) >= distinct);
        assert!(count(&sql, questions::MEMBERS_BY_IDS) >= distinct);
        drop(trace);
        assert!(
            expected.iter().any(|s| s.provenance.ambiguous)
                && expected.iter().any(|s| !s.provenance.ambiguous),
            "the fixture must exercise both outcomes"
        );
        // The stored Rust members carry the provenance the row reader gave
        // them, so the stored contributors of the ID (the owner and the
        // member) match them and flip their flag. Without a contributor
        // there is no match and the flag stays as the caller had it.
        let flipped = symbols
            .iter()
            .zip(&expected)
            .filter(|(input, output)| {
                input.language == "rust"
                    && input.kind == SemanticModelSymbolKind::Method
                    && input.provenance.rule_id.is_none()
                    && !input.provenance.ambiguous
                    && output.provenance.ambiguous
            })
            .count();
        let brief = symbols
            .iter()
            .zip(&expected)
            .map(|(input, output)| {
                (
                    input.id.as_str(),
                    input.language.as_str(),
                    input.kind,
                    input.provenance.pack_id.as_str(),
                    input.provenance.ambiguous,
                    output.provenance.ambiguous,
                )
            })
            .collect::<Vec<_>>();
        assert!(flipped >= 1, "the Rust member must flip: {brief:?}");
        assert!(
            expected
                .iter()
                .filter(|s| s.provenance.pack_digest == "decoded" || s.id.starts_with("absent."))
                .all(|s| !s.provenance.ambiguous)
        );

        for chunk in [1, 5, distinct - 1, distinct, 256] {
            let (sql, trace) = statement_counts(&reader);
            let mut actual = symbols.clone();
            overlay.mark_identity_conflicts_in_chunks(&mut actual, chunk);
            drop(trace);
            let flag_diff = actual
                .iter()
                .zip(&expected)
                .filter(|(actual, expected)| {
                    actual.provenance.ambiguous != expected.provenance.ambiguous
                })
                .map(|(actual, expected)| {
                    (
                        actual.id.as_str(),
                        actual.language.as_str(),
                        actual.kind,
                        actual.provenance.pack_id.as_str(),
                        actual.provenance.rule_id.as_deref(),
                        actual.provenance.ambiguous,
                        expected.provenance.ambiguous,
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(actual, expected, "chunk {chunk}: {flag_diff:?}");
            let sets = distinct.div_ceil(chunk);
            assert_eq!(count(&sql, questions::TYPES_BY_IDS), sets, "chunk {chunk}");
            assert_eq!(
                count(&sql, questions::MEMBERS_BY_IDS),
                sets,
                "chunk {chunk}"
            );
            assert_eq!(count(&sql, questions::TYPES_BY_ID), 0, "chunk {chunk}");
            assert_eq!(count(&sql, questions::MEMBERS_BY_ID), 0, "chunk {chunk}");
        }

        // Dropping the symbols of a row language first changes no other
        // symbol's flag, so the build may retain before marking.
        let mut marked_first = expected;
        marked_first.retain(|s| !overlay.row_language(&s.language));
        let mut retained_first = symbols;
        retained_first.retain(|s| !overlay.row_language(&s.language));
        overlay.mark_identity_conflicts(&mut retained_first);
        assert!(!retained_first.is_empty());
        assert_eq!(retained_first, marked_first);
    }
}

#[test]
fn hidden_selected_callable_binds_only_through_provider_descriptor() {
    use crate::analyzer::resolution::{ExternalMemberIdentity, ExternalOwnerIdentity};
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::{
        hierarchy_only_owners, owner_provider_members,
    };

    let _languages = neutral_catalog_languages();

    let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    )))
    .unwrap();
    upgrade_v48_fixture(&mut source);
    source["shards"][0]["payload"]["types"][0]["jvm_hierarchy_only"] = json!({
        "module": "java.base", "package": "com.acme", "enclosing": [], "declaration": "type.widget"
    });
    let mut visible = source["shards"][0]["payload"]["types"][0].clone();
    visible
        .as_object_mut()
        .unwrap()
        .remove("jvm_hierarchy_only");
    visible["id"] = json!("type.visible");
    visible["name"] = json!("com.acme.Visible");
    visible["aliases"] = json!([]);
    visible["extension_surfaces"] = json!([]);
    source["shards"][0]["payload"]["types"]
        .as_array_mut()
        .unwrap()
        .push(visible);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let mut module_source = source.clone();
    module_source["shards"][0]["payload"]["types"][1]["type_kind"] = json!("module");
    let module_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&module_source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (module_active, _) = catalog_fixture_active(&[module_pack], "hidden-module-receiver");
    let mut competing_source = source.clone();
    competing_source["pack_id"] = json!("other.widget");
    competing_source["shards"][0]["id"] = json!("declarations.other");
    let competing_payload = &mut competing_source["shards"][0]["payload"];
    let mut competing_type = competing_payload["types"][1].clone();
    competing_type["id"] = json!("type.other.visible");
    competing_payload["types"] = json!([competing_type]);
    competing_payload["members"] = json!([]);
    competing_payload["relations"] = json!([]);
    let competing = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&competing_source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let mut separate_source = source.clone();
    separate_source["shards"][0]["payload"]["types"]
        .as_array_mut()
        .unwrap()
        .remove(1);
    let separate_hidden = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&separate_source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let separate_digest = separate_hidden.manifest.semantic_sha256.clone();
    let receiver_digest = competing.manifest.semantic_sha256.clone();
    let (separate_active, _) = catalog_fixture_active(
        &[separate_hidden, competing.clone()],
        "hidden-distinct-receiver-provider",
    );
    let (ambiguous, _) =
        catalog_fixture_active(&[pack.clone(), competing], "hidden-ambiguous-receiver");
    let (decoded, reader) = catalog_fixture_active(&[pack], "hidden-selected-callable");
    let rows = metadata_only_active(&decoded, &reader);
    let provider = decoded.shards[0].inventory_provider_id();
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
    for active in [&decoded, &rows] {
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            active,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let owners = hierarchy_only_owners(active, &provider, "type.widget", "java").unwrap();
        let owner = &owners[0];
        let members = owner_provider_members(active, owner).unwrap();
        let member = &members[0];
        let symbol = member_symbol(
            &locations::CarriedSourceLocations,
            active,
            &owner.shard,
            member,
            Some(&owner.record.name),
            false,
        );
        let arity = symbol
            .structured_signature
            .as_ref()
            .unwrap()
            .parameters
            .len() as u32;
        let key = SemanticModelCallableKey::new(
            &symbol.language,
            "com.acme.Visible",
            &symbol.name,
            symbol.has_receiver(),
            arity,
        );
        let app = SemanticModelCallApplication::positional(arity);
        let hidden_key = SemanticModelCallableKey::new(
            &symbol.language,
            &owner.record.name,
            &symbol.name,
            symbol.has_receiver(),
            arity,
        );
        assert!(
            overlay
                .callable_for_application(hidden_key, &app)
                .records
                .is_empty()
        );
        assert!(
            overlay
                .callable_for_application(key, &app)
                .records
                .is_empty()
        );
        let selected = ExternalMemberIdentity {
            owner: ExternalOwnerIdentity {
                provider_id: provider.as_str().into(),
                owner_fqn: owner.record.name.as_str().into(),
            },
            ordinal: 0,
            hidden_owner_record_id: Some("type.widget".into()),
            hidden_visible_lookup: Some(
                brokk_bifrost_resolution_api::resolution::fact_source::HiddenExternalMemberLookup {
                    receiver_owner: "com.acme.Visible".into(),
                    receiver_record_id: "type.visible".into(),
                    receiver_pack_digest: owner.shard.manifest.semantic_sha256.as_str().into(),
                    member: symbol.name.as_str().into(),
                    parameter_count: arity,
                },
            ),
        };
        let result =
            selected_hidden_model_callable(active, &overlay, key, &selected, &app).unwrap();
        assert_eq!(
            result.visible_receiver_type_id.as_deref(),
            Some("type.visible")
        );
        assert_ne!(
            result.visible_receiver_type_id.as_deref(),
            Some("type.widget")
        );
        // Internal classification still uses the exact hidden declaring owner.
        assert_eq!(
            result.matched.records[0].owner_id.as_deref(),
            Some("type.widget")
        );
        assert_eq!(result.matched.records.len(), 1);
        assert!(result.matched.unique().is_some());
        assert_eq!(result.matched.records[0].provenance.record_id, member.id);
        let mismatched = SemanticModelCallableKey::new(
            &symbol.language,
            "com.acme.Other",
            &symbol.name,
            symbol.has_receiver(),
            arity,
        );
        assert!(
            selected_hidden_model_callable(active, &overlay, mismatched, &selected, &app).is_none()
        );
        let mut missing = selected.clone();
        missing
            .hidden_visible_lookup
            .as_mut()
            .unwrap()
            .receiver_owner = "com.acme.Missing".into();
        let missing_key = SemanticModelCallableKey::new(
            &symbol.language,
            "com.acme.Missing",
            &symbol.name,
            true,
            arity,
        );
        assert!(
            selected_hidden_model_callable(active, &overlay, missing_key, &missing, &app).is_none()
        );
        let ambiguous_overlay = SemanticModelOverlay::build(
            &analyzer,
            &ambiguous,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert!(
            selected_hidden_model_callable(&ambiguous, &ambiguous_overlay, key, &selected, &app)
                .is_none()
        );
        let separate_overlay = SemanticModelOverlay::build(
            &analyzer,
            &separate_active,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let mut separate_selected = selected.clone();
        let hidden_shard = separate_active
            .shards
            .iter()
            .find(|shard| shard.manifest.semantic_sha256 == separate_digest)
            .unwrap();
        separate_selected.owner.provider_id = hidden_shard.inventory_provider_id().into();
        let visible = separate_selected.hidden_visible_lookup.as_mut().unwrap();
        visible.receiver_record_id = "type.other.visible".into();
        visible.receiver_pack_digest = receiver_digest.as_str().into();
        let separate_result = selected_hidden_model_callable(
            &separate_active,
            &separate_overlay,
            key,
            &separate_selected,
            &app,
        )
        .unwrap();
        assert_eq!(
            separate_result.visible_receiver_type_id.as_deref(),
            Some("type.other.visible")
        );
        let module_overlay = SemanticModelOverlay::build(
            &analyzer,
            &module_active,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let mut module_selected = selected.clone();
        module_selected.owner.provider_id = module_active.shards[0].inventory_provider_id().into();
        module_selected
            .hidden_visible_lookup
            .as_mut()
            .unwrap()
            .receiver_pack_digest = module_active.shards[0]
            .manifest
            .semantic_sha256
            .as_str()
            .into();
        assert!(
            selected_hidden_model_callable(
                &module_active,
                &module_overlay,
                key,
                &module_selected,
                &app
            )
            .is_none()
        );
        // The visible FQN exists, but it is not the provider/record the root proof selected.
        let mut wrong_root = selected.clone();
        wrong_root
            .hidden_visible_lookup
            .as_mut()
            .unwrap()
            .receiver_pack_digest = "different-provider".into();
        assert!(selected_hidden_model_callable(active, &overlay, key, &wrong_root, &app).is_none());
        let mut wrong_root = selected.clone();
        wrong_root
            .hidden_visible_lookup
            .as_mut()
            .unwrap()
            .receiver_record_id = "different-record".into();
        assert!(selected_hidden_model_callable(active, &overlay, key, &wrong_root, &app).is_none());
        let mut wrong = selected.clone();
        wrong.owner.provider_id = "wrong-provider".into();
        assert!(selected_hidden_model_callable(active, &overlay, key, &wrong, &app).is_none());
        wrong = selected.clone();
        wrong.ordinal = 999;
        assert!(selected_hidden_model_callable(active, &overlay, key, &wrong, &app).is_none());
    }
}

#[cfg(test)]
#[test]
fn public_ancestry_reports_redacted_jvm_hierarchy_for_all_jvm_languages() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::provider_hierarchy_owners;

    let _languages = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
        Language::Java,
        Language::Kotlin,
        Language::Scala,
    ]);
    for language in ["java", "kotlin", "scala"] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        upgrade_v48_fixture(&mut source);
        source["language"] = json!(language);
        let payload = &mut source["shards"][0]["payload"];
        let mut hidden = payload["types"][0].clone();
        hidden["id"] = json!("type.hidden");
        hidden["name"] = json!("example.Hidden");
        hidden["visibility"] = json!("private");
        hidden["aliases"] = json!([]);
        hidden["hierarchy"] = json!([]);
        hidden["jvm_hierarchy_only"] =
            json!({"module":null,"package":"example","enclosing":[],"declaration":"type.hidden"});
        let mut child = payload["types"][0].clone();
        child["id"] = json!("type.child");
        child["name"] = json!("example.Child");
        child["aliases"] = json!([]);
        child["hierarchy"] = json!([
            {"hierarchy_kind":"extends", "target":{"kind":"named", "name":"example.Hidden"}},
            {"hierarchy_kind":"implements", "target":{"kind":"named", "name":"example.Generic", "arguments":[{"kind":"named", "name":"example.Hidden"}]}}
        ]);
        child["callable_surface_complete"] = json!(true);
        child["jvm_inventory"] = json!({"callables_complete":true,"values_complete":true,"types_complete":true,"supertypes_complete":true,"supertypes":child["hierarchy"].clone(),"nested_types":[],"additional_members":[]});
        let mut clean = child.clone();
        clean["id"] = json!("type.clean");
        clean["name"] = json!("example.Clean");
        clean["hierarchy"] = json!([]);
        clean["jvm_inventory"]["supertypes"] = json!([]);
        payload["types"] = json!([hidden, child, clean]);
        payload["members"] = json!([]);
        payload["relations"] = json!([]);
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let (decoded, reader) = catalog_fixture_active(&[pack], "public-hidden-ancestry");
        let rows = metadata_only_active(&decoded, &reader);
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        for active in [&decoded, &rows] {
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                active,
                &CancellationToken::new(),
                u64::MAX,
                &RetentionBudget::for_tests(),
            )
            .unwrap();
            let child = overlay
                .symbols_with_id("type.child")
                .records
                .into_iter()
                .next()
                .unwrap();
            let clean = overlay
                .symbols_with_id("type.clean")
                .records
                .into_iter()
                .next()
                .unwrap();
            let answer = overlay.ancestry_answer(&child);
            assert!(
                answer
                    .missing
                    .iter()
                    .any(|reason| reason == "JVM hierarchy evidence is incomplete"),
                "{language}: {answer:?}"
            );
            assert!(!format!("{answer:?}").contains("example.Hidden"));
            assert!(matches!(
                overlay.ancestors_of(&child).disposition,
                SemanticModelOverlayDisposition::Open(_)
            ));
            assert_eq!(overlay.owner_surface(&child).gaps.iter().filter(|gap| matches!(gap, SemanticModelSurfaceGap::UnresolvedEdge(edge) if edge.defect == SemanticModelEdgeDefect::RelationsOpen)).count(), 1);
            assert!(
                !overlay
                    .ancestry_answer(&clean)
                    .missing
                    .iter()
                    .any(|reason| reason == "JVM hierarchy evidence is incomplete")
            );
            let provider = active.shards[0].inventory_provider_id();
            let originals =
                provider_hierarchy_owners(active, &provider, "type.child", "java").unwrap();
            assert_eq!(originals[0].record.hierarchy.len(), 2);
        }
    }
}

// Fixture is the three summary shard from #14055's rust-std-sync-locks.json,
// trimmed to the summary payload for this catalog projection regression.
#[test]
fn lock_acquire_catalog_questions_ignore_unrelated_summaries() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use crate::analyzer::store::model_catalog::ActivationCatalogReader;
    use brokk_bifrost_resolution_api::active_models::FamilyPresence;
    use brokk_bifrost_store_api::model_catalog::{
        CatalogParam, CatalogReadError, CatalogRowError, CatalogRowReader, OwnedCatalogRows,
    };
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct CountReader {
        inner: Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
        counts: Arc<Mutex<Vec<(AtomicBool, AtomicUsize)>>>,
    }
    impl CatalogRowReader for CountReader {
        fn row_error(&self, op: &'static str, error: CatalogRowError) -> CatalogReadError {
            self.inner.row_error(op, error)
        }
        fn owned_rows(
            &self,
            sql: &str,
            params: &[(&str, CatalogParam<'_>)],
            token: &CancellationToken,
        ) -> Result<OwnedCatalogRows, CatalogReadError> {
            let result = self.inner.owned_rows(sql, params, token)?;
            self.counts.lock().unwrap().push((
                AtomicBool::new(sql.contains("catalog_lock_acquire")),
                AtomicUsize::new(result.rows.len()),
            ));
            Ok(result)
        }
    }
    impl ActivationCatalogReader for CountReader {
        fn reopen_with_shard_keys(
            &self,
            shards: &[brokk_bifrost_store::analyzer::store::active_models::CatalogShardRowIdentity],
        ) -> Result<Arc<dyn ActivationCatalogReader>, CatalogError> {
            self.inner
                .reopen_with_shard_keys(shards.iter().copied())
                .map(|reader| {
                    Arc::new(Self {
                        inner: Arc::new(reader),
                        counts: self.counts.clone(),
                    }) as Arc<dyn ActivationCatalogReader>
                })
        }
        fn query_callable_values(
            &self,
            q: &crate::analyzer::semantic_model::catalog::CatalogCallableValuesQuery<'_>,
            l: crate::analyzer::semantic_model::catalog::CatalogCallableValuesQueryLimits,
            c: &CancellationToken,
        ) -> Result<
            crate::analyzer::semantic_model::catalog::CatalogCallableValuesQueryResult,
            CatalogError,
        > {
            self.inner.query_callable_values(q, l, c)
        }
        fn read_go_source(
            &self,
            q: &crate::analyzer::semantic_model::catalog::CatalogGoSourceRequest<'_>,
            l: crate::analyzer::semantic_model::catalog::CatalogGoSourceReadLimits,
            c: &CancellationToken,
        ) -> Result<
            Option<crate::analyzer::semantic_model::catalog::CatalogExactGoSourceSet>,
            CatalogError,
        > {
            self.inner.read_go_source(q, l, c)
        }
    }
    let _languages = neutral_catalog_languages();
    let mut expected = None;
    for same_name in [false, true] {
        for count in [0, 128, 1024] {
            let mut source: Value =
                serde_json::from_str(include_str!("fixtures/locks-13611.json")).unwrap();
            let summaries = source["shards"][0]["payload"]["summaries"]
                .as_array_mut()
                .unwrap();
            for i in 0..count {
                let name = if same_name {
                    "lock".to_owned()
                } else {
                    format!("unrelated{i}")
                };
                summaries.push(json!({"id":format!("unrelated.{i}"),"target":{"path":format!("unrelated/{i}.rs"),"symbol":format!("unrelated.Api{i}.{name}"),"has_receiver":true,"parameter_count":0},"completeness":"complete","ordinary_heap_unchanged":true,"transfers":[],"concurrency_effects":[]}));
            }
            let pack = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap();
            let (original, reader) = catalog_fixture_active(&[pack], "lock-index-count");
            let counts = Arc::new(Mutex::new(Vec::new()));
            let active = metadata_only_active_with_reader(
                &original,
                Arc::new(CountReader {
                    inner: Arc::new(reader),
                    counts: counts.clone(),
                }),
            );
            counts.lock().unwrap().clear();
            assert!(matches!(
                active.lock_acquire_presence("rust"),
                FamilyPresence::Present
            ));
            let q1 = std::mem::take(&mut *counts.lock().unwrap());
            let result = active.lock_acquire_families("rust", "lock", true);
            assert!(result.jvm_open.is_none());
            assert!(!result.rows.is_empty());
            let q3 = std::mem::take(&mut *counts.lock().unwrap());
            let actual = (
                q1.len(),
                q1.iter()
                    .map(|row| row.1.load(Ordering::Relaxed))
                    .sum::<usize>(),
                q3.len(),
                q3.iter()
                    .map(|row| row.1.load(Ordering::Relaxed))
                    .sum::<usize>(),
            );
            eprintln!("lock counts same_name={same_name} unrelated={count}: {actual:?}");
            assert_eq!(*expected.get_or_insert(actual), actual);
            let matched = active.procedure_summaries_for_member(
                crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
                    "rust",
                    "std.sync.Mutex",
                    "lock",
                    true,
                    0,
                ),
            );
            assert!(!matched.records.is_empty());
            let ordinary = std::mem::take(&mut *counts.lock().unwrap());
            assert_eq!(
                ordinary.len(),
                2,
                "existing exact family question statement count"
            );
            assert!(
                ordinary
                    .iter()
                    .all(|(is_lock_sql, _)| !is_lock_sql.load(Ordering::Relaxed)),
                "non-lock question issued projection SQL"
            );
        }
    }
}

#[test]
fn uncovered_read_only_lock_index_is_open() {
    use crate::analyzer::semantic_model::catalog::{
        CatalogOpenMode, DurablePackSource, DurablePackSourceKind,
    };
    use crate::analyzer::semantic_model::runtime::{
        SemanticModelActivationRequest, SemanticModelResolutionOutcome,
        resolve_active_semantic_models,
    };
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::FamilyPresence;
    let _languages = neutral_catalog_languages();
    let pack = compile_source(
        SourceFormat::Json,
        include_bytes!("fixtures/locks-13611.json"),
        &CompilerOptions::default(),
    )
    .unwrap();
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    catalog
        .install(
            &pack,
            &DurablePackSource {
                kind: DurablePackSourceKind::Installed,
                source_id: "lock-open".into(),
            },
        )
        .unwrap();
    let database = Connection::open(catalog.root().join("catalog.db")).unwrap();
    // Recreate a v32 catalog with semantic rows already indexed, then upgrade
    // the schema without running any lock backfill.
    database.execute_batch("DROP INDEX catalog_declaration_names_ascii_folded; DROP TABLE catalog_activation_prepared; DROP TABLE catalog_activation_publication; DROP TABLE catalog_lock_acquire_members; DROP TABLE catalog_lock_acquire_indexed_shards; PRAGMA user_version=32;").unwrap();
    drop(database);
    drop(
        brokk_bifrost_semantic_model::analyzer::semantic_model::catalog::db::open(
            catalog.root(),
            CatalogOpenMode::ReadWrite,
        )
        .unwrap(),
    );
    let read_only = SemanticPackCatalog::open(
        catalog.root(),
        CatalogOpenMode::ReadOnly,
        CatalogOptions::default(),
    )
    .unwrap();
    let request = SemanticModelActivationRequest {
        release_selection: Default::default(),
        host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
        bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
        approximate_standard_libraries: Vec::new(),
        evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
            language: "rust".into(),
            ecosystem: "cargo".into(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: Some("test.rust-std-sync-locks".into()),
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        }],
        controls: Vec::new(),
        limits: Default::default(),
    };
    let rows =
        match resolve_active_semantic_models(&read_only, &request, &CancellationToken::default()) {
            SemanticModelResolutionOutcome::Ready(rows) => rows,
            other => panic!("read-only catalog activation failed: {other:?}"),
        };
    assert_eq!(rows.shards().len(), 1);
    assert!(rows.shards()[0].decoded.is_none());
    let summaries = rows.procedure_summaries_for_member(
        crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
            "rust",
            "std.sync.Mutex",
            "lock",
            true,
            0,
        ),
    );
    assert!(!summaries.records.is_empty());
    let FamilyPresence::Open(open) = rows.lock_acquire_presence("rust") else {
        panic!("missing lock index must keep presence open");
    };
    assert!(open.is_index_unavailable() && open.covers("rust"));
    let families = rows.lock_acquire_families("rust", "lock", true);
    assert!(families.rows.is_empty());
    assert!(
        families
            .open_for_language("rust")
            .is_some_and(|reason| reason.is_index_unavailable())
    );
}

#[test]
fn lock_summary_without_family_identity_is_open() {
    use crate::analyzer::semantic_model::runtime::FamilyOpen;
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use crate::analyzer::store::model_catalog::ActivationCatalogReader;
    use brokk_bifrost_resolution_api::active_models::FamilyPresence;
    use brokk_bifrost_store_api::model_catalog::{
        CatalogParam, CatalogReadError, CatalogRowError, CatalogRowReader, OwnedCatalogRows,
    };

    struct FailedLockReader(
        Arc<crate::analyzer::semantic_model::catalog::CatalogRuntimeSourceReader>,
    );
    impl CatalogRowReader for FailedLockReader {
        fn row_error(&self, op: &'static str, error: CatalogRowError) -> CatalogReadError {
            self.0.row_error(op, error)
        }
        fn owned_rows(
            &self,
            sql: &str,
            _params: &[(&str, CatalogParam<'_>)],
            _token: &CancellationToken,
        ) -> Result<OwnedCatalogRows, CatalogReadError> {
            assert_eq!(sql, questions::LOCK_ACQUIRE_PRESENCE);
            Err(CatalogError::sqlite(
                "test lock reader failure",
                rusqlite::Error::QueryReturnedNoRows,
            )
            .into())
        }
    }
    impl ActivationCatalogReader for FailedLockReader {
        fn reopen_with_shard_keys(
            &self,
            shards: &[brokk_bifrost_store::analyzer::store::active_models::CatalogShardRowIdentity],
        ) -> Result<Arc<dyn ActivationCatalogReader>, CatalogError> {
            self.0
                .reopen_with_shard_keys(shards.iter().copied())
                .map(|reader| Arc::new(Self(Arc::new(reader))) as Arc<dyn ActivationCatalogReader>)
        }
        fn query_callable_values(
            &self,
            q: &crate::analyzer::semantic_model::catalog::CatalogCallableValuesQuery<'_>,
            l: crate::analyzer::semantic_model::catalog::CatalogCallableValuesQueryLimits,
            c: &CancellationToken,
        ) -> Result<
            crate::analyzer::semantic_model::catalog::CatalogCallableValuesQueryResult,
            CatalogError,
        > {
            self.0.query_callable_values(q, l, c)
        }
        fn read_go_source(
            &self,
            q: &crate::analyzer::semantic_model::catalog::CatalogGoSourceRequest<'_>,
            l: crate::analyzer::semantic_model::catalog::CatalogGoSourceReadLimits,
            c: &CancellationToken,
        ) -> Result<
            Option<crate::analyzer::semantic_model::catalog::CatalogExactGoSourceSet>,
            CatalogError,
        > {
            self.0.read_go_source(q, l, c)
        }
    }
    let _languages = neutral_catalog_languages();
    let mut source: Value =
        serde_json::from_str(include_str!("fixtures/locks-13611.json")).unwrap();
    // Valid acquisition summaries precede and follow the malformed one.
    source["shards"][0]["payload"]["summaries"][1]["target"]["symbol"] = json!("(");
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let (original, reader) = catalog_fixture_active(&[pack], "lock-missing-identity");
    // Decoded malformed content has a distinct, realm-scoped content cause.
    let FamilyPresence::Open(decoded_open) = original.lock_acquire_presence("rust") else {
        panic!("malformed decoded summary must be open")
    };
    assert_eq!(
        decoded_open.reason,
        "lock-acquire family identity unavailable"
    );
    assert!(!decoded_open.is_execution_dependent());
    assert!(!decoded_open.is_index_unavailable());
    assert!(decoded_open.covers("rust"));
    assert!(!decoded_open.covers("python"));
    assert!(matches!(
        original.lock_acquire_presence("python"),
        FamilyPresence::Absent
    ));
    // A row-backed unmarked shard cannot distinguish malformed content from
    // unavailable indexing, so it reports the scoped index-coverage gap.
    let active = metadata_only_active(&original, &reader);
    let FamilyPresence::Open(index_open) = active.lock_acquire_presence("rust") else {
        panic!("unindexed summary must be open")
    };
    assert_eq!(index_open.reason, "lock-acquire index unavailable");
    assert!(index_open.is_execution_dependent());
    assert!(index_open.is_index_unavailable());
    assert!(index_open.covers("rust"));
    assert!(!index_open.covers("python"));
    assert!(matches!(
        active.lock_acquire_presence("python"),
        FamilyPresence::Absent
    ));
    let families = active.lock_acquire_families("rust", "lock", true);
    assert_eq!(families.open_for_language("rust"), Some(index_open));
    assert_eq!(families.open_for_language("python"), None);
    // Both paths are open and contribute no families from this shard. Their
    // causes may differ: a missing index cannot distinguish malformed content
    // from a transient index failure, so the row-backed cause is conservative.
    for member in ["lock", "read", "write"] {
        let decoded = original.lock_acquire_families("rust", member, true);
        let indexed = active.lock_acquire_families("rust", member, true);
        assert_eq!(decoded.rows, indexed.rows);
        assert!(decoded.rows.is_empty());
        assert!(decoded.open_for_language("rust").is_some());
        assert!(indexed.open_for_language("rust").is_some());
    }
    let other = active.lock_acquire_families("python", "lock", true);
    assert!(other.rows.is_empty());
    assert_eq!(other.open_for_language("python"), None);
    let failed = metadata_only_active_with_reader(
        &original,
        Arc::new(FailedLockReader(Arc::new(reader.clone()))),
    );
    let FamilyPresence::Open(read_failure) = failed.lock_acquire_presence("rust") else {
        panic!("reader failure must leave lock presence open");
    };
    assert_eq!(read_failure.reason, "lock-acquire catalog read failed");
    assert!(read_failure.is_execution_dependent());
    assert!(!read_failure.is_cancellation() && !read_failure.is_index_unavailable());
    assert_eq!(index_open.merge(read_failure), read_failure);
    assert_eq!(read_failure.merge(index_open), read_failure);
    let cancelled = FamilyOpen::jvm_cancelled();
    assert_eq!(index_open.merge(cancelled), cancelled);
    assert_eq!(cancelled.merge(index_open), cancelled);
    let custom = brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen::content_for_realm("custom gap", "custom-realm");
    assert!(custom.covers("custom-realm"));
    assert!(!custom.covers("rust"));
    assert!(!custom.is_execution_dependent());
    let custom_index = brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen::index_unavailable("custom index unavailable", "custom-realm");
    assert!(custom_index.is_index_unavailable() && custom_index.covers("custom-realm"));
    assert!(!custom_index.covers("rust") && custom_index.is_execution_dependent());
    let jvm = brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen::content_for_realm("JVM gap", "java");
    assert!(jvm.covers("java") && jvm.covers("kotlin") && jvm.covers("scala") && jvm.covers("jvm"));
    assert!(!jvm.covers("rust"));
}

#[cfg(test)]
pub(crate) fn assert_uncovered_lock_questions_open(
    catalog: &SemanticPackCatalog,
    pack: &CompiledSemanticModelPack,
) {
    use brokk_bifrost_resolution_api::active_models::FamilyPresence;
    let validated = validate_pack(pack, &DecodeLimits::default()).unwrap();
    let mut shards = fixture_shards(pack, validated.shards, "lock-uncovered");
    for shard in &mut shards {
        Arc::get_mut(&mut shard.metadata).unwrap().source_kind = CatalogPackSourceKind::Installed;
    }
    let (reader, identities) = catalog
        .runtime_source_reader_with_shard_keys(shards.iter().map(|s| {
            (
                s.manifest.content_sha256.as_str(),
                s.descriptor.shard_id.as_str(),
                s.source_kind,
            )
        }))
        .unwrap();
    for (shard, identity) in shards.iter_mut().zip(identities) {
        Arc::get_mut(&mut shard.metadata).unwrap().row_store = Some(identity);
    }
    let original = active(shards);
    let rows = metadata_only_active(&original, &reader);
    assert!(matches!(
        rows.lock_acquire_presence("rust"),
        FamilyPresence::Open(_)
    ));
    assert!(
        rows.lock_acquire_families("rust", "lock", true)
            .jvm_open
            .is_some()
    );
}

#[test]
fn unmarked_declaration_shard_does_not_open_lock_questions() {
    use crate::analyzer::semantic_model::catalog::{
        CatalogOpenMode, DurablePackSource, DurablePackSourceKind,
    };
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    use brokk_bifrost_resolution_api::active_models::FamilyPresence;
    let _languages = neutral_catalog_languages();
    let lock_pack = compile_source(
        SourceFormat::Json,
        include_bytes!("fixtures/locks-13611.json"),
        &CompilerOptions::default(),
    )
    .unwrap();
    let mut source: Value = serde_json::from_slice(include_bytes!(
        "../../../../testdata/semantic-model-packs/declarations-v1.json"
    ))
    .unwrap();
    source["language"] = json!("rust");
    let declaration_pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let mut shards = Vec::new();
    for pack in [&lock_pack, &declaration_pack] {
        catalog
            .install(
                pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "lock-declarations".into(),
                },
            )
            .unwrap();
        shards.extend(fixture_shards(
            pack,
            validate_pack(pack, &DecodeLimits::default())
                .unwrap()
                .shards,
            "lock-declarations",
        ));
    }
    let database = Connection::open(catalog.root().join("catalog.db")).unwrap();
    database.execute("DELETE FROM catalog_lock_acquire_indexed_shards WHERE shard_key IN (SELECT shard_key FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest=?1)", [&declaration_pack.manifest.content_sha256]).unwrap();
    drop(database);
    let read_only = SemanticPackCatalog::open(
        catalog.root(),
        CatalogOpenMode::ReadOnly,
        CatalogOptions::default(),
    )
    .unwrap();
    for shard in &mut shards {
        Arc::get_mut(&mut shard.metadata).unwrap().source_kind = CatalogPackSourceKind::Installed;
    }
    let (reader, identities) = read_only
        .runtime_source_reader_with_shard_keys(shards.iter().map(|s| {
            (
                s.manifest.content_sha256.as_str(),
                s.descriptor.shard_id.as_str(),
                s.source_kind,
            )
        }))
        .unwrap();
    for (shard, identity) in shards.iter_mut().zip(identities) {
        Arc::get_mut(&mut shard.metadata).unwrap().row_store = Some(identity);
    }
    let original = active(shards);
    let rows = metadata_only_active(&original, &reader);
    assert!(matches!(
        rows.lock_acquire_presence("rust"),
        FamilyPresence::Present
    ));
    let families = rows.lock_acquire_families("rust", "lock", true);
    assert!(families.jvm_open.is_none());
    assert!(!families.rows.is_empty());
}

#[test]
fn empty_activation_with_rejected_jvm_owner_keeps_lock_questions_open() {
    use brokk_bifrost_resolution_api::active_models::FamilyPresence;
    use brokk_bifrost_resolution_api::model_catalog::{
        RefusingRowReaderSource, RequestRowReaderSource,
    };
    use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::FamilyOpen;
    let mut models = active(Vec::new());
    assert!(matches!(
        models.lock_acquire_presence("java"),
        FamilyPresence::Absent
    ));
    let reason = FamilyOpen::jvm_stale_membership("test rejected JVM selection");
    let source: Arc<dyn RequestRowReaderSource> = Arc::new(RefusingRowReaderSource { reason });
    models.install_request_source(Some(source)).unwrap();
    assert!(
        matches!(models.lock_acquire_presence("java"), FamilyPresence::Open(open) if open == reason)
    );
    let families = models.lock_acquire_families("java", "lock", true);
    assert!(families.rows.is_empty());
    assert_eq!(families.open_for_language("java"), Some(reason));
}

#[cfg(test)]
pub(crate) fn assert_covered_lock_questions_present(
    catalog: &SemanticPackCatalog,
    pack: &CompiledSemanticModelPack,
) {
    use brokk_bifrost_resolution_api::active_models::FamilyPresence;
    let validated = validate_pack(pack, &DecodeLimits::default()).unwrap();
    let mut shards = fixture_shards(pack, validated.shards, "lock-reindexed");
    for shard in &mut shards {
        Arc::get_mut(&mut shard.metadata).unwrap().source_kind = CatalogPackSourceKind::Installed;
    }
    let (reader, identities) = catalog
        .runtime_source_reader_with_shard_keys(shards.iter().map(|s| {
            (
                s.manifest.content_sha256.as_str(),
                s.descriptor.shard_id.as_str(),
                s.source_kind,
            )
        }))
        .unwrap();
    for (shard, identity) in shards.iter_mut().zip(identities) {
        Arc::get_mut(&mut shard.metadata).unwrap().row_store = Some(identity);
    }
    let original = active(shards);
    let rows = metadata_only_active(&original, &reader);
    assert!(matches!(
        rows.lock_acquire_presence("rust"),
        FamilyPresence::Present
    ));
    let families = rows.lock_acquire_families("rust", "lock", true);
    assert!(families.jvm_open.is_none());
    assert!(!families.rows.is_empty());
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16490: published runtime bases disagreed with joined sidecar coordinates when the representative abstained"
)]
fn joined_runtime_bases_publication_matches_sidecar_coordinates() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    for empty in [false, true] {
        for reverse in [false, true] {
            let bases = if empty {
                json!([])
            } else {
                json!([{"kind":"named","name":"builtins.object"}])
            };
            let mut packs = [true, false].map(|representative| {
                let mut source: Value = serde_json::from_slice(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"),"/testdata/semantic-model-packs/declarations-v1.json"))).unwrap();
                source["schema_version"] = json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
                source["pack_id"] = json!(if representative {"fixture.python.runtime-representative"} else {"fixture.python.runtime-claim"});
                source["language"] = json!("python"); source["ecosystem"] = json!("pypi");
                source["compatibility"] = json!({}); source["shards"][0]["activation"] = json!([{}]);
                let mut owner = json!({"id":"type.shared","name":"example.Shared","type_kind":"class","visibility":"public",
                    "locator":{"kind":"artifact","path":"shared.pyi","symbol":"example.Shared"}});
                if representative { owner["aliases"] = json!(["example.SharedAlias"]); } else {owner["runtime_bases"] = bases.clone();}
                source["shards"][0]["payload"] = json!({"kind":"declaration_facts","types":[owner],"members":[]});
                compile_source(SourceFormat::Json,&serde_json::to_vec(&source).unwrap(),&CompilerOptions::default()).unwrap()
            });
            if reverse {
                packs.reverse();
            }
            let (active, _reader) = catalog_fixture_active(&packs, "runtime-base-sidecar");
            let directory = TempDir::new().unwrap();
            let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
                directory.path(),
                Language::Python,
            )));
            let reads = composition::RowCompositionReads::new(&active, &[], &[]);
            let group = reads
                .compose_group(
                    &analyzer,
                    &composition::CompositionGroupKey {
                        language: "python".into(),
                        module_namespace: false,
                        identity: "example.Shared".into(),
                    },
                )
                .unwrap();
            let [owner] = group.symbols.as_slice() else {
                panic!("one joined owner: {:#?}", group.symbols)
            };
            assert_eq!(
                owner.provenance.pack_id,
                "fixture.python.runtime-representative"
            );
            assert_eq!(owner.semantic_contributors.len(), 1);
            assert_eq!(
                owner.semantic_contributors[0].pack_id,
                "fixture.python.runtime-claim"
            );
            let expected: Vec<TypeRef> = serde_json::from_value(bases.clone()).unwrap();
            assert_eq!(
                owner.python_runtime_bases,
                Some(expected.clone()),
                "{owner:#?}"
            );
            let sidecar = group
                .sidecar
                .iter()
                .find_map(|entry| {
                    if let composition::GroupSidecar::JoinedOwner(owner) = entry {
                        Some(owner)
                    } else {
                        None
                    }
                })
                .expect("the join path must publish a sidecar");
            assert_eq!(sidecar.symbol_index, 0);
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17764: unrelated provider reusing a pack-local ID leaked through the raw-ID fallback"
)]
fn contributed_collection_flows_match_catalog_rows() {
    use super::test_support::{class, overlay};
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let _languages = neutral_catalog_languages();
    for (count, disagree, standalone, representative_only, partial) in [
        (3, false, false, false, false),
        (3, true, false, false, false),
        (2, true, false, false, false),
        (4, false, true, false, false),
        (4, true, true, false, false),
        (3, false, false, true, false),
        (3, false, false, false, true),
    ] {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        source["schema_version"] =
            json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
        source["language"] = json!("java");
        source["ecosystem"] = json!("maven");
        source["compatibility"] = json!({});
        source["shards"][0]["activation"] = json!([{}]);
        source["shards"][0]["payload"] = json!({"kind":"declaration_facts", "types": (["type.item", "type.handle", "type.key", "type.value"].iter().map(|id| json!({"id":id,"name":format!("pkg.{id}"),"type_kind":"class","visibility":"public","locator":{"kind":"artifact","path":"item.pyi","symbol":id}})).collect::<Vec<_>>()), "members":[
            {"id":"member.item","owner":"type.item","name":"run","member_kind":"method","visibility":"public","callable_family_complete":true,"signature":{"parameters":[],"returns":{"kind":"declared","id":"type.handle"}},"receiver":{"pointer":false},"locator":{"kind":"artifact","path":"item.pyi","symbol":"pkg.Item.run"}},
            {"id":"member.next","owner":"type.handle","name":"next","member_kind":"method","visibility":"public","callable_family_complete":true,"signature":{"parameters":[],"returns":{"kind":"tuple","elements":[{"kind":"by_ref","element":{"kind":"declared","id":"type.key"}},{"kind":"by_ref","element":{"kind":"declared","id":"type.value"}}]}},"receiver":{"pointer":false},"locator":{"kind":"artifact","path":"item.pyi","symbol":"pkg.Item.next"}}], "relations":[]});
        let mut deferred: Value = serde_json::from_slice(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../bifrost-semantic-model/src/analyzer/semantic_model/csmi/profiles/deferred-yield-shared-entry.json"))).unwrap();
        let mut pending = vec![&mut deferred];
        while let Some(value) = pending.pop() {
            match value {
                Value::String(text) => match text.as_str() {
                    "iter" => *text = "member.item".into(),
                    "next" => *text = "member.next".into(),
                    "Iter" => *text = "type.handle".into(),
                    "Key" => *text = "type.key".into(),
                    "Value" => *text = "type.value".into(),
                    "Map" => *text = "type.item".into(),
                    _ => {}
                },
                Value::Array(values) => pending.extend(values.iter_mut()),
                Value::Object(values) => pending.extend(values.values_mut()),
                _ => {}
            }
        }
        let mut packs = Vec::new();
        for i in 0..count {
            source["completeness"] = json!(if partial && i == 1 {
                "partial"
            } else {
                "complete"
            });
            source["shards"][0]["deferred_yields"] = json!({"yields":[{"factory":"member.item","resume":"member.next","handleType":"type.handle","payload":deferred,"coverage":"complete"}]});
            if (representative_only && i > 0) || (standalone && disagree && i == count - 1) {
                source["shards"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("deferred_yields");
            } else if disagree && !standalone && i == 0 {
                source["shards"][0]["deferred_yields"]["yields"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("coverage");
            }

            source["pack_id"] = json!(format!("fixture.flow-{i}"));
            source["shards"][0]["collection_flows"] = json!({"flows":[{"callable":"member.item","payload":{"kind":"collection-flow","callable":"member.item","roots":[],"transfers":[],"invocations":[]},"coverage":"complete"}]});
            if standalone && disagree && i == count - 1 {
                source["shards"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("collection_flows");
            } else if disagree && !standalone && i == 0 {
                source["shards"][0]["collection_flows"]["flows"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("coverage");
            }
            packs.push(
                compile_source(
                    SourceFormat::Json,
                    &serde_json::to_vec(&source).unwrap(),
                    &CompilerOptions::default(),
                )
                .unwrap(),
            );
        }
        let (active, reader) = catalog_fixture_active(&packs, "contributed-flow-parity");
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Java)));
        let build = |active: &Arc<ResolvedActiveSemanticModels>| {
            SemanticModelOverlay::build(
                &analyzer,
                active,
                &CancellationToken::new(),
                u64::MAX,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap()
        };
        let eager = build(&active);
        let row = build(&metadata_only_active(&active, &reader));
        let mut flows = eager.collection_flow_contracts();
        flows.sort_by_key(|flow| flow.provenance.pack_id.clone());
        let flow_count = if standalone && disagree {
            count - 1
        } else {
            count
        };
        assert_eq!(flows.len(), flow_count);
        let mut symbol = class("synthetic.joined", "java");
        symbol.id = "member.item".into();
        symbol.provenance = flows[0].provenance.clone();
        symbol.semantic_contributors = flows[1..if standalone { count - 1 } else { count }]
            .iter()
            .map(|flow| flow.provenance.clone())
            .collect();
        let id = symbol.id.clone();
        let mut symbols = vec![symbol.clone()];
        if standalone {
            let mut other = class("synthetic.other", "java");
            other.id = id.clone();
            other.provenance = flows[if flow_count == count { count - 1 } else { 0 }]
                .provenance
                .clone();
            if flow_count != count {
                other.provenance.pack_digest = "missing".into();
            }
            symbols.push(other);
        }
        let mut decoded = overlay(symbols.clone(), Vec::new());
        let mut yields = eager.deferred_yield_contracts();
        yields.sort_by_key(|yield_| yield_.provenance.pack_id.clone());
        for (index, contract) in yields.iter().enumerate() {
            decoded
                .deferred_yields_by_scope
                .entry((
                    contract.factory.clone(),
                    contract.resume.clone(),
                    contract.handle_type.clone(),
                ))
                .or_default()
                .push(index);
        }
        decoded.deferred_yields = yields;
        decoded.collection_flows = flows;
        decoded
            .collection_flows_by_callable
            .insert("member.item".to_owned(), (0..flow_count).collect());
        let mut rows = overlay(symbols.clone(), Vec::new());
        rows.row_source = row.row_source.clone();
        let decoded_answer = decoded.collection_flows_for(&symbol);
        let row_answer = rows.collection_flows_for(&symbol);
        assert_eq!(format!("{decoded_answer:?}"), format!("{row_answer:?}"));
        assert_eq!(
            decoded_answer.disposition,
            if (disagree && !standalone) || partial {
                SemanticModelOverlayDisposition::Conflict
            } else {
                SemanticModelOverlayDisposition::Unique
            }
        );
        assert_eq!(
            decoded_answer.records.len(),
            if (disagree && !standalone) || partial {
                count
            } else {
                1
            }
        );
        assert_eq!(
            decoded.unique_complete_collection_flow(&symbol).is_some(),
            (!disagree || standalone) && !partial
        );
        assert_eq!(
            rows.unique_complete_collection_flow(&symbol).is_some(),
            (!disagree || standalone) && !partial
        );
        for (decoded_yields, row_yields) in [
            (
                decoded.deferred_yields_for(&symbol, "member.next", "type.handle"),
                rows.deferred_yields_for(&symbol, "member.next", "type.handle"),
            ),
            (
                decoded.deferred_yields_for_factory(&symbol),
                rows.deferred_yields_for_factory(&symbol),
            ),
        ] {
            assert_eq!(format!("{decoded_yields:?}"), format!("{row_yields:?}"));
            assert_eq!(
                decoded_yields.disposition,
                if (disagree && !standalone) || partial {
                    SemanticModelOverlayDisposition::Conflict
                } else {
                    SemanticModelOverlayDisposition::Unique
                }
            );
            assert_eq!(
                decoded_yields.records.len(),
                if (disagree && !standalone) || partial {
                    count
                } else {
                    1
                }
            );
            assert_eq!(
                decoded_yields.records[0].provenance.pack_digest,
                symbol.provenance.pack_digest
            );
        }
        if standalone {
            let other = &symbols[1];
            let direct = decoded.collection_flows_for(other);
            let row_direct = rows.collection_flows_for(other);
            assert_eq!(format!("{direct:?}"), format!("{row_direct:?}"));
            for (a, b) in [
                (
                    decoded.deferred_yields_for(other, "member.next", "type.handle"),
                    rows.deferred_yields_for(other, "member.next", "type.handle"),
                ),
                (
                    decoded.deferred_yields_for_factory(other),
                    rows.deferred_yields_for_factory(other),
                ),
            ] {
                assert_eq!(format!("{a:?}"), format!("{b:?}"));
                assert_eq!(
                    a.disposition,
                    if flow_count == count {
                        SemanticModelOverlayDisposition::Unique
                    } else {
                        SemanticModelOverlayDisposition::Empty
                    }
                );
            }

            assert_eq!(
                direct.disposition,
                if flow_count == count {
                    SemanticModelOverlayDisposition::Unique
                } else {
                    SemanticModelOverlayDisposition::Empty
                }
            );
            assert_eq!(
                decoded.unique_complete_collection_flow(other).is_some(),
                flow_count == count
            );
            assert_eq!(
                rows.unique_complete_collection_flow(other).is_some(),
                flow_count == count
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18377: row-backed hierarchy reported conflicting same-ID owners as unique and unambiguous"
)]
fn same_id_owner_contract_and_cross_kind_backing_parity() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let mut mismatches = Vec::new();
    for case in 0..4 {
        let opposite = case == 1;
        let mut packs = [0, 1, 2].map(|i| {
            let mut source: Value = serde_json::from_slice(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/semantic-model-packs/declarations-v1.json"))).unwrap();
            source["schema_version"] = json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
            source["pack_id"] = json!(format!("fixture.probe.{i}"));
            source["language"] = json!("rust"); source["ecosystem"] = json!("cargo");
            source["compatibility"] = json!({}); source["shards"][0]["activation"] = json!([{}]);
            let mut owner = json!({"id":if i == 2 {"type.other"} else {"type.shared"},"name":if i == 2 {"example.Other"} else {"example.Shared"},"type_kind":"class","visibility":"public", "locator":{"kind":"artifact","path":"shared.pyi","symbol":"example.Shared"}});
            if case == 3 && i != 2 { owner["visibility"] = json!(if i == 0 {"public"} else {"private"}); }
            if i == 0 { owner["aliases"] = json!(["example.SharedAlias"]); }
            if i != 2 { owner["hierarchy"] = json!([{"hierarchy_kind":"extends", "target":{"kind":"named", "name":"example.Base"}}]); }
            let mut members = vec![];
            if i == 2 {
                let mut member = source["shards"][0]["payload"]["members"][0].clone();
                member["id"] = json!("type.shared"); member["owner"] = json!("type.other");
                members.push(member);
            }
            source["shards"][0]["payload"] = json!({"kind":"declaration_facts","types":[owner],"members":members,"relations":[]});
            if case == 0 && i == 1 {
                source["shards"][0]["collection_flows"] = json!({"flows":[{"callable":"type.shared","payload":{"kind":"collection-flow","callable":"type.shared","roots":[],"transfers":[],"invocations":[]},"coverage":"complete"}]});
            }
            compile_source(SourceFormat::Json, &serde_json::to_vec(&source).unwrap(), &CompilerOptions::default()).unwrap()
        });
        if !opposite {
            packs[2] = packs[0].clone();
        }
        let packs = if opposite { &packs[..] } else { &packs[..2] };
        let (active, reader) = catalog_fixture_active(packs, "probe-18377");
        let records = active
            .all_type_records_with_id("type.shared")
            .rows
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        let signatures = records
            .iter()
            .map(|r| {
                active
                    .declaration_contract_signature(
                        "type.shared",
                        &composition::record_provider(r),
                        &mut || Ok::<(), ()>(()),
                    )
                    .unwrap()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let members = active
            .all_member_records_with_id("type.shared")
            .rows
            .count();
        assert_eq!(signatures[0] == signatures[1], case != 0);
        assert_ne!(records[0].record, records[1].record);
        let joins =
            composition::same_id_owner_group_joins(&active, "type.shared", &records).unwrap();
        assert_eq!(joins, case == 2);
        if case == 3 {
            let families =
                composition::owner_declaration_families(&active, "type.shared", records.clone())
                    .unwrap();
            assert!(
                families
                    .iter()
                    .any(|(_, matched)| matched.records.len() == 2),
                "not ranked equal-rank distinct family: {families:?}"
            );
        }
        assert_eq!(members, usize::from(opposite));
        let directory = TempDir::new().unwrap();
        let analyzer =
            EmptyAnalyzer::new(Arc::new(TestProject::new(directory.path(), Language::Rust)));
        let row_active = metadata_only_active(&active, &reader);
        assert!(!row_active.shards.is_empty());
        assert!(row_active.shards.iter().all(|s| s.decoded.is_none()));
        let mut answers = Vec::new();
        for active in [&active, &row_active] {
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                active,
                &CancellationToken::new(),
                u64::MAX,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let answer = overlay.symbols_named("example.Shared");
            let relations = overlay.relations_from("type.shared");
            assert_eq!(relations.records.len(), 2, "case={case}");
            assert_eq!(
                relations.disposition,
                if case == 2 {
                    SemanticModelOverlayDisposition::Unique
                } else {
                    SemanticModelOverlayDisposition::Conflict
                },
                "case={case}"
            );
            assert!(
                relations
                    .records
                    .iter()
                    .all(|relation| relation.provenance.ambiguous == (case != 2)),
                "case={case}"
            );
            let selected = overlay
                .model_type_owner(
                    "rust",
                    &TypeRef::Named {
                        name: "example.Shared".into(),
                        arguments: vec![],
                        nullable: false,
                    },
                    &active.model_provider_selection(),
                    &CancellationToken::new(),
                )
                .unwrap();
            if case < 2 {
                assert_eq!(
                    answer.disposition,
                    SemanticModelOverlayDisposition::Conflict
                );
                assert_eq!(answer.records.len(), 2);
                let ModelTypeOwnerAnswer::Ambiguous(owners) = &selected else {
                    panic!("expected both owner providers, case={case}: {selected:?}");
                };
                let mut providers = owners
                    .iter()
                    .map(|owner| owner.provider.pack_id.as_str())
                    .collect::<Vec<_>>();
                providers.sort_unstable();
                assert_eq!(providers, ["fixture.probe.0", "fixture.probe.1"]);
            }
            answers.push((
                answer.disposition,
                answer.records,
                format!("{selected:?}"),
                format!("{relations:?}"),
            ));
        }
        if answers[0] != answers[1] {
            mismatches.push(case);
        }
    }
    assert!(mismatches.is_empty(), "divergent cases: {mismatches:?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16490: differing authored IDs and class identities must remain typed conflicts in either provider order"
)]
fn authored_owner_identity_disagreements_remain_open() {
    let _languages = neutral_catalog_languages();
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    for case in 0..3 {
        for reverse in [false, true] {
            let mut packs = [0, 1].map(|i| {
                let mut source: Value = serde_json::from_slice(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/semantic-model-packs/declarations-v1.json"))).unwrap();
                source["schema_version"] = json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
                source["pack_id"] = json!(format!("fixture.identity.{i}"));
                source["language"] = json!("python");
                source["ecosystem"] = json!("pypi");
                source["compatibility"] = json!({});
                source["shards"][0]["activation"] = json!([{}]);
                let mut owner = json!({"id":"type.shared", "name":"example.Shared", "type_kind":"class", "visibility":"public", "locator":{"kind":"artifact","path":"shared.pyi","symbol":"example.Shared"}});
                if i == 1 {
                    match case {
                        0 => owner["id"] = json!("type.other"),
                        1 => { owner["name"] = json!("example.Other"); owner["aliases"] = json!(["example.Shared"]); },
                        _ => owner["type_kind"] = json!("interface"),
                    }
                }
                source["shards"][0]["payload"] = json!({"kind":"declaration_facts", "types":[owner], "members":[], "relations":[]});
                compile_source(SourceFormat::Json, &serde_json::to_vec(&source).unwrap(), &CompilerOptions::default()).unwrap()
            });
            if reverse {
                packs.reverse();
            }
            let (active, reader) = catalog_fixture_active(&packs, "identity-disagreement");
            let row = metadata_only_active(&active, &reader);
            let directory = TempDir::new().unwrap();
            let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
                directory.path(),
                Language::Python,
            )));
            for active in [&active, &row] {
                let overlay = SemanticModelOverlay::build(
                    &analyzer,
                    active,
                    &CancellationToken::new(),
                    u64::MAX,
                    &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
                )
                .unwrap();
                let answer = overlay
                    .model_type_owner(
                        "python",
                        &TypeRef::Named {
                            name: "example.Shared".into(),
                            arguments: vec![],
                            nullable: false,
                        },
                        &active.model_provider_selection(),
                        &CancellationToken::new(),
                    )
                    .unwrap();
                assert!(
                    matches!(
                        answer,
                        ModelTypeOwnerAnswer::Ambiguous(_) | ModelTypeOwnerAnswer::Conflict(_)
                    ),
                    "case={case} reverse={reverse}: {answer:?}"
                );
            }
        }
    }
}

#[cfg(test)]
fn realm_collision_17425(
    same_name: bool,
    foreign: bool,
) -> Vec<Vec<(String, String, bool, usize)>> {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let packs: Vec<_> = (0..if foreign { 3 } else { 2 }).map(|i| {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/semantic-model-packs/declarations-v1.json"))).unwrap();
        source["schema_version"] = json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
        let rust = i == 2;
        source["pack_id"] = json!(format!("fixture.probe17425.{}", if rust { "a" } else if i == 0 { "b" } else { "c" }));
        source["language"] = json!(if rust { "rust" } else { "python" });
        source["ecosystem"] = json!(if rust { "cargo" } else { "pypi" });
        source["compatibility"] = json!({});
        source["shards"][0]["activation"] = json!([{}]);
        let owner = json!({"id":"type.shared","name":if rust && !same_name { "crate::Shared" } else { "example.Shared" },"type_kind":"class","visibility":"public", "locator":{"kind":"artifact","path":"shared.pyi","symbol":"example.Shared"}});
        source["shards"][0]["payload"] = json!({"kind":"declaration_facts","types":[owner],"members":[],"relations":[]});
        compile_source(SourceFormat::Json, &serde_json::to_vec(&source).unwrap(), &CompilerOptions::default()).unwrap()
    }).collect();
    let (active, reader) = catalog_fixture_active(&packs, "probe-17425");
    let row_active = metadata_only_active(&active, &reader);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
        directory.path(),
        Language::Python,
    )));
    [&active, &row_active]
        .into_iter()
        .map(|active| {
            let overlay = SemanticModelOverlay::build(
                &analyzer,
                active,
                &CancellationToken::new(),
                u64::MAX,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .unwrap();
            let mut answer: Vec<_> = overlay
                .symbols_named("example.Shared")
                .records
                .iter()
                .map(|s| {
                    (
                        s.language.clone(),
                        s.provenance.pack_id.clone(),
                        s.provenance.ambiguous,
                        s.semantic_contributors.len(),
                    )
                })
                .collect();
            answer.sort();
            answer
        })
        .collect()
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17425: foreign realm facts disabled an unselected Python owner join"
)]
fn cross_realm_distinct_fact_preserves_python_join() {
    let _languages = neutral_catalog_languages();
    let control = realm_collision_17425(false, false);
    let collision = realm_collision_17425(false, true);
    assert_eq!(control[0], control[1]);
    assert_eq!(collision[0], control[0]);
    assert_eq!(collision[1], control[0]);
    assert_eq!(
        control[0],
        vec![("python".into(), "fixture.probe17425.b".into(), false, 1)]
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#17425: identical foreign fact made mixed-backing Python owner ambiguous"
)]
fn cross_realm_identical_fact_preserves_python_join() {
    let _languages = neutral_catalog_languages();
    let collision = realm_collision_17425(true, true);
    assert_eq!(collision[0], collision[1]);
    assert_eq!(
        collision[0],
        vec![
            ("python".into(), "fixture.probe17425.b".into(), false, 1),
            ("rust".into(), "fixture.probe17425.a".into(), false, 0)
        ]
    );
}

#[test]
fn member_publication_partitions_extracted_foreign_realm() {
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, ArtifactExtractionKind, AuthoredSemanticModelPack, CompilerOptions,
        compile_pack,
    };
    let packs: Vec<_> = (0..4).map(|i| {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/semantic-model-packs/declarations-v1.json"))).unwrap();
        let rust = i >= 2;
        source["schema_version"] = json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
        source["pack_id"] = json!(format!("fixture.member17425.{i}"));
        source["language"] = json!(if rust { "rust" } else { "python" });
        source["ecosystem"] = json!(if rust { "cargo" } else { "pypi" });
        source["compatibility"] = json!({});
        source["shards"][0]["activation"] = json!([{}]);
        let mut owner = source["shards"][0]["payload"]["types"][0].clone();
        owner["id"] = json!("type.shared");
        owner["hierarchy"] = json!([]);
        let mut member = source["shards"][0]["payload"]["members"][0].clone();
        member["id"] = json!("member.shared");
        member["owner"] = json!("type.shared");
        source["shards"][0]["payload"] = json!({"kind":"declaration_facts","types":[owner],"members":[member],"relations":[]});
        let mut authored: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
        if i == 2 { authored.extraction = Some(ArtifactExtraction::single(ArtifactExtractionKind::RustdocJson, &"a".repeat(64))); }
        compile_pack(&authored, &CompilerOptions::default()).unwrap()
    }).collect();
    let (active, _reader) = catalog_fixture_active(&packs, "member-17425");
    let rows = active
        .all_member_records_with_id("member.shared")
        .rows
        .collect();
    let families = composition::MemberPublication::default()
        .families(rows, |realm, _| Ok(realm == "python"))
        .unwrap();
    let python = families
        .iter()
        .filter(|(realm, _)| realm == "python")
        .count();
    let rust = families.iter().filter(|(realm, _)| realm == "rust").count();
    assert_eq!((python, rust), (2, 1));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#20744: an unaccounted JVM producer loss must not certify an empty acquisition gap listing"
)]
fn jvm_acquisition_gap_uses_existing_extraction_loss_receipt() {
    use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
    let source = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/testdata/semantic-model-packs/declarations-v1.json"
    ));
    let pack = compile_source(SourceFormat::Json, source, &CompilerOptions::default()).unwrap();
    assert_eq!(pack.manifest.language, "java");
    let (mut active, _reader) = catalog_fixture_active(&[pack], "20744-loss-receipt");
    let digest = active.shards[0].manifest.semantic_sha256.clone();
    assert!(
        dependency_gaps(&[], &active).is_empty(),
        "fixture starts complete"
    );
    Arc::get_mut(&mut active)
        .unwrap()
        .packs_requiring_loss_receipt
        .insert(digest.clone());
    let gaps = dependency_gaps(&[], &active);
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert_eq!(gaps[0].cause, brokk_bifrost_semantic_model::analyzer::semantic_model::dependency::JvmDependencyGapCause::PartialCoverage);
    assert_eq!(
        gaps[0].partial_pack_id.as_deref(),
        Some(active.shards[0].manifest.pack_id.as_str())
    );
    Arc::get_mut(&mut active)
        .unwrap()
        .packs_naming_every_loss
        .insert(digest);
    assert!(
        dependency_gaps(&[], &active).is_empty(),
        "accounted receipt closes the gap"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21381: completeness-bit disagreement between local producer and pack raised semantic_model_conflict"
)]
fn jvm_dual_source_completeness_merges_across_backings() {
    use crate::analyzer::semantic_model::dependency::DependencyArtifactRole;
    use crate::analyzer::semantic_model::runtime::VerifiedRawArtifact;
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    use crate::analyzer::store::active_models::FamilyRows;

    let _languages = crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[
        Language::Java,
        Language::Scala,
        Language::Kotlin,
    ]);
    for (language, artifact, project_language) in [
        ("scala", "scala-library", Language::Scala),
        ("java", "jdk", Language::Java),
        ("kotlin", "kotlin-stdlib", Language::Kotlin),
    ] {
        // Partial copies disagree in raw claims; Complete copies disagree in
        // effective claims. Identical Complete copies agree, while identical
        // facts with one Partial manifest conflict. The last case changes a signature.
        for (manifest_complete, raw_claims, signature_conflict, conflict) in [
            ([false, false], [false, true], false, false),
            ([true, true], [false, true], false, true),
            ([true, true], [true, true], false, false),
            ([true, false], [true, true], false, true),
            ([false, false], [false, true], true, true),
        ] {
            let packs = [0, 1].map(|index| {
                let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/testdata/semantic-model-packs/declarations-v1.json"
                )))
                .unwrap();
                source["schema_version"] =
                    json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
                source["pack_id"] = json!(format!("fixture.{artifact}.{index}"));
                source["language"] = json!(language);
                source["ecosystem"] = json!("maven");
                source["compatibility"] = json!({});
                source["shards"][0]["activation"] = json!([{}]);
                source["shards"][0]["payload"]["relations"] = json!([]);
                let owner = &mut source["shards"][0]["payload"]["types"][0];
                owner["callable_surface_complete"] = json!(raw_claims[index]);
                owner["jvm_inventory"] = json!({
                    "callables_complete":raw_claims[index], "values_complete":raw_claims[index],
                    "types_complete":raw_claims[index], "supertypes_complete":raw_claims[index],
                    "supertypes":[], "nested_types":[], "additional_members":[]
                });
                let member = &mut source["shards"][0]["payload"]["members"][0];
                member["callable_family_complete"] = json!(raw_claims[index]);
                if signature_conflict && index == 1 {
                    member["signature"]["parameters"][0]["type"]["name"] =
                        json!("java.lang.Integer");
                }
                let mut authored: AuthoredSemanticModelPack =
                    serde_json::from_value(source).unwrap();
                authored.completeness = if manifest_complete[index] {
                    Completeness::Complete
                } else {
                    Completeness::Partial
                };
                authored.extraction = Some(ArtifactExtraction::single(
                    ArtifactExtractionKind::JavaClassJar,
                    &"a".repeat(64),
                ));
                compile_pack(&authored, &CompilerOptions::default()).unwrap()
            });
            let artifacts = [VerifiedRawArtifact::from_sha256(
                DependencyArtifactRole::Reference,
                ArtifactExtractionKind::JavaClassJar,
                &"a".repeat(64),
            )];
            let (active, reader) = catalog_fixture_active_with_artifact_map(
                &packs,
                "fixture-21381",
                &artifacts,
                &HashMap::default(),
            );
            let rows = metadata_only_active(&active, &reader);
            let directory = TempDir::new().unwrap();
            let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
                directory.path(),
                project_language,
            )));
            for active in [&active, &rows] {
                let type_rows = active
                    .all_type_records_with_id("type.widget")
                    .rows
                    .collect::<Vec<_>>();
                let member_rows = active
                    .all_member_records_with_id("member.widget.create")
                    .rows
                    .collect::<Vec<_>>();
                assert_eq!(type_rows.len(), 2, "{artifact}");
                assert_eq!(member_rows.len(), 2, "{artifact}");
                if manifest_complete == [true, false] {
                    assert_eq!(type_rows[0].record, type_rows[1].record);
                    assert_eq!(member_rows[0].record, member_rows[1].record);
                }
                for reverse in [false, true] {
                    let mut types = type_rows.clone();
                    let mut members = member_rows.clone();
                    if reverse {
                        types.reverse();
                        members.reverse();
                    }
                    let mut matched_types = with_artifact_declarations(
                        resolve_records(FamilyRows::complete(types.clone())),
                        types.into_iter(),
                    );
                    let mut matched_members = with_artifact_declarations(
                        resolve_records(FamilyRows::complete(members.clone())),
                        members.into_iter(),
                    );
                    assert_eq!(matched_types.records.len(), 2, "{artifact}");
                    assert_eq!(matched_members.records.len(), 2, "{artifact}");
                    matched_types
                        .records
                        .sort_by(|a, b| a.shard.manifest.pack_id.cmp(&b.shard.manifest.pack_id));
                    matched_members
                        .records
                        .sort_by(|a, b| a.shard.manifest.pack_id.cmp(&b.shard.manifest.pack_id));
                    if reverse {
                        matched_types.records.reverse();
                        matched_members.records.reverse();
                    }
                    assert_eq!(
                        type_declaration_records_conflict(&matched_types),
                        conflict && !signature_conflict,
                        "{artifact}"
                    );
                    assert_eq!(
                        member_declaration_records_conflict(&matched_members),
                        conflict,
                        "{artifact}"
                    );
                }
                let overlay = SemanticModelOverlay::build(
                    &analyzer,
                    active,
                    &CancellationToken::new(),
                    u64::MAX,
                    &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
                )
                .unwrap();
                let members = overlay.members_named_in_family("type.widget", "create", language);
                // The base lookup reports multiple provider members as a conflict.
                assert_eq!(
                    members.disposition,
                    SemanticModelOverlayDisposition::Conflict,
                    "{artifact}: {members:?}"
                );
                if !conflict {
                    assert!(
                        members.records.iter().all(|member| {
                            member.callable_family_complete == manifest_complete[0]
                        })
                    );
                }
            }
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21381: first-provider order changed mixed-artifact declaration conflicts"
)]
fn jvm_partial_declarations_agree_across_artifacts_in_any_order() {
    use crate::analyzer::semantic_model::dependency::DependencyArtifactRole;
    use crate::analyzer::semantic_model::runtime::VerifiedRawArtifact;
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    use crate::analyzer::store::active_models::FamilyRows;

    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Scala]);
    let packs = [
        ("a_true", true, "a"),
        ("a_false", false, "a"),
        ("b_false", false, "b"),
    ]
    .map(|(id, claim, digest)| {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        source["schema_version"] =
            json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
        source["pack_id"] = json!(format!("fixture.{id}"));
        source["language"] = json!("scala");
        source["ecosystem"] = json!("maven");
        source["compatibility"] = json!({});
        source["shards"][0]["activation"] = json!([{}]);
        source["shards"][0]["payload"]["relations"] = json!([]);
        source["shards"][0]["payload"]["types"][0]["callable_surface_complete"] = json!(claim);
        source["shards"][0]["payload"]["members"][0]["callable_family_complete"] = json!(claim);
        let mut authored: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
        authored.completeness = Completeness::Partial;
        authored.extraction = Some(ArtifactExtraction::single(
            ArtifactExtractionKind::JavaClassJar,
            &digest.repeat(64),
        ));
        compile_pack(&authored, &CompilerOptions::default()).unwrap()
    });
    let artifact = |digest: &str| {
        VerifiedRawArtifact::from_sha256(
            DependencyArtifactRole::Reference,
            ArtifactExtractionKind::JavaClassJar,
            &digest.repeat(64),
        )
    };
    let by_pack = [("fixture.b_false".to_string(), vec![artifact("b")])]
        .into_iter()
        .collect();
    let (active, reader) = catalog_fixture_active_with_artifact_map(
        &packs,
        "fixture-21381-order",
        &[artifact("a")],
        &by_pack,
    );
    let rows = metadata_only_active(&active, &reader);
    let dir = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(dir.path(), Language::Scala)));
    for active in [&active, &rows] {
        let types = active
            .all_type_records_with_id("type.widget")
            .rows
            .collect::<Vec<_>>();
        let members = active
            .all_member_records_with_id("member.widget.create")
            .rows
            .collect::<Vec<_>>();
        assert_eq!(types.len(), 3);
        assert_eq!(members.len(), 3);
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let ordered_types = order.map(|i| types[i].clone()).to_vec();
            let ordered_members = order.map(|i| members[i].clone()).to_vec();
            let mut mt = with_artifact_declarations(
                resolve_records(FamilyRows::complete(ordered_types.clone())),
                ordered_types.into_iter(),
            );
            let mut mm = with_artifact_declarations(
                resolve_records(FamilyRows::complete(ordered_members.clone())),
                ordered_members.into_iter(),
            );
            assert_eq!(mt.records.len(), 3);
            assert_eq!(mm.records.len(), 3);
            // Ranking may select a different first record, so force all orders at the predicate.
            mt.records.sort_by_key(|row| {
                order
                    .iter()
                    .position(|&i| types[i].shard.manifest.pack_id == row.shard.manifest.pack_id)
                    .unwrap()
            });
            mm.records.sort_by_key(|row| {
                order
                    .iter()
                    .position(|&i| members[i].shard.manifest.pack_id == row.shard.manifest.pack_id)
                    .unwrap()
            });
            assert!(!type_declaration_records_conflict(&mt), "{order:?}");
            assert!(!member_declaration_records_conflict(&mm), "{order:?}");
        }
        // The previous type predicate ignored runtime-base differences.
        let left = types
            .iter()
            .find(|row| row.shard.manifest.pack_id == "fixture.a_false")
            .unwrap()
            .clone();
        let right = types
            .iter()
            .find(|row| row.shard.manifest.pack_id == "fixture.b_false")
            .unwrap();
        let mut right_fact = right.record.as_ref().clone();
        right_fact.runtime_bases = Some(vec![TypeRef::named("com.acme.Base")]);
        let right = crate::analyzer::semantic_model::ActivatedSemanticModelRecord::new(
            Arc::new(right_fact),
            Arc::clone(&right.shard),
        );
        assert!(type_declarations_equivalent(&left.record, &right.record));
        let different_bases = vec![left, right];
        let matched = with_artifact_declarations(
            resolve_records(FamilyRows::complete(different_bases.clone())),
            different_bases.into_iter(),
        );
        assert_eq!(matched.records.len(), 2);
        assert!(!type_declaration_records_conflict(&matched));

        let overlay = SemanticModelOverlay::build(
            &analyzer,
            active,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let members = overlay.members_named_in_family("type.widget", "create", "scala");
        assert_eq!(
            members.disposition,
            SemanticModelOverlayDisposition::Conflict
        );
        assert_eq!(members.records.len(), 3);
        assert!(members.records.iter().all(
            |member| !member.callable_family_complete && member.exact_return_classes.is_empty()
        ));
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21381: exact-return claims on inventory members kept two Partial copies of one owner ambiguous"
)]
fn partial_jvm_inventory_member_claims_are_demoted_with_standalone_member_claims() {
    use crate::analyzer::semantic_model::dependency::DependencyArtifactRole;
    use crate::analyzer::semantic_model::runtime::VerifiedRawArtifact;
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };

    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Scala]);
    let artifact = VerifiedRawArtifact::from_sha256(
        DependencyArtifactRole::Reference,
        ArtifactExtractionKind::JavaClassJar,
        &"a".repeat(64),
    );
    let packs_for = |signature_conflict: bool| {
        [0, 1].map(|index| {
            let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/testdata/semantic-model-packs/declarations-v1.json"
            )))
            .unwrap();
            source["schema_version"] =
                json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
            source["pack_id"] = json!(format!("fixture.21381.inventory.{index}"));
            source["language"] = json!("scala");
            source["ecosystem"] = json!("maven");
            source["compatibility"] = json!({});
            source["shards"][0]["activation"] = json!([{}]);
            source["shards"][0]["payload"]["relations"] = json!([]);

            let mut additional = source["shards"][0]["payload"]["members"][0].clone();
            additional["id"] = json!("member.widget.inventory_only");
            additional["name"] = json!("inventoryOnly");
            additional["exact_return_classes"] = json!([{
                "kind": "named",
                "name": if index == 0 { "com.acme.Widget" } else { "java.lang.String" }
            }]);
            if signature_conflict && index == 1 {
                additional["signature"]["returns"]["name"] = json!("java.lang.Integer");
            }
            source["shards"][0]["payload"]["types"][0]["jvm_inventory"] = json!({
                "callables_complete": true,
                "values_complete": true,
                "types_complete": true,
                "supertypes_complete": true,
                "supertypes": [],
                "nested_types": [],
                "additional_members": [additional]
            });

            let mut authored: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
            authored.completeness = Completeness::Partial;
            authored.extraction = Some(ArtifactExtraction::single(
                ArtifactExtractionKind::JavaClassJar,
                &"a".repeat(64),
            ));
            compile_pack(&authored, &CompilerOptions::default()).unwrap()
        })
    };

    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
        directory.path(),
        Language::Scala,
    )));
    for signature_conflict in [false, true] {
        let packs = packs_for(signature_conflict);
        for reverse in [false, true] {
            let mut ordered = packs.clone();
            if reverse {
                ordered.reverse();
            }
            let (active, reader) = catalog_fixture_active_with_artifact_map(
                &ordered,
                "fixture-21381-inventory-demotion",
                std::slice::from_ref(&artifact),
                &HashMap::default(),
            );
            let rows = metadata_only_active(&active, &reader);
            for active in [&active, &rows] {
                let types = active
                    .all_type_records_with_id("type.widget")
                    .rows
                    .collect::<Vec<_>>();
                assert_eq!(types.len(), 2);
                let matched = with_artifact_declarations(
                    resolve_records(crate::analyzer::store::active_models::FamilyRows::complete(
                        types.clone(),
                    )),
                    types.into_iter(),
                );
                assert_eq!(
                    type_declaration_records_conflict(&matched),
                    signature_conflict,
                    "signature_conflict={signature_conflict}, reverse={reverse}"
                );

                let overlay = SemanticModelOverlay::build(
                    &analyzer,
                    active,
                    &CancellationToken::new(),
                    u64::MAX,
                    &crate::retention_budget::RetentionBudget::for_tests(),
                )
                .unwrap();
                let owners = overlay.type_symbols_named_for("Widget", "scala");
                assert_eq!(
                    owners.disposition,
                    if signature_conflict {
                        SemanticModelOverlayDisposition::Conflict
                    } else {
                        SemanticModelOverlayDisposition::Unique
                    },
                    "signature_conflict={signature_conflict}, reverse={reverse}"
                );
                assert_eq!(
                    owners
                        .records
                        .iter()
                        .any(|owner| owner.provenance.ambiguous),
                    signature_conflict,
                    "signature_conflict={signature_conflict}, reverse={reverse}"
                );
            }
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21381: effective JVM fact comparison rejected base-equivalent owner identities"
)]
fn jvm_owner_identity_and_navigation_use_base_projection() {
    use crate::analyzer::semantic_model::dependency::DependencyArtifactRole;
    use crate::analyzer::semantic_model::runtime::VerifiedRawArtifact;
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };

    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Scala]);
    let packs = [0, 1].map(|index| {
        let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/semantic-model-packs/declarations-v1.json"
        )))
        .unwrap();
        source["schema_version"] =
            json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
        source["pack_id"] = json!(format!("fixture.identity.{index}"));
        source["language"] = json!("scala");
        source["ecosystem"] = json!("maven");
        source["compatibility"] = json!({});
        source["shards"][0]["activation"] = json!([{}]);
        source["shards"][0]["payload"]["relations"] = json!([]);
        if index == 1 {
            source["shards"][0]["payload"]["types"][0]["id"] = json!("type.widget.other");
            source["shards"][0]["payload"]["types"][0]["locator"]["path"] =
                json!("other/Widget.class");
            source["shards"][0]["payload"]["members"][0]["owner"] = json!("type.widget.other");
            source["shards"][0]["payload"]["members"][0]["locator"]["path"] =
                json!("other/Widget.class");
        }
        let mut authored: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
        authored.completeness = Completeness::Partial;
        authored.extraction = Some(ArtifactExtraction::single(
            ArtifactExtractionKind::JavaClassJar,
            &"a".repeat(64),
        ));
        compile_pack(&authored, &CompilerOptions::default()).unwrap()
    });
    let artifact = VerifiedRawArtifact::from_sha256(
        DependencyArtifactRole::Reference,
        ArtifactExtractionKind::JavaClassJar,
        &"a".repeat(64),
    );
    let (active, reader) = catalog_fixture_active_with_artifact_map(
        &packs,
        "fixture-21381-identity",
        &[artifact],
        &HashMap::default(),
    );
    let rows = metadata_only_active(&active, &reader);
    let directory = TempDir::new().unwrap();
    let analyzer = EmptyAnalyzer::new(Arc::new(TestProject::new(
        directory.path(),
        Language::Scala,
    )));
    for active in [&active, &rows] {
        let left = active
            .all_type_records_with_id("type.widget")
            .rows
            .next()
            .unwrap();
        let right = active
            .all_type_records_with_id("type.widget.other")
            .rows
            .next()
            .unwrap();
        assert_ne!(left.record.id, right.record.id);
        assert_ne!(left.record.locator, right.record.locator);
        let left_symbol = type_symbol(&analyzer, active, &left.shard, &left.record, false);
        let right_symbol = type_symbol(&analyzer, active, &right.shard, &right.record, false);
        let reads = composition::RowCompositionReads::new(active, &[], &[]);
        let result =
            composition::representative_identity(&[&left_symbol, &right_symbol], &reads).unwrap();
        assert!(result.composed && !result.disagreement, "{result:?}");
        let overlay = SemanticModelOverlay::build(
            &analyzer,
            active,
            &CancellationToken::new(),
            u64::MAX,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        let members = overlay.members_named_in_family("type.widget", "create", "scala");
        assert!(!members.records.is_empty(), "{members:?}");
        assert!(
            members
                .records
                .iter()
                .all(|member| !member.provenance.ambiguous),
            "{members:?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21381: effective JVM comparison rejected distinct verified JDK artifacts"
)]
fn distinct_verified_jdk_artifacts_keep_base_exemption() {
    use crate::analyzer::semantic_model::dependency::DependencyArtifactRole;
    use crate::analyzer::semantic_model::runtime::VerifiedRawArtifact;
    use crate::analyzer::semantic_model::{
        ArtifactExtraction, AuthoredSemanticModelPack, CompilerOptions, compile_pack,
    };
    use crate::analyzer::store::active_models::FamilyRows;

    let _languages =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Java]);
    for different_rank in [false, true] {
        let packs = [0, 1].map(|index| {
            let mut source: Value = serde_json::from_slice(include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/testdata/semantic-model-packs/declarations-v1.json"
            )))
            .unwrap();
            source["schema_version"] =
                json!(crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION);
            source["pack_id"] = json!(format!("fixture.jdk.{index}"));
            source["language"] = json!("java");
            source["ecosystem"] = json!("jdk");
            source["compatibility"] = json!({});
            source["shards"][0]["activation"] = json!([{}]);
            source["shards"][0]["payload"]["relations"] = json!([]);
            if index == 1 && !different_rank {
                source["shards"][0]["payload"]["types"][0]["is_abstract"] = json!(true);
                source["shards"][0]["payload"]["members"][0]["signature"]["parameters"][0]["type"]
                    ["name"] = json!("java.lang.Integer");
            }
            if different_rank {
                source["shards"][0]["payload"]["types"][0]["callable_surface_complete"] =
                    json!(true);
                source["shards"][0]["payload"]["members"][0]["callable_family_complete"] =
                    json!(true);
            }
            let mut authored: AuthoredSemanticModelPack = serde_json::from_value(source).unwrap();
            authored.completeness = if different_rank && index == 1 {
                Completeness::Partial
            } else {
                Completeness::Complete
            };
            authored.extraction = Some(ArtifactExtraction::single(
                ArtifactExtractionKind::JavaClassJar,
                &if index == 0 { "a" } else { "b" }.repeat(64),
            ));
            compile_pack(&authored, &CompilerOptions::default()).unwrap()
        });
        let artifact = |digest: &str| {
            VerifiedRawArtifact::from_sha256(
                DependencyArtifactRole::Reference,
                ArtifactExtractionKind::JavaClassJar,
                &digest.repeat(64),
            )
        };
        let by_pack = [("fixture.jdk.1".to_string(), vec![artifact("b")])]
            .into_iter()
            .collect();
        let (mut active, reader) = catalog_fixture_active_with_artifact_map(
            &packs,
            "fixture-21381-jdk",
            &[artifact("a")],
            &by_pack,
        );
        if different_rank {
            for shard in &mut Arc::get_mut(&mut active).unwrap().shards {
                if shard.manifest.pack_id == "fixture.jdk.0" {
                    Arc::make_mut(&mut Arc::get_mut(shard).unwrap().metadata).evidence_rank =
                        EvidenceRank::ExactArtifact;
                }
            }
        }
        let rows = metadata_only_active(&active, &reader);
        for active in [&active, &rows] {
            let types = active
                .all_type_records_with_id("type.widget")
                .rows
                .collect::<Vec<_>>();
            let members = active
                .all_member_records_with_id("member.widget.create")
                .rows
                .collect::<Vec<_>>();
            assert_eq!(types.len(), 2);
            assert_eq!(members.len(), 2);
            if different_rank {
                assert_eq!(types[0].record, types[1].record);
                assert_eq!(members[0].record, members[1].record);
            } else {
                assert_ne!(types[0].record, types[1].record);
                assert_ne!(members[0].record, members[1].record);
            }
            for reverse in [false, true] {
                let mut types = types.clone();
                let mut members = members.clone();
                if reverse {
                    types.reverse();
                    members.reverse();
                }
                let mt = with_artifact_declarations(
                    resolve_records(FamilyRows::complete(types.clone())),
                    types.into_iter(),
                );
                let mm = with_artifact_declarations(
                    resolve_records(FamilyRows::complete(members.clone())),
                    members.into_iter(),
                );
                assert_eq!(mt.records.len(), 2);
                assert_eq!(mm.records.len(), 2);
                if different_rank {
                    assert_eq!(mt.disposition, SemanticModelMatchDisposition::Unique);
                    assert_eq!(mm.disposition, SemanticModelMatchDisposition::Unique);
                }
                assert!(!declaration_records_conflict(&mt));
                assert!(!declaration_records_conflict(&mm));
                assert!(!type_declaration_records_conflict(&mt));
                assert!(!member_declaration_records_conflict(&mm));
            }
        }
    }
}

#[cfg(test)]
mod issue_22120_mapped_scope_tests {
    use super::*;
    use crate::analyzer::semantic::{
        ArgumentDomain, SemanticCallArgument, SemanticLanguage, UnmaterializedExternalTarget,
        ValueId,
    };
    use crate::analyzer::semantic_model::{
        CompilerOptions, ProcedureSummaryApplicability, SemanticModelMatchDisposition,
        SourceFormat, compile_source,
    };

    fn summary_pack() -> Value {
        json!({
            "schema_version":16, "pack_id":"test.22120.summary", "version":"1.0.0",
            "producer":{"name":"test", "version":"1.0.0"}, "language":"python", "ecosystem":"python",
            "compatibility":{"toolchains":[]}, "provenance":{"source":"test"}, "license":"NOASSERTION",
            "completeness":"complete", "safety":{"generated_code_only":false, "review_required":false},
            "shards":[{"id":"summaries", "activation":[{}], "payload":{"kind":"procedure_summaries", "summaries":[{
                "id":"summary.fetch", "target":{"path":"probe_net.pyi", "symbol":"probe_net.fetch(url, data, timeout)", "has_receiver":false,
                    "parameter_count":3, "formals":[{"name":"url"}, {"name":"data", "optional":true}, {"name":"timeout", "optional":true}]},
                "completeness":"complete", "locations":[], "transfers":[], "effects":[]
            }]}}]
        })
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22120: unsupported mapped summary ports must leave each call incomplete"
    )]
    fn issue_22120_python_mapped_ports_are_incomplete_for_decoded_and_rows() {
        let _languages =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
        let original = summary_pack();
        for variant in ["transfer", "capture", "heap", "concurrency"] {
            let mut source = original.clone();
            source["compatibility"] = json!({"toolchains": []});
            source["shards"][0]["activation"] = json!([{}]);
            let summary = &mut source["shards"][0]["payload"]["summaries"][0];
            summary["target"]["parameter_count"] = json!(3);
            summary["target"]["symbol"] = json!("probe_net.fetch(url, data, timeout)");
            summary["target"]["formals"]
                .as_array_mut()
                .unwrap()
                .truncate(3);
            summary["effects"] = json!([]);
            summary["transfers"] = json!([{"input": {"kind":"parameter", "ordinal":0}, "exit_kind":"normal", "output":{"kind":"normal_return"}}]);
            if variant == "capture" || variant == "heap" {
                summary["locations"] = json!([{"id":"loc.test", "location_kind":variant}]);
                summary["transfers"][0]["output"] = json!({"kind":variant, "location":"loc.test"});
            }
            if variant == "concurrency" {
                summary["concurrency_effects"] =
                    json!([{"kind":"task_spawn", "callable":{"kind":"parameter", "ordinal":0}}]);
            }
            let pack = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap();
            let mut weak_source = source.clone();
            weak_source["pack_id"] = json!("test.22120.weak-python");
            let weak_summary = &mut weak_source["shards"][0]["payload"]["summaries"][0];
            weak_summary["locations"] = json!([]);
            weak_summary["concurrency_effects"] = json!([]);
            weak_summary["transfers"] = json!([{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}]);
            let weak = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&weak_source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap();
            let (mut decoded, reader) =
                catalog_fixture_active(&[pack, weak.clone()], "22120-python-mapped");
            let strong = Arc::get_mut(&mut decoded)
                .unwrap()
                .shards
                .first_mut()
                .unwrap();
            Arc::get_mut(&mut Arc::get_mut(strong).unwrap().metadata)
                .unwrap()
                .source_rank = 1;
            let rows = metadata_only_active(&decoded, &reader);
            let (weak_only, _) = catalog_fixture_active(&[weak], "22120-python-weak-control");
            let arguments = [
                SemanticCallArgument::direct(ValueId::new(0), ArgumentDomain::Positional),
                SemanticCallArgument::keyword(ValueId::new(1), "timeout"),
            ];
            let target = UnmaterializedExternalTarget::new_modeled(
                "probe_net",
                "fetch",
                SemanticLanguage::Standard(Language::Python),
                2,
                false,
            )
            .unwrap()
            .with_call_arguments(&arguments);
            let weak_match = weak_only.procedure_summaries_for_external_target(&target);
            assert_eq!(
                weak_match.disposition,
                SemanticModelMatchDisposition::Unique,
                "weak control: {weak_match:?}"
            );
            let full_arguments = [
                SemanticCallArgument::direct(ValueId::new(0), ArgumentDomain::Positional),
                SemanticCallArgument::direct(ValueId::new(1), ArgumentDomain::Positional),
                SemanticCallArgument::direct(ValueId::new(2), ArgumentDomain::Positional),
            ];
            let full = UnmaterializedExternalTarget::new_modeled(
                "probe_net",
                "fetch",
                SemanticLanguage::Standard(Language::Python),
                3,
                false,
            )
            .unwrap()
            .with_call_arguments(&full_arguments);
            for active in [&decoded, &rows] {
                let positional = active.procedure_summaries_for_external_target(&full);
                assert_eq!(
                    positional.disposition,
                    SemanticModelMatchDisposition::Unique,
                    "{variant}: {positional:?}"
                );
                assert_eq!(
                    positional.applicability,
                    ProcedureSummaryApplicability::Complete
                );
                let found = active.procedure_summaries_for_external_target(&target);
                if variant == "capture" {
                    let weak = compile_source(
                        SourceFormat::Json,
                        &serde_json::to_vec(&weak_source).unwrap(),
                        &CompilerOptions::default(),
                    )
                    .unwrap();
                    let pack = compile_source(
                        SourceFormat::Json,
                        &serde_json::to_vec(&source).unwrap(),
                        &CompilerOptions::default(),
                    )
                    .unwrap();
                    let mut alternate_source = weak_source.clone();
                    alternate_source["pack_id"] = json!("test.22120.weak-python-alternate");
                    alternate_source["shards"][0]["payload"]["summaries"][0]["transfers"][0]["input"]
                        ["ordinal"] = json!(2);
                    let alternate = compile_source(
                        SourceFormat::Json,
                        &serde_json::to_vec(&alternate_source).unwrap(),
                        &CompilerOptions::default(),
                    )
                    .unwrap();
                    let (weak_conflict, _) = catalog_fixture_active(
                        &[weak.clone(), alternate.clone()],
                        "22120-python-weak-conflict",
                    );
                    let conflict = weak_conflict.procedure_summaries_for_external_target(&target);
                    assert_eq!(
                        conflict.disposition,
                        SemanticModelMatchDisposition::Conflict,
                        "{conflict:?}"
                    );
                    let (mut vetoed, reader) = catalog_fixture_active(
                        &[pack.clone(), weak.clone(), alternate],
                        "22120-python-vetoed-conflict",
                    );
                    let strong = Arc::get_mut(&mut vetoed)
                        .unwrap()
                        .shards
                        .first_mut()
                        .unwrap();
                    Arc::get_mut(&mut Arc::get_mut(strong).unwrap().metadata)
                        .unwrap()
                        .source_rank = 1;
                    let vetoed_rows = metadata_only_active(&vetoed, &reader);
                    for active in [&vetoed, &vetoed_rows] {
                        let found = active.procedure_summaries_for_external_target(&target);
                        assert_eq!(
                            found.disposition,
                            SemanticModelMatchDisposition::Empty,
                            "{found:?}"
                        );
                        assert_eq!(
                            found.applicability,
                            ProcedureSummaryApplicability::Incomplete
                        );
                        assert!(found.records.is_empty());
                    }
                }
                if variant == "transfer" || variant == "concurrency" {
                    if variant == "concurrency" {
                        assert_ne!(
                            found.records[0].record.model_id,
                            weak_match.records[0].record.model_id
                        );
                        assert!(!crate::analyzer::semantic_model::compiled_summary_supports_flow_mapping(&found.records[0].record, found.records[0].actual_to_formal.as_deref()));
                        assert!(!crate::analyzer::semantic::workspace_oracle::dispatch::matching_summaries_satisfy(&found, |_| true));
                    }
                    assert_eq!(
                        found.disposition,
                        SemanticModelMatchDisposition::Unique,
                        "{variant}: {found:?}"
                    );
                    assert_eq!(found.applicability, ProcedureSummaryApplicability::Complete);
                } else {
                    assert_eq!(
                        found.applicability,
                        ProcedureSummaryApplicability::Incomplete,
                        "{variant}: {found:?}"
                    );
                    assert!(found.records.is_empty(), "{variant}: {found:?}");
                }
            }
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22120: unsupported reduced extension mappings must stay incomplete"
    )]
    fn issue_22120_csharp_receiver_first_ports_are_incomplete_for_decoded_and_rows() {
        let _languages =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::CSharp]);
        let original = summary_pack();
        for variant in ["transfer", "capture", "heap", "concurrency"] {
            let mut source = original.clone();
            source["language"] = json!("csharp");
            source["ecosystem"] = json!("nuget");
            source["compatibility"] = json!({"toolchains": []});
            source["shards"][0]["activation"] = json!([{}]);
            let summary = &mut source["shards"][0]["payload"]["summaries"][0];
            summary["target"]["path"] = json!("Fixture.cs");
            summary["target"]["symbol"] = json!("Fixture.fetch(url, data, timeout)");
            summary["target"]["parameter_count"] = json!(3);
            summary["target"]["formals"]
                .as_array_mut()
                .unwrap()
                .truncate(3);
            summary["effects"] = json!([]);
            summary["transfers"] = json!([{"input": {"kind":"parameter", "ordinal":1}, "exit_kind":"normal", "output":{"kind":"normal_return"}}]);
            if variant == "capture" || variant == "heap" {
                summary["locations"] = json!([{"id":"loc.test", "location_kind":variant}]);
                summary["transfers"][0]["output"] = json!({"kind":variant, "location":"loc.test"});
            }
            if variant == "concurrency" {
                summary["concurrency_effects"] =
                    json!([{"kind":"task_spawn", "callable":{"kind":"parameter", "ordinal":1}}]);
            }
            let pack = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap();
            let mut weak_source = source.clone();
            weak_source["pack_id"] = json!("test.22120.weak-csharp");
            let weak_summary = &mut weak_source["shards"][0]["payload"]["summaries"][0];
            weak_summary["locations"] = json!([]);
            weak_summary["concurrency_effects"] = json!([]);
            weak_summary["transfers"] = json!([{"input":{"kind":"parameter","ordinal":1},"exit_kind":"normal","output":{"kind":"normal_return"}}]);
            let weak = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&weak_source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap();
            let (mut decoded, reader) =
                catalog_fixture_active(&[pack, weak.clone()], "22120-csharp-mapped");
            let strong = Arc::get_mut(&mut decoded)
                .unwrap()
                .shards
                .first_mut()
                .unwrap();
            Arc::get_mut(&mut Arc::get_mut(strong).unwrap().metadata)
                .unwrap()
                .source_rank = 1;
            let rows = metadata_only_active(&decoded, &reader);
            let (weak_only, _) = catalog_fixture_active(&[weak], "22120-csharp-weak-control");
            let arguments = [
                SemanticCallArgument::direct(ValueId::new(0), ArgumentDomain::Positional),
                SemanticCallArgument::direct(ValueId::new(1), ArgumentDomain::Positional),
            ];
            let mut target = UnmaterializedExternalTarget::new_modeled(
                "Fixture",
                "fetch",
                SemanticLanguage::Standard(Language::CSharp),
                3,
                false,
            )
            .unwrap()
            .with_call_arguments(&arguments);
            target.bind_receiver_as_first_formal();
            let weak_match = weak_only.procedure_summaries_for_external_target(&target);
            assert_eq!(
                weak_match.disposition,
                SemanticModelMatchDisposition::Unique,
                "weak control: {weak_match:?}"
            );
            for active in [&decoded, &rows] {
                let found = active.procedure_summaries_for_external_target(&target);
                if variant == "transfer" {
                    assert_eq!(
                        found.disposition,
                        SemanticModelMatchDisposition::Unique,
                        "{variant}: {found:?}"
                    );
                    assert_eq!(found.applicability, ProcedureSummaryApplicability::Complete);
                } else {
                    assert_eq!(
                        found.applicability,
                        ProcedureSummaryApplicability::Incomplete,
                        "{variant}: {found:?}"
                    );
                    assert!(found.records.is_empty(), "{variant}: {found:?}");
                }
            }
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22120: equal transfer claims with swapped formal mappings cannot collapse"
    )]
    fn issue_22120_conflicting_formal_mappings_stay_distinct() {
        let _languages =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
        let original = summary_pack();
        for swapped in [false, true] {
            let mut first = original.clone();
            first["pack_id"] = json!("test.22120.mapping-a");
            first["compatibility"] = json!({"toolchains": []});
            first["shards"][0]["activation"] = json!([{}]);
            let summary = &mut first["shards"][0]["payload"]["summaries"][0];
            summary["target"]["parameter_count"] = json!(2);
            summary["target"]["symbol"] = json!("probe_net.fetch(url, data)");
            summary["target"]["formals"]
                .as_array_mut()
                .unwrap()
                .truncate(2);
            summary["target"]["formals"][1]["optional"] = json!(false);
            summary["effects"] = json!([]);
            summary["transfers"] = json!([{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}]);
            let mut second = first.clone();
            second["pack_id"] = json!("test.22120.mapping-b");
            if swapped {
                second["shards"][0]["payload"]["summaries"][0]["target"]["formals"]
                    .as_array_mut()
                    .unwrap()
                    .swap(0, 1);
            }
            let compile = |source: &Value| {
                compile_source(
                    SourceFormat::Json,
                    &serde_json::to_vec(source).unwrap(),
                    &CompilerOptions::default(),
                )
                .unwrap()
            };
            let (decoded, reader) = catalog_fixture_active(
                &[compile(&first), compile(&second)],
                "22120-mapping-conflict",
            );
            let rows = metadata_only_active(&decoded, &reader);
            let target = UnmaterializedExternalTarget::new_modeled(
                "probe_net",
                "fetch",
                SemanticLanguage::Standard(Language::Python),
                2,
                false,
            )
            .unwrap()
            .with_call_arguments(&[
                SemanticCallArgument::keyword(ValueId::new(0), "url"),
                SemanticCallArgument::keyword(ValueId::new(1), "data"),
            ]);
            for active in [&decoded, &rows] {
                let found = active.procedure_summaries_for_external_target(&target);
                if swapped {
                    assert_eq!(
                        found.disposition,
                        SemanticModelMatchDisposition::Conflict,
                        "{found:?}"
                    );
                    assert!(!crate::analyzer::semantic::workspace_oracle::dispatch::matching_summaries_satisfy(&found, |_| true));
                    let mappings = found
                        .records
                        .iter()
                        .map(|record| record.actual_to_formal.as_deref().unwrap().to_vec())
                        .collect::<std::collections::BTreeSet<_>>();
                    assert_eq!(
                        mappings,
                        std::collections::BTreeSet::from([vec![0, 1], vec![1, 0]])
                    );
                } else {
                    assert_eq!(
                        found.disposition,
                        SemanticModelMatchDisposition::Unique,
                        "{found:?}"
                    );
                    assert_eq!(found.records.len(), 1);
                    let mut incomplete = found;
                    incomplete.applicability = ProcedureSummaryApplicability::Incomplete;
                    assert!(!crate::analyzer::semantic::workspace_oracle::dispatch::matching_summaries_satisfy(&incomplete, |_| true));
                }
            }
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22120: only an unsupported candidate that can win may veto a supported binding"
    )]
    fn issue_22120_unsupported_binding_respects_candidate_rank() {
        let _languages =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
        for (unsupported_rank, supported_rank, blocked) in
            [(1, 0, true), (1, 1, true), (0, 1, false)]
        {
            let mut unsupported = summary_pack();
            unsupported["pack_id"] = json!("test.22120.unsupported");
            let summary = &mut unsupported["shards"][0]["payload"]["summaries"][0];
            summary["locations"] = json!([{"id":"loc.test", "location_kind":"capture"}]);
            summary["transfers"] = json!([{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"capture","location":"loc.test"}}]);
            let mut supported = summary_pack();
            supported["pack_id"] = json!("test.22120.supported");
            supported["shards"][0]["payload"]["summaries"][0]["transfers"] = json!([{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}]);
            let compile = |source: &Value| {
                compile_source(
                    SourceFormat::Json,
                    &serde_json::to_vec(source).unwrap(),
                    &CompilerOptions::default(),
                )
                .unwrap()
            };
            let (mut decoded, reader) =
                catalog_fixture_active(&[compile(&unsupported), compile(&supported)], "22120-rank");
            for (shard, rank) in Arc::get_mut(&mut decoded)
                .unwrap()
                .shards
                .iter_mut()
                .zip([unsupported_rank, supported_rank])
            {
                Arc::get_mut(&mut Arc::get_mut(shard).unwrap().metadata)
                    .unwrap()
                    .source_rank = rank;
            }
            let rows = metadata_only_active(&decoded, &reader);
            let target = UnmaterializedExternalTarget::new_modeled(
                "probe_net",
                "fetch",
                SemanticLanguage::Standard(Language::Python),
                2,
                false,
            )
            .unwrap()
            .with_call_arguments(&[
                SemanticCallArgument::direct(ValueId::new(0), ArgumentDomain::Positional),
                SemanticCallArgument::keyword(ValueId::new(1), "timeout"),
            ]);
            for active in [&decoded, &rows] {
                let found = active.procedure_summaries_for_external_target(&target);
                if blocked {
                    assert_eq!(
                        found.applicability,
                        ProcedureSummaryApplicability::Incomplete,
                        "{found:?}"
                    );
                    assert!(found.records.is_empty(), "{found:?}");
                } else {
                    assert_eq!(
                        found.applicability,
                        ProcedureSummaryApplicability::Complete,
                        "{found:?}"
                    );
                    assert_eq!(
                        found.disposition,
                        SemanticModelMatchDisposition::Unique,
                        "{found:?}"
                    );
                    assert_eq!(found.records.len(), 1);
                    assert_eq!(
                        found.records[0].shard.manifest.pack_id,
                        "test.22120.supported"
                    );
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22120: duplicate accepted claims retain their highest rank when vetoing unsupported bindings"
    )]
    fn issue_22120_duplicate_accepted_claims_use_highest_rank() {
        let _languages =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
        let mut supported = summary_pack();
        supported["shards"][0]["payload"]["summaries"][0]["transfers"] = json!([{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}]);
        let mut unsupported = summary_pack();
        let summary = &mut unsupported["shards"][0]["payload"]["summaries"][0];
        summary["locations"] = json!([{"id":"loc.test", "location_kind":"capture"}]);
        summary["transfers"] = json!([{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"capture","location":"loc.test"}}]);
        let compile = |mut source: Value, id: &str| {
            source["pack_id"] = json!(id);
            compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap()
        };
        for ranks in [[0, 1, 2], [2, 1, 0]] {
            let packs = [
                compile(supported.clone(), "test.22120.first"),
                compile(unsupported.clone(), "test.22120.unsupported-middle"),
                compile(supported.clone(), "test.22120.last"),
            ];
            let (mut decoded, reader) = catalog_fixture_active(&packs, "22120-duplicate-ranks");
            for (shard, rank) in Arc::get_mut(&mut decoded)
                .unwrap()
                .shards
                .iter_mut()
                .zip(ranks)
            {
                Arc::get_mut(&mut Arc::get_mut(shard).unwrap().metadata)
                    .unwrap()
                    .source_rank = rank;
            }
            let rows = metadata_only_active(&decoded, &reader);
            let target = UnmaterializedExternalTarget::new_modeled(
                "probe_net",
                "fetch",
                SemanticLanguage::Standard(Language::Python),
                2,
                false,
            )
            .unwrap()
            .with_call_arguments(&[
                SemanticCallArgument::direct(ValueId::new(0), ArgumentDomain::Positional),
                SemanticCallArgument::keyword(ValueId::new(1), "timeout"),
            ]);
            for active in [&decoded, &rows] {
                let found = active.procedure_summaries_for_external_target(&target);
                assert_eq!(
                    found.applicability,
                    ProcedureSummaryApplicability::Complete,
                    "ranks={ranks:?}: {found:?}"
                );
                assert_eq!(
                    found.disposition,
                    SemanticModelMatchDisposition::Unique,
                    "ranks={ranks:?}: {found:?}"
                );
                assert_eq!(found.records.len(), 1, "ranks={ranks:?}: {found:?}");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22120: highest ranked summary claims win before duplicate suppression"
    )]
    fn issue_22120_rank_precedes_dedup_in_every_shard_order() {
        let _languages =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
        for case in [
            "medium_distinct",
            "high_distinct",
            "medium_unsupported",
            "flags_partial",
            "flags_approximate",
            "returned_callable",
        ] {
            for order in [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ] {
                let mut sources = [summary_pack(), summary_pack(), summary_pack()];
                for (i, source) in sources.iter_mut().enumerate() {
                    source["pack_id"] = json!(format!("test.22120.rank-{i}"));
                    source["shards"][0]["payload"]["summaries"][0]["transfers"] = json!([{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}]);
                }
                if case == "medium_distinct" || case == "high_distinct" {
                    sources[2]["shards"][0]["payload"]["summaries"][0]["transfers"][0]["input"]["ordinal"] =
                        json!(2);
                } else if case == "medium_unsupported" {
                    let summary = &mut sources[2]["shards"][0]["payload"]["summaries"][0];
                    summary["locations"] = json!([{"id":"loc.test", "location_kind":"capture"}]);
                    summary["transfers"][0]["output"] =
                        json!({"kind":"capture", "location":"loc.test"});
                } else if case == "returned_callable" {
                    for source in &mut sources {
                        source["shards"][0]["payload"]["summaries"][0]["normal_result_count"] =
                            json!(2);
                    }
                    sources[2]["shards"][0]["payload"]["summaries"][0]["returned_callables"] = json!([{"result_ordinal":0,"at_most_once":true,"concurrency_effects":[{"kind":"channel_close","channel":{"kind":"output","output":{"kind":"indexed_normal_return","ordinal":1}},"fresh":true}]}]);
                }
                let packs = order.map(|i| {
                    compile_source(
                        SourceFormat::Json,
                        &serde_json::to_vec(&sources[i]).unwrap(),
                        &CompilerOptions::default(),
                    )
                    .unwrap()
                });
                let (mut decoded, reader) =
                    catalog_fixture_active(&packs, "22120-rank-before-dedup");
                for (shard, i) in Arc::get_mut(&mut decoded)
                    .unwrap()
                    .shards
                    .iter_mut()
                    .zip(order)
                {
                    let metadata =
                        Arc::get_mut(&mut Arc::get_mut(shard).unwrap().metadata).unwrap();
                    metadata.source_rank = if i == 0 {
                        0
                    } else if i == 1
                        || case == "high_distinct"
                        || case.starts_with("flags_")
                        || case == "returned_callable"
                    {
                        2
                    } else {
                        1
                    };
                    if i == 2 && case == "flags_partial" {
                        Arc::make_mut(&mut metadata.manifest).completeness =
                            crate::analyzer::semantic_model::Completeness::Partial;
                    }
                    if i == 2 && case == "flags_approximate" {
                        metadata.approximation =
                            Some(crate::analyzer::semantic_model::ApproximationReasons::only(
                                crate::analyzer::semantic_model::ApproximationReason::TargetUnknown,
                            ));
                    }
                }
                let rows = metadata_only_active(&decoded, &reader);
                let target = UnmaterializedExternalTarget::new_modeled(
                    "probe_net",
                    "fetch",
                    SemanticLanguage::Standard(Language::Python),
                    2,
                    false,
                )
                .unwrap()
                .with_call_arguments(&[
                    SemanticCallArgument::direct(ValueId::new(0), ArgumentDomain::Positional),
                    SemanticCallArgument::keyword(ValueId::new(1), "timeout"),
                ]);
                for active in [&decoded, &rows] {
                    let found = active.procedure_summaries_for_external_target(&target);
                    assert_eq!(
                        found.applicability,
                        ProcedureSummaryApplicability::Complete,
                        "{case} {order:?}: {found:?}"
                    );
                    if matches!(case, "medium_distinct" | "medium_unsupported") {
                        assert_eq!(
                            found.disposition,
                            SemanticModelMatchDisposition::Unique,
                            "{case} {order:?}: {found:?}"
                        );
                        assert_eq!(found.records[0].shard.manifest.pack_id, "test.22120.rank-1");
                    } else {
                        assert_eq!(
                            found.disposition,
                            SemanticModelMatchDisposition::Conflict,
                            "{case} {order:?}: {found:?}"
                        );
                        assert_eq!(found.records.len(), 2);
                        assert!(!crate::analyzer::semantic::workspace_oracle::dispatch::matching_summaries_satisfy(&found, |_| true));
                    }
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22120: target-set coverage must not certify an unbound dependent summary body"
    )]
    fn issue_22120_callee_dependencies_separate_target_and_body_closure() {
        let _languages =
            crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
        for case in ["leaf", "call", "ambiguous"] {
            let mut source = summary_pack();
            let leaf = source["shards"][0]["payload"]["summaries"][0].clone();
            for name in ["helper", "other"] {
                let mut summary = leaf.clone();
                summary["id"] = json!(format!("summary.{name}"));
                summary["target"]["symbol"] =
                    json!(format!("probe_net.{name}(url, data, timeout)"));
                source["shards"][0]["payload"]["summaries"]
                    .as_array_mut()
                    .unwrap()
                    .push(summary);
            }
            source["shards"][0]["payload"]["summaries"][0]["effects"] = match case {
                "call" => json!([{"kind":"call","event":"e.fetch","callee":"summary.helper"}]),
                "ambiguous" => {
                    json!([{"kind":"ambiguous_call","event":"e.fetch","input":{"kind":"parameter","ordinal":0},"candidates":["summary.helper","summary.other"]}])
                }
                _ => json!([]),
            };
            let pack = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap();
            let (decoded, reader) = catalog_fixture_active(&[pack], "22120-callee-deps");
            let rows = metadata_only_active(&decoded, &reader);
            let target = UnmaterializedExternalTarget::new_modeled(
                "probe_net",
                "fetch",
                SemanticLanguage::Standard(Language::Python),
                3,
                false,
            )
            .unwrap()
            .with_call_arguments(&[
                SemanticCallArgument::direct(ValueId::new(0), ArgumentDomain::Positional),
                SemanticCallArgument::direct(ValueId::new(1), ArgumentDomain::Positional),
                SemanticCallArgument::direct(ValueId::new(2), ArgumentDomain::Positional),
            ]);
            for active in [&decoded, &rows] {
                let found = active.procedure_summaries_for_external_target(&target);
                assert_eq!(
                    found.applicability,
                    ProcedureSummaryApplicability::Complete,
                    "{case}: {found:?}"
                );
                assert_eq!(
                    found.disposition,
                    SemanticModelMatchDisposition::Unique,
                    "{case}: {found:?}"
                );
                assert_eq!(crate::analyzer::semantic::workspace_oracle::dispatch::matching_summary_body_closure(&found, false), Some(if case == "leaf" { crate::analyzer::semantic::workspace_oracle::dispatch::SummaryBoundaryClosure::TargetAndBody } else { crate::analyzer::semantic::workspace_oracle::dispatch::SummaryBoundaryClosure::TargetOnly }), "{case}: {found:?}");
                assert_eq!(crate::analyzer::semantic::workspace_oracle::dispatch::python_initializer_summary_closes_body(&found), Some(case == "leaf"), "{case}: {found:?}");
                assert_eq!(crate::analyzer::semantic::workspace_oracle::dispatch::python_initializer_summary_closes_body(&crate::analyzer::semantic_model::empty_procedure_match()), Some(true));
            }
        }
    }
}
