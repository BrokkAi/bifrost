use super::*;
use crate::analyzer::semantic_model::{CompilerOptions, SourceFormat, compile_source};
use serde_json::{Value, json};

// The hidden target's selector is different so that selecting the visible
// shard alone must still use the entire validated manifest's privacy set.
fn pack(name: &str) -> CompiledSemanticModelPack {
    pack_with_hidden_target(name, true)
}

fn pack_with_hidden_target(name: &str, target_hidden: bool) -> CompiledSemanticModelPack {
    let mut source: Value = serde_json::from_slice(include_bytes!(
        "../../../../testdata/semantic-model-packs/declarations-v1.json"
    ))
    .unwrap();
    source["schema_version"] = json!(48);
    source["compatibility"]
        .as_object_mut()
        .unwrap()
        .remove("bifrost");
    source["pack_id"] = json!(name);
    let mut hidden = source["shards"][0].clone();
    hidden["id"] = json!("hidden");
    hidden["payload"]["types"][0]["name"] = json!("com.acme.Visible.Hidden");
    hidden["activation"][0]["package"]["name"] = json!("com.acme:hidden");
    if target_hidden {
        hidden["payload"]["types"][0]["jvm_hierarchy_only"] = json!({
            "module": "java.base", "package": "com.acme", "enclosing": ["Visible"], "declaration": "type.widget"
        });
    }
    let visible = &mut source["shards"][0];
    visible["id"] = json!("visible");
    visible["payload"]["types"][0]["id"] = json!("type.visible");
    visible["payload"]["types"][0]["name"] = json!("com.acme.Visible");
    visible["payload"]["types"][0]["aliases"] = json!([]);
    visible["payload"]["types"][0]["hierarchy"] = json!([
        {"hierarchy_kind": "extends", "target": {"kind": "declared", "id": "type.widget"}},
        {"hierarchy_kind": "implements", "target": {"kind": "named", "name": "com.acme.Visible.Hidden"}},
        {"hierarchy_kind": "implements", "target": {"kind": "named", "name": "com.acme.Base", "arguments":[{"kind":"named", "name":"com.acme.Visible.Hidden"}]}}
    ]);
    visible["payload"]["types"][0]["jvm_inventory"] = json!({
        "callables_complete":true, "values_complete":true, "types_complete":true,
        "supertypes_complete":true, "supertypes":[], "additional_members":[],
        "nested_types":[
            {"name":"Hidden", "owner_fqn":"com.acme.Visible.Hidden", "visibility":"private", "is_static":true},
            {"name":"Public", "owner_fqn":"com.acme.Visible.Public", "visibility":"public", "is_static":true}
        ]
    });
    visible["payload"]["members"] = json!([]);
    visible["payload"]["relations"] = json!([]);
    source["shards"].as_array_mut().unwrap().push(hidden);
    compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap()
}

fn candidate(
    pack: &CompiledSemanticModelPack,
    location: CatalogCandidateLocation,
) -> CatalogCandidate {
    let descriptor = pack
        .manifest
        .shards
        .iter()
        .find(|s| s.shard_id == "visible")
        .unwrap()
        .clone();
    let source_kind = if matches!(location, CatalogCandidateLocation::Durable) {
        CatalogPackSourceKind::Installed
    } else {
        CatalogPackSourceKind::EphemeralWorkspace
    };
    CatalogCandidate {
        origin: brokk_bifrost_semantic_model::analyzer::semantic_model::model::SemanticPackOrigin::Authored,
        manifest_digest: pack.manifest.content_sha256.clone(),
        shard_id: descriptor.shard_id.clone(), descriptor,
        completeness: pack.manifest.completeness, source_kind,
        source_id: "privacy-fixture".into(), location,
    }
}

fn assert_projected(connection: &Connection, digest: &str) {
    let public: String = connection.query_row(
        "SELECT record_json FROM catalog_declaration_types t JOIN catalog_semantic_rows_indexed_shards s USING(shard_key) WHERE s.manifest_digest=?1 AND s.shard_id='visible' AND t.record_id='type.visible'",
        [digest], |row| row.get(0),
    ).unwrap();
    let public: Value = serde_json::from_str(&public).unwrap();
    assert!(
        public["hierarchy"]
            .as_array()
            .is_none_or(|edges| edges.is_empty()),
        "{public}"
    );
    assert_eq!(
        public["jvm_inventory"]["nested_types"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(public["jvm_inventory"]["nested_types"][0]["name"], "Public");
    assert_eq!(public["jvm_inventory"]["types_complete"], false);
    assert_eq!(public["jvm_inventory"]["callables_complete"], true);
    assert_eq!(public["jvm_inventory"]["supertypes_complete"], false);
    let original: String = connection.query_row(
        "SELECT record_json FROM catalog_declaration_types t JOIN catalog_semantic_rows_indexed_shards s USING(shard_key) WHERE s.manifest_digest=?1 AND s.shard_id='visible' AND t.record_id=?2",
        params![digest, "\u{1}type.visible"], |row| row.get(0),
    ).unwrap();
    assert!(original.contains("type.widget"));
    let original: Value = serde_json::from_str(&original).unwrap();
    assert_eq!(
        original["__jvm_hierarchy_payload"]["type"]["jvm_inventory"]["callables_complete"],
        true
    );
    assert_eq!(
        original["__jvm_hierarchy_payload"]["type"]["jvm_inventory"]["supertypes_complete"],
        true
    );
    assert_eq!(
        original["__jvm_hierarchy_payload"]["type"]["jvm_inventory"]["nested_types"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn cross_shard_privacy_survives_install_reopen_lazy_reindex_and_session() {
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let first = pack("privacy.one");
    let second = pack("privacy.two");
    for pack in [&first, &second] {
        catalog
            .install(
                pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "privacy-fixture".into(),
                },
            )
            .unwrap();
        assert_projected(
            &catalog.connection.lock().unwrap(),
            &pack.manifest.content_sha256,
        );
    }
    let warm = SemanticPackCatalog::open(
        catalog.root(),
        CatalogOpenMode::ReadWrite,
        CatalogOptions::default(),
    )
    .unwrap();
    let a = candidate(&first, CatalogCandidateLocation::Durable);
    let b = candidate(&second, CatalogCandidateLocation::Durable);
    // Only the visible shard is selected. Alternate manifests to catch a
    // one-entry memo that rereads a whole pack on every lookup.
    for c in [&a, &b] {
        let loaded = warm.load_row_metadata(c).unwrap();
        assert!(loaded.hidden_ids.is_none());
    }
    let reads = warm.object_read_count();
    for c in [&a, &b, &a, &b] {
        warm.load_row_metadata(c).unwrap();
    }
    assert_eq!(warm.object_read_count(), reads);
    warm.connection.lock().unwrap().execute(
        "DELETE FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest=?1 AND shard_id='visible'",
        [&first.manifest.content_sha256],
    ).unwrap();
    warm.load_row_metadata(&a).unwrap();
    assert_projected(
        &warm.connection.lock().unwrap(),
        &first.manifest.content_sha256,
    );
    warm.connection
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest=?1",
            [&first.manifest.content_sha256],
        )
        .unwrap();
    assert_eq!(warm.reindex(&CancellationToken::new()).unwrap(), 2);
    assert_projected(
        &warm.connection.lock().unwrap(),
        &first.manifest.content_sha256,
    );
    warm.register_compiled_pack(
        &first,
        &SessionPackSource {
            kind: SessionPackSourceKind::EphemeralWorkspace,
            source_id: "privacy-fixture".into(),
        },
    )
    .unwrap();
    let ordinal = first
        .manifest
        .shards
        .iter()
        .position(|s| s.shard_id == "visible")
        .unwrap();
    let session_candidate = candidate(
        &first,
        CatalogCandidateLocation::Session {
            pack_ordinal: 0,
            shard_ordinal: ordinal,
        },
    );
    {
        let session = warm.session_catalog.lock().unwrap();
        let conn = &session.as_ref().unwrap().connection;
        assert_projected(conn, &first.manifest.content_sha256);
        conn.execute("DELETE FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest=?1 AND shard_id='visible'", [&first.manifest.content_sha256]).unwrap();
    }
    warm.load_row_metadata(&session_candidate).unwrap();
    assert_projected(
        &warm
            .session_catalog
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .connection,
        &first.manifest.content_sha256,
    );
}

#[test]
fn missing_other_shard_refuses_publication_and_quarantine_repair_reprojects() {
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let pack = pack("privacy.repair");
    catalog
        .install(
            &pack,
            &DurablePackSource {
                kind: DurablePackSourceKind::Installed,
                source_id: "privacy-fixture".into(),
            },
        )
        .unwrap();
    let hidden = pack
        .shards
        .iter()
        .find(|s| s.descriptor.shard_id == "hidden")
        .unwrap();
    let path = catalog.root.join(storage::relative_object_path(
        &hidden.descriptor.stored_sha256,
    ));
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let reopened = SemanticPackCatalog::open(
        catalog.root(),
        CatalogOpenMode::ReadOnly,
        CatalogOptions::default(),
    )
    .unwrap();
    // The inactive shard was fully validated when these rows were published.
    // A metadata-only read uses the projected rows and need not reopen it.
    assert!(
        reopened
            .load_row_metadata(&candidate(&pack, CatalogCandidateLocation::Durable))
            .is_ok()
    );
    assert_projected(
        &reopened.connection.lock().unwrap(),
        &pack.manifest.content_sha256,
    );
    // Accessing the previously inactive provider authenticates its object.
    let mut hidden_candidate = candidate(&pack, CatalogCandidateLocation::Durable);
    hidden_candidate.descriptor = hidden.descriptor.clone();
    hidden_candidate.shard_id = hidden.descriptor.shard_id.clone();
    assert!(reopened.load_row_metadata(&hidden_candidate).is_err());
    drop(reopened);
    catalog.connection.lock().unwrap().execute(
        "DELETE FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest=?1 AND shard_id='visible'",
        [&pack.manifest.content_sha256],
    ).unwrap();
    assert!(catalog.reindex(&CancellationToken::new()).is_err());
    std::fs::write(&path, bytes).unwrap();
    {
        let conn = catalog.connection.lock().unwrap();
        conn.execute("DELETE FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest=?1 AND shard_id='visible'", [&pack.manifest.content_sha256]).unwrap();
        conn.execute(
            "UPDATE catalog_packs SET state='quarantined' WHERE manifest_digest=?1",
            [&pack.manifest.content_sha256],
        )
        .unwrap();
        conn.execute("INSERT INTO catalog_quarantine(manifest_digest,reason,detail,detected_at) VALUES(?1,'legacy unknown','test',1)", [&pack.manifest.content_sha256]).unwrap();
    }
    let outcomes = catalog.repair_quarantine().unwrap();
    assert!(matches!(
        outcomes[0].status,
        QuarantineRepairStatus::Restored
    ));
    assert_projected(
        &catalog.connection.lock().unwrap(),
        &pack.manifest.content_sha256,
    );
}

#[test]
fn identical_shard_projects_against_its_own_manifest() {
    // Shard envelopes carry the pack ID, so both manifests must share it.
    let private = pack_with_hidden_target("privacy.shared", true);
    let public = pack_with_hidden_target("privacy.shared", false);
    fn visible(
        pack: &CompiledSemanticModelPack,
    ) -> &crate::analyzer::semantic_model::CompiledShardArtifact {
        pack.shards
            .iter()
            .find(|shard| shard.descriptor.shard_id == "visible")
            .unwrap()
    }
    assert_eq!(visible(&private).bytes, visible(&public).bytes);
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    for pack in [&private, &public] {
        catalog
            .install(
                pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "privacy-fixture".into(),
                },
            )
            .unwrap();
    }
    let conn = catalog.connection.lock().unwrap();
    assert_projected(&conn, &private.manifest.content_sha256);
    let public_record: String = conn.query_row(
        "SELECT record_json FROM catalog_declaration_types t JOIN catalog_semantic_rows_indexed_shards s USING(shard_key) WHERE s.manifest_digest=?1 AND s.shard_id='visible' AND t.record_id='type.visible'",
        [&public.manifest.content_sha256], |row| row.get(0),
    ).unwrap();
    let public_record: Value = serde_json::from_str(&public_record).unwrap();
    assert_eq!(public_record["hierarchy"][0]["target"]["id"], "type.widget");
}

#[test]
fn cold_reopen_metadata_only_does_not_decode_inactive_or_selected_shards() {
    use crate::analyzer::semantic_model::artifact::thread_shard_wire_read_count;
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let pack = pack("privacy.metadata");
    catalog
        .install(
            &pack,
            &DurablePackSource {
                kind: DurablePackSourceKind::Installed,
                source_id: "privacy-fixture".into(),
            },
        )
        .unwrap();
    let reopened = SemanticPackCatalog::open(
        catalog.root(),
        CatalogOpenMode::ReadOnly,
        CatalogOptions::default(),
    )
    .unwrap();
    let candidate = candidate(&pack, CatalogCandidateLocation::Durable);
    let before_wire = thread_shard_wire_read_count();
    let before_objects = reopened.object_read_count();
    let loaded = reopened.load_row_metadata(&candidate).unwrap();
    assert!(loaded.shard.is_none());
    assert!(loaded.hidden_ids.is_none());
    assert_eq!(thread_shard_wire_read_count(), before_wire);
    // Existing corruption detection hashes the selected stored object once;
    // the inactive shard is not read or decoded.
    assert_eq!(reopened.object_read_count() - before_objects, 1);
    assert_projected(
        &reopened.connection.lock().unwrap(),
        &pack.manifest.content_sha256,
    );
    reopened.load_row_metadata(&candidate).unwrap();
    assert_eq!(thread_shard_wire_read_count(), before_wire);
    assert_eq!(reopened.object_read_count() - before_objects, 1);
}

#[test]
fn v48_metadata_requires_selected_marker_and_certificate_even_after_verification() {
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let pack = pack("privacy.receipts");
    catalog
        .install(
            &pack,
            &DurablePackSource {
                kind: DurablePackSourceKind::Installed,
                source_id: "privacy-fixture".into(),
            },
        )
        .unwrap();
    let candidate = candidate(&pack, CatalogCandidateLocation::Durable);
    let reopened = SemanticPackCatalog::open(
        catalog.root(),
        CatalogOpenMode::ReadOnly,
        CatalogOptions::default(),
    )
    .unwrap();
    reopened.load_row_metadata(&candidate).unwrap();
    catalog
        .connection
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM catalog_shard_validations WHERE manifest_digest=?1 AND shard_id='visible'",
            [&pack.manifest.content_sha256],
        )
        .unwrap();
    assert!(reopened.load_row_metadata(&candidate).is_err());
    catalog.connection.lock().unwrap().execute(
        "DELETE FROM catalog_semantic_rows_indexed_shards WHERE manifest_digest=?1 AND shard_id='visible'",
        [&pack.manifest.content_sha256],
    ).unwrap();
    assert!(reopened.load_row_metadata(&candidate).is_err());
}

#[test]
fn decoded_privacy_cache_eviction_revalidates_before_reuse() {
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let pack = pack("privacy.eviction");
    catalog
        .install(
            &pack,
            &DurablePackSource {
                kind: DurablePackSourceKind::Installed,
                source_id: "privacy-fixture".into(),
            },
        )
        .unwrap();
    let manifest = catalog
        .stored_manifest(&pack.manifest.content_sha256)
        .unwrap();
    assert!(
        catalog
            .durable_pack_hidden_ids(&manifest)
            .unwrap()
            .contains("type.widget")
    );
    let reads = catalog.object_read_count();
    catalog.pack_privacy.invalidate_all();
    assert!(
        catalog
            .durable_pack_hidden_ids(&manifest)
            .unwrap()
            .contains("type.widget")
    );
    assert!(catalog.object_read_count() > reads);
}
