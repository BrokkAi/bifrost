#![expect(
    clippy::disallowed_methods,
    reason = "format replacement tests inspect raw blob IDs and hold a WAL snapshot across publication"
)]

use super::{AnalyzerStore, GenerationId};
use brokk_bifrost_core::gitblob::{BlobKey, ParseVariant};
use brokk_bifrost_store_api::structural_vocabulary::{
    StructuralFormatIdentity, structural_format_identity_from_tokens,
};
use git2::{ObjectType, Oid};
use rusqlite::params;

pub(super) fn empty_facts(
    source_bytes: usize,
) -> brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts {
    use brokk_bifrost_core::analyzer::parsed_file::ParsedSourceFacts;
    use brokk_bifrost_core::analyzer::source_facts::SourceFactRows;
    use brokk_bifrost_core::analyzer::structural::facts::StructuralFactRows;
    use brokk_bifrost_core::compact_graph::CompactRows;
    ParsedSourceFacts {
        js_ts: None,
        php: None,
        cpp: None,
        go: None,
        java: None,
        scala: None,
        ruby: None,
        python: None,
        source_bytes,
        occurrences: SourceFactRows::new(vec![], vec![]),
        structural: StructuralFactRows::new(
            vec![],
            CompactRows::from_parts(vec![0], vec![]),
            CompactRows::from_parts(vec![0], vec![]),
            vec![],
        ),
        native_site_occurrences: vec![],
        native_declaration_sources: vec![],
        declaration_visibilities: None,
        rust_declaration_properties: vec![],
        rust_modules: None,
        rust_types: vec![],
        rust_items: Default::default(),
        imports: vec![],
        generic_imports: vec![],
        rust_import_contexts: vec![],
    }
}

pub(super) fn publish_facts(
    store: &AnalyzerStore,
    key: &BlobKey,
    generation: GenerationId,
    identity: StructuralFormatIdentity,
    bytes: usize,
) -> i64 {
    store
        .register_blobs(std::slice::from_ref(key), generation)
        .unwrap();
    let key = key.clone();
    store.conn.execute_fixture(move |conn| {
        let tx = conn.transaction().unwrap();
        let blob: i64 = tx.query_row("SELECT id FROM blobs WHERE blob_oid=?1 AND lang=?2 AND parse_variant=?3", params![key.oid.to_string(), key.lang, key.variant], |r| r.get(0)).unwrap();
        tx.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version) VALUES(?1,?2,0,'',0,0,0,0,0,0,0,0,1,?3)", params![blob, key.lang, identity.facts_version]).unwrap();
        let (facts, writer) = if key.lang == "rust" {
            use brokk_bifrost_core::analyzer::rust_facts::{RustModuleInventorySourceFact, RustModuleScopeSourceFact, RustModuleSourceFacts, RustItemSyntaxFact, RustSourceContextFact, RustSourceContextKind};
            use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId;
            use brokk_bifrost_core::analyzer::source_facts::{SourceFactRows, SourceOccurrence, SourceOccurrenceId, SourceOccurrenceProvenance};
            use brokk_bifrost_store_api::language_adapter::SourceFactWriterKind;
            let mut facts = empty_facts(bytes);
            facts.occurrences = SourceFactRows::new(vec![SourceOccurrence { range: brokk_bifrost_core::analyzer::Range { start_byte: 0, end_byte: bytes, start_line: 1, end_line: 1 }, provenance: SourceOccurrenceProvenance::PrimaryNode }], vec![]);
            facts.rust_modules = Some(RustModuleSourceFacts { root: SourceOccurrenceId::new(0), declarations: vec![], invocations: vec![], inventory: vec![RustModuleInventorySourceFact { declaration: None, parent_scope: 0 }], scopes: vec![RustModuleScopeSourceFact { parent: None, declaration: None, resolution_scope: Some(ResolutionScopeId::new(0)) }], routes: vec![], inner_attributes: vec![] });
            facts.rust_items.syntax.push(RustItemSyntaxFact { occurrence: SourceOccurrenceId::new(0), has_error: false });
            facts.rust_items.contexts.push(RustSourceContextFact { context: SourceOccurrenceId::new(0), parent: None, owner: None, kind: RustSourceContextKind::FileRoot, expanding_attribute_starts: vec![] });
            (facts, Some(SourceFactWriterKind::Rust))
        } else {
            (empty_facts(bytes), None)
        };
        super::source_facts::insert_source_facts_tx(writer, &tx, blob, identity, &facts, super::source_facts::SourceDeclarationLinks::default(), &brokk_bifrost_core::cancellation::CancellationToken::new()).unwrap();
        tx.commit().unwrap();
        blob
    })
}

fn read_bytes(
    store: &AnalyzerStore,
    key: &BlobKey,
    generation: GenerationId,
    identity: StructuralFormatIdentity,
) -> Option<u32> {
    store
        .load_structural_facts_rows_with_identity(key, generation, identity)
        .unwrap()
        .map(|facts| facts.source_bytes)
}

fn replacement_keeps_snapshot_isolated(lang: &str, must_reuse_id: bool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replacement.db");
    let store = AnalyzerStore::open_persistent(&path).unwrap();
    let oid = Oid::hash_object(ObjectType::Blob, b"one shared key across branches").unwrap();
    let key = BlobKey::unvaried(oid, lang);
    let a = structural_format_identity_from_tokens(61, lang, "16766-branch-a\n").unwrap();
    let b = structural_format_identity_from_tokens(61, lang, "16766-branch-b\n").unwrap();
    assert_eq!(a.facts_version, b.facts_version);
    assert_ne!(a.witness, b.witness);
    let ga = store
        .ensure_language_epoch_value(lang, &a.epoch_frame())
        .unwrap();
    let old_id = publish_facts(&store, &key, ga, a, 17);
    assert_eq!(read_bytes(&store, &key, ga, a), Some(17));
    assert_eq!(read_bytes(&store, &key, ga, b), None);

    // Establish a WAL reader snapshot while A is current, then retain it over
    // the generation rotation, cascading delete and B publication.
    let conn = store.read_conn().unwrap();
    let snapshot = conn.unchecked_transaction().unwrap();
    let read_snapshot = |identity: StructuralFormatIdentity| -> Option<(i64, u32)> {
        use rusqlite::OptionalExtension;
        snapshot
            .query_row(
                &super::structural_fact_manifest_sql(),
                params![
                    key.oid.to_string(),
                    key.lang,
                    key.variant,
                    identity.facts_version,
                    identity.witness.as_ref().map(|w| w.as_slice())
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .unwrap()
    };
    assert_eq!(read_snapshot(a), Some((old_id, 17)));
    assert_eq!(read_snapshot(b), None);
    let old_payload: String = snapshot
        .query_row(
            "SELECT json(nodes) FROM source_structural_facts WHERE blob_id=?1",
            [old_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(old_payload, "[]");

    let gb = store
        .ensure_language_epoch_value(lang, &b.epoch_frame())
        .unwrap();
    assert_ne!(ga, gb);
    assert!(
        store
            .load_structural_facts_rows_with_identity(&key, ga, a)
            .is_err()
    );
    assert_eq!(read_bytes(&store, &key, gb, b), None);
    let new_id = publish_facts(&store, &key, gb, b, 18);
    if must_reuse_id {
        assert_eq!(
            new_id, old_id,
            "only Java row is reused after cascading delete"
        );
    } else {
        assert_eq!(
            new_id,
            old_id + 1,
            "Rust reserves a distinct ID before delete"
        );
    }
    assert_eq!(read_bytes(&store, &key, gb, b), Some(18));
    assert_eq!(read_bytes(&store, &key, gb, a), None);
    let live = store.read_conn().unwrap();
    let (live_id, live_witness): (i64, Vec<u8>) = live.query_row(
        "SELECT b.id, m.structural_format_identity FROM blobs b JOIN source_fact_manifests m ON m.blob_id=b.id WHERE b.blob_oid=?1 AND b.lang=?2 AND b.parse_variant=?3",
        params![key.oid.to_string(), key.lang, key.variant],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert_eq!(live_id, new_id);
    assert_eq!(live_witness.as_slice(), b.witness.as_ref().unwrap());
    if lang == "rust" {
        let rust_families: bool = live.query_row("SELECT EXISTS(SELECT 1 FROM source_rust_module_manifests m JOIN source_rust_item_manifests i USING(blob_id) JOIN source_rust_impl_census_files c USING(blob_id) WHERE m.blob_id=?1)", [new_id], |row| row.get(0)).unwrap();
        assert!(rust_families);
        let old_exists: bool = live
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM blobs WHERE id=?1)",
                [old_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!old_exists);
    }
    assert_eq!(read_snapshot(a), Some((old_id, 17)));
    assert_eq!(read_snapshot(b), None);
    let retained_payload: String = snapshot
        .query_row(
            "SELECT json(nodes) FROM source_structural_facts WHERE blob_id=?1",
            [old_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained_payload, old_payload);
    snapshot.commit().unwrap();
    assert_eq!(read_bytes(&store, &key, gb, b), Some(18));
}

#[test]
fn java_same_key_reuses_id_after_cascade_with_wal_snapshot() {
    replacement_keeps_snapshot_isolated("java", true);
}

#[test]
fn rust_same_key_reserves_new_id_with_wal_snapshot() {
    replacement_keeps_snapshot_isolated("rust", false);
}

#[test]
fn published_branch_formats_refuse_each_other_and_preserve_other_payloads_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("formats.db");
    let oid = Oid::hash_object(ObjectType::Blob, b"shared content").unwrap();
    let java = BlobKey::unvaried(oid, "java");
    let js = BlobKey::unvaried(oid, "javascript");
    let ts = BlobKey::unvaried(oid, "typescript:ts");
    let tsx = BlobKey::unvaried(oid, "typescript:tsx");
    let baseline = StructuralFormatIdentity::new(61, None);
    let a = structural_format_identity_from_tokens(61, "java", "16766-branch-a\n").unwrap();
    let b = structural_format_identity_from_tokens(61, "java", "16766-branch-b\n").unwrap();
    let store = AnalyzerStore::open_persistent(&path).unwrap();
    let ga = store
        .ensure_language_epoch_value("java", &a.epoch_frame())
        .unwrap();
    let gj = store
        .ensure_language_epoch_value("javascript", &baseline.epoch_frame())
        .unwrap();
    let gt = store
        .ensure_language_epoch_value("typescript:ts", &baseline.epoch_frame())
        .unwrap();
    let gx = store
        .ensure_language_epoch_value("typescript:tsx", &baseline.epoch_frame())
        .unwrap();
    let java_id = publish_facts(&store, &java, ga, a, 10);
    let control_ids = [
        publish_facts(&store, &js, gj, baseline, 20),
        publish_facts(&store, &ts, gt, baseline, 30),
        publish_facts(&store, &tsx, gx, baseline, 40),
    ];
    assert_eq!(read_bytes(&store, &java, ga, a), Some(10));
    assert_eq!(read_bytes(&store, &java, ga, b), None);
    assert_eq!(read_bytes(&store, &java, ga, baseline), None);
    assert_eq!(
        read_bytes(
            &store,
            &java,
            ga,
            StructuralFormatIdentity::new(62, a.witness)
        ),
        None
    );
    // The witness must be checked before decoding: this is valid JSONB but
    // cannot be decoded as structural nodes by the admitted format.
    store.conn.execute_fixture(move |conn| {
        conn.execute(
            "UPDATE source_structural_facts SET nodes=jsonb('[\"incompatible\"]') WHERE blob_id=?1",
            [java_id],
        )
        .unwrap();
    });
    assert_eq!(read_bytes(&store, &java, ga, b), None);
    assert!(
        store
            .load_structural_facts_rows_with_identity(&java, ga, a)
            .is_err()
    );
    store.conn.execute_fixture(move |conn| {
        conn.execute(
            "UPDATE source_structural_facts SET nodes=jsonb('[]') WHERE blob_id=?1",
            [java_id],
        )
        .unwrap();
    });
    let legacy: bool = store.read_conn().unwrap().query_row("SELECT EXISTS(SELECT 1 FROM source_fact_manifests WHERE blob_id=?1 AND facts_version=61 AND publication_state='complete')", [java_id], |r| r.get(0)).unwrap();
    assert!(
        !legacy,
        "legacy version predicate must refuse tokenized publication"
    );
    drop(store);

    let store = AnalyzerStore::open_persistent(&path).unwrap();
    assert_eq!(read_bytes(&store, &java, ga, a), Some(10));
    assert_eq!(read_bytes(&store, &java, ga, b), None);
    let gb = store
        .ensure_language_epoch_value("java", &b.epoch_frame())
        .unwrap();
    assert_ne!(ga, gb);
    assert_eq!(read_bytes(&store, &java, gb, b), None);
    publish_facts(&store, &java, gb, b, 11);
    assert_eq!(read_bytes(&store, &java, gb, b), Some(11));
    assert_eq!(read_bytes(&store, &java, gb, a), None);
    drop(store);
    let store = AnalyzerStore::open_persistent(&path).unwrap();
    assert_eq!(read_bytes(&store, &java, gb, b), Some(11));
    assert_eq!(read_bytes(&store, &java, gb, a), None);
    for (key, generation, bytes, id) in [
        (&js, gj, 20, control_ids[0]),
        (&ts, gt, 30, control_ids[1]),
        (&tsx, gx, 40, control_ids[2]),
    ] {
        assert_eq!(read_bytes(&store, key, generation, baseline), Some(bytes));
        assert_eq!(
            read_bytes(
                &store,
                key,
                generation,
                StructuralFormatIdentity::new(62, None)
            ),
            None
        );
        assert_eq!(stored(&store, key).0, id);
    }
    let rollback = store
        .ensure_language_epoch_value("java", &a.epoch_frame())
        .unwrap();
    assert_ne!(rollback, ga);
    assert_ne!(rollback, gb);
    assert_eq!(read_bytes(&store, &java, rollback, a), None);
    publish_facts(&store, &java, rollback, a, 12);
    assert_eq!(read_bytes(&store, &java, rollback, a), Some(12));
    assert_eq!(read_bytes(&store, &java, rollback, b), None);
    for (key, generation, bytes, id) in [
        (&js, gj, 20, control_ids[0]),
        (&ts, gt, 30, control_ids[1]),
        (&tsx, gx, 40, control_ids[2]),
    ] {
        assert_eq!(read_bytes(&store, key, generation, baseline), Some(bytes));
        assert_eq!(stored(&store, key).0, id);
    }
}

fn stored(store: &AnalyzerStore, key: &BlobKey) -> (i64, i64) {
    let conn = store.read_conn().unwrap();
    conn.query_row(
        "SELECT id, generation FROM blobs WHERE blob_oid=?1 AND lang=?2 AND parse_variant=?3",
        params![key.oid.to_string(), key.lang, key.variant],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .unwrap()
}

#[test]
fn independent_token_branches_and_global_bump_have_distinct_identities() {
    let baseline = StructuralFormatIdentity::new(61, None);
    let a = structural_format_identity_from_tokens(61, "rust", "16766-branch-a\n").unwrap();
    let b = structural_format_identity_from_tokens(61, "rust", "16766-branch-b\n").unwrap();
    assert_eq!(baseline.facts_version, 61);
    assert_eq!(baseline.witness, None);
    assert_eq!(baseline.epoch_frame(), "61");
    assert_eq!(a.facts_version, b.facts_version);
    assert_ne!(a.witness, b.witness);
    assert_ne!(a.epoch_frame(), b.epoch_frame());
    for identity in [baseline, a, b] {
        let bumped = StructuralFormatIdentity::new(62, identity.witness);
        assert_ne!(identity.facts_version, bumped.facts_version);
        assert_ne!(identity.epoch_frame(), bumped.epoch_frame());
    }
}

#[test]
fn global_bump_rotates_every_language_and_empty_rollout_preserves_generations() {
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let languages = [
        "java",
        "go",
        "cpp",
        "javascript",
        "typescript",
        "python",
        "rust",
        "php",
        "scala",
        "csharp",
        "ruby",
        "kotlin",
    ];
    let baseline = StructuralFormatIdentity::new(61, None).epoch_frame();
    let bumped = StructuralFormatIdentity::new(62, None).epoch_frame();
    for language in languages {
        let before = store
            .ensure_language_epoch_value(language, &baseline)
            .unwrap();
        let after_rollout = store
            .ensure_language_epoch_value(language, &baseline)
            .unwrap();
        assert_eq!(before, after_rollout, "{language}");
        let after_bump = store
            .ensure_language_epoch_value(language, &bumped)
            .unwrap();
        assert_ne!(before, after_bump, "{language}");
    }
}

#[test]
fn branch_rotation_and_return_keep_shared_oid_and_other_dialects_isolated() {
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let oid = Oid::hash_object(ObjectType::Blob, b"same bytes in multiple languages").unwrap();
    let a = structural_format_identity_from_tokens(61, "rust", "16766-branch-a\n").unwrap();
    let b = structural_format_identity_from_tokens(61, "rust", "16766-branch-b\n").unwrap();
    let rust = BlobKey::unvaried(oid, "rust");
    let java = BlobKey::unvaried(oid, "java");
    let ts = BlobKey::unvaried(oid, "typescript:ts");
    let tsx = BlobKey::unvaried(oid, "typescript:tsx");
    let variant = BlobKey {
        variant: ParseVariant::Digest([7; 32]),
        ..ts.clone()
    };

    let rust_a = store
        .ensure_language_epoch_value("rust", &a.epoch_frame())
        .unwrap();
    let java_gen = store.ensure_language_epoch_value("java", "61").unwrap();
    let ts_gen = store
        .ensure_language_epoch_value("typescript:ts", "61")
        .unwrap();
    let tsx_gen = store
        .ensure_language_epoch_value("typescript:tsx", "61")
        .unwrap();
    for (key, generation) in [
        (&rust, rust_a),
        (&java, java_gen),
        (&ts, ts_gen),
        (&tsx, tsx_gen),
        (&variant, ts_gen),
    ] {
        store
            .register_blobs(std::slice::from_ref(key), generation)
            .unwrap();
    }
    let controls = [
        stored(&store, &java),
        stored(&store, &ts),
        stored(&store, &tsx),
        stored(&store, &variant),
    ];
    assert_ne!(controls[1].0, controls[3].0);

    let rust_b = store
        .ensure_language_epoch_value("rust", &b.epoch_frame())
        .unwrap();
    assert_ne!(rust_a, rust_b);
    store
        .register_blobs(std::slice::from_ref(&rust), rust_b)
        .unwrap();
    assert_eq!(stored(&store, &rust).1, rust_b.get());
    let rollback = store
        .ensure_language_epoch_value("rust", &a.epoch_frame())
        .unwrap();
    assert_ne!(rollback, rust_a);
    assert_ne!(rollback, rust_b);
    store
        .register_blobs(std::slice::from_ref(&rust), rollback)
        .unwrap();
    assert_eq!(stored(&store, &rust).1, rollback.get());
    assert_eq!(
        controls,
        [
            stored(&store, &java),
            stored(&store, &ts),
            stored(&store, &tsx),
            stored(&store, &variant)
        ]
    );
    assert_eq!(
        store.ensure_language_epoch_value("java", "61").unwrap(),
        java_gen
    );
    assert_ne!(rollback, GenerationId::BOOTSTRAP);
}

#[test]
#[brokk_bifrost_test_macros::hardwon("#16766: batch Rust facts ignored the structural witness")]
fn rust_fact_presence_and_routes_admit_the_full_expected_format() {
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_store_api::structural_vocabulary::{
        STRUCTURAL_FACTS_VERSION, structural_format_identity,
    };
    use rusqlite::{params_from_iter, types::Value};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let generation = store
        .ensure_language_epoch_value("rust", "rust-format-presence-test")
        .unwrap();
    let baseline = structural_format_identity(Language::Rust);
    let first = structural_format_identity_from_tokens(
        STRUCTURAL_FACTS_VERSION,
        "rust",
        "16766-presence-first\n",
    )
    .unwrap();
    let second = structural_format_identity_from_tokens(
        STRUCTURAL_FACTS_VERSION,
        "rust",
        "16766-presence-second\n",
    )
    .unwrap();
    assert_eq!(first.facts_version, second.facts_version);
    assert_ne!(first.witness, second.witness);
    assert_ne!(baseline, first);
    assert_ne!(baseline, second);
    let old_global = StructuralFormatIdentity::new(STRUCTURAL_FACTS_VERSION - 1, baseline.witness);
    let keys = ["current", "first", "second", "old-global"].map(|name| {
        BlobKey::unvaried(
            Oid::hash_object(ObjectType::Blob, name.as_bytes()).unwrap(),
            "rust",
        )
    });
    let ids = [baseline, first, second, old_global];
    let blobs = std::array::from_fn::<_, 4, _>(|index| {
        publish_facts(&store, &keys[index], generation, ids[index], 4)
    });
    let oids = keys.iter().map(|key| key.oid).collect::<Vec<_>>();
    let probe_key = BlobKey::unvaried(Oid::zero(), "rust");
    let present = store
        .blobs_with_rust_facts(&probe_key, generation, &oids)
        .unwrap();
    assert_eq!(present.len(), 1);
    assert!(present.contains(&keys[0].oid));
    let routes = store
        .rust_module_route_facts_while(&probe_key, generation, &oids, &|| true)
        .unwrap()
        .unwrap();
    assert_eq!(routes.len(), 1);
    assert!(routes.contains_key(&keys[0].oid));

    // Exercise independent token histories at the same tagged integer without
    // recompiling the embedded levers. Each expected full witness admits only
    // its own publication, even though all four blobs share one generation.
    let oid_strings = oids.iter().map(Oid::to_string).collect::<Vec<_>>();
    let (placeholders, parameters) =
        super::rust_fact_oid_query_parameters(&probe_key, generation, &oid_strings);
    let sql = AnalyzerStore::blobs_with_rust_facts_sql(&placeholders);
    let conn = store.read_conn().unwrap();
    for (identity, expected) in [(baseline, 0), (first, 1), (second, 2), (old_global, 3)] {
        let mut bindings = parameters.clone();
        let marker = bindings.len() - 2;
        bindings[marker] = Value::Integer(identity.facts_version);
        bindings[marker + 1] = identity
            .witness
            .map_or(Value::Null, |w| Value::Blob(w.to_vec()));
        let rows = conn
            .prepare(&sql)
            .unwrap()
            .query_map(params_from_iter(bindings.iter()), |row| {
                row.get::<_, String>(0)
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(rows, [keys[expected].oid.to_string()]);
    }
    drop(conn);

    // Plan short and full chunks. Real fixture OIDs precede distinct misses.
    let mut route_oids = oid_strings.clone();
    route_oids.extend((4..400).map(|index| format!("{index:040x}")));
    let (_, full_parameters) =
        super::rust_fact_oid_query_parameters(&probe_key, generation, &route_oids);
    let short_parameters = parameters.clone();
    store.conn.execute_fixture(move |conn| {
        use super::planner_statistics::pinned_plans::{pinned, plan_rows};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        for state in PlannerStatisticsState::BOTH {
            state.install(conn);
            for (arity, bindings) in [(4, &short_parameters), (400, &full_parameters)] {
                for relation in ["scopes", "routes", "gates", "macros"] {
                    let name = format!("rust_route_{relation}_{arity}");
                    let mut query = pinned(&name);
                    query.params = bindings.clone();
                    let plan = plan_rows(conn, &query)
                        .unwrap_or_else(|error| panic!("{state} {name}: {error}"));
                    assert!(
                        plan.iter()
                            .any(|step| step.starts_with("SEARCH format EXISTS USING PRIMARY KEY")),
                        "{state} {name}: format witness must use a primary-key seek: {plan:?}"
                    );
                    assert!(
                        plan.iter().all(|step| !step.contains("AUTOMATIC")
                            && (!step.starts_with("SCAN ")
                                || step.contains("VIRTUAL TABLE")
                                || step == "SCAN CONSTANT ROW")),
                        "{state} {name}: persistent relations must be sought: {plan:?}"
                    );
                    // Captured statistics may require the production ORDER BY's
                    // final-term sort. No other temporary B-tree is permitted.
                    assert!(
                        plan.iter().all(|step| !step.contains("TEMP B-TREE")
                            || (step.contains("TEMP B-TREE FOR LAST ")
                                && step.ends_with(" OF ORDER BY"))),
                        "{state} {name}: unexpected temporary B-tree: {plan:?}"
                    );
                }
            }
        }
    });

    // Presence is a publication witness, not a decoded-payload validation.
    // An incompatible direct structural read must miss before decoding; an
    // admitted malformed payload must still surface a corruption error.
    store.conn.execute_fixture(move |conn| {
        conn.execute(
            "UPDATE source_structural_facts SET nodes=jsonb('[\"incompatible\"]') WHERE blob_id=?1",
            [blobs[1]],
        )
        .unwrap();
    });
    assert_eq!(read_bytes(&store, &keys[1], generation, second), None);
    assert!(
        store
            .load_structural_facts_rows_with_identity(&keys[1], generation, first)
            .is_err()
    );
    let mut first_bindings = parameters.clone();
    let marker = first_bindings.len() - 2;
    first_bindings[marker] = Value::Integer(first.facts_version);
    first_bindings[marker + 1] = Value::Blob(first.witness.unwrap().to_vec());
    let conn = store.read_conn().unwrap();
    let still_present = conn
        .prepare(&sql)
        .unwrap()
        .query_map(params_from_iter(first_bindings.iter()), |row| {
            row.get::<_, String>(0)
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(still_present, [keys[1].oid.to_string()]);
    drop(conn);
    let present = store
        .blobs_with_rust_facts(&probe_key, generation, &oids)
        .unwrap();
    assert_eq!(present.len(), 1);
    assert!(present.contains(&keys[0].oid));
    let routes = store
        .rust_module_route_facts_while(&probe_key, generation, &[keys[1].oid], &|| true)
        .unwrap()
        .unwrap();
    assert!(routes.is_empty());
}
