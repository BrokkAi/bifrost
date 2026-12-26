//! Round-trip differential: lower real Rust files, store the rows, read them
//! back, and require the rebuilt artifact to be the lowered one.

use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
use brokk_bifrost_test_macros::hardwon;

use super::{Table, stored};
use crate::analyzer::store::AnalyzerStore;
use crate::analyzer::store::planner_statistics::pinned_plans::{explain_pin, pinned};

#[test]
fn encoded_json_node_count_matches_sqlite_tree() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    for json in [
        "null",
        "[]",
        "{}",
        r#"[1,true,null,"x",{"nested":[1,2,{"k":"\\u0001"}]}]"#,
        r#"{"a":[],"b":{"c":[-2,1.5]},"d":"escaped\\\"quote"}"#,
    ] {
        let sqlite_count: i64 = conn
            .query_row("SELECT count(*) FROM json_tree(jsonb(?1))", [json], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            stored::json_node_count(json).unwrap(),
            usize::try_from(sqlite_count).unwrap(),
            "{json}"
        );
    }
}

#[test]
fn streamed_reservation_keeps_only_one_large_image_at_a_time() {
    use crate::analyzer::semantic::SourceMappingId;
    use row_fixture::{fixture, insert, prepare};
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut fixture = fixture();
    for (index, part) in fixture.parts.iter_mut().enumerate() {
        let template = part.source_mappings[0].clone();
        for id in part.source_mappings.len()..(1000 + 100 * index) {
            let mut mapping = template.clone();
            mapping.id = SourceMappingId::new(id as u32);
            part.source_mappings.push(mapping);
        }
    }
    let (_, blob) = insert(&store, "large late procedure", &prepare(&fixture));
    // Procedure zero references later procedures. An isolated one-row
    // reference check would fail before reaching the largest row.
    let parts = store.read_semantic_ir(blob, &fixture.scope).unwrap();
    assert_eq!(parts.last().unwrap().source_mappings.len(), 1400);
    let conn = store.conn.lock().unwrap();
    let (_, bytes) = super::decode::read_construction_metadata(&conn, blob).unwrap();
    let nodes: usize = conn
        .query_row(
            "SELECT count(*) FROM semantic_ir_procedures, json_tree(body) WHERE blob_id=?1",
            [blob],
            |row| row.get(0),
        )
        .unwrap();
    use brokk_bifrost_core::allocation_size::conservative_heap_bytes as heap;
    let node = heap(4 * size_of::<(String, serde_json::Value)>()) + heap(1);
    assert!(
        bytes < nodes * node,
        "{bytes} vs {} for all images",
        nodes * node
    );
    assert!(bytes > nodes / parts.len() * node);
    conn.execute(
        "UPDATE semantic_ir_procedures SET body=jsonb('[42]') WHERE blob_id=?1 AND procedure=4",
        [blob],
    )
    .unwrap();
    assert!(
        super::decode::read_and_decode(&conn, blob, &fixture.scope)
            .unwrap_err()
            .is_corrupt()
    );
}

#[test]
fn empty_publication_still_admits_the_identity_phase() {
    use row_fixture::{fixture, insert, prepare};
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut fixture = fixture();
    fixture.parts.clear();
    fixture.flows.clear();
    let (_, blob) = insert(&store, "empty stream", &prepare(&fixture));
    assert!(
        store
            .read_semantic_ir(blob, &fixture.scope)
            .unwrap()
            .is_empty()
    );
    let conn = store.conn.lock().unwrap();
    assert!(
        super::decode::read_construction_metadata(&conn, blob)
            .unwrap()
            .1
            > 0
    );
}

#[test]
fn remounted_declarations_share_backing_without_changing_foreign_locators() {
    use crate::analyzer::semantic::{
        DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, SemanticLocator,
        SemanticRole, WorkspaceRelativePath,
    };
    use row_fixture::{fixture, insert, prepare};
    for foreign_first in [false, true] {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut fixture = fixture();
        let mappings = &mut fixture.parts[0].source_mappings;
        let anchor = mappings[0].locator.anchor();
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::File, "lib.rs", anchor, 51).unwrap(),
            DeclarationSegment::named(DeclarationSegmentKind::Function, "tail", anchor, 0).unwrap(),
        ])
        .unwrap();
        let foreign = usize::from(!foreign_first) * 2;
        for (i, mapping) in mappings[..3].iter_mut().enumerate() {
            let path = if i == foreign {
                WorkspaceRelativePath::new("src/foreign.rs").unwrap()
            } else {
                fixture.scope.path.clone()
            };
            mapping.locator = SemanticLocator::new(
                fixture.scope.mount,
                path,
                fixture.scope.language,
                declaration.clone(),
                if i == 1 {
                    SemanticRole::ProgramPoint
                } else {
                    SemanticRole::Procedure
                },
                mapping.locator.anchor(),
            );
        }
        let (_, blob) = insert(&store, "shared declaration", &prepare(&fixture));
        let base = super::decode::read_construction_metadata(&store.conn.lock().unwrap(), blob)
            .unwrap()
            .1;
        for name in ["lib.rs", "renamed.rs", &"x".repeat(300)] {
            fixture.scope.path = WorkspaceRelativePath::new(format!("other/{name}")).unwrap();
            let mounted = super::decode::mounted_bytes(base, &fixture.scope.path).unwrap();
            if name.len() > 256 {
                use brokk_bifrost_core::allocation_size::conservative_heap_bytes as heap;
                assert!(mounted > base + 2 * heap(fixture.scope.path.as_str().len()));
            }
            let decoded = store.read_semantic_ir(blob, &fixture.scope).unwrap();
            let mappings = &decoded[0].source_mappings;
            let segments = |i: usize| mappings[i].locator.declaration().segments();
            assert_eq!(segments(1)[0].name(), Some(name));
            assert_eq!(segments(foreign)[0].name(), Some("lib.rs"));
            assert_eq!(segments(1).as_ptr(), segments(2 - foreign).as_ptr());
            assert_eq!(
                segments(1).as_ptr() == segments(foreign).as_ptr(),
                name == "lib.rs"
            );
            assert_eq!(segments(1)[1].name(), Some("tail"));
        }
    }
}

#[test]
fn upgraded_semantic_rows_rebuild_with_construction_peak() {
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_core::gitblob::BlobKey;
    use row_fixture::{LANG, fixture, insert, prepare};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let fixture = fixture();
    let mut prepared = prepare(&fixture);
    prepared.construction_peak = Some(73);
    let (oid, blob_id) = insert(&store, "semantic upgrade", &prepared);
    let key = BlobKey::unvaried(oid, LANG);
    let fields = super::SemanticIrMountFields {
        mount: fixture.scope.mount,
        path: fixture.scope.path.clone(),
        language: fixture.scope.language,
    };
    {
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "UPDATE semantic_ir_publications SET producer_epoch='old-rows', construction_peak=NULL, decoded_reservation_bytes=NULL WHERE blob_id=?1",
            [blob_id],
        )
        .unwrap();
    }
    let (head, old) = store.read_semantic_ir_with_peak(&key, &fields).unwrap();
    assert!(matches!(head, super::SemanticIrHeadObservation::StaleEpoch));
    assert!(old.is_none());
    {
        let mut conn = store.conn.lock().unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "DELETE FROM semantic_ir_publications WHERE blob_id=?1",
            [blob_id],
        )
        .unwrap();
        assert!(
            super::insert_semantic_ir_tx(
                &tx,
                blob_id,
                LANG,
                &prepared,
                &CancellationToken::default()
            )
            .unwrap()
        );
        tx.commit().unwrap();
    }
    let (head, rebuilt) = store.read_semantic_ir_with_peak(&key, &fields).unwrap();
    assert!(matches!(
        head,
        super::SemanticIrHeadObservation::Present { .. }
    ));
    let (rows, peak) = rebuilt.unwrap();
    assert_eq!(peak, 73);
    assert_eq!(rows.len(), fixture.parts.len());
}

#[test]
fn tight_decode_reservation_refuses_before_any_jsonb_column_read() {
    use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, MemoryReservation};
    use row_fixture::{LANG, fixture, insert, prepare};
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let fixture = fixture();
    let (oid, _) = insert(&store, "admit before document", &prepare(&fixture));
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, LANG);
    let fields = super::SemanticIrMountFields {
        mount: fixture.scope.mount,
        path: fixture.scope.path.clone(),
        language: fixture.scope.language,
    };
    let admitted = Arc::new(AtomicBool::new(false));
    let early_reads = Arc::new(AtomicUsize::new(0));
    let allowed = admitted.clone();
    let early = early_reads.clone();
    let mut conn = store.conn.lock().unwrap();
    crate::analyzer::store::connection_authorizer::with_test_authorizer(
        &mut conn,
        move |context: AuthContext<'_>| match context.action {
            AuthAction::Read {
                table_name,
                column_name,
            } if ((table_name == "semantic_ir_publications"
                && matches!(
                    column_name,
                    "go_predeclared_builtins"
                        | "texts"
                        | "declaration_segments"
                        | "locators"
                        | "exceeded_partial_flow_procedures"
                ))
                || (table_name == "semantic_ir_procedures" && column_name == "body"))
                && !allowed.load(Ordering::SeqCst) =>
            {
                early.fetch_add(1, Ordering::SeqCst);
                Authorization::Deny
            }
            _ => Authorization::Allow,
        },
        |conn| {
            let mut reservation = MemoryReservation::new(ExecutionMemoryBudget::new(1, None));
            let (_, refused) = super::read_semantic_ir_with_peak_admitted_in_snapshot(
                conn,
                &key,
                &fields,
                &mut |bytes| reservation.reserve(bytes),
            )
            .unwrap();
            assert!(matches!(refused, Some(Err(_))));
            assert_eq!(early_reads.load(Ordering::SeqCst), 0);

            let mut reservation = MemoryReservation::new(ExecutionMemoryBudget::unlimited());
            let (_, decoded) = super::read_semantic_ir_with_peak_admitted_in_snapshot(
                conn,
                &key,
                &fields,
                &mut |bytes| {
                    reservation.reserve(bytes)?;
                    admitted.store(true, Ordering::SeqCst);
                    Ok(())
                },
            )
            .unwrap();
            assert!(matches!(decoded, Some(Ok(_))));
            assert_eq!(early_reads.load(Ordering::SeqCst), 0);
        },
    );
}

#[test]
fn head_observation_does_not_read_reservations_or_documents() {
    use row_fixture::{LANG, fixture, insert, prepare};
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let fixture = fixture();
    let (oid, _) = insert(&store, "head without payload", &prepare(&fixture));
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, LANG);
    let mut conn = store.conn.lock().unwrap();
    crate::analyzer::store::connection_authorizer::with_test_authorizer(
        &mut conn,
        |context: AuthContext<'_>| match context.action {
            AuthAction::Read {
                table_name: "semantic_ir_publications",
                column_name:
                    "construction_peak"
                    | "decoded_reservation_bytes"
                    | "go_predeclared_builtins"
                    | "texts"
                    | "declaration_segments"
                    | "locators"
                    | "exceeded_partial_flow_procedures",
            } => Authorization::Deny,
            _ => Authorization::Allow,
        },
        |conn| {
            assert!(matches!(
                super::observe_semantic_ir_head(conn, &key).unwrap(),
                super::SemanticIrHeadObservation::Present { .. }
            ));
        },
    );
}

/// The head lookup seeks the blob by its identity and the head and the epoch
/// by their keys, with and without representative statistics.
#[test]
fn semantic_ir_publication_lookup_seeks_keys() {
    for state in PlannerStatisticsState::BOTH {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        state.install(&conn);
        let plan = explain_pin(&conn, &pinned("semantic_ir_publication"));
        for (table, access) in [
            ("blobs", "sqlite_autoindex_blobs_1"),
            ("publications", "INTEGER PRIMARY KEY"),
            ("epochs", "PRIMARY KEY"),
        ] {
            assert!(
                plan.iter().any(|detail| {
                    detail.starts_with(&format!("SEARCH {table} ")) && detail.contains(access)
                }),
                "{state}: {table} is not searched by {access}: {plan:#?}"
            );
        }
        for forbidden in ["SCAN", "AUTOMATIC", "TEMP B-TREE", "CO-ROUTINE"] {
            assert!(
                plan.iter().all(|detail| !detail.contains(forbidden)),
                "{state}: the plan uses {forbidden}: {plan:#?}"
            );
        }
    }
}

#[test]
fn structural_format_epoch_preserves_baseline_and_refuses_stale_rows() {
    use super::{PreparedSemanticIr, SemanticIrHeadObservation, SemanticIrLoweringOutcome};
    use crate::analyzer::semantic::service::SemanticAdapterIdentity;
    use crate::analyzer::semantic::{
        DependencyFingerprint, SemanticIrVersion, ids::LengthDelimitedDigest,
    };
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_core::gitblob::BlobKey;
    use brokk_bifrost_semantic::analyzer::semantic::SemanticIrVersionCurrent;
    use brokk_bifrost_store_api::structural_vocabulary::{
        STRUCTURAL_FORMAT_ROLLOUT_GLOBAL_VERSION, StructuralFormatIdentity,
    };
    use row_fixture::{SOURCE_BYTES, fixture};

    let identity = SemanticAdapterIdentity::for_adapter(
        "fixture",
        b"adapter",
        b"configuration",
        DependencyFingerprint::hash_bytes(b"dependency"),
    );
    let baseline = StructuralFormatIdentity::new(STRUCTURAL_FORMAT_ROLLOUT_GLOBAL_VERSION, None);
    let changed =
        StructuralFormatIdentity::new(STRUCTURAL_FORMAT_ROLLOUT_GLOBAL_VERSION, Some([1; 32]));
    let other =
        StructuralFormatIdentity::new(STRUCTURAL_FORMAT_ROLLOUT_GLOBAL_VERSION, Some([2; 32]));
    let global = StructuralFormatIdentity::new(STRUCTURAL_FORMAT_ROLLOUT_GLOBAL_VERSION + 1, None);
    let epoch = |format| super::semantic_ir_producer_epoch_with_format(&identity, format);
    let old = epoch(baseline);
    let mut legacy = LengthDelimitedDigest::new(b"bifrost-semantic-ir-rows-producer-epoch");
    legacy.push(identity.adapter.name().as_bytes());
    legacy.push(identity.adapter.fingerprint().as_bytes());
    legacy.push(SemanticIrVersion::current().as_bytes());
    legacy.push(identity.configuration.as_bytes());
    legacy.push(super::semantic_ir_rows_version().as_bytes());
    assert_eq!(old, legacy.finish().to_string());
    assert_ne!(old, epoch(changed));
    assert_ne!(epoch(changed), epoch(other));
    assert_ne!(old, epoch(global));
    assert_ne!(
        epoch(changed),
        epoch(StructuralFormatIdentity::new(
            STRUCTURAL_FORMAT_ROLLOUT_GLOBAL_VERSION + 1,
            Some([1; 32])
        ))
    );
    for language in Language::ANALYZABLE {
        assert_eq!(
            super::semantic_ir_producer_epoch(language, &identity),
            epoch(
                brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                    language
                )
            )
        );
    }

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let facts = fixture();
    let publish = |language: Language, seed: &str| {
        let lang = language.config_label();
        store.ensure_semantic_ir_producer_epoch(lang, &old).unwrap();
        let prepared = PreparedSemanticIr::prepare(
            SemanticIrLoweringOutcome::Complete {
                parts: facts.parts.clone(),
            },
            Some(&facts.flows),
            &old,
            facts.scope.content,
            SOURCE_BYTES,
            Some(0),
        );
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, seed.as_bytes()).unwrap();
        let mut conn = store.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,?2,1)",
            rusqlite::params![oid.to_string(), lang],
        )
        .unwrap();
        let blob = conn.last_insert_rowid();
        let tx = conn.transaction().unwrap();
        assert!(
            super::insert_semantic_ir_tx(
                &tx,
                blob,
                lang,
                &prepared,
                &crate::CancellationToken::default()
            )
            .unwrap()
        );
        tx.commit().unwrap();
        BlobKey::unvaried(oid, lang)
    };
    let rust = publish(Language::Rust, "old rust publication");
    let java = publish(Language::Java, "old java publication");
    for key in [&rust, &java] {
        let (head, rows) = store
            .read_semantic_ir_with_observation(key, &facts.scope)
            .unwrap();
        assert!(matches!(head, SemanticIrHeadObservation::Present { .. }));
        assert_eq!(rows.unwrap().len(), facts.parts.len());
    }
    store
        .ensure_semantic_ir_producer_epoch("rust", &epoch(changed))
        .unwrap();
    assert_eq!(
        store.semantic_ir_head_observation(&rust).unwrap(),
        SemanticIrHeadObservation::StaleEpoch
    );
    let (head, rows) = store
        .read_semantic_ir_with_observation(&rust, &facts.scope)
        .unwrap();
    assert_eq!(head, SemanticIrHeadObservation::StaleEpoch);
    assert!(rows.is_none());
    assert!(store.semantic_ir_publication(&rust).unwrap().is_none());
    let (head, rows) = store
        .read_semantic_ir_with_observation(&java, &facts.scope)
        .unwrap();
    assert!(matches!(head, SemanticIrHeadObservation::Present { .. }));
    assert_eq!(rows.unwrap().len(), facts.parts.len());
}

#[test]
fn footprint_coverage_changes_sealed_row_digest() {
    use super::SemanticIrHeadObservation;
    use crate::analyzer::semantic::{FootprintClass, FootprintDisposition, FootprintRefusal};
    use brokk_bifrost_core::gitblob::BlobKey;
    use row_fixture::{LANG, fixture, insert, prepare};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut fixture = fixture();
    let original = prepare(&fixture);
    let (oid_a, _) = insert(&store, "coverage original a", &original);
    let (oid_b, _) = insert(&store, "coverage original b", &original);
    let digest = |oid| match store
        .semantic_ir_head_observation(&BlobKey::unvaried(oid, LANG))
        .unwrap()
    {
        SemanticIrHeadObservation::Present { row_digest, .. } => row_digest,
        other => panic!("expected present: {other:?}"),
    };
    assert_eq!(digest(oid_a), digest(oid_b));

    fixture.parts[0].footprint_coverage.classes
        [(FootprintClass::MemoryWrite.code() - 1) as usize] =
        FootprintDisposition::Refused(FootprintRefusal::ContradictoryOwnership);
    let changed = prepare(&fixture);
    let (oid_c, _) = insert(&store, "coverage changed", &changed);
    assert_ne!(digest(oid_a), digest(oid_c));
}

#[test]
fn scoped_call_control_coverage_changes_sealed_row_digest() {
    use super::SemanticIrHeadObservation;
    use brokk_bifrost_core::gitblob::BlobKey;
    use row_fixture::{LANG, fixture, insert, prepare};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut fixture = fixture();
    let original = prepare(&fixture);
    let (oid_a, _) = insert(&store, "scoped original a", &original);
    let (oid_b, _) = insert(&store, "scoped original b", &original);
    let digest = |oid| match store
        .semantic_ir_head_observation(&BlobKey::unvaried(oid, LANG))
        .unwrap()
    {
        SemanticIrHeadObservation::Present { row_digest, .. } => row_digest,
        other => panic!("expected present: {other:?}"),
    };
    assert_eq!(digest(oid_a), digest(oid_b));

    fixture.parts[0].call_control_coverage.source_boundary = Ok(());
    let changed = prepare(&fixture);
    let (oid_c, _) = insert(&store, "scoped changed", &changed);
    assert_ne!(digest(oid_a), digest(oid_c));
}

#[test]
#[hardwon("#9784: stored semantic IR rows changed without invalidating policy units")]
fn sealed_publication_digest_and_unfiltered_observation() {
    use super::SemanticIrHeadObservation;
    use brokk_bifrost_core::gitblob::BlobKey;
    use row_fixture::{LANG, fixture, insert, prepare};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let fixture = fixture();
    let prepared = prepare(&fixture);
    let (oid_a, id_a) = insert(&store, "digest a", &prepared);
    let (oid_b, id_b) = insert(&store, "digest b", &prepared);
    let key_a = BlobKey::unvaried(oid_a, LANG);
    let key_b = BlobKey::unvaried(oid_b, LANG);
    let digest_a = match store.semantic_ir_head_observation(&key_a).unwrap() {
        SemanticIrHeadObservation::Present { row_digest, .. } => row_digest,
        other => panic!("expected present: {other:?}"),
    };
    let digest_b = match store.semantic_ir_head_observation(&key_b).unwrap() {
        SemanticIrHeadObservation::Present { row_digest, .. } => row_digest,
        other => panic!("expected present: {other:?}"),
    };
    assert_eq!(digest_a, digest_b);
    assert_eq!(digest_a.as_bytes().len(), 32);
    assert_eq!(
        store
            .read_semantic_ir_with_observation(&key_a, &fixture.scope)
            .unwrap()
            .1
            .unwrap()
            .len(),
        fixture.parts.len()
    );
    let mut conn = store.conn.lock().unwrap();
    assert!(
        conn.execute(
            "UPDATE semantic_ir_publications SET row_digest = zeroblob(31) WHERE blob_id = ?1",
            [id_a]
        )
        .is_err()
    );
    conn.execute(
        "UPDATE semantic_ir_publications SET row_digest = NULL WHERE blob_id = ?1",
        [id_a],
    )
    .unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute(
        "UPDATE semantic_ir_publications SET detail = 'changed' WHERE blob_id = ?1",
        [id_b],
    )
    .unwrap();
    assert_ne!(
        super::sealed_publication_digest(&tx, id_b).unwrap(),
        digest_b
    );
    tx.rollback().unwrap();
    use serde_json::json;
    use stored_edit::Side::Ordinary;
    // Every kind of stored value changes the digest: a procedure body, a
    // blob-wide arena, a relational header column and a candidate procedure.
    type Tamper = Box<dyn Fn(&rusqlite::Connection)>;
    let tampers: Vec<(&str, Tamper)> = vec![
        (
            "the decoded reservation size",
            Box::new(move |conn| {
                conn.execute(
                    "UPDATE semantic_ir_publications SET decoded_reservation_bytes = decoded_reservation_bytes + 1 WHERE blob_id = ?1",
                    [id_b],
                )
                .unwrap();
            }),
        ),
        (
            "the construction peak",
            Box::new(move |conn| {
                conn.execute(
                    "UPDATE semantic_ir_publications SET construction_peak = construction_peak + 1 WHERE blob_id = ?1",
                    [id_b],
                )
                .unwrap();
            }),
        ),
        (
            "a call site's normal results",
            Box::new(move |conn| {
                stored_edit::set(
                    conn,
                    Ordinary,
                    id_b,
                    0,
                    Table::CallSites,
                    &[("call_site", 0)],
                    &[("normal_results", json!([999]))],
                );
            }),
        ),
        (
            "a text",
            Box::new(move |conn| {
                stored_edit::edit_identity(conn, Ordinary, id_b, Table::Texts, |rows| {
                    rows[0][1] = json!("changed");
                });
            }),
        ),
        (
            "a guarded projection's path length",
            Box::new(move |conn| {
                stored_edit::edit(
                    conn,
                    Ordinary,
                    id_b,
                    0,
                    Table::GuardedPatternProjections,
                    |rows| {
                        let length =
                            stored_edit::cell(Table::GuardedPatternProjections, "path_len");
                        let old = rows[0][length].as_i64().unwrap();
                        rows[0][length] = json!(old + 1);
                    },
                );
            }),
        ),
        (
            "a guarded step",
            Box::new(move |conn| {
                stored_edit::edit(
                    conn,
                    Ordinary,
                    id_b,
                    0,
                    Table::GuardedPatternSteps,
                    |rows| {
                        let kind = stored_edit::cell(Table::GuardedPatternSteps, "kind");
                        let tuple = stored_edit::cell(Table::GuardedPatternSteps, "tuple_ordinal");
                        let step = rows
                            .iter_mut()
                            .find(|row| row[kind].as_i64() == Some(0))
                            .unwrap();
                        step[tuple] = json!(999);
                    },
                );
            }),
        ),
        (
            "a procedure header column",
            Box::new(move |conn| {
                assert_eq!(
                    conn.execute(
                        "UPDATE semantic_ir_procedures SET is_async = 1 - is_async
                         WHERE blob_id = ?1 AND procedure = 0",
                        [id_b]
                    )
                    .unwrap(),
                    1
                );
            }),
        ),
        (
            "a coverage row",
            Box::new(move |conn| {
                stored_edit::edit(conn, Ordinary, id_b, 0, Table::FootprintCoverage, |rows| {
                    let version = stored_edit::cell(Table::FootprintCoverage, "contract_version");
                    let old = rows[0][version].as_i64().unwrap();
                    rows[0][version] = json!(old + 1);
                });
            }),
        ),
    ];
    for (name, tamper) in tampers {
        let tx = conn.transaction().unwrap();
        tamper(&tx);
        assert_ne!(
            super::sealed_publication_digest(&tx, id_b).unwrap(),
            digest_b,
            "{name}"
        );
        tx.rollback().unwrap();
    }
    drop(conn);
    let conn = store.conn.lock().unwrap();
    let legacy_digest: Option<Vec<u8>> = conn
        .query_row(
            "SELECT row_digest FROM semantic_ir_publications WHERE blob_id = ?1",
            [id_a],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(legacy_digest, None);
    drop(conn);
    assert_eq!(
        store.semantic_ir_head_observation(&key_a).unwrap(),
        SemanticIrHeadObservation::LegacyNoDigest
    );
    assert!(matches!(
        store.semantic_ir_head_observation(&key_b).unwrap(),
        SemanticIrHeadObservation::Present { .. }
    ));
    let conn = store.conn.lock().unwrap();
    conn.execute("UPDATE semantic_ir_publications SET publication_state = 'building', row_digest = NULL WHERE blob_id = ?1", [id_b]).unwrap();
    drop(conn);
    assert_eq!(
        store.semantic_ir_head_observation(&key_b).unwrap(),
        SemanticIrHeadObservation::NotComplete
    );
    store
        .ensure_semantic_ir_producer_epoch(LANG, "new epoch")
        .unwrap();
    assert_eq!(
        store.semantic_ir_head_observation(&key_a).unwrap(),
        SemanticIrHeadObservation::StaleEpoch
    );
}

#[test]
#[hardwon("#9784: the funnel decoded rows under a non-Complete head")]
fn incomplete_head_refuses_child_reads() {
    use super::{PreparedSemanticIr, SemanticIrHeadObservation, SemanticIrLoweringOutcome};
    use brokk_bifrost_core::gitblob::BlobKey;
    use row_fixture::{EPOCH, LANG, SOURCE_BYTES, fixture, insert};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let fixture = fixture();
    let prepared = PreparedSemanticIr::prepare(
        SemanticIrLoweringOutcome::Incomplete { label: "unknown" },
        None,
        EPOCH,
        fixture.scope.content,
        SOURCE_BYTES,
        Some(0),
    );
    let (oid, _) = insert(&store, "incomplete head", &prepared);
    let key = BlobKey::unvaried(oid, LANG);
    let (observation, parts) = store
        .read_semantic_ir_with_observation(&key, &fixture.scope)
        .unwrap();
    assert_eq!(observation, SemanticIrHeadObservation::NotComplete);
    assert!(parts.is_none());
    let (observation, parts) = store
        .read_semantic_ir_with_observed_scope(
            &key,
            &super::SemanticIrMountFields {
                mount: fixture.scope.mount,
                path: fixture.scope.path.clone(),
                language: fixture.scope.language,
            },
        )
        .unwrap();
    assert_eq!(observation, SemanticIrHeadObservation::NotComplete);
    assert!(parts.is_none());
}

/// Every table and every row variant of the semantic IR rows: a fixture of
/// five procedures that the encoder writes, the schema checks, and the decoder
/// rebuilds. The parse-time lowerers that write these rows live in other
/// crates and each produces only some variants, so this fixture is built by
/// hand. It need not form a valid artifact (its guards and switches are
/// arbitrary), but every id it names must exist: the decoder checks the ids
/// of a procedure against its own arenas, as the foreign keys of the
/// relational tables once did.
pub(in crate::analyzer::store::semantic_ir) mod row_fixture {
    use std::path::Path;

    use git2::Oid;
    use rusqlite::params;

    use super::super::{PreparedSemanticIr, SemanticIrLoweringOutcome, SemanticIrMountScope};
    use crate::CancellationToken;
    use crate::analyzer::model::{Language, LanguageDialect};
    use crate::analyzer::semantic::partial_flow::fixpoint::{
        PartialFlow, PartialFlowOutcome, ProcedurePartialFlows,
    };
    use crate::analyzer::semantic::partial_flow::ports::{HeapSelector, PartialFlowPort, PortId};
    use crate::analyzer::semantic::{
        AccessPathTail, AllocationId, AllocationKind, AllocationSite, ArgumentDomain,
        ArtifactCallableTarget, AsyncResumeKind, BackingStoreOffset, BasicBlock, BlockId,
        CallArgumentExpansion, CallContinuationKind, CallInvocationMode, CallReceiverTypeFact,
        CallSiteId, CallTargetObligation, CallableReferenceKind, CallableTarget,
        CallableTargetResolution, CallableValue, CaptureBinding, CaptureId, CaptureMode,
        CaptureSource, ConstructionReturn, ContentIdentity, ControlContinuation, ControlEdge,
        ControlEdgeKind, DeclarationLocator, DeclarationSegment, DeclarationSegmentKind,
        DeferredMemberSelection, DispatchExtensibility, DropBehavior, DropFact, Evidence,
        EvidenceCompleteness, EvidenceId, ExecutionTiming, FootprintClass, FootprintDisposition,
        FormalMultiplicity, FormalParameterPassingMode, GoPredeclaredBuiltin, GuardArm,
        GuardConditionDigest, GuardFactParts, GuardId, GuardPredicate, GuardedPatternProjection,
        IndexedLocationIdentity, IntegerComparison, LifecycleIncompleteReason, LoopSite,
        MemoryAccessKind, MemoryLocation, MemoryLocationId, MemoryLocationKind, MemoryValueCopy,
        MoveInvalidation, MoveOutFact, MoveOutState, PatternProjectionStatus,
        PatternProjectionStep, PointerAccess, PointerAccessKind, PointerAccessWidth, PointerAlias,
        PointerByteOffset, PointerIncompleteReason, PointerInvalidation, PointerInvalidationCause,
        PointerInvalidationTarget, PointerOrigin, PointerOriginId, PointerOriginKind,
        PointerRelationStrength, ProcedureCallBoundary, ProcedureFootprintCoverage, ProcedureId,
        ProcedureInvocationKind, ProcedureKind, ProcedureProperties, ProcedureReceiverBinding,
        ProcedureSemanticsParts, ProgramPoint, ProgramPointId, ProofStatus, ScopeEndAt,
        ScopeEndFact, SemanticBudgetDimension, SemanticBudgetExceeded, SemanticCallArgument,
        SemanticCallSite, SemanticCapability, SemanticEffect, SemanticEvent, SemanticGap,
        SemanticGapDischarge, SemanticGapId, SemanticGapImpact, SemanticGapImpacts,
        SemanticGapKind, SemanticGapSubject, SemanticIncompleteFact, SemanticIncompleteReason,
        SemanticIncompleteSubject, SemanticLocator, SemanticPlace, SemanticRole, SemanticValue,
        SemanticValueKind, SignedIntegerMagnitude, SourceAnchor, SourceMapping, SourceMappingId,
        SourceMappingKind, SourcePosition, SourceSpan, StableDigest, StatementEntrySite,
        StructuralNodeIdentity, SwitchCaseFactParts, SwitchEdgeParts, SwitchFactId, SwitchFactKind,
        SwitchFactParts, SwitchSelectorDomain, SynchronizationOperation, SynchronizationPayload,
        SynchronizationPayloadCopy, TransferKind, TransferOperation, ValueFlowKind, ValueId,
        ValuePreservation, ValueTransfer, ValueUseKind, WorkspaceMountId, WorkspaceRelativePath,
    };
    use crate::analyzer::semantic_model::{
        AnonymousCallableIdentity, SourceAnchor as ModelSourceAnchor, SourceByteRange,
        SourceCallableShape, SourceDeclarationKind, SourceParameterShape, SourceTypeNode,
    };
    use crate::analyzer::store::AnalyzerStore;

    pub(in crate::analyzer::store::semantic_ir) const LANG: &str = "rust";
    pub(in crate::analyzer::store::semantic_ir) const EPOCH: &str = "semantic-ir-row-fixture";
    pub(in crate::analyzer::store::semantic_ir) const SOURCE_BYTES: usize = 4096;

    pub(in crate::analyzer::store::semantic_ir) struct Fixture {
        pub(in crate::analyzer::store::semantic_ir) scope: SemanticIrMountScope,
        pub(in crate::analyzer::store::semantic_ir) parts: Vec<ProcedureSemanticsParts>,
        pub(in crate::analyzer::store::semantic_ir) flows: Vec<ProcedurePartialFlows>,
    }

    fn v(id: u32) -> ValueId {
        ValueId::new(id)
    }

    fn pt(id: u32) -> ProgramPointId {
        ProgramPointId::new(id)
    }

    fn sm(id: u32) -> SourceMappingId {
        SourceMappingId::new(id)
    }

    fn ev(id: u32) -> EvidenceId {
        EvidenceId::new(id)
    }

    fn mem(id: u32) -> MemoryLocationId {
        MemoryLocationId::new(id)
    }

    fn call(id: u32) -> CallSiteId {
        CallSiteId::new(id)
    }

    fn alloc(id: u32) -> AllocationId {
        AllocationId::new(id)
    }

    /// A single-line span.
    fn anchor(start: u32, end: u32, occurrence: u32) -> SourceAnchor {
        let span = SourceSpan::new(
            SourcePosition::new(start, 0, start),
            SourcePosition::new(end, 0, end),
        )
        .unwrap();
        SourceAnchor::new(span, occurrence)
    }

    fn event(effect: SemanticEffect) -> SemanticEvent {
        SemanticEvent::new(effect, sm(1), ev(2))
    }

    fn flow(kind: ValueFlowKind, source: u32, target: u32) -> SemanticEvent {
        event(SemanticEffect::ValueFlow {
            kind,
            source: v(source),
            target: v(target),
        })
    }

    fn transfer(kind: TransferKind, operation: TransferOperation) -> ValueFlowKind {
        ValueFlowKind::Transfer(ValueTransfer { kind, operation })
    }

    fn callable(
        kind: CallableReferenceKind,
        targets: CallableTargetResolution,
        bound_receiver: Option<ValueId>,
        environment: Option<AllocationId>,
    ) -> CallableValue {
        CallableValue {
            kind,
            targets,
            target_evidence: ev(1),
            bound_receiver,
            environment,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn call_site(
        id: u32,
        timing: ExecutionTiming,
        mode: CallInvocationMode,
        declared_targets: CallableTargetResolution,
        normal: ControlContinuation,
        exceptional: ControlContinuation,
        arguments: Vec<SemanticCallArgument>,
        normal_results: Vec<ValueId>,
    ) -> SemanticCallSite {
        SemanticCallSite {
            id: call(id),
            point: pt(3),
            invocation_mode: mode,
            execution_timing: timing,
            callee: v(16),
            receiver: None,
            member_selection: None,
            arguments: arguments.into(),
            normal_results: normal_results.into(),
            result: None,
            thrown: None,
            declared_targets,
            target_evidence: ev(id % 3),
            normal_continuation: normal,
            exceptional_continuation: exceptional,
            source: sm(1),
            evidence: ev(2),
        }
    }

    fn argument(
        value: u32,
        expansion: CallArgumentExpansion,
        keyword: Option<&str>,
    ) -> SemanticCallArgument {
        SemanticCallArgument {
            value: v(value),
            expansion,
            keyword: keyword.map(Into::into),
        }
    }

    fn guard(
        id: u32,
        subject: Option<ValueId>,
        predicate: GuardPredicate,
        true_arm: Option<GuardArm>,
        false_arm: Option<GuardArm>,
    ) -> GuardFactParts {
        GuardFactParts {
            id: GuardId::new(id),
            point: pt(1),
            subject,
            predicate,
            true_arm,
            false_arm,
            source: sm(1),
            evidence: ev(2),
        }
    }

    fn arm(target: u32, kind: ControlEdgeKind) -> GuardArm {
        GuardArm {
            target_point: pt(target),
            kind,
        }
    }

    fn gap(
        id: u32,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
        impacts: SemanticGapImpacts,
        kind: SemanticGapKind,
        budget: Option<SemanticBudgetExceeded>,
        discharge: SemanticGapDischarge,
    ) -> SemanticGap {
        SemanticGap {
            id: SemanticGapId::new(id),
            point: pt(id % 5),
            subject,
            capability,
            impacts,
            kind,
            budget,
            discharge,
            dispatch: Default::default(),
            detail: format!("gap detail {id}").into(),
            source: sm(1),
            evidence: ev(2),
        }
    }

    fn artifact_target() -> CallableTarget {
        let file = "src/lib.rs".to_owned();
        let range = |start, end| SourceByteRange { start, end };
        CallableTarget::Artifact(ArtifactCallableTarget::from_bound_identity(
            AnonymousCallableIdentity {
                id: "anonymous-callable-1".to_owned(),
                artifact_sha256: "ab".repeat(32),
                package_identity: "example.com/fixture".to_owned(),
                anchor: ModelSourceAnchor {
                    file: file.clone(),
                    byte_range: range(50, 90),
                    kind: SourceDeclarationKind::FunctionLiteral,
                },
                lexical_owner_chain: vec![ModelSourceAnchor {
                    file: file.clone(),
                    byte_range: range(0, 400),
                    kind: SourceDeclarationKind::Function,
                }],
                signature: SourceCallableShape {
                    function_type: SourceTypeNode {
                        file: file.clone(),
                        byte_range: range(52, 60),
                    },
                    parameters: vec![SourceParameterShape {
                        type_node: SourceTypeNode {
                            file,
                            byte_range: range(53, 56),
                        },
                        variadic: true,
                        arity: 2,
                    }],
                    results: Vec::new(),
                    declaration_chain: Vec::new(),
                },
            },
        ))
    }

    /// The five procedures and their partial flows. Procedure 0 carries every
    /// variant of every row; procedure 1 reuses the event, target-group,
    /// side-table and port keys of procedure 0 under its own procedure id;
    /// procedures 2 to 4 have no child rows except their partial-flow heads.
    pub(in crate::analyzer::store::semantic_ir) fn fixture() -> Fixture {
        fixture_for_language(Language::Rust)
    }

    pub(in crate::analyzer::store::semantic_ir) fn fixture_for_language(
        language: Language,
    ) -> Fixture {
        let mount = WorkspaceMountId::from_root(Path::new("/semantic-ir-row-fixture"));
        let path = WorkspaceRelativePath::new("src/lib.rs").unwrap();
        let other_path = WorkspaceRelativePath::new("src/other.rs").unwrap();
        let language = LanguageDialect::Standard(language);
        let content = ContentIdentity::hash_bytes("semantic IR row fixture");
        let scope = SemanticIrMountScope::new(mount, path.clone(), language, content);

        // A span over several lines, so line and column columns differ from
        // the byte columns.
        let multiline = SourceAnchor::new(
            SourceSpan::new(
                SourcePosition::new(12, 1, 2),
                SourcePosition::new(140, 9, 1),
            )
            .unwrap(),
            3,
        );
        let file_segment =
            DeclarationSegment::named(DeclarationSegmentKind::File, "lib.rs", anchor(0, 400, 0), 0)
                .unwrap();
        let outer_segment =
            DeclarationSegment::named(DeclarationSegmentKind::Function, "outer", multiline, 4)
                .unwrap();
        let outer =
            DeclarationLocator::new(vec![file_segment.clone(), outer_segment.clone()]).unwrap();
        let closure = DeclarationLocator::new(vec![
            file_segment,
            outer_segment,
            DeclarationSegment::anonymous(DeclarationSegmentKind::Closure, anchor(50, 90, 1), 2),
        ])
        .unwrap();
        let holder = DeclarationLocator::new(vec![
            DeclarationSegment::named(
                DeclarationSegmentKind::Type,
                "Holder\u{e9}",
                anchor(0, 30, 0),
                0,
            )
            .unwrap(),
        ])
        .unwrap();
        let locator = |path: &WorkspaceRelativePath,
                       declaration: &DeclarationLocator,
                       role: SemanticRole,
                       anchor: SourceAnchor| {
            SemanticLocator::new(
                mount,
                path.clone(),
                language,
                declaration.clone(),
                role,
                anchor,
            )
        };
        let outer_procedure = locator(&path, &outer, SemanticRole::Procedure, multiline);
        let closure_procedure =
            locator(&path, &closure, SemanticRole::Procedure, anchor(50, 90, 1));
        // A locator in another file of the same mount, as the Rust lowerer's
        // field members are.
        let field = locator(
            &other_path,
            &holder,
            SemanticRole::MemoryLocation,
            anchor(4, 8, 0),
        );
        let binding = locator(&path, &outer, SemanticRole::Value, anchor(20, 21, 0));
        let external = locator(
            &other_path,
            &holder,
            SemanticRole::Procedure,
            anchor(10, 30, 2),
        );
        let mapping = locator(
            &path,
            &outer,
            SemanticRole::SourceMapping,
            anchor(30, 34, 0),
        );

        let mut p0 = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            outer_procedure.clone(),
            ProcedureKind::Function,
            sm(0),
            ev(1),
            ProcedureSemanticsParts::may_replace_properties(),
        );
        p0.properties = ProcedureProperties {
            is_async: true,
            is_generator: false,
            is_static: false,
            is_synthetic: true,
            invocation: ProcedureInvocationKind::Deferred,
            dispatch_extensibility: DispatchExtensibility::Closed,
            call_boundary: ProcedureCallBoundary::Unknown,
            receiver_binding: ProcedureReceiverBinding::Class,
            construction_return: ConstructionReturn::PreservesAllocation,
        };
        let value_kinds = vec![
            SemanticValueKind::Local,
            SemanticValueKind::Parameter {
                ordinal: 0,
                multiplicity: FormalMultiplicity::One,
                name: Some("self\u{e9}".into()),
                passing_mode: FormalParameterPassingMode::PositionalOnly,
            },
            SemanticValueKind::Parameter {
                ordinal: 1,
                multiplicity: FormalMultiplicity::Rest(ArgumentDomain::LanguageDefined(
                    "splat".into(),
                )),
                name: None,
                passing_mode: FormalParameterPassingMode::NamedOnly,
            },
            SemanticValueKind::DefaultArgument { ordinal: 2 },
            SemanticValueKind::Receiver {
                dispatch: true,
                mode: crate::analyzer::semantic::ReceiverMode::SharedBorrow,
            },
            SemanticValueKind::Return,
            SemanticValueKind::Temporary,
            SemanticValueKind::Address,
            SemanticValueKind::Null,
            SemanticValueKind::Boolean(false),
            SemanticValueKind::UnsignedInteger(u128::MAX),
            SemanticValueKind::SignedInteger(i128::MIN),
            // The sign bit is set, so the stored INTEGER is negative.
            SemanticValueKind::FloatingPoint {
                bits: (-0.5_f64).to_bits(),
            },
            SemanticValueKind::Constant,
            // The same text as the rest domain above: one interned text row.
            SemanticValueKind::ConstantString("splat".into()),
            SemanticValueKind::Exception,
            SemanticValueKind::Callable,
            SemanticValueKind::AwaitResult,
            SemanticValueKind::LanguageDefined("symbol".into()),
            SemanticValueKind::Parameter {
                ordinal: 3,
                multiplicity: FormalMultiplicity::Rest(ArgumentDomain::Keyword),
                name: Some("kwargs".into()),
                passing_mode: FormalParameterPassingMode::PositionalOrNamed,
            },
            SemanticValueKind::Receiver {
                dispatch: false,
                mode: crate::analyzer::semantic::ReceiverMode::Owned,
            },
            SemanticValueKind::ConstantString("  padded \t".into()),
            SemanticValueKind::ConstantString("   ".into()),
            SemanticValueKind::Address,
            SemanticValueKind::Address,
            SemanticValueKind::Address,
        ];
        p0.values = value_kinds
            .into_iter()
            .enumerate()
            .map(|(index, kind)| SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: v(u32::try_from(index).unwrap()),
                kind,
                source: sm(u32::try_from(index).unwrap() % 3),
                evidence: ev(2),
            })
            .collect();
        for (value, borrow) in p0
            .values
            .iter_mut()
            .filter(|value| value.kind == SemanticValueKind::Address)
            .zip([
                crate::analyzer::semantic::ActualBorrowKind::Unknown,
                crate::analyzer::semantic::ActualBorrowKind::Shared,
                crate::analyzer::semantic::ActualBorrowKind::Mutable,
                crate::analyzer::semantic::ActualBorrowKind::Raw,
            ])
        {
            value.actual_borrow = borrow;
        }
        p0.values[0].source = sm(3);
        p0.allocations = [
            AllocationKind::Object,
            AllocationKind::Array,
            AllocationKind::Slice,
            AllocationKind::Callable,
            AllocationKind::ClosureEnvironment,
            AllocationKind::SharedCell,
            AllocationKind::LanguageDefined("arena".into()),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, kind)| {
            let index = u32::try_from(index).unwrap();
            AllocationSite {
                id: alloc(index),
                point: pt(1),
                result: v(6 + index),
                kind,
                source: sm(1),
                evidence: ev(2),
            }
        })
        .collect();
        p0.memory_locations = [
            (
                MemoryLocationKind::Field {
                    base: v(0),
                    member: field.clone(),
                },
                MemoryValueCopy::Unknown,
            ),
            (
                MemoryLocationKind::Property {
                    base: v(4),
                    key: "key".to_owned(),
                },
                MemoryValueCopy::Value,
            ),
            (
                MemoryLocationKind::Static {
                    member: field.clone(),
                },
                MemoryValueCopy::Reference,
            ),
            (
                MemoryLocationKind::Index {
                    base: v(0),
                    index: Some(v(10)),
                    constant_index: Some(u128::MAX),
                    identity: IndexedLocationIdentity::Element,
                },
                MemoryValueCopy::BackingStore {
                    identity: IndexedLocationIdentity::Aggregate,
                },
            ),
            (
                MemoryLocationKind::Index {
                    base: v(4),
                    index: None,
                    constant_index: None,
                    identity: IndexedLocationIdentity::Aggregate,
                },
                MemoryValueCopy::BackingStore {
                    identity: IndexedLocationIdentity::Element,
                },
            ),
            (
                MemoryLocationKind::Dereference { address: v(7) },
                MemoryValueCopy::Unknown,
            ),
            (
                MemoryLocationKind::LexicalCell { binding: v(0) },
                MemoryValueCopy::Unknown,
            ),
            (
                MemoryLocationKind::Capture {
                    lexical_parent: ProcedureId::new(2),
                    binding: Some(v(1)),
                },
                MemoryValueCopy::Unknown,
            ),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (kind, value_copy))| MemoryLocation {
            id: mem(u32::try_from(index).unwrap()),
            kind,
            value_copy,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.captures = [
            (CaptureSource::Value(v(0)), CaptureMode::Value),
            (CaptureSource::Location(mem(6)), CaptureMode::Move),
            (CaptureSource::Value(v(1)), CaptureMode::SharedCell),
            (CaptureSource::Location(mem(5)), CaptureMode::MutableCell),
            (CaptureSource::Value(v(4)), CaptureMode::Receiver),
            (
                CaptureSource::Value(v(0)),
                CaptureMode::LanguageDefined("borrow".into()),
            ),
            (CaptureSource::Value(v(0)), CaptureMode::Unknown),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (captured, mode))| {
            let index = u32::try_from(index).unwrap();
            CaptureBinding {
                id: CaptureId::new(index),
                point: pt(3),
                callable: v(16),
                target: ProcedureId::new(1),
                environment: alloc(4),
                captured,
                destination: mem(7 - index % 2),
                mode,
                source: sm(1),
                evidence: ev(2),
            }
        })
        .collect();
        let mut first_call = call_site(
            0,
            ExecutionTiming::SameEvaluation,
            CallInvocationMode::Ordinary,
            CallableTargetResolution::Proven(CallableTarget::Local(ProcedureId::new(1))),
            ControlContinuation::Target(pt(4)),
            ControlContinuation::Absent,
            vec![
                argument(0, CallArgumentExpansion::Unclassified, None),
                argument(0, CallArgumentExpansion::LastFormal, None),
                argument(
                    1,
                    CallArgumentExpansion::Direct(ArgumentDomain::Positional),
                    None,
                ),
                argument(
                    2,
                    CallArgumentExpansion::Direct(ArgumentDomain::Keyword),
                    Some("named"),
                ),
                argument(
                    3,
                    CallArgumentExpansion::Spread(ArgumentDomain::PositionalOrKeyword),
                    None,
                ),
                argument(
                    18,
                    CallArgumentExpansion::Spread(ArgumentDomain::LanguageDefined("splat".into())),
                    Some("rest"),
                ),
            ],
            vec![v(5)],
        );
        first_call.receiver = Some(v(4));
        first_call.result = Some(v(6));
        first_call.thrown = Some(v(15));
        p0.call_sites = vec![
            first_call,
            call_site(
                1,
                ExecutionTiming::DifferentThread,
                CallInvocationMode::Detached,
                CallableTargetResolution::Ambiguous(
                    vec![
                        CallableTarget::Unmaterialized(closure_procedure.clone()),
                        CallableTarget::External(external.clone()),
                        artifact_target(),
                    ]
                    .into(),
                ),
                ControlContinuation::Unknown,
                ControlContinuation::Unsupported,
                vec![argument(
                    0,
                    CallArgumentExpansion::Direct(ArgumentDomain::PositionalOrKeyword),
                    None,
                )],
                vec![v(5), v(6)],
            ),
            call_site(
                2,
                ExecutionTiming::Unknown,
                CallInvocationMode::Ordinary,
                CallableTargetResolution::Unknown,
                ControlContinuation::Unproven,
                ControlContinuation::ExceededBudget,
                Vec::new(),
                Vec::new(),
            ),
            call_site(
                3,
                ExecutionTiming::GeneratorResume,
                CallInvocationMode::Ordinary,
                CallableTargetResolution::Unsupported,
                ControlContinuation::Absent,
                ControlContinuation::Target(pt(2)),
                Vec::new(),
                Vec::new(),
            ),
            call_site(
                4,
                ExecutionTiming::LaterSameTurn,
                CallInvocationMode::Detached,
                CallableTargetResolution::Unproven(
                    vec![CallableTarget::Local(ProcedureId::new(0))].into(),
                ),
                ControlContinuation::Target(pt(4)),
                ControlContinuation::Target(pt(2)),
                Vec::new(),
                Vec::new(),
            ),
            call_site(
                5,
                ExecutionTiming::CancellationCleanup,
                CallInvocationMode::Ordinary,
                CallableTargetResolution::ExceededBudget(
                    vec![CallableTarget::External(external.clone())].into(),
                ),
                ControlContinuation::ExceededBudget,
                ControlContinuation::Unknown,
                Vec::new(),
                Vec::new(),
            ),
        ];
        for (index, place, depth) in [
            (
                0,
                Some(SemanticPlace::LocalBinding(binding.clone())),
                Some(0),
            ),
            (1, Some(SemanticPlace::MemoryLocation(mem(0))), Some(1)),
            (2, None, Some(0)),
            (3, None, None),
        ] {
            p0.call_sites[index].receiver = Some(v(4));
            p0.call_sites[index].member_selection = Some(Box::new(DeferredMemberSelection {
                member: "selected_member".into(),
                receiver_place: place,
                receiver_pointer_depth: depth,
            }));
        }
        p0.source_mappings = vec![
            SourceMapping {
                id: sm(0),
                locator: outer_procedure.clone(),
                kind: SourceMappingKind::Exact,
                ast_identity: Some(StructuralNodeIdentity::new(content, 7)),
            },
            SourceMapping {
                id: sm(1),
                locator: mapping,
                kind: SourceMappingKind::Enclosing,
                ast_identity: None,
            },
            SourceMapping {
                id: sm(2),
                locator: binding.clone(),
                kind: SourceMappingKind::Synthetic,
                ast_identity: Some(StructuralNodeIdentity::new(content, u32::MAX)),
            },
            SourceMapping {
                id: sm(3),
                locator: locator(&path, &outer, SemanticRole::ProgramPoint, anchor(20, 21, 0)),
                kind: SourceMappingKind::Exact,
                ast_identity: Some(StructuralNodeIdentity::new(content, 8)),
            },
            SourceMapping {
                id: sm(4),
                locator: locator(&path, &outer, SemanticRole::ProgramPoint, anchor(18, 22, 0)),
                kind: SourceMappingKind::Exact,
                ast_identity: Some(StructuralNodeIdentity::new(content, 9)),
            },
        ];
        p0.statement_entries = vec![
            StatementEntrySite {
                source: sm(1),
                evidence: ev(2),
                point: pt(0),
            },
            StatementEntrySite {
                source: sm(2),
                evidence: ev(0),
                point: pt(3),
            },
        ];
        p0.program_point_sources = vec![
            crate::analyzer::semantic::ProgramPointSourceSite {
                source: sm(3),
                evidence: ev(3),
                point: pt(0),
            },
            crate::analyzer::semantic::ProgramPointSourceSite {
                source: sm(4),
                evidence: ev(3),
                point: pt(3),
            },
        ];
        p0.loop_sites = vec![LoopSite {
            source: sm(1),
            evidence: ev(2),
            header: pt(2),
            body: pt(3),
        }];
        p0.evidence_rows = vec![
            Evidence {
                id: ev(0),
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                sources: Box::new([]),
            },
            Evidence {
                id: ev(1),
                proof: ProofStatus::Unproven("unproven reason".into()),
                completeness: EvidenceCompleteness::Partial("partial reason".into()),
                sources: vec![sm(0), sm(2)].into(),
            },
            Evidence {
                id: ev(2),
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Partial("partial reason".into()),
                sources: vec![sm(1)].into(),
            },
            Evidence {
                id: ev(3),
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                sources: vec![sm(3), sm(4)].into(),
            },
        ];
        let every_impact = SemanticGapImpact::ALL
            .into_iter()
            .fold(SemanticGapImpacts::NONE, SemanticGapImpacts::with);
        let some_impacts = SemanticGapImpacts::single(SemanticGapImpact::ValueFlow)
            .with(SemanticGapImpact::HeapWrite);
        p0.gaps = vec![
            gap(
                0,
                SemanticGapSubject::Procedure,
                SemanticCapability::Procedures,
                SemanticGapImpacts::NONE,
                SemanticGapKind::Ambiguous,
                None,
                SemanticGapDischarge::None,
            ),
            gap(
                1,
                SemanticGapSubject::Point,
                SemanticCapability::SwitchFacts,
                every_impact,
                SemanticGapKind::ExceededBudget,
                Some(SemanticBudgetExceeded::new(
                    SemanticBudgetDimension::OwnedTextBytes,
                    7,
                    usize::try_from(i64::MAX).unwrap(),
                )),
                SemanticGapDischarge::ResidualConversion,
            ),
            gap(
                2,
                SemanticGapSubject::Value(v(0)),
                SemanticCapability::Values,
                some_impacts,
                SemanticGapKind::Unknown,
                None,
                SemanticGapDischarge::CallResolution,
            ),
            gap(
                3,
                SemanticGapSubject::MemoryLocation(mem(3)),
                SemanticCapability::IndexMemory,
                some_impacts,
                SemanticGapKind::Unsupported,
                None,
                SemanticGapDischarge::CanonicalIndexIdentity,
            ),
            gap(
                4,
                SemanticGapSubject::Capture(CaptureId::new(2)),
                SemanticCapability::Captures,
                every_impact,
                SemanticGapKind::Unproven,
                None,
                SemanticGapDischarge::InertDropGlue,
            ),
            gap(
                5,
                SemanticGapSubject::CallSite(call(1)),
                SemanticCapability::Calls,
                some_impacts,
                SemanticGapKind::Ambiguous,
                None,
                SemanticGapDischarge::None,
            ),
            gap(
                6,
                SemanticGapSubject::CallContinuation {
                    call_site: call(0),
                    kind: CallContinuationKind::Exceptional,
                },
                SemanticCapability::ExceptionalCallContinuation,
                some_impacts,
                SemanticGapKind::Unknown,
                None,
                SemanticGapDischarge::None,
            ),
            gap(
                7,
                SemanticGapSubject::AsyncContinuation {
                    suspend: pt(3),
                    kind: AsyncResumeKind::Exceptional,
                },
                SemanticCapability::AsyncSuspendResume,
                some_impacts,
                SemanticGapKind::Unknown,
                None,
                SemanticGapDischarge::None,
            ),
        ];
        p0.footprint_coverage.classes[(FootprintClass::CallTarget.code() - 1) as usize] =
            FootprintDisposition::Represented;
        p0.footprint_coverage
            .call_target_obligations
            .push(CallTargetObligation {
                call: call(1),
                gap: SemanticGapId::new(5),
                impacts: some_impacts,
            });
        p0.call_control_coverage
            .call_target_obligations
            .push(CallTargetObligation {
                call: call(1),
                gap: SemanticGapId::new(5),
                impacts: some_impacts,
            });
        p0.blocks = vec![
            BasicBlock {
                id: BlockId::new(0),
                points: vec![pt(0), pt(1)].into(),
                source: sm(1),
                evidence: ev(2),
            },
            BasicBlock {
                id: BlockId::new(1),
                points: vec![pt(2), pt(3), pt(4)].into(),
                source: sm(2),
                evidence: ev(0),
            },
            BasicBlock {
                id: BlockId::new(2),
                points: Box::new([]),
                source: sm(1),
                evidence: ev(2),
            },
        ];
        let digest_a = StableDigest::sha256("conversion");
        let digest_b = StableDigest::sha256("adaptation");
        let point_0 = vec![
            event(SemanticEffect::Entry),
            event(SemanticEffect::Assignment {
                target: v(0),
                value: v(1),
            }),
            event(SemanticEffect::AggregateInitializer {
                aggregate: v(0),
                selector: field.clone(),
                value: v(1),
            }),
            flow(transfer(TransferKind::Copy, TransferOperation::None), 1, 0),
            flow(
                transfer(
                    TransferKind::AggregateCopy,
                    TransferOperation::CallSite(call(1)),
                ),
                2,
                0,
            ),
            flow(
                transfer(
                    TransferKind::Move {
                        invalidation: MoveInvalidation::Invalidated,
                    },
                    TransferOperation::CallArgumentConversion(digest_a),
                ),
                3,
                0,
            ),
            flow(
                transfer(
                    TransferKind::Move {
                        invalidation: MoveInvalidation::Unknown,
                    },
                    TransferOperation::ValueCarrierAdaptation(digest_b),
                ),
                4,
                0,
            ),
            flow(
                transfer(
                    TransferKind::Conversion {
                        preservation: ValuePreservation::Identity,
                    },
                    TransferOperation::Unknown,
                ),
                5,
                0,
            ),
            flow(
                transfer(
                    TransferKind::Conversion {
                        preservation: ValuePreservation::Preserving,
                    },
                    TransferOperation::None,
                ),
                6,
                0,
            ),
            flow(
                transfer(
                    TransferKind::Conversion {
                        preservation: ValuePreservation::Changing,
                    },
                    TransferOperation::None,
                ),
                7,
                0,
            ),
            flow(
                transfer(TransferKind::Boxing, TransferOperation::None),
                8,
                0,
            ),
            flow(
                transfer(TransferKind::Unboxing, TransferOperation::None),
                9,
                0,
            ),
            flow(
                ValueFlowKind::BackingStore {
                    offset: BackingStoreOffset::Zero,
                },
                10,
                0,
            ),
            flow(
                ValueFlowKind::BackingStore {
                    offset: BackingStoreOffset::Constant(u128::MAX),
                },
                11,
                0,
            ),
            flow(
                ValueFlowKind::BackingStore {
                    offset: BackingStoreOffset::Value(v(10)),
                },
                12,
                0,
            ),
            flow(
                ValueFlowKind::IntegerOffset {
                    offset: SignedIntegerMagnitude::new(true, 5),
                },
                13,
                0,
            ),
            flow(
                ValueFlowKind::IntegerOffset {
                    offset: SignedIntegerMagnitude::new(false, u128::MAX),
                },
                14,
                0,
            ),
            flow(
                ValueFlowKind::BackingStoreAlternative {
                    offset: BackingStoreOffset::Constant(3),
                    allocation: alloc(1),
                },
                15,
                0,
            ),
            flow(
                ValueFlowKind::BackingStoreAlternative {
                    offset: BackingStoreOffset::Value(v(11)),
                    allocation: alloc(2),
                },
                16,
                0,
            ),
            flow(ValueFlowKind::IndexedReturn { ordinal: 2 }, 17, 5),
            flow(ValueFlowKind::Local, 0, 6),
            flow(ValueFlowKind::AddressOf, 0, 6),
            flow(ValueFlowKind::MemoryLoad { location: mem(5) }, 7, 6),
            flow(ValueFlowKind::Parameter, 1, 6),
            flow(ValueFlowKind::Receiver, 4, 6),
            flow(ValueFlowKind::Return, 6, 5),
            flow(ValueFlowKind::ReferenceBoxing, 6, 7),
            flow(ValueFlowKind::ReferenceUnboxing, 7, 6),
            flow(ValueFlowKind::LanguageDefined, 18, 6),
        ];
        let point_1 = vec![
            event(SemanticEffect::ValueUse {
                kind: ValueUseKind::Dereference,
                value: v(7),
            }),
            event(SemanticEffect::ValueUse {
                kind: ValueUseKind::Unbind,
                value: v(0),
            }),
            event(SemanticEffect::Allocation {
                allocation: alloc(0),
            }),
            event(SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Field,
                location: mem(0),
                result: v(6),
            }),
            event(SemanticEffect::MemoryStore {
                kind: MemoryAccessKind::Property,
                location: mem(1),
                value: v(1),
            }),
            event(SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Static,
                location: mem(2),
                result: v(6),
            }),
            event(SemanticEffect::MemoryStore {
                kind: MemoryAccessKind::Index,
                location: mem(3),
                value: v(2),
            }),
            event(SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Dereference,
                location: mem(5),
                result: v(6),
            }),
            event(SemanticEffect::MemoryStore {
                kind: MemoryAccessKind::LexicalCell,
                location: mem(6),
                value: v(3),
            }),
            event(SemanticEffect::MemoryLoad {
                kind: MemoryAccessKind::Capture,
                location: mem(7),
                result: v(6),
            }),
            event(SemanticEffect::Synchronization {
                operation: SynchronizationOperation::ChannelSend,
                subject: v(16),
                payload: Some(SynchronizationPayload::Send {
                    value: v(1),
                    copy: SynchronizationPayloadCopy::Unknown,
                }),
            }),
            event(SemanticEffect::Synchronization {
                operation: SynchronizationOperation::ChannelSend,
                subject: v(16),
                payload: Some(SynchronizationPayload::Send {
                    value: v(2),
                    copy: SynchronizationPayloadCopy::Reference,
                }),
            }),
            event(SemanticEffect::Synchronization {
                operation: SynchronizationOperation::ChannelSend,
                subject: v(16),
                payload: Some(SynchronizationPayload::Send {
                    value: v(3),
                    copy: SynchronizationPayloadCopy::BackingStore {
                        identity: IndexedLocationIdentity::Element,
                    },
                }),
            }),
            event(SemanticEffect::Synchronization {
                operation: SynchronizationOperation::ChannelReceive,
                subject: v(16),
                payload: Some(SynchronizationPayload::Receive { result: v(6) }),
            }),
            event(SemanticEffect::Synchronization {
                operation: SynchronizationOperation::ChannelClose,
                subject: v(16),
                payload: None,
            }),
        ];
        let point_2 = vec![
            event(SemanticEffect::CallableCreation {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::Lambda,
                    CallableTargetResolution::Proven(CallableTarget::Local(ProcedureId::new(1))),
                    None,
                    Some(alloc(4)),
                ),
            }),
            event(SemanticEffect::CallableReference {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::Function,
                    CallableTargetResolution::Unknown,
                    None,
                    None,
                ),
            }),
            event(SemanticEffect::CallableReference {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::BoundMethod,
                    CallableTargetResolution::Ambiguous(
                        vec![
                            CallableTarget::External(external.clone()),
                            artifact_target(),
                        ]
                        .into(),
                    ),
                    Some(v(4)),
                    None,
                ),
            }),
            event(SemanticEffect::CallableReference {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::UnboundMethod,
                    CallableTargetResolution::Unsupported,
                    None,
                    None,
                ),
            }),
            event(SemanticEffect::CallableReference {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::ModuleQualified { qualifier: v(13) },
                    CallableTargetResolution::Unproven(
                        vec![CallableTarget::Unmaterialized(closure_procedure.clone())].into(),
                    ),
                    None,
                    None,
                ),
            }),
            event(SemanticEffect::CallableReference {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::TypeQualifiedMethod { qualifier: v(14) },
                    CallableTargetResolution::ExceededBudget(
                        vec![CallableTarget::Local(ProcedureId::new(0))].into(),
                    ),
                    Some(v(0)),
                    Some(alloc(5)),
                ),
            }),
            event(SemanticEffect::CallableCreation {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::StaticMethod,
                    CallableTargetResolution::Unknown,
                    None,
                    None,
                ),
            }),
            event(SemanticEffect::CallableCreation {
                result: v(16),
                callable: callable(
                    CallableReferenceKind::Constructor,
                    CallableTargetResolution::Unknown,
                    None,
                    None,
                ),
            }),
        ];
        let point_3 = vec![
            event(SemanticEffect::CaptureBind {
                capture: CaptureId::new(0),
            }),
            event(SemanticEffect::Invoke { call_site: call(0) }),
            event(SemanticEffect::CallContinuation {
                call_site: call(0),
                kind: CallContinuationKind::Normal,
            }),
            event(SemanticEffect::CallContinuation {
                call_site: call(1),
                kind: CallContinuationKind::Exceptional,
            }),
            event(SemanticEffect::AsyncSuspend {
                awaited: Some(v(17)),
                normal_resume: ControlContinuation::Target(pt(4)),
                exceptional_resume: ControlContinuation::Absent,
            }),
            event(SemanticEffect::AsyncSuspend {
                awaited: None,
                normal_resume: ControlContinuation::Unknown,
                exceptional_resume: ControlContinuation::Unsupported,
            }),
            event(SemanticEffect::AsyncSuspend {
                awaited: None,
                normal_resume: ControlContinuation::Unproven,
                exceptional_resume: ControlContinuation::ExceededBudget,
            }),
            event(SemanticEffect::AsyncResume {
                suspend: pt(3),
                kind: AsyncResumeKind::Normal,
                result: Some(v(17)),
            }),
            event(SemanticEffect::AsyncResume {
                suspend: pt(2),
                kind: AsyncResumeKind::Exceptional,
                result: None,
            }),
            event(SemanticEffect::Gap {
                gap: SemanticGapId::new(3),
            }),
            event(SemanticEffect::ProcedureReturn { value: Some(v(5)) }),
            event(SemanticEffect::ProcedureReturn { value: None }),
            event(SemanticEffect::Throw { value: Some(v(15)) }),
            event(SemanticEffect::Throw { value: None }),
            event(SemanticEffect::NormalExit),
            event(SemanticEffect::ExceptionalExit),
        ];
        p0.points = [point_0, point_1, point_2, point_3, Vec::new()]
            .into_iter()
            .enumerate()
            .map(|(index, events)| {
                let index = u32::try_from(index).unwrap();
                ProgramPoint {
                    id: pt(index),
                    block: BlockId::new(u32::from(index >= 2)),
                    events: events.into(),
                    source: sm(index % 3),
                    evidence: ev(2),
                }
            })
            .collect();
        p0.control_edges = [
            (0, 1, ControlEdgeKind::Normal),
            (1, 2, ControlEdgeKind::ConditionalTrue),
            (1, 3, ControlEdgeKind::ConditionalFalse),
            (1, 4, ControlEdgeKind::SwitchCase),
            (3, 2, ControlEdgeKind::LoopBack),
            (3, 4, ControlEdgeKind::Exceptional),
            (3, 4, ControlEdgeKind::Cleanup),
            (2, 3, ControlEdgeKind::AsyncNormal),
            (2, 4, ControlEdgeKind::AsyncExceptional),
        ]
        .into_iter()
        .map(|(source, target, kind)| ControlEdge {
            source_point: pt(source),
            target_point: pt(target),
            kind,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.guard_facts = vec![
            guard(
                0,
                Some(v(0)),
                GuardPredicate::ConstantBoolean { value: true },
                Some(arm(2, ControlEdgeKind::ConditionalTrue)),
                Some(arm(3, ControlEdgeKind::ConditionalFalse)),
            ),
            guard(
                1,
                None,
                GuardPredicate::NullComparison {
                    null_on_true: false,
                },
                None,
                None,
            ),
            guard(
                2,
                Some(v(0)),
                GuardPredicate::ConstantEquality {
                    negated: true,
                    constant: v(8),
                },
                Some(arm(2, ControlEdgeKind::ConditionalTrue)),
                None,
            ),
            guard(
                3,
                Some(v(10)),
                GuardPredicate::OrderedIntegerComparison {
                    relation: IntegerComparison::GreaterThanOrEqual,
                    constant: v(10),
                },
                None,
                Some(arm(3, ControlEdgeKind::ConditionalFalse)),
            ),
            guard(
                4,
                Some(v(12)),
                GuardPredicate::OrderedFloatComparison {
                    relation: IntegerComparison::LessThan,
                    constant: v(12),
                },
                None,
                None,
            ),
            guard(
                5,
                Some(v(12)),
                GuardPredicate::NanComparison { nan_on_true: true },
                None,
                None,
            ),
            guard(
                6,
                Some(v(0)),
                GuardPredicate::InstanceOf {
                    value: v(0),
                    classes: v(13),
                },
                None,
                None,
            ),
            guard(
                7,
                Some(v(0)),
                GuardPredicate::ExactClass {
                    value: v(0),
                    classes: v(13),
                    exact_on_true: false,
                },
                None,
                None,
            ),
            guard(
                8,
                Some(v(0)),
                GuardPredicate::HasMember {
                    value: v(0),
                    member: v(14),
                },
                None,
                None,
            ),
            guard(
                9,
                Some(v(9)),
                GuardPredicate::Truthy { value: v(9) },
                None,
                None,
            ),
            // The high bit is set, so the stored INTEGER is negative.
            guard(
                10,
                None,
                GuardPredicate::Opaque {
                    digest: GuardConditionDigest::from_bits(u64::MAX - 1),
                },
                None,
                None,
            ),
            guard(
                11,
                None,
                GuardPredicate::ValueEquality {
                    left: v(0),
                    right: v(8),
                    negated: true,
                },
                Some(arm(2, ControlEdgeKind::ConditionalTrue)),
                Some(arm(3, ControlEdgeKind::ConditionalFalse)),
            ),
            guard(
                12,
                None,
                GuardPredicate::ValueOrdering {
                    left: v(0),
                    right: v(10),
                    relation: IntegerComparison::GreaterThan,
                },
                Some(arm(2, ControlEdgeKind::ConditionalTrue)),
                Some(arm(3, ControlEdgeKind::ConditionalFalse)),
            ),
        ];
        let switch_edge = |source: u32, target: u32, kind| SwitchEdgeParts {
            source_point: pt(source),
            arm: arm(target, kind),
        };
        p0.switch_facts = vec![
            SwitchFactParts {
                id: SwitchFactId::new(0),
                kind: SwitchFactKind::Expression,
                point: pt(1),
                selector: Some(v(0)),
                selector_domain: SwitchSelectorDomain::Open,
                cases: vec![
                    SwitchCaseFactParts {
                        value: v(10),
                        edge: switch_edge(1, 2, ControlEdgeKind::SwitchCase),
                    },
                    SwitchCaseFactParts {
                        value: v(11),
                        edge: switch_edge(1, 3, ControlEdgeKind::SwitchCase),
                    },
                ],
                default_edge: Some(switch_edge(1, 4, ControlEdgeKind::Normal)),
                default_present: true,
                source: sm(1),
                evidence: ev(2),
            },
            SwitchFactParts {
                id: SwitchFactId::new(1),
                kind: SwitchFactKind::Expressionless,
                point: pt(2),
                selector: None,
                selector_domain: SwitchSelectorDomain::Boolean,
                cases: Vec::new(),
                default_edge: None,
                default_present: false,
                source: sm(1),
                evidence: ev(2),
            },
            SwitchFactParts {
                id: SwitchFactId::new(2),
                kind: SwitchFactKind::Type,
                point: pt(3),
                selector: Some(v(4)),
                selector_domain: SwitchSelectorDomain::Open,
                cases: vec![SwitchCaseFactParts {
                    value: v(13),
                    edge: switch_edge(3, 4, ControlEdgeKind::SwitchCase),
                }],
                default_edge: None,
                default_present: true,
                source: sm(2),
                evidence: ev(0),
            },
        ];
        let local = SemanticPlace::LocalBinding(binding.clone());
        p0.drops = vec![
            DropFact {
                place: local.clone(),
                point: pt(4),
                behavior: DropBehavior::Trivial,
                source: sm(1),
                evidence: ev(2),
            },
            DropFact {
                place: SemanticPlace::MemoryLocation(mem(0)),
                point: pt(4),
                behavior: DropBehavior::Destructor(CallableTargetResolution::Proven(
                    CallableTarget::Local(ProcedureId::new(1)),
                )),
                source: sm(1),
                evidence: ev(2),
            },
            DropFact {
                place: SemanticPlace::MemoryLocation(mem(1)),
                point: pt(3),
                behavior: DropBehavior::Destructor(CallableTargetResolution::Unknown),
                source: sm(1),
                evidence: ev(2),
            },
            DropFact {
                place: local.clone(),
                point: pt(4),
                behavior: DropBehavior::Destructor(CallableTargetResolution::Ambiguous(
                    vec![
                        CallableTarget::External(external.clone()),
                        CallableTarget::Local(ProcedureId::new(0)),
                    ]
                    .into(),
                )),
                source: sm(1),
                evidence: ev(2),
            },
        ];
        p0.move_outs = [
            (local.clone(), MoveOutState::Uninitialized),
            (
                SemanticPlace::MemoryLocation(mem(2)),
                MoveOutState::PartiallyInitialized,
            ),
            (local.clone(), MoveOutState::Unknown),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (place, state_after))| {
            let index = u32::try_from(index).unwrap();
            MoveOutFact {
                place,
                point: pt(index + 1),
                source_value: v(index),
                target_value: v(index + 5),
                state_after,
                source: sm(1),
                evidence: ev(2),
            }
        })
        .collect();
        p0.scope_ends = vec![
            ScopeEndFact {
                place: local.clone(),
                at: ScopeEndAt::Point(pt(4)),
                source: sm(1),
                evidence: ev(2),
            },
            ScopeEndFact {
                place: SemanticPlace::MemoryLocation(mem(6)),
                at: ScopeEndAt::Edge {
                    source_point: pt(3),
                    target_point: pt(4),
                    kind: ControlEdgeKind::Cleanup,
                },
                source: sm(2),
                evidence: ev(0),
            },
        ];
        p0.pointer_origins = vec![
            PointerOrigin {
                id: PointerOriginId::new(0),
                point: pt(1),
                kind: PointerOriginKind::StackPlace {
                    place: local.clone(),
                },
                byte_extent: Some(u128::MAX),
                source: sm(1),
                evidence: ev(2),
            },
            PointerOrigin {
                id: PointerOriginId::new(1),
                point: pt(1),
                kind: PointerOriginKind::StackPlace {
                    place: SemanticPlace::MemoryLocation(mem(3)),
                },
                byte_extent: None,
                source: sm(1),
                evidence: ev(2),
            },
            PointerOrigin {
                id: PointerOriginId::new(2),
                point: pt(2),
                kind: PointerOriginKind::Allocation {
                    allocation: alloc(0),
                },
                byte_extent: Some(16),
                source: sm(1),
                evidence: ev(2),
            },
        ];
        p0.pointer_aliases = [
            (
                0,
                PointerByteOffset::Exact(i128::MIN),
                PointerRelationStrength::Must,
            ),
            (
                1,
                PointerByteOffset::Value(v(10)),
                PointerRelationStrength::May,
            ),
            (
                2,
                PointerByteOffset::Range {
                    minimum: -5,
                    maximum: i128::MAX,
                },
                PointerRelationStrength::Must,
            ),
            (0, PointerByteOffset::Unknown, PointerRelationStrength::May),
        ]
        .into_iter()
        .map(|(origin, byte_offset, strength)| PointerAlias {
            point: pt(2),
            pointer: v(7),
            origin: PointerOriginId::new(origin),
            byte_offset,
            strength,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.pointer_accesses = [
            (
                PointerAccessKind::Read,
                PointerAccessWidth::Exact(u128::MAX),
            ),
            (
                PointerAccessKind::Write,
                PointerAccessWidth::ValueTimes {
                    value: v(10),
                    multiplier: 8,
                },
            ),
            (PointerAccessKind::ReadWrite, PointerAccessWidth::Unknown),
            (
                PointerAccessKind::WriteWithoutDrop,
                PointerAccessWidth::Unknown,
            ),
        ]
        .into_iter()
        .map(|(kind, width)| PointerAccess {
            point: pt(2),
            pointer: v(7),
            kind,
            width,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.pointer_invalidations = [
            (
                PointerInvalidationTarget::Pointer(v(7)),
                PointerInvalidationCause::Deallocated,
                PointerRelationStrength::Must,
            ),
            (
                PointerInvalidationTarget::Origin(PointerOriginId::new(1)),
                PointerInvalidationCause::OwnerDropped,
                PointerRelationStrength::May,
            ),
            (
                PointerInvalidationTarget::Origin(PointerOriginId::new(2)),
                PointerInvalidationCause::OwnershipTransferred,
                PointerRelationStrength::Must,
            ),
            (
                PointerInvalidationTarget::Pointer(v(8)),
                PointerInvalidationCause::PossibleReallocation,
                PointerRelationStrength::May,
            ),
            (
                PointerInvalidationTarget::Pointer(v(7)),
                PointerInvalidationCause::PointeeDropped,
                PointerRelationStrength::Must,
            ),
        ]
        .into_iter()
        .map(|(target, cause, strength)| PointerInvalidation {
            point: pt(3),
            target,
            cause,
            strength,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.incomplete_facts = [
            (
                SemanticIncompleteSubject::Procedure,
                SemanticIncompleteReason::Lifecycle(
                    LifecycleIncompleteReason::UnsupportedMacroExpansion,
                ),
            ),
            (
                SemanticIncompleteSubject::Place(local.clone()),
                SemanticIncompleteReason::Lifecycle(
                    LifecycleIncompleteReason::AsyncCancellationState,
                ),
            ),
            (
                SemanticIncompleteSubject::Place(SemanticPlace::MemoryLocation(mem(5))),
                SemanticIncompleteReason::Pointer(PointerIncompleteReason::RawPointerType),
            ),
            (
                SemanticIncompleteSubject::Value(v(7)),
                SemanticIncompleteReason::Pointer(PointerIncompleteReason::OffsetOverflow),
            ),
            (
                SemanticIncompleteSubject::PointerOrigin(PointerOriginId::new(2)),
                SemanticIncompleteReason::Pointer(PointerIncompleteReason::AmbiguousAlias),
            ),
        ]
        .into_iter()
        .map(|(subject, reason)| SemanticIncompleteFact {
            point: pt(2),
            subject,
            reason,
            source: sm(1),
            evidence: ev(2),
        })
        .collect();
        p0.receiver_type_facts = vec![
            CallReceiverTypeFact {
                call_site: call(0),
                receiver_type: vec!["std".into(), "vec".into(), "Vec".into()].into(),
                member: "push".into(),
            },
            CallReceiverTypeFact {
                call_site: call(1),
                receiver_type: Box::new([]),
                member: "len".into(),
            },
        ];
        p0.guarded_pattern_projections = vec![GuardedPatternProjection {
            ordinal: 0,
            point: pt(2),
            whole_value: v(1),
            binder: v(0),
            pattern_source: sm(4),
            binder_source: sm(3),
            gap: None,
            declared_path_len: 2,
            path: vec![
                PatternProjectionStep::Tuple(0),
                PatternProjectionStep::Named("payload".into()),
            ]
            .into_boxed_slice(),
            status: PatternProjectionStatus::Unevaluated,
        }];
        p0.go_predeclared_builtin_assumptions = vec![
            GoPredeclaredBuiltin::Len,
            GoPredeclaredBuiltin::Append,
            GoPredeclaredBuiltin::Len,
        ];

        // The closure reuses procedure 0's keys: target group 0, event
        // (point 0, ordinal 3) with a transfer side row, and value ids.
        let mut p1 = ProcedureSemanticsParts::new(
            ProcedureId::new(1),
            closure_procedure.clone(),
            ProcedureKind::Closure,
            sm(0),
            ev(0),
            ProcedureSemanticsParts::may_replace_properties(),
        );
        p1.lexical_parent = Some(ProcedureId::new(0));
        p1.properties = ProcedureProperties {
            is_async: false,
            is_generator: true,
            is_static: false,
            is_synthetic: true,
            ..ProcedureProperties::new(ConstructionReturn::MayReplaceAllocation)
        };
        p1.values = vec![
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: v(0),
                kind: SemanticValueKind::Local,
                source: sm(0),
                evidence: ev(0),
            },
            SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: v(1),
                kind: SemanticValueKind::Temporary,
                source: sm(0),
                evidence: ev(0),
            },
        ];
        p1.memory_locations = vec![
            MemoryLocation {
                id: mem(0),
                kind: MemoryLocationKind::Capture {
                    lexical_parent: ProcedureId::new(0),
                    binding: Some(v(0)),
                },
                value_copy: MemoryValueCopy::Value,
                source: sm(0),
                evidence: ev(0),
            },
            MemoryLocation {
                id: mem(1),
                kind: MemoryLocationKind::Capture {
                    lexical_parent: ProcedureId::new(0),
                    binding: None,
                },
                value_copy: MemoryValueCopy::Unknown,
                source: sm(0),
                evidence: ev(0),
            },
        ];
        p1.call_sites = vec![SemanticCallSite {
            id: call(0),
            point: pt(0),
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::SameInvocation,
            callee: v(1),
            receiver: None,
            member_selection: None,
            arguments: vec![argument(
                0,
                CallArgumentExpansion::Direct(ArgumentDomain::Positional),
                None,
            )]
            .into(),
            normal_results: Box::new([]),
            result: Some(v(1)),
            thrown: None,
            declared_targets: CallableTargetResolution::Proven(CallableTarget::External(
                external.clone(),
            )),
            target_evidence: ev(0),
            normal_continuation: ControlContinuation::Target(pt(0)),
            exceptional_continuation: ControlContinuation::Absent,
            source: sm(0),
            evidence: ev(0),
        }];
        p1.source_mappings = vec![SourceMapping {
            id: sm(0),
            locator: closure_procedure.clone(),
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        }];
        p1.evidence_rows = vec![Evidence {
            id: ev(0),
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: vec![sm(0)].into(),
        }];
        p1.blocks = vec![BasicBlock {
            id: BlockId::new(0),
            points: vec![pt(0)].into(),
            source: sm(0),
            evidence: ev(0),
        }];
        p1.points = vec![ProgramPoint {
            id: pt(0),
            block: BlockId::new(0),
            events: vec![
                SemanticEvent::new(SemanticEffect::Entry, sm(0), ev(0)),
                SemanticEvent::new(SemanticEffect::Invoke { call_site: call(0) }, sm(0), ev(0)),
                SemanticEvent::new(
                    SemanticEffect::CallableCreation {
                        result: v(1),
                        callable: CallableValue {
                            // This procedure has the one evidence row 0.
                            target_evidence: ev(0),
                            ..callable(
                                CallableReferenceKind::Lambda,
                                CallableTargetResolution::Unproven(
                                    vec![CallableTarget::Local(ProcedureId::new(0))].into(),
                                ),
                                None,
                                None,
                            )
                        },
                    },
                    sm(0),
                    ev(0),
                ),
                SemanticEvent::new(
                    SemanticEffect::ValueFlow {
                        kind: transfer(TransferKind::Boxing, TransferOperation::CallSite(call(0))),
                        source: v(1),
                        target: v(0),
                    },
                    sm(0),
                    ev(0),
                ),
                SemanticEvent::new(SemanticEffect::NormalExit, sm(0), ev(0)),
            ]
            .into(),
            source: sm(0),
            evidence: ev(0),
        }];
        p1.go_predeclared_builtin_assumptions = vec![GoPredeclaredBuiltin::Cap];

        let mut p2 = ProcedureSemanticsParts::new(
            ProcedureId::new(2),
            locator(&path, &outer, SemanticRole::Procedure, anchor(300, 310, 0)),
            ProcedureKind::Operator,
            sm(3),
            ev(4),
            ProcedureSemanticsParts::may_replace_properties(),
        );
        p2.properties = ProcedureProperties {
            is_static: true,
            invocation: ProcedureInvocationKind::Deferred,
            ..ProcedureProperties::new(ConstructionReturn::MayReplaceAllocation)
        };
        let mut p3 = ProcedureSemanticsParts::new(
            ProcedureId::new(3),
            locator(
                &path,
                &closure,
                SemanticRole::Procedure,
                anchor(320, 330, 1),
            ),
            ProcedureKind::Accessor,
            sm(0),
            ev(0),
            ProcedureSemanticsParts::may_replace_properties(),
        );
        p3.lexical_parent = Some(ProcedureId::new(2));
        let mut p4 = ProcedureSemanticsParts::new(
            ProcedureId::new(4),
            locator(&path, &outer, SemanticRole::Procedure, anchor(340, 350, 0)),
            ProcedureKind::Method,
            sm(0),
            ev(0),
            ProcedureSemanticsParts::may_replace_properties(),
        );

        // A procedure without rows of its own still names a source mapping and
        // evidence in its header, and the decoder checks that they exist.
        for (procedure, mappings, evidence) in [(&mut p2, 4, 5), (&mut p3, 1, 1), (&mut p4, 1, 1)] {
            procedure.source_mappings = (0..mappings)
                .map(|id| SourceMapping {
                    id: sm(id),
                    locator: procedure.locator.clone(),
                    kind: SourceMappingKind::Exact,
                    ast_identity: None,
                })
                .collect();
            procedure.evidence_rows = (0..evidence)
                .map(|id| Evidence {
                    id: ev(id),
                    proof: ProofStatus::Proven,
                    completeness: EvidenceCompleteness::Complete,
                    sources: vec![sm(0)].into(),
                })
                .collect();
        }

        let receiver = PartialFlowPort::Receiver;
        let parameter = PartialFlowPort::Parameter { ordinal: 0 };
        let flows_0 = ProcedurePartialFlows::new(
            PartialFlowOutcome::Complete,
            Some("unknown".to_owned()),
            vec![
                receiver.clone(),
                parameter.clone(),
                PartialFlowPort::NormalReturn,
                PartialFlowPort::IndexedNormalReturn { ordinal: 1 },
                PartialFlowPort::ExceptionalReturn,
                PartialFlowPort::CallReceiver { call: call(0) },
                PartialFlowPort::CallArgument {
                    call: call(0),
                    ordinal: 2,
                },
                PartialFlowPort::CallResult {
                    call: call(0),
                    ordinal: None,
                },
                PartialFlowPort::CallResult {
                    call: call(1),
                    ordinal: Some(1),
                },
                PartialFlowPort::CallThrown { call: call(0) },
                PartialFlowPort::Capture { slot: mem(7) },
                PartialFlowPort::Heap {
                    root: Box::new(receiver),
                    selectors: vec![
                        HeapSelector::Field(field.clone()),
                        HeapSelector::Property("key".into()),
                        HeapSelector::ConstantIndex("3".into()),
                        HeapSelector::ExactIndex(v(10)),
                        HeapSelector::AnyIndex,
                    ]
                    .into(),
                    tail: AccessPathTail::Summary,
                },
                PartialFlowPort::Heap {
                    root: Box::new(parameter),
                    selectors: Box::new([]),
                    tail: AccessPathTail::Exact,
                },
                PartialFlowPort::Heap {
                    root: Box::new(PartialFlowPort::NormalReturn),
                    selectors: vec![HeapSelector::Field(field.clone())].into(),
                    tail: AccessPathTail::Exact,
                },
                PartialFlowPort::Heap {
                    root: Box::new(PartialFlowPort::IndexedNormalReturn { ordinal: 1 }),
                    selectors: vec![HeapSelector::AnyIndex].into(),
                    tail: AccessPathTail::Summary,
                },
                PartialFlowPort::CaptureOut {
                    target: ProcedureId::new(1),
                    destination: mem(0),
                },
                PartialFlowPort::CallReceiverSlot {
                    call: call(0),
                    slot: 2,
                    phase: crate::analyzer::semantic::partial_flow::ports::CallSlotPhase::Before,
                },
                PartialFlowPort::CallReceiverSlot {
                    call: call(0),
                    slot: 2,
                    phase: crate::analyzer::semantic::partial_flow::ports::CallSlotPhase::After,
                },
            ],
            vec![
                PartialFlow {
                    from: PortId::new(0),
                    to: PortId::new(2),
                    uncertain: false,
                    crossed: vec![Box::<[CallSiteId]>::default()].into(),
                },
                PartialFlow {
                    from: PortId::new(11),
                    to: PortId::new(7),
                    uncertain: true,
                    crossed: vec![
                        vec![call(0)].into_boxed_slice(),
                        vec![call(1), call(2)].into_boxed_slice(),
                    ]
                    .into(),
                },
                PartialFlow {
                    from: PortId::new(12),
                    to: PortId::new(13),
                    uncertain: false,
                    crossed: vec![vec![call(0)].into_boxed_slice()].into(),
                },
            ],
            true,
            true,
            vec![
                crate::analyzer::semantic::GapKey::Gap(SemanticGapId::new(1)),
                crate::analyzer::semantic::GapKey::Gap(SemanticGapId::new(3)),
            ],
        );
        // A second procedure with ports, so a read of one procedure's ports
        // or flows that also took another's would be seen.
        let flows_1 = ProcedurePartialFlows::new(
            PartialFlowOutcome::Complete,
            None,
            vec![
                PartialFlowPort::Parameter { ordinal: 0 },
                PartialFlowPort::CallArgument {
                    call: call(0),
                    ordinal: 0,
                },
            ],
            vec![PartialFlow {
                from: PortId::new(0),
                to: PortId::new(1),
                uncertain: false,
                crossed: vec![Box::<[CallSiteId]>::default()].into(),
            }],
            false,
            true,
            Vec::new(),
        );
        let empty_flows = |outcome, detail: Option<&str>| {
            ProcedurePartialFlows::new(
                outcome,
                detail.map(str::to_owned),
                Vec::new(),
                Vec::new(),
                false,
                false,
                Vec::new(),
            )
        };
        // Compact schema boundary fixture: two nodes, independently evidenced
        // incompleteness, owner invalidation, and an interned action selection.
        {
            use crate::analyzer::semantic::cfg::{
                CleanupRegionId, CompletionKind, ScopeCleanupAction,
            };
            use crate::analyzer::semantic::{
                CleanupActionEntry, CleanupActionIncomplete, CleanupAnchor, CleanupAnchorPurpose,
                CleanupChainBuilder, CleanupChainNode, CleanupOwnerEntry, CleanupOwnerInvalidation,
                CleanupOwnerLifecycle, CleanupSegment, LifecycleIncompleteReason,
                PointerInvalidationCause, PointerInvalidationTarget, PointerRelationStrength,
            };
            let drop = &p0.drops[0];
            let mut chains = CleanupChainBuilder::default();
            let root = chains
                .intern(CleanupChainNode {
                    parent: None,
                    region: Some(CleanupRegionId::new(0)),
                    actions: vec![CleanupActionEntry {
                        action: ScopeCleanupAction::Drop {
                            place: drop.place.clone(),
                            behavior: drop.behavior.clone(),
                            source: drop.source,
                            evidence: drop.evidence,
                        },
                        incomplete: Some(CleanupActionIncomplete {
                            reason: LifecycleIncompleteReason::MissingType,
                            evidence: p0.evidence_rows[1].id,
                        }),
                    }]
                    .into_boxed_slice(),
                    owners: vec![CleanupOwnerEntry {
                        value: p0.values[0].id,
                        place: drop.place.clone(),
                        lifecycle: CleanupOwnerLifecycle::ScopeEnd,
                        invalidation: Some(CleanupOwnerInvalidation {
                            target: PointerInvalidationTarget::Pointer(p0.values[0].id),
                            cause: PointerInvalidationCause::OwnerDropped,
                            strength: PointerRelationStrength::Must,
                        }),
                        source: drop.source,
                        evidence: drop.evidence,
                    }]
                    .into_boxed_slice(),
                })
                .unwrap();
            let head = chains
                .intern(CleanupChainNode {
                    parent: Some(root),
                    region: Some(CleanupRegionId::new(1)),
                    actions: vec![CleanupActionEntry {
                        action: ScopeCleanupAction::ScopeEnd {
                            place: drop.place.clone(),
                            source: drop.source,
                            evidence: drop.evidence,
                        },
                        incomplete: None,
                    }]
                    .into_boxed_slice(),
                    owners: Box::default(),
                })
                .unwrap();
            let projection = chains
                .intern_projection(vec![chains.action_cursor(root, 0).unwrap()])
                .unwrap();
            chains.append_anchor(CleanupAnchor {
                point: drop.point,
                segment: CleanupSegment {
                    head: Some(head),
                    stop: None,
                },
                destination: drop.point,
                destination_kind: CompletionKind::Return,
                edge_kind: ControlEdgeKind::Cleanup,
                purpose: CleanupAnchorPurpose::Completion,
                projection: Some(projection),
                drop_offset: 0,
                scope_end_offset: 0,
                incomplete_offset: 0,
                pointer_invalidation_offset: 0,
            });
            p0.cleanup_chains = chains
                .finish(&brokk_bifrost_core::cancellation::CancellationToken::default())
                .expect("valid cleanup chains");
            for segment in [
                CleanupSegment {
                    head: Some(head),
                    stop: None,
                },
                CleanupSegment {
                    head: Some(head),
                    stop: Some(root),
                },
                CleanupSegment {
                    head: None,
                    stop: None,
                },
            ] {
                let mut gap = p0.gaps[0].clone();
                gap.id = SemanticGapId::new(p0.gaps.len() as u32);
                gap.subject = SemanticGapSubject::CleanupOwners(segment);
                p0.gaps.push(gap);
            }
        }
        // Keep the older discharge variants covered as well as the new one.
        p0.gaps.push(gap(
            u32::try_from(p0.gaps.len()).unwrap(),
            SemanticGapSubject::Procedure,
            SemanticCapability::Captures,
            SemanticGapImpacts::NONE,
            SemanticGapKind::Unknown,
            None,
            SemanticGapDischarge::CreatingRealizationBindsCaptures,
        ));
        Fixture {
            scope,
            parts: vec![p0, p1, p2, p3, p4],
            flows: vec![
                flows_0,
                flows_1,
                empty_flows(PartialFlowOutcome::Error, Some("projection failed")),
                empty_flows(PartialFlowOutcome::Truncated, None),
                empty_flows(PartialFlowOutcome::ExceededBudget, None),
            ],
        }
    }

    /// The fixture's parts as the decoder must return them.
    pub(in crate::analyzer::store::semantic_ir) fn expected_decoded_parts(
        fixture: &Fixture,
    ) -> Vec<ProcedureSemanticsParts> {
        let mut parts = fixture.parts.clone();
        for procedure in &mut parts {
            procedure
                .go_predeclared_builtin_assumptions
                .sort_unstable_by_key(|builtin| builtin.name());
            procedure.go_predeclared_builtin_assumptions.dedup();
            procedure.footprint_coverage = ProcedureFootprintCoverage::unclassified();
            procedure.call_control_coverage = Default::default();
        }
        parts
    }

    pub(in crate::analyzer::store::semantic_ir) fn prepare(
        fixture: &Fixture,
    ) -> PreparedSemanticIr {
        PreparedSemanticIr::prepare(
            SemanticIrLoweringOutcome::Complete {
                parts: fixture.parts.clone(),
            },
            Some(&fixture.flows),
            EPOCH,
            fixture.scope.content,
            SOURCE_BYTES,
            Some(0),
        )
    }

    /// Insert one blob named by `seed` and its rows the way the blob writer
    /// does, under the active epoch.
    pub(in crate::analyzer::store::semantic_ir) fn insert(
        store: &AnalyzerStore,
        seed: &str,
        prepared: &PreparedSemanticIr,
    ) -> (Oid, i64) {
        insert_for_language(store, seed, prepared, LANG)
    }

    pub(in crate::analyzer::store::semantic_ir) fn insert_for_language(
        store: &AnalyzerStore,
        seed: &str,
        prepared: &PreparedSemanticIr,
        language: &str,
    ) -> (Oid, i64) {
        store
            .ensure_semantic_ir_producer_epoch(language, EPOCH)
            .unwrap();
        let mut conn = store.conn.lock().unwrap();
        insert_rows_for_language(&mut conn, seed, prepared, language)
    }

    pub(in crate::analyzer::store::semantic_ir) fn insert_rows(
        conn: &mut rusqlite::Connection,
        seed: &str,
        prepared: &PreparedSemanticIr,
    ) -> (Oid, i64) {
        insert_rows_for_language(conn, seed, prepared, LANG)
    }

    pub(super) fn insert_rows_for_language(
        conn: &mut rusqlite::Connection,
        seed: &str,
        prepared: &PreparedSemanticIr,
        language: &str,
    ) -> (Oid, i64) {
        let oid = Oid::hash_object(git2::ObjectType::Blob, seed.as_bytes()).unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, ?2, 1)",
            params![oid.to_string(), language],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        let tx = conn.transaction().unwrap();
        assert!(
            super::super::insert_semantic_ir_tx(
                &tx,
                blob_id,
                language,
                prepared,
                &CancellationToken::default()
            )
            .unwrap()
        );
        tx.commit().unwrap();
        (oid, blob_id)
    }
}

/// Edit the stored JSONB the way a SQL statement used to edit a child table:
/// every helper changes the stored rows of one logical table, and asserts
/// that it found the rows it meant to change.
mod stored_edit {
    use rusqlite::{Connection, params};
    use serde_json::Value as Json;

    use super::super::Table;
    use super::super::stored::Place;

    /// The ordinary tables, or the isolated candidate-macro tables.
    #[derive(Clone, Copy)]
    pub(super) enum Side {
        Ordinary,
        Candidate,
    }

    impl Side {
        fn procedures(self) -> &'static str {
            match self {
                Side::Ordinary => "semantic_ir_procedures",
                Side::Candidate => "candidate_macro_semantic_ir_procedures",
            }
        }

        fn publications(self) -> &'static str {
            match self {
                Side::Ordinary => "semantic_ir_publications",
                Side::Candidate => "candidate_macro_semantic_ir_publications",
            }
        }
    }

    fn column(place: Place) -> &'static str {
        match place {
            Place::Body => "body",
            Place::PartialFlows => "partial_flows",
            Place::Coverage => "coverage",
            other => unreachable!("{other:?} is not a per-procedure place"),
        }
    }

    /// The index of a logical column in a stored row of `table`.
    pub(super) fn cell(table: Table, name: &str) -> usize {
        let position = table
            .spec()
            .columns
            .iter()
            .position(|candidate| *candidate == name)
            .unwrap_or_else(|| panic!("{table:?} has no column {name}"));
        match table.place() {
            Place::Identity | Place::Header => position,
            _ => position - 1,
        }
    }

    /// Run `edit` over the stored rows of `table` of one procedure.
    pub(super) fn edit(
        conn: &Connection,
        side: Side,
        blob_id: i64,
        procedure: u32,
        table: Table,
        edit: impl FnOnce(&mut Vec<Json>),
    ) {
        let place = table.place();
        let column = column(place);
        let procedures = side.procedures();
        let text: String = conn
            .query_row(
                &format!(
                    "SELECT json({column}) FROM {procedures} WHERE blob_id = ?1 AND procedure = ?2"
                ),
                params![blob_id, procedure],
                |row| row.get(0),
            )
            .unwrap();
        let mut json: Json = serde_json::from_str(&text).unwrap();
        let slot = Table::of_place(place)
            .iter()
            .position(|candidate| *candidate == table)
            .unwrap();
        let Json::Array(tables) = &mut json else {
            panic!("stored places are arrays")
        };
        let Json::Array(rows) = &mut tables[slot] else {
            panic!("stored tables are arrays")
        };
        edit(rows);
        let changed = conn
            .execute(
                &format!(
                    "UPDATE {procedures} SET {column} = jsonb(?3) WHERE blob_id = ?1 AND procedure = ?2"
                ),
                params![blob_id, procedure, json.to_string()],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }

    /// Edit one blob-wide arena.
    pub(super) fn edit_identity(
        conn: &Connection,
        side: Side,
        blob_id: i64,
        table: Table,
        edit: impl FnOnce(&mut Vec<Json>),
    ) {
        let column = match table {
            Table::Texts => "texts",
            Table::DeclarationSegments => "declaration_segments",
            Table::Locators => "locators",
            other => panic!("{other:?} is not an identity table"),
        };
        let publications = side.publications();
        let text: String = conn
            .query_row(
                &format!("SELECT json({column}) FROM {publications} WHERE blob_id = ?1"),
                [blob_id],
                |row| row.get(0),
            )
            .unwrap();
        let Json::Array(mut rows) = serde_json::from_str::<Json>(&text).unwrap() else {
            panic!("stored arenas are arrays")
        };
        edit(&mut rows);
        let changed = conn
            .execute(
                &format!("UPDATE {publications} SET {column} = jsonb(?2) WHERE blob_id = ?1"),
                params![blob_id, Json::Array(rows).to_string()],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }

    /// The indexes of the rows whose named cells equal `key`.
    pub(super) fn matching(table: Table, rows: &[Json], key: &[(&str, i64)]) -> Vec<usize> {
        rows.iter()
            .enumerate()
            .filter(|(_, row)| {
                key.iter()
                    .all(|(name, value)| row[cell(table, name)].as_i64() == Some(*value))
            })
            .map(|(index, _)| index)
            .collect()
    }

    /// Replace or remove the optional certificate extension directly, including
    /// malformed values used by decoder corruption tests.
    pub(super) fn certificates(
        conn: &Connection,
        side: Side,
        blob_id: i64,
        procedure: u32,
        replacement: Option<Json>,
    ) {
        let procedures = side.procedures();
        let text: String = conn
            .query_row(
                &format!("SELECT json(body) FROM {procedures} WHERE blob_id=?1 AND procedure=?2"),
                params![blob_id, procedure],
                |row| row.get(0),
            )
            .unwrap();
        let mut body: Json = serde_json::from_str(&text).unwrap();
        let tables = body.as_array_mut().unwrap();
        tables.truncate(Table::of_place(Place::Body).len());
        if let Some(extension) = replacement {
            tables.push(extension);
        }
        assert_eq!(
            conn.execute(
                &format!(
                    "UPDATE {procedures} SET body=jsonb(?3) WHERE blob_id=?1 AND procedure=?2"
                ),
                params![blob_id, procedure, body.to_string()],
            )
            .unwrap(),
            1
        );
    }

    fn set_call_certificate_field(
        conn: &Connection,
        side: Side,
        blob_id: i64,
        procedure: u32,
        key: &[(&str, i64)],
        values: &[(&str, Json)],
    ) {
        let procedures = side.procedures();
        let text: String = conn
            .query_row(
                &format!("SELECT json(body) FROM {procedures} WHERE blob_id=?1 AND procedure=?2"),
                params![blob_id, procedure],
                |row| row.get(0),
            )
            .unwrap();
        let mut body: Json = serde_json::from_str(&text).unwrap();
        let slot = Table::of_place(Place::Body).len();
        let rows = body[slot].as_array_mut().unwrap();
        let call = key
            .iter()
            .find(|(column, _)| *column == "call_site")
            .unwrap()
            .1;
        let row = rows
            .iter_mut()
            .find(|row| row[1].as_i64() == Some(call))
            .unwrap();
        let tag = row[0].as_u64().unwrap();
        for (name, value) in values {
            let index = match (*name, tag) {
                ("disposition_slot", _) => 2,
                ("disposition_len", 1) => 3,
                ("disposition_allocation", 0) | ("disposition_len", 0) => 3,
                ("disposition_allocation", 1) | ("disposition_builtin", 0) => 4,
                ("disposition_builtin", 1) => 5,
                _ => panic!("unknown certificate field {name}"),
            };
            row[index] = value.clone();
        }
        assert_eq!(
            conn.execute(
                &format!(
                    "UPDATE {procedures} SET body=jsonb(?3) WHERE blob_id=?1 AND procedure=?2"
                ),
                params![blob_id, procedure, body.to_string()],
            )
            .unwrap(),
            1
        );
    }

    /// Set cells of the one row matching `key`.
    pub(super) fn set(
        conn: &Connection,
        side: Side,
        blob_id: i64,
        procedure: u32,
        table: Table,
        key: &[(&str, i64)],
        values: &[(&str, Json)],
    ) {
        if table == Table::CallSites
            && values
                .iter()
                .any(|(name, _)| name.starts_with("disposition_"))
        {
            set_call_certificate_field(conn, side, blob_id, procedure, key, values);
            return;
        }
        edit(conn, side, blob_id, procedure, table, |rows| {
            let found = matching(table, rows, key);
            assert_eq!(found.len(), 1, "{table:?} {key:?}");
            for (name, value) in values {
                rows[found[0]][cell(table, name)] = value.clone();
            }
        });
    }

    /// Delete the one row matching `key`.
    pub(super) fn delete(
        conn: &Connection,
        side: Side,
        blob_id: i64,
        procedure: u32,
        table: Table,
        key: &[(&str, i64)],
    ) {
        edit(conn, side, blob_id, procedure, table, |rows| {
            let found = matching(table, rows, key);
            assert_eq!(found.len(), 1, "{table:?} {key:?}");
            rows.remove(found[0]);
        });
    }

    /// The stored rows of `table` of one procedure.
    pub(super) fn read(
        conn: &Connection,
        side: Side,
        blob_id: i64,
        procedure: u32,
        table: Table,
    ) -> Vec<Json> {
        let mut rows = Vec::new();
        edit(conn, side, blob_id, procedure, table, |found| {
            rows = found.clone();
        });
        rows
    }
}

#[test]
fn semantic_ir_point_sources_survive_store_reopen() {
    use row_fixture::{EPOCH, LANG, expected_decoded_parts, fixture, insert_rows, prepare};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("point-sources.db");
    let fixture = fixture();
    let blob_id = {
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        store
            .ensure_semantic_ir_producer_epoch(LANG, EPOCH)
            .unwrap();
        let prepared = prepare(&fixture);
        store
            .conn
            .execute_fixture(move |conn| insert_rows(conn, "point sources reopen", &prepared).1)
    };
    let store = AnalyzerStore::open_persistent(&path).unwrap();
    let decoded = store.read_semantic_ir(blob_id, &fixture.scope).unwrap();
    let expected = expected_decoded_parts(&fixture);
    assert_eq!(format!("{decoded:#?}"), format!("{expected:#?}"));
    assert_eq!(decoded[0].program_point_sources.len(), 2);
}

#[test]
#[hardwon("#16317: shared partial-flow rows must use the reading placement's file name")]
fn partial_flow_file_segments_follow_placement_and_preserve_foreign_paths() {
    use super::SemanticIrMountScope;
    use crate::analyzer::semantic::partial_flow::ports::{HeapSelector, PartialFlowPort};
    use crate::analyzer::semantic::{
        AccessPathTail, ProcedureId, SemanticLocator, WorkspaceRelativePath,
    };
    use row_fixture::{fixture, insert, prepare};

    let mut fixture = fixture();
    let local = fixture.parts[0].locator.clone();
    let foreign_path = WorkspaceRelativePath::new("src/foreign.rs").unwrap();
    let foreign = SemanticLocator::new(
        local.mount(),
        foreign_path.clone(),
        local.language(),
        local.declaration().clone(),
        local.role(),
        local.anchor(),
    );
    for locator in [local, foreign] {
        fixture.flows[0].ports.push(PartialFlowPort::Heap {
            root: Box::new(PartialFlowPort::NormalReturn),
            selectors: vec![HeapSelector::Field(locator)].into(),
            tail: AccessPathTail::Exact,
        });
    }
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (_, blob_id) = insert(&store, "shared partial flows", &prepare(&fixture));
    let path = WorkspaceRelativePath::new("src/renamed.rs").unwrap();
    let scope = SemanticIrMountScope::new(
        fixture.scope.mount,
        path.clone(),
        fixture.scope.language,
        fixture.scope.content,
    );
    let flows = store
        .read_partial_flows(blob_id, ProcedureId::new(0), &scope)
        .unwrap()
        .unwrap();
    for (port, expected_path, expected_name) in flows
        .ports
        .iter()
        .rev()
        .take(2)
        .zip([(foreign_path, "lib.rs"), (path, "renamed.rs")])
        .map(|(port, (path, name))| (port, path, name))
    {
        let PartialFlowPort::Heap { selectors, .. } = port else {
            panic!("expected heap port")
        };
        let HeapSelector::Field(locator) = &selectors[0] else {
            panic!("expected field selector")
        };
        assert_eq!(locator.path(), &expected_path);
        assert_eq!(
            locator.declaration().segments()[0].name(),
            Some(expected_name)
        );
    }
}

/// The rows of every table and every variant read back as the procedures and
/// partial flows that were written, through the schema's CHECKs and JSONB
/// columns. The expected value is the input itself, except that the blob's Go
/// builtin assumptions come back sorted and deduplicated on procedure 0.
#[test]
#[hardwon(
    "#10879: owner-independent cleanup abort discharges must round-trip as stored IDs; #13791: dropped-pointee and initialization-write codes must survive storage"
)]
fn semantic_ir_rows_round_trip_every_table_and_variant() {
    use super::{SemanticIrPublication, SemanticIrPublicationOutcome};
    use crate::analyzer::semantic::ProcedureId;
    use row_fixture::{SOURCE_BYTES, expected_decoded_parts, fixture, insert, prepare};

    let mut fixture = fixture();
    use crate::analyzer::semantic::StaticTypeClass;
    fixture.parts[0].declared_result_classes = Some(
        vec![
            StaticTypeClass::Interface,
            StaticTypeClass::Unknown,
            StaticTypeClass::Value,
        ]
        .into_boxed_slice(),
    );
    for (value, class) in fixture.parts[0].values.iter_mut().zip(
        [
            StaticTypeClass::Unknown,
            StaticTypeClass::Interface,
            StaticTypeClass::Pointer,
            StaticTypeClass::Reference,
            StaticTypeClass::Value,
        ]
        .into_iter()
        .cycle(),
    ) {
        value.static_type_class = class;
    }
    if let Some(result) = fixture.parts[0].call_sites[0].normal_result(0) {
        fixture.parts[0].values[result.index()].static_type_class = StaticTypeClass::Unknown;
        fixture.parts[0].values[result.index()].static_type_origin =
            Some(crate::analyzer::semantic::StaticTypeOrigin::CallResult {
                call: fixture.parts[0].call_sites[0].id,
                ordinal: 0,
            });
    }
    // A target-bearing candidate must retain its separate evidence through rows.
    fixture.parts[0]
        .control_edges
        .push(crate::analyzer::semantic::ControlEdge {
            source_point: crate::analyzer::semantic::ProgramPointId::new(1),
            target_point: crate::analyzer::semantic::ProgramPointId::new(4),
            kind: crate::analyzer::semantic::ControlEdgeKind::Exceptional,
            source: crate::analyzer::semantic::SourceMappingId::new(0),
            evidence: crate::analyzer::semantic::EvidenceId::new(1),
        });
    let next_gap =
        crate::analyzer::semantic::SemanticGapId::new(fixture.parts[0].gaps.len() as u32);
    fixture.parts[0]
        .gaps
        .push(crate::analyzer::semantic::SemanticGap {
            id: next_gap,
            point: crate::analyzer::semantic::ProgramPointId::new(4),
            subject: crate::analyzer::semantic::SemanticGapSubject::Point,
            capability: crate::analyzer::semantic::SemanticCapability::ExceptionalControlFlow,
            impacts: crate::analyzer::semantic::SemanticGapImpacts::for_gap(
                crate::analyzer::semantic::SemanticCapability::ExceptionalControlFlow,
                crate::analyzer::semantic::SemanticGapSubject::Point,
            ),
            kind: crate::analyzer::semantic::SemanticGapKind::Unproven,
            budget: None,
            dispatch: Default::default(),
            discharge: crate::analyzer::semantic::SemanticGapDischarge::None,
            detail: "unproven reason".into(),
            source: crate::analyzer::semantic::SourceMappingId::new(0),
            evidence: crate::analyzer::semantic::EvidenceId::new(1),
        });
    // A destructuring binder write withholds only the value's producer (#17202),
    // so the gap combines a Value subject and DataDependency with LocalFlow. The
    // row codec must round-trip that combination.
    let mut data_dependency = fixture.parts[0].gaps[2].clone();
    data_dependency.id =
        crate::analyzer::semantic::SemanticGapId::new(fixture.parts[0].gaps.len() as u32);
    data_dependency.point = crate::analyzer::semantic::ProgramPointId::new(1);
    data_dependency.subject = crate::analyzer::semantic::SemanticGapSubject::Value(
        crate::analyzer::semantic::ValueId::new(0),
    );
    data_dependency.capability = crate::analyzer::semantic::SemanticCapability::LocalFlow;
    data_dependency.kind = crate::analyzer::semantic::SemanticGapKind::Unsupported;
    data_dependency.budget = None;
    data_dependency.discharge = crate::analyzer::semantic::SemanticGapDischarge::DataDependency;
    data_dependency.impacts = crate::analyzer::semantic::SemanticGapImpacts::for_gap_with_discharge(
        crate::analyzer::semantic::SemanticCapability::LocalFlow,
        data_dependency.subject,
        crate::analyzer::semantic::SemanticGapDischarge::DataDependency,
    );
    data_dependency.detail = "destructuring binder value is not yet lowered".into();
    fixture.parts[0].gaps.push(data_dependency);
    // A separate obligation on the same binder/point must not be confused
    // with the candidate's exact omitted-projection obligation.
    let mut projection_gap = fixture.parts[0].gaps[2].clone();
    projection_gap.id = crate::analyzer::semantic::SemanticGapId::new(
        u32::try_from(fixture.parts[0].gaps.len()).unwrap(),
    );
    projection_gap.kind = crate::analyzer::semantic::SemanticGapKind::Unsupported;
    projection_gap.discharge = crate::analyzer::semantic::SemanticGapDischarge::None;
    fixture.parts[0].guarded_pattern_projections[0].gap = Some(projection_gap.id);
    let mut events = std::mem::take(&mut fixture.parts[0].points[2].events).into_vec();
    events.push(crate::analyzer::semantic::SemanticEvent::new(
        crate::analyzer::semantic::SemanticEffect::Gap {
            gap: projection_gap.id,
        },
        projection_gap.source,
        projection_gap.evidence,
    ));
    fixture.parts[0].points[2].events = events.into_boxed_slice();
    fixture.parts[0].gaps.push(projection_gap);
    // One uniform abort verdict represents every member without storing a
    // per-owner list. Keep the existing Vec<u32> JSONB format on this boundary.
    use crate::analyzer::semantic::{
        GapKey, SemanticCapability, SemanticGapDischarge, SemanticGapKind, SemanticGapSubject,
    };
    let mut implicit_drop = fixture.parts[0].gaps[0].clone();
    implicit_drop.id =
        crate::analyzer::semantic::SemanticGapId::new(fixture.parts[0].gaps.len() as u32);
    implicit_drop.subject = SemanticGapSubject::Point;
    implicit_drop.capability = SemanticCapability::CleanupControlFlow;
    implicit_drop.kind = SemanticGapKind::Unknown;
    implicit_drop.discharge = SemanticGapDischarge::ImplicitDropExecution;
    implicit_drop.impacts = crate::analyzer::semantic::SemanticGapImpacts::for_gap(
        implicit_drop.capability,
        implicit_drop.subject,
    );
    fixture.parts[0].gaps.push(implicit_drop.clone());
    for (marker, control) in [
        (
            SemanticGapDischarge::InertDropGlue,
            SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops,
        ),
        (
            SemanticGapDischarge::ImplicitDropExecution,
            SemanticGapDischarge::ExitOnlyProcedureCompletion,
        ),
    ] {
        let mut exceptional_drop = implicit_drop.clone();
        exceptional_drop.id =
            crate::analyzer::semantic::SemanticGapId::new(fixture.parts[0].gaps.len() as u32);
        exceptional_drop.subject =
            SemanticGapSubject::Value(crate::analyzer::semantic::ValueId::new(0));
        exceptional_drop.capability = SemanticCapability::ExceptionalControlFlow;
        exceptional_drop.kind = SemanticGapKind::Unsupported;
        exceptional_drop.discharge = marker;
        exceptional_drop.impacts =
            crate::analyzer::semantic::SemanticGapImpacts::for_gap_with_discharge(
                exceptional_drop.capability,
                exceptional_drop.subject,
                marker,
            );
        assert!(exceptional_drop.is_implicit_drop_omission());
        assert_eq!(exceptional_drop.control_flow_discharge(), control);
        fixture.parts[0].gaps.push(exceptional_drop);
    }
    let uniform = fixture.parts[0]
        .gaps
        .iter_mut()
        .find(|gap| {
            matches!(gap.subject, SemanticGapSubject::CleanupOwners(segment)
            if !segment.is_empty())
        })
        .unwrap();
    uniform.capability = SemanticCapability::ExceptionalControlFlow;
    uniform.kind = SemanticGapKind::Unsupported;
    uniform.budget = None;
    uniform.discharge = SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops;
    uniform.impacts =
        crate::analyzer::semantic::SemanticGapImpacts::for_gap(uniform.capability, uniform.subject);
    let uniform_id = uniform.id;
    fixture.flows[0]
        .discharged_gaps
        .push(GapKey::Gap(uniform_id));
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, blob_id) = insert(&store, "round trip", &prepared);

    assert_eq!(
        store
            .semantic_ir_publication(&brokk_bifrost_core::gitblob::BlobKey::unvaried(
                oid,
                row_fixture::LANG
            ))
            .unwrap(),
        Some(SemanticIrPublication {
            blob_id,
            content: fixture.scope.content,
            source_bytes: SOURCE_BYTES,
            outcome: SemanticIrPublicationOutcome::Complete,
        })
    );

    // The fixture writes at least one row to every logical table, and the
    // head's logical_rows counts the head and every stored procedure row.
    {
        let conn = store.conn.lock().unwrap();
        for (table, rows, _) in prepared.table_census() {
            assert!(rows > 0, "the fixture writes no {table} row");
        }
        let count = |sql: &str| -> usize {
            usize::try_from(
                conn.query_row(sql, [blob_id], |row| row.get::<_, i64>(0))
                    .unwrap(),
            )
            .unwrap()
        };
        let stored_rows = count("SELECT count(*) FROM semantic_ir_procedures WHERE blob_id = ?1")
            + count(
                "SELECT count(*) FROM candidate_macro_semantic_ir_publications WHERE blob_id = ?1",
            )
            + count(
                "SELECT count(*) FROM candidate_macro_semantic_ir_procedures WHERE blob_id = ?1",
            )
            + count(
                "SELECT count(*) FROM candidate_macro_semantic_ir_candidates WHERE blob_id = ?1",
            );
        let logical_rows: i64 = conn
            .query_row(
                "SELECT logical_rows FROM semantic_ir_publications WHERE blob_id = ?1",
                [blob_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(usize::try_from(logical_rows).unwrap(), 1 + stored_rows);
        assert_eq!(
            usize::try_from(logical_rows).unwrap(),
            prepared.logical_rows()
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0
        );
    }

    let decoded = store.read_semantic_ir(blob_id, &fixture.scope).unwrap();
    let expected = expected_decoded_parts(&fixture);
    assert_eq!(decoded.len(), expected.len());
    for (index, (decoded, expected)) in decoded.iter().zip(&expected).enumerate() {
        assert_eq!(
            format!("{decoded:#?}"),
            format!("{expected:#?}"),
            "procedure {index}"
        );
    }

    for (index, whole) in decoded.iter().enumerate() {
        let procedure = ProcedureId::new(u32::try_from(index).unwrap());
        let narrow = store
            .read_semantic_ir_procedure(blob_id, &fixture.scope, procedure)
            .unwrap();
        assert_eq!(
            format!("{narrow:#?}"),
            format!("{whole:#?}"),
            "procedure {index}"
        );
    }

    let hydrated_flows = store
        .read_partial_flows(blob_id, ProcedureId::new(0), &fixture.scope)
        .unwrap()
        .unwrap();
    let hydrated_procedure = &decoded[0];
    let uniform = hydrated_procedure
        .gaps
        .iter()
        .find(|gap| gap.id == uniform_id)
        .unwrap();
    let SemanticGapSubject::CleanupOwners(segment) = uniform.subject else {
        unreachable!()
    };
    for owner in hydrated_procedure.cleanup_chains.member_owners(segment) {
        let key = GapKey::Member(crate::analyzer::semantic::GapMemberRef {
            base_gap_id: uniform_id,
            owner,
        });
        assert!(key.is_discharged_by(|key| fixture.flows[0].discharged_gaps.contains(&key)));
        assert!(key.is_discharged_by(|key| hydrated_flows.discharged_gaps.contains(&key)));
    }
    for (index, flows) in fixture.flows.iter().enumerate() {
        let procedure = ProcedureId::new(u32::try_from(index).unwrap());
        assert_eq!(
            store
                .read_partial_flows(blob_id, procedure, &fixture.scope)
                .unwrap()
                .as_ref(),
            Some(flows),
            "procedure {index}"
        );
    }
    assert_eq!(
        store
            .read_partial_flows(blob_id, ProcedureId::new(5), &fixture.scope)
            .unwrap(),
        None
    );

    let missing = store
        .read_semantic_ir(blob_id + 1, &fixture.scope)
        .unwrap_err();
    assert!(
        missing.to_string().contains(&format!(
            "semantic IR rows of blob {} are no longer published",
            blob_id + 1
        )),
        "{missing}"
    );
}

/// Admission reads one complete publication and requires every coverage row.
#[test]
#[hardwon("#9183: review found a relevant semantic gap could leave stored coverage admitted")]
fn footprint_coverage_reader_refuses_missing_old_and_incomplete_rows() {
    use super::{StoredFootprintCoverage, StoredFootprintRefusal};
    use crate::analyzer::semantic::{
        CallSiteId, CallTargetObligation, ProcedureId, SemanticGapId, SemanticGapImpact,
        SemanticGapImpacts,
    };
    use row_fixture::{fixture, insert, prepare};
    use serde_json::{Value as Json, json};
    use stored_edit::{Side::Ordinary, cell};

    let fixture = fixture();
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, blob_id) = insert(&store, "footprint reader", &prepared);
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
    {
        let conn = store.conn.lock().unwrap();
        for procedure in 0..=3 {
            stored_edit::set(
                &conn,
                Ordinary,
                blob_id,
                procedure,
                Table::FootprintCoverage,
                &[],
                &[
                    ("boundary_disposition", json!(1)),
                    ("boundary_reason", Json::Null),
                ],
            );
            stored_edit::edit(
                &conn,
                Ordinary,
                blob_id,
                procedure,
                Table::FootprintCoverageClasses,
                |rows| {
                    for row in rows {
                        row[cell(Table::FootprintCoverageClasses, "disposition")] = json!(1);
                        row[cell(Table::FootprintCoverageClasses, "reason")] = Json::Null;
                    }
                },
            );
        }
        stored_edit::set(
            &conn,
            Ordinary,
            blob_id,
            0,
            Table::FootprintCoverageClasses,
            &[("class", 12)],
            &[("disposition", json!(2)), ("reason", json!(2))],
        );
        stored_edit::edit(
            &conn,
            Ordinary,
            blob_id,
            1,
            Table::FootprintCoverage,
            |rows| rows.clear(),
        );
        stored_edit::set(
            &conn,
            Ordinary,
            blob_id,
            2,
            Table::FootprintCoverage,
            &[],
            &[("contract_version", json!(2))],
        );
        stored_edit::delete(
            &conn,
            Ordinary,
            blob_id,
            3,
            Table::FootprintCoverageClasses,
            &[("class", 15)],
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0,
        );
    }
    let read = |procedure| {
        store
            .read_footprint_coverage(&key, fixture.scope.content, ProcedureId::new(procedure))
            .unwrap()
    };
    assert_eq!(
        read(0),
        StoredFootprintCoverage::Admitted {
            call_target_obligations: vec![CallTargetObligation {
                call: CallSiteId::new(1),
                gap: SemanticGapId::new(5),
                impacts: SemanticGapImpacts::single(SemanticGapImpact::ValueFlow)
                    .with(SemanticGapImpact::HeapWrite),
            }]
        }
    );
    assert_eq!(
        read(1),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::CoverageUnavailable)
    );
    assert_eq!(
        read(2),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::OldContract)
    );
    assert_eq!(
        read(3),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::MissingClass)
    );
    // A malformed admitted boundary cannot override an excluded call target
    // class when the publication still contains a target obligation.
    {
        let conn = store.conn.lock().unwrap();
        stored_edit::set(
            &conn,
            Ordinary,
            blob_id,
            0,
            Table::FootprintCoverageClasses,
            &[("class", 9)],
            &[("disposition", json!(2)), ("reason", json!(1))],
        );
    }
    assert_eq!(
        read(0),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage)
    );
    // A producer that found an unaccounted gap persists a boundary refusal.
    // It must never be admitted because its other coverage rows look complete.
    {
        let conn = store.conn.lock().unwrap();
        stored_edit::set(
            &conn,
            Ordinary,
            blob_id,
            0,
            Table::FootprintCoverage,
            &[],
            &[
                ("boundary_disposition", json!(3)),
                ("boundary_reason", json!(5)),
            ],
        );
    }
    assert_eq!(
        read(0),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage)
    );
}

#[test]
fn footprint_writer_accepts_represented_class_without_instances() {
    use super::StoredFootprintCoverage;
    use crate::analyzer::semantic::{FootprintClass, FootprintDisposition, ProcedureId};
    use row_fixture::{fixture, insert, prepare};

    let mut fixture = fixture();
    let procedure = &mut fixture.parts[1];
    assert!(
        procedure
            .points
            .iter()
            .flat_map(|point| &point.events)
            .all(|event| !matches!(
                event.effect,
                crate::analyzer::semantic::SemanticEffect::MemoryLoad { .. }
            ))
    );
    procedure.footprint_coverage.boundary = Ok(());
    procedure.footprint_coverage.classes = [FootprintDisposition::Represented; 15];
    assert_eq!(
        procedure.footprint_coverage.classes[(FootprintClass::MemoryRead.code() - 1) as usize],
        FootprintDisposition::Represented,
    );
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, _) = insert(&store, "represented empty footprint", &prepared);
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
    assert!(matches!(
        store
            .read_footprint_coverage(&key, fixture.scope.content, ProcedureId::new(1))
            .unwrap(),
        StoredFootprintCoverage::Admitted { .. }
    ));
}

#[test]
fn footprint_writer_refuses_excluded_memory_store() {
    use super::{StoredFootprintCoverage, StoredFootprintRefusal};
    use crate::analyzer::semantic::{
        FootprintClass, FootprintDisposition, FootprintExclusion, FootprintRefusal, ProcedureId,
    };
    use row_fixture::{fixture, insert, prepare};

    let mut fixture = fixture();
    let coverage = &mut fixture.parts[0].footprint_coverage;
    coverage.boundary = Ok(());
    coverage.classes[(FootprintClass::MemoryWrite.code() - 1) as usize] =
        FootprintDisposition::Excluded(FootprintExclusion::NoInstance);
    assert!(
        fixture.parts[0]
            .points
            .iter()
            .any(|point| point.events.iter().any(|event| {
                matches!(
                    event.effect,
                    crate::analyzer::semantic::SemanticEffect::MemoryStore { .. }
                )
            }))
    );
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, blob_id) = insert(&store, "contradictory footprint", &prepared);
    let conn = store.conn.lock().unwrap();
    let rows = stored_edit::read(
        &conn,
        stored_edit::Side::Ordinary,
        blob_id,
        0,
        Table::FootprintCoverage,
    );
    let boundary = (
        rows[0][stored_edit::cell(Table::FootprintCoverage, "boundary_disposition")]
            .as_i64()
            .unwrap(),
        rows[0][stored_edit::cell(Table::FootprintCoverage, "boundary_reason")]
            .as_i64()
            .unwrap(),
    );
    assert_eq!(
        boundary,
        (3, FootprintRefusal::ContradictoryOwnership.code())
    );
    drop(conn);
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
    assert_eq!(
        store
            .read_footprint_coverage(&key, fixture.scope.content, ProcedureId::new(0))
            .unwrap(),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage),
    );
}

/// A Go multi-value return publishes through indexed flows and carries no
/// returned value, and a composite literal initializes through aggregate
/// operands. Each must count as a publication, so a class that excludes the
/// publication is contradictory and a class that represents it is not.
#[test]
fn footprint_writer_counts_return_flows_and_aggregate_operands() {
    use crate::analyzer::semantic::{
        FootprintClass, FootprintDisposition, FootprintExclusion, FootprintRefusal, SemanticEffect,
        ValueFlowKind,
    };
    use row_fixture::{fixture, insert, prepare};

    type Witness = (&'static str, fn(&SemanticEffect) -> bool, FootprintClass);
    let witnesses: [Witness; 4] = [
        (
            "indexed return",
            |effect| {
                matches!(
                    effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::IndexedReturn { .. },
                        ..
                    }
                )
            },
            FootprintClass::PublicationEscape,
        ),
        (
            "return flow",
            |effect| {
                matches!(
                    effect,
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Return,
                        ..
                    }
                )
            },
            FootprintClass::PublicationEscape,
        ),
        (
            "aggregate initializer",
            |effect| matches!(effect, SemanticEffect::AggregateInitializer { .. }),
            FootprintClass::MemoryWrite,
        ),
        (
            "aggregate initializer",
            |effect| matches!(effect, SemanticEffect::AggregateInitializer { .. }),
            FootprintClass::PublicationEscape,
        ),
    ];
    for (name, is_witness, class) in witnesses {
        let boundary = |disposition| {
            let mut fixture = fixture();
            let procedure = fixture
                .parts
                .iter_mut()
                .find(|procedure| {
                    procedure
                        .points
                        .iter()
                        .any(|point| point.events.iter().any(|event| is_witness(&event.effect)))
                })
                .unwrap_or_else(|| panic!("fixture has no {name}"));
            // Keep only the witness: a capture or another event would also
            // witness a publication.
            let witness = procedure
                .points
                .iter()
                .flat_map(|point| &point.events)
                .find(|event| is_witness(&event.effect))
                .unwrap()
                .clone();
            for point in &mut procedure.points {
                point.events = Box::new([]);
            }
            procedure.points[0].events = Box::new([witness]);
            procedure.captures.clear();
            procedure.footprint_coverage.boundary = Ok(());
            procedure.footprint_coverage.classes = [FootprintDisposition::Represented; 15];
            procedure.footprint_coverage.classes[(class.code() - 1) as usize] = disposition;
            let id = procedure.id.index();
            let prepared = prepare(&fixture);
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let (_, blob_id) = insert(&store, name, &prepared);
            let conn = store.conn.lock().unwrap();
            let rows = stored_edit::read(
                &conn,
                stored_edit::Side::Ordinary,
                blob_id,
                u32::try_from(id).unwrap(),
                Table::FootprintCoverage,
            );
            (
                rows[0][stored_edit::cell(Table::FootprintCoverage, "boundary_disposition")]
                    .as_i64()
                    .unwrap(),
                rows[0][stored_edit::cell(Table::FootprintCoverage, "boundary_reason")].as_i64(),
            )
        };
        assert_eq!(
            boundary(FootprintDisposition::Excluded(
                FootprintExclusion::NoInstance
            )),
            (3, Some(FootprintRefusal::ContradictoryOwnership.code())),
            "{name} against excluded {class:?}"
        );
        assert_eq!(
            boundary(FootprintDisposition::Represented),
            (1, None),
            "{name} against represented {class:?}"
        );
    }
}

/// A head without child rows carries its outcome in its own columns: the
/// budget triple, the capability label, or the message.
#[test]
fn semantic_ir_publication_round_trips_every_head_only_outcome() {
    use super::{PreparedSemanticIr, SemanticIrLoweringOutcome, SemanticIrPublicationOutcome};
    use crate::analyzer::semantic::{
        ContentIdentity, SemanticBudgetDimension, SemanticBudgetExceeded, SemanticCapability,
    };

    let budget = SemanticBudgetExceeded::new(SemanticBudgetDimension::ControlEdges, 7, 9);
    let cases = [
        (
            SemanticIrLoweringOutcome::ExceededBudget(budget),
            SemanticIrPublicationOutcome::ExceededBudget(budget),
        ),
        (
            SemanticIrLoweringOutcome::Unsupported(SemanticCapability::SwitchFacts),
            SemanticIrPublicationOutcome::Unsupported(SemanticCapability::SwitchFacts),
        ),
        (
            SemanticIrLoweringOutcome::Incomplete { label: "ambiguous" },
            SemanticIrPublicationOutcome::Incomplete("ambiguous".to_owned()),
        ),
        (
            SemanticIrLoweringOutcome::Error("lowering failed: caf\u{e9}".to_owned()),
            SemanticIrPublicationOutcome::Error("lowering failed: caf\u{e9}".to_owned()),
        ),
    ];
    let store = AnalyzerStore::open_ephemeral().unwrap();
    for (index, (outcome, expected)) in cases.into_iter().enumerate() {
        let content = ContentIdentity::hash_bytes(format!("head-only outcome {index}"));
        let prepared = PreparedSemanticIr::prepare(
            outcome,
            None,
            row_fixture::EPOCH,
            content,
            10 + index,
            Some(0),
        );
        assert_eq!(prepared.logical_rows(), 1, "{expected:?}");
        let (oid, blob_id) = row_fixture::insert(&store, &format!("outcome {index}"), &prepared);
        let publication = store
            .semantic_ir_publication(&brokk_bifrost_core::gitblob::BlobKey::unvaried(
                oid,
                row_fixture::LANG,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(publication.blob_id, blob_id);
        assert_eq!(publication.content, content);
        assert_eq!(publication.source_bytes, 10 + index);
        assert_eq!(publication.outcome, expected);
    }
}

#[test]
fn ordinary_body_uses_baseline_call_and_event_shapes() {
    use row_fixture::{fixture, insert, prepare};
    let fixture = fixture();
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (_, blob_id) = insert(&store, "ordinary baseline shape", &prepare(&fixture));
    let conn = store.conn.lock().unwrap();
    let mut statement = conn
        .prepare(
            "SELECT json(body) FROM semantic_ir_procedures WHERE blob_id=?1 ORDER BY procedure",
        )
        .unwrap();
    let bodies = statement
        .query_map([blob_id], |row| row.get::<_, String>(0))
        .unwrap();
    let body_tables = Table::of_place(super::stored::Place::Body);
    let calls = body_tables
        .iter()
        .position(|table| *table == Table::CallSites)
        .unwrap();
    let events = body_tables
        .iter()
        .position(|table| *table == Table::Events)
        .unwrap();
    let mut found_calls = 0;
    let mut found_events = 0;
    for body in bodies {
        let body: serde_json::Value = serde_json::from_str(&body.unwrap()).unwrap();
        let tables = body.as_array().unwrap();
        assert_eq!(
            tables.len(),
            body_tables.len(),
            "ordinary body has no extension"
        );
        for row in tables[calls].as_array().unwrap() {
            assert_eq!(row.as_array().unwrap().len(), 23);
            found_calls += 1;
        }
        for row in tables[events].as_array().unwrap() {
            assert_eq!(row.as_array().unwrap().len(), 16);
            found_events += 1;
        }
    }
    assert!(found_calls > 0 && found_events > 0);
}

#[test]
fn closed_call_dispositions_and_slot_ports_survive_cold_and_repeated_reads() {
    use super::codes::{CallableReferenceKindTag, RowCode, ValueKindTag};
    use crate::analyzer::model::{Language, LanguageDialect};
    use crate::analyzer::semantic::{
        AllocationId, ArgumentDomain, CallArgumentExpansion, CallContinuationKind,
        CallableReferenceKind, CallableTargetResolution, CallableValue, ClosedCallBuiltin,
        ClosedCallTransfer, ClosedCallTransferForm, ControlContinuation, EvidenceId,
        ProgramPointId, SemanticCallArgument, SemanticEffect, SemanticEvent, SemanticValueKind,
        SourceMappingId, ValueId,
    };
    use row_fixture::{fixture_for_language, insert_for_language, prepare};

    for form in [
        ClosedCallTransferForm::StoreArgument { slot: 2 },
        ClosedCallTransferForm::RemoveSlot { slot: 1, len: 3 },
    ] {
        let mut fixture = fixture_for_language(Language::Python);
        let (builtin, builtin_tag) = match form {
            ClosedCallTransferForm::StoreArgument { .. } => {
                (ClosedCallBuiltin::PythonListAppend, 0)
            }
            ClosedCallTransferForm::RemoveSlot { .. } => (ClosedCallBuiltin::PythonListPop, 1),
        };
        let procedure = &mut fixture.parts[0];
        let first_new = procedure.values.len() as u32;
        for id in [
            first_new,
            first_new + 1,
            first_new + 2,
            first_new + 3,
            first_new + 4,
            first_new + 5,
        ] {
            let mut value = procedure.values[0].clone();
            value.id = ValueId::new(id);
            value.kind = match id - first_new {
                1 => SemanticValueKind::Exception,
                2 => SemanticValueKind::Callable,
                5 => SemanticValueKind::UnsignedInteger(1),
                _ => SemanticValueKind::Temporary,
            };
            procedure.values.push(value);
        }
        procedure.allocations[1].result = ValueId::new(first_new + 3);
        let other_allocation = AllocationId::new(procedure.allocations.len() as u32);
        let mut other = procedure.allocations[1].clone();
        other.id = other_allocation;
        other.result = ValueId::new(first_new + 4);
        procedure.allocations.push(other);
        let call = &mut procedure.call_sites[0];
        let argument = if matches!(form, ClosedCallTransferForm::RemoveSlot { .. }) {
            ValueId::new(first_new + 5)
        } else {
            ValueId::new(1)
        };
        call.arguments = vec![SemanticCallArgument {
            value: argument,
            expansion: CallArgumentExpansion::Direct(ArgumentDomain::Positional),
            keyword: None,
        }]
        .into_boxed_slice();
        call.normal_results = Box::new([]);
        call.source = SourceMappingId::new(3);
        call.evidence = EvidenceId::new(3);
        call.callee = ValueId::new(first_new + 2);
        call.receiver = Some(ValueId::new(first_new + 3));
        call.result = Some(ValueId::new(first_new));
        call.thrown = Some(ValueId::new(first_new + 1));
        call.exceptional_continuation = ControlContinuation::Target(ProgramPointId::new(2));
        let certificate =
            ClosedCallTransfer::try_new(form, AllocationId::new(1), builtin, call).unwrap();
        let call_id = call.id;
        let callee = call.callee;
        let receiver = call.receiver;
        let source = call.source;
        let evidence = call.evidence;
        procedure
            .insert_certified_call(call_id, certificate)
            .unwrap();
        let events = &mut procedure.points[3].events;
        let mut updated = std::mem::take(events).into_vec();
        updated.retain(|event| !matches!(event.effect,
            SemanticEffect::CallContinuation { call_site, kind: CallContinuationKind::Normal } if call_site == call_id));
        let bound_ordinal = updated
            .iter()
            .position(|event| {
                matches!(event.effect,
            SemanticEffect::Invoke { call_site } if call_site == call_id)
            })
            .unwrap();
        updated.insert(
            bound_ordinal,
            SemanticEvent::new(
                SemanticEffect::CallableReference {
                    result: callee,
                    callable: CallableValue {
                        kind: CallableReferenceKind::BoundMethod,
                        targets: CallableTargetResolution::Unknown,
                        target_evidence: evidence,
                        bound_receiver: receiver,
                        environment: None,
                    },
                },
                source,
                evidence,
            ),
        );
        *events = updated.into_boxed_slice();
        for (point, effect) in [
            (
                1,
                SemanticEffect::Allocation {
                    allocation: AllocationId::new(1),
                },
            ),
            (
                1,
                SemanticEffect::Allocation {
                    allocation: other_allocation,
                },
            ),
            (
                2,
                SemanticEffect::CallContinuation {
                    call_site: call_id,
                    kind: CallContinuationKind::Exceptional,
                },
            ),
            (
                4,
                SemanticEffect::CallContinuation {
                    call_site: call_id,
                    kind: CallContinuationKind::Normal,
                },
            ),
        ] {
            let events = &mut procedure.points[point].events;
            let mut updated = std::mem::take(events).into_vec();
            updated.push(SemanticEvent::new(effect, source, evidence));
            *events = updated.into_boxed_slice();
        }
        crate::analyzer::semantic::validate_call_dispositions(procedure).unwrap();
        let (flow_point, flow_ordinal, flow_target) = procedure
            .points
            .iter()
            .find_map(|point| {
                point
                    .events
                    .iter()
                    .enumerate()
                    .find_map(|(ordinal, event)| match event.effect {
                        SemanticEffect::ValueFlow { target, .. } => {
                            Some((point.id, ordinal, target))
                        }
                        _ => None,
                    })
            })
            .expect("fixture contains a value-flow writer");
        let alternate = fixture.parts[0].clone();
        let record = crate::analyzer::semantic::CandidateRecord::same_call(&alternate, call_id);
        fixture.parts[0]
            .attach_candidate_macro_alternate(alternate, vec![record].into_boxed_slice());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("sparse-call.db");
        let cold_blob = {
            let store = AnalyzerStore::open_persistent(&path).unwrap();
            store
                .ensure_semantic_ir_producer_epoch("python", row_fixture::EPOCH)
                .unwrap();
            let prepared = prepare(&fixture);
            store.conn.execute_fixture(move |conn| {
                row_fixture::insert_rows_for_language(conn, "certified call", &prepared, "python").1
            })
        };
        {
            let store = AnalyzerStore::open_persistent(&path).unwrap();
            for _ in 0..2 {
                let decoded = store.read_semantic_ir(cold_blob, &fixture.scope).unwrap();
                assert_eq!(
                    decoded[0].certified_call(call_id),
                    fixture.parts[0].certified_call(call_id)
                );
            }
        }
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let (oid, blob_id) =
            insert_for_language(&store, "certified call", &prepare(&fixture), "python");
        for _ in 0..2 {
            let decoded = store.read_semantic_ir(blob_id, &fixture.scope).unwrap();
            assert_eq!(
                decoded[0].certified_call(call_id),
                fixture.parts[0].certified_call(call_id)
            );
            let flows = store
                .read_partial_flows(blob_id, decoded[0].id, &fixture.scope)
                .unwrap()
                .unwrap();
            assert_eq!(flows.ports, fixture.flows[0].ports);
            let selected = store
                .read_semantic_ir_procedure(blob_id, &fixture.scope, decoded[0].id)
                .unwrap();
            assert_eq!(
                selected.certified_call(call_id),
                fixture.parts[0].certified_call(call_id)
            );
        }
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python");
        let (observation, guarded) = store
            .semantic_ir_candidate_macro_alternate(&key, &fixture.scope, None)
            .unwrap();
        let super::SemanticIrHeadObservation::Present { row_digest, .. } = observation else {
            panic!("missing publication")
        };
        let brokk_bifrost_store_api::semantic_ir::GuardedBaseRead::Fresh((_, alternatives)) =
            guarded.unwrap()
        else {
            panic!("expected fresh base")
        };
        assert_eq!(
            alternatives[0].parts.certified_call(call_id),
            fixture.parts[0].certified_call(call_id)
        );
        let (_, guarded) = store
            .semantic_ir_candidate_macro_alternate(&key, &fixture.scope, Some(row_digest))
            .unwrap();
        let brokk_bifrost_store_api::semantic_ir::GuardedBaseRead::Reused(alternatives) =
            guarded.unwrap()
        else {
            panic!("expected reused base")
        };
        assert_eq!(
            alternatives[0].parts.certified_call(call_id),
            fixture.parts[0].certified_call(call_id)
        );
        let conn = store.conn.lock().unwrap();
        let mut wrong_language = fixture.scope.clone();
        wrong_language.language = LanguageDialect::Standard(Language::Rust);
        assert!(
            super::decode::read_and_decode(&conn, blob_id, &wrong_language)
                .unwrap_err()
                .is_corrupt()
        );
        let valid = match form {
            ClosedCallTransferForm::StoreArgument { slot } => {
                serde_json::json!([[0, 0, slot, 1, builtin_tag]])
            }
            ClosedCallTransferForm::RemoveSlot { slot, len } => {
                serde_json::json!([[1, 0, slot, len, 1, builtin_tag]])
            }
        };
        for bad in [
            serde_json::json!([]),
            serde_json::json!([[99, 0, 0, 1, 0]]),
            serde_json::json!([[0, 0, 0, 1]]),
            serde_json::json!([[0, 999, 0, 1, 0]]),
            serde_json::json!([[0, 0, 0, 1, 0], [1, 0, 0, 1, 1, 1]]),
            serde_json::json!([[2, 1, 0, 1], [0, 0, 0, 1, 0]]),
            serde_json::json!([[0, 0, false, 1, 0]]),
        ] {
            stored_edit::certificates(&conn, stored_edit::Side::Ordinary, blob_id, 0, Some(bad));
            assert!(
                super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
                    .unwrap_err()
                    .is_corrupt()
            );
            assert!(
                super::decode::read_one_procedure(&conn, blob_id, &fixture.scope, 0)
                    .unwrap_err()
                    .is_corrupt()
            );
        }
        stored_edit::certificates(&conn, stored_edit::Side::Ordinary, blob_id, 0, Some(valid));
        for bad_builtin in [
            serde_json::Value::Null,
            serde_json::json!(99),
            serde_json::json!(1 - builtin_tag),
        ] {
            stored_edit::set(
                &conn,
                stored_edit::Side::Ordinary,
                blob_id,
                0,
                Table::CallSites,
                &[("call_site", 0)],
                &[("disposition_builtin", bad_builtin)],
            );
            assert!(
                super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
                    .unwrap_err()
                    .is_corrupt()
            );
        }
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::CallSites,
            &[("call_site", 0)],
            &[("disposition_builtin", serde_json::json!(builtin_tag))],
        );
        let bound_key = &[("point", 3), ("ordinal", bound_ordinal as i64)];
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::Events,
            bound_key,
            &[("value_c", serde_json::json!(0))],
        );
        assert!(
            super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
                .unwrap_err()
                .is_corrupt()
        );
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::Events,
            bound_key,
            &[("value_c", serde_json::json!(receiver.unwrap().get()))],
        );
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::Events,
            bound_key,
            &[(
                "sub_kind",
                serde_json::json!(CallableReferenceKindTag::UnboundMethod.code()),
            )],
        );
        assert!(
            super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
                .unwrap_err()
                .is_corrupt()
        );
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::Events,
            bound_key,
            &[(
                "sub_kind",
                serde_json::json!(CallableReferenceKindTag::BoundMethod.code()),
            )],
        );
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::CallSites,
            &[("call_site", 0)],
            &[(
                "disposition_allocation",
                serde_json::json!(other_allocation.get()),
            )],
        );
        assert!(
            super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
                .unwrap_err()
                .is_corrupt()
        );
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::CallSites,
            &[("call_site", 0)],
            &[("disposition_allocation", serde_json::json!(1))],
        );
        let check_ordinary = |expected: &str| {
            let error = super::decode::read_and_decode(&conn, blob_id, &fixture.scope).unwrap_err();
            assert!(error.is_corrupt(), "{error:?}");
            assert!(error.to_string().contains(expected), "{error:?}");
        };
        let flow_key = &[
            ("point", i64::from(flow_point.get())),
            ("ordinal", flow_ordinal as i64),
        ];
        let callee_key = &[("value", i64::from(callee.get()))];
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::Values,
            callee_key,
            &[("kind", serde_json::json!(ValueKindTag::Temporary.code()))],
        );
        check_ordinary("closed call callee must be a callable value");
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::Values,
            callee_key,
            &[("kind", serde_json::json!(ValueKindTag::Callable.code()))],
        );
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::Events,
            flow_key,
            &[("value_b", serde_json::json!(callee.get()))],
        );
        check_ordinary("closed call callee must have exactly one definition");
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::Events,
            flow_key,
            &[("value_b", serde_json::json!(flow_target.get()))],
        );

        if matches!(form, ClosedCallTransferForm::RemoveSlot { .. }) {
            let bad_pop = "closed pop index must be the unmodified nonnegative integer of its slot";
            let call_key = &[("call_site", 0)];
            let argument_key = &[("value", i64::from(argument.get()))];
            // Slot zero is in range for len=3, but contradicts the written pop(1).
            stored_edit::set(
                &conn,
                stored_edit::Side::Ordinary,
                blob_id,
                0,
                Table::CallSites,
                call_key,
                &[("disposition_slot", serde_json::json!(0))],
            );
            check_ordinary(bad_pop);
            stored_edit::set(
                &conn,
                stored_edit::Side::Ordinary,
                blob_id,
                0,
                Table::CallSites,
                call_key,
                &[("disposition_slot", serde_json::json!(1))],
            );
            stored_edit::set(
                &conn,
                stored_edit::Side::Candidate,
                blob_id,
                0,
                Table::CallSites,
                call_key,
                &[("disposition_slot", serde_json::json!(0))],
            );
            let error = super::decode::read_guarded(&conn, blob_id, &fixture.scope)
                .err()
                .unwrap();
            assert!(
                error.is_corrupt() && error.to_string().contains(bad_pop),
                "{error:?}"
            );
            stored_edit::set(
                &conn,
                stored_edit::Side::Candidate,
                blob_id,
                0,
                Table::CallSites,
                call_key,
                &[("disposition_slot", serde_json::json!(1))],
            );
            stored_edit::set(
                &conn,
                stored_edit::Side::Ordinary,
                blob_id,
                0,
                Table::Values,
                argument_key,
                &[("magnitude", serde_json::json!("0"))],
            );
            check_ordinary(bad_pop);
            stored_edit::set(
                &conn,
                stored_edit::Side::Ordinary,
                blob_id,
                0,
                Table::Values,
                argument_key,
                &[("magnitude", serde_json::json!("1"))],
            );
            stored_edit::set(
                &conn,
                stored_edit::Side::Ordinary,
                blob_id,
                0,
                Table::Values,
                argument_key,
                &[
                    ("kind", serde_json::json!(ValueKindTag::Boolean.code())),
                    ("flag", serde_json::json!(1)),
                ],
            );
            check_ordinary(bad_pop);
            stored_edit::set(
                &conn,
                stored_edit::Side::Ordinary,
                blob_id,
                0,
                Table::Values,
                argument_key,
                &[
                    ("kind", serde_json::json!(ValueKindTag::Local.code())),
                    ("flag", serde_json::Value::Null),
                ],
            );
            check_ordinary(bad_pop);
            stored_edit::set(
                &conn,
                stored_edit::Side::Ordinary,
                blob_id,
                0,
                Table::Values,
                argument_key,
                &[(
                    "kind",
                    serde_json::json!(ValueKindTag::UnsignedInteger.code()),
                )],
            );
            stored_edit::set(
                &conn,
                stored_edit::Side::Ordinary,
                blob_id,
                0,
                Table::Events,
                flow_key,
                &[("value_b", serde_json::json!(argument.get()))],
            );
            check_ordinary(bad_pop);
            stored_edit::set(
                &conn,
                stored_edit::Side::Ordinary,
                blob_id,
                0,
                Table::Events,
                flow_key,
                &[("value_b", serde_json::json!(flow_target.get()))],
            );
        }
        stored_edit::set(
            &conn,
            stored_edit::Side::Candidate,
            blob_id,
            0,
            Table::CallSites,
            &[("call_site", 0)],
            &[("disposition_slot", serde_json::json!(99))],
        );
        assert!(
            super::decode::read_guarded(&conn, blob_id, &fixture.scope)
                .err()
                .unwrap()
                .is_corrupt()
        );
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::Values,
            &[("value", i64::from(first_new))],
            &[("kind", serde_json::json!(ValueKindTag::Local.code()))],
        );
        assert!(
            super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
                .unwrap_err()
                .is_corrupt()
        );
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::Values,
            &[("value", i64::from(first_new))],
            &[("kind", serde_json::json!(ValueKindTag::Temporary.code()))],
        );
        stored_edit::set(
            &conn,
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::CallSites,
            &[("call_site", 0)],
            &[("disposition_allocation", serde_json::json!(999))],
        );
        drop(conn);
        assert!(
            store
                .read_semantic_ir(blob_id, &fixture.scope)
                .unwrap_err()
                .is_corrupt()
        );
    }
}

#[test]
fn indexed_write_certificates_round_trip_and_reject_corruption() {
    use crate::analyzer::model::Language;
    use crate::analyzer::semantic::{
        AllocationId, CallSiteId, CandidateRecord, CertifiedIndexedWrite, EvidenceId,
        IndexedLocationIdentity, MemoryLocationId, MemoryLocationKind, SemanticEffect,
        SemanticEvent, SemanticValueKind, SourceMappingId, ValueId,
    };
    use row_fixture::{fixture_for_language, insert_for_language, prepare};
    use serde_json::json;

    let mut fixture = fixture_for_language(Language::Python);
    let parts = &mut fixture.parts[0];
    let first_new = parts.values.len() as u32;
    for id in [first_new, first_new + 1] {
        let mut value = parts.values[0].clone();
        value.id = ValueId::new(id);
        value.kind = SemanticValueKind::Temporary;
        parts.values.push(value);
    }
    parts.values[10].kind = SemanticValueKind::UnsignedInteger(0);
    let source = SourceMappingId::new(3);
    let evidence = EvidenceId::new(3);
    parts.allocations[1].result = ValueId::new(first_new);
    parts.allocations[1].source = source;
    parts.allocations[1].evidence = evidence;
    let other_allocation = AllocationId::new(parts.allocations.len() as u32);
    let mut other = parts.allocations[1].clone();
    other.id = other_allocation;
    other.result = ValueId::new(first_new + 1);
    parts.allocations.push(other);
    let location = MemoryLocationId::new(3);
    parts.memory_locations[3].kind = MemoryLocationKind::Index {
        base: ValueId::new(first_new),
        index: Some(ValueId::new(10)),
        constant_index: Some(0),
        identity: IndexedLocationIdentity::Element,
    };
    parts.memory_locations[3].source = source;
    parts.memory_locations[3].evidence = evidence;
    let events = &mut parts.points[1].events;
    let mut updated = std::mem::take(events).into_vec();
    let ordinal = updated
        .iter()
        .position(|event| {
            matches!(event.effect,
        SemanticEffect::MemoryStore { location: found, .. } if found == location)
        })
        .unwrap();
    updated[ordinal].source = source;
    updated[ordinal].evidence = evidence;
    for allocation in [AllocationId::new(1), other_allocation] {
        updated.push(SemanticEvent::new(
            SemanticEffect::Allocation { allocation },
            source,
            evidence,
        ));
    }
    *events = updated.into_boxed_slice();
    let certificate =
        CertifiedIndexedWrite::try_new(&parts.memory_locations[3], &parts.allocations[1], 0)
            .unwrap();
    parts.insert_certified_indexed_write(certificate).unwrap();
    crate::analyzer::semantic::validate_certified_indexed_writes(parts).unwrap();
    let alternate = fixture.parts[0].clone();
    let record = CandidateRecord::same_call(&alternate, CallSiteId::new(0));
    fixture.parts[0].attach_candidate_macro_alternate(alternate, vec![record].into_boxed_slice());
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("sparse-write.db");
    let cold_blob = {
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        store
            .ensure_semantic_ir_producer_epoch("python", row_fixture::EPOCH)
            .unwrap();
        let prepared = prepare(&fixture);
        store.conn.execute_fixture(move |conn| {
            row_fixture::insert_rows_for_language(
                conn,
                "certified indexed store",
                &prepared,
                "python",
            )
            .1
        })
    };
    {
        let store = AnalyzerStore::open_persistent(&path).unwrap();
        for _ in 0..2 {
            let decoded = store.read_semantic_ir(cold_blob, &fixture.scope).unwrap();
            assert_eq!(
                decoded[0].certified_indexed_writes(),
                std::slice::from_ref(&certificate)
            );
        }
    }
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (_, blob_id) = insert_for_language(
        &store,
        "certified indexed store",
        &prepare(&fixture),
        "python",
    );
    for _ in 0..2 {
        let decoded = store.read_semantic_ir(blob_id, &fixture.scope).unwrap();
        assert_eq!(
            decoded[0].certified_indexed_writes(),
            std::slice::from_ref(&certificate)
        );
    }
    let conn = store.conn.lock().unwrap();
    let guarded = super::decode::read_guarded(&conn, blob_id, &fixture.scope).unwrap();
    assert_eq!(guarded[0].parts.certified_indexed_writes(), &[certificate]);
    let valid = json!([[2, 3, 0, 1]]);
    for bad in [
        json!([]),                                  // present but empty
        json!([[9, 3, 0, 1]]),                      // unknown tag
        json!([[2, 3, 0]]),                         // missing allocation
        json!([[2, 3, 0, null]]),                   // non-integer allocation
        json!([[2, 3, 0, 999]]),                    // dangling allocation
        json!([[2, 3, 0, other_allocation.get()]]), // wrong origin
        json!([[2, 3, 1, 1]]),                      // mismatched index
        json!([[2, 3, u64::from(u32::MAX) + 1, 1]]),
        json!([[2, 999, 0, 1]]),             // dangling location
        json!([[2, 3, 0, 1], [2, 3, 0, 1]]), // duplicate occurrence
    ] {
        stored_edit::certificates(&conn, stored_edit::Side::Ordinary, blob_id, 0, Some(bad));
        assert!(
            super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
                .unwrap_err()
                .is_corrupt()
        );
        assert!(
            super::decode::read_one_procedure(&conn, blob_id, &fixture.scope, 0)
                .unwrap_err()
                .is_corrupt()
        );
    }
    stored_edit::certificates(
        &conn,
        stored_edit::Side::Ordinary,
        blob_id,
        0,
        Some(valid.clone()),
    );
    // A non-store event cannot witness this certificate.
    use super::codes::{EffectTag, RowCode};
    let key = &[("point", 1), ("ordinal", ordinal as i64)];
    stored_edit::set(
        &conn,
        stored_edit::Side::Ordinary,
        blob_id,
        0,
        Table::Events,
        key,
        &[("effect", json!(EffectTag::MemoryLoad.code()))],
    );
    assert!(
        super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
            .unwrap_err()
            .is_corrupt()
    );
    stored_edit::set(
        &conn,
        stored_edit::Side::Ordinary,
        blob_id,
        0,
        Table::Events,
        key,
        &[("effect", json!(EffectTag::MemoryStore.code()))],
    );
    stored_edit::set(
        &conn,
        stored_edit::Side::Ordinary,
        blob_id,
        0,
        Table::Values,
        &[("value", 10)],
        &[("magnitude", json!("1"))],
    );
    assert!(
        super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
            .unwrap_err()
            .is_corrupt()
    );
    stored_edit::set(
        &conn,
        stored_edit::Side::Ordinary,
        blob_id,
        0,
        Table::Values,
        &[("value", 10)],
        &[("magnitude", json!("0"))],
    );
    // Index zero is a certificate, while no extension is an ordinary write.
    stored_edit::certificates(&conn, stored_edit::Side::Ordinary, blob_id, 0, None);
    let ordinary = super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
        .unwrap()
        .unwrap();
    assert!(ordinary[0].certified_indexed_writes().is_empty());
    stored_edit::certificates(
        &conn,
        stored_edit::Side::Candidate,
        blob_id,
        0,
        Some(json!([[2, 3, 0]])),
    );
    assert!(
        super::decode::read_guarded(&conn, blob_id, &fixture.scope)
            .err()
            .unwrap()
            .is_corrupt()
    );
}

/// Which reader a corruption case runs.
#[derive(Debug, Clone, Copy)]
enum CorruptedRead {
    Ir,
    PartialFlows(u32),
}

/// One way to damage the stored IR of a blob.
enum Damage {
    /// Set cells of the one stored row of `table` that matches `key`.
    Cell(
        u32,
        Table,
        &'static [(&'static str, i64)],
        Vec<(&'static str, serde_json::Value)>,
    ),
    /// Set cells of the first stored row of `table` whose `column` is not NULL.
    CellWhere(
        u32,
        Table,
        &'static str,
        Vec<(&'static str, serde_json::Value)>,
    ),
    /// Set cells of the one row of a blob-wide arena that matches `key`.
    IdentityCell(
        Table,
        &'static [(&'static str, i64)],
        Vec<(&'static str, serde_json::Value)>,
    ),
    /// Rewrite the stored rows of `table` with `edit`.
    Edit(u32, Table, fn(&mut Vec<serde_json::Value>)),
    /// Delete the one stored row of `table` that matches `key`.
    Delete(u32, Table, &'static [(&'static str, i64)]),
    /// Append a stored row (the cells after `procedure`).
    Insert(u32, Table, serde_json::Value),
    /// Delete the one row of a blob-wide arena that matches `key`.
    DeleteIdentity(Table, &'static [(&'static str, i64)]),
    /// A statement over the publication or procedure header columns; `{blob}`
    /// stands for the blob id.
    Sql(&'static str),
}

/// Stored rows that the encoder never writes do not decode to wrong
/// procedures: every reader returns a typed corruption error that names the
/// table, the blob, the row's key and the column or the broken invariant, and
/// none panics. `{blob}` in an expected message stands for the blob id.
#[test]
fn semantic_ir_decoder_rejects_corrupted_rows_by_naming_the_row() {
    use crate::analyzer::semantic::ProcedureId;
    use row_fixture::{fixture, insert, prepare};
    use serde_json::{Value as Json, json};

    let mut cases: Vec<(&str, CorruptedRead, Damage, &[&str])> = vec![
        (
            "a legacy head with no decoded reservation size",
            CorruptedRead::Ir,
            Damage::Sql(
                "UPDATE semantic_ir_publications SET decoded_reservation_bytes = NULL WHERE blob_id = {blob}",
            ),
            &["semantic IR blob {blob}: missing decoded reservation size"],
        ),
        (
            "a legacy head with no construction peak",
            CorruptedRead::Ir,
            Damage::Sql(
                "UPDATE semantic_ir_publications SET construction_peak = NULL WHERE blob_id = {blob}",
            ),
            &["semantic IR blob {blob}: missing construction peak"],
        ),
        (
            "missing call cell",
            CorruptedRead::Ir,
            Damage::Edit(0, Table::CallSites, |rows| {
                rows[0].as_array_mut().unwrap().pop();
            }),
            &["semantic_ir_call_sites", "cells"],
        ),
        (
            "receiver slot without a valid phase",
            CorruptedRead::PartialFlows(0),
            Damage::Cell(
                0,
                Table::PartialPorts,
                &[("port", 16)],
                vec![("root", json!(2))],
            ),
            &["semantic_ir_ports", "valid phase"],
        ),
        (
            "receiver slot with unexpected selector payload",
            CorruptedRead::PartialFlows(0),
            Damage::Cell(
                0,
                Table::PartialPorts,
                &[("port", 16)],
                vec![("tail", json!(0))],
            ),
            &["semantic_ir_ports", "unexpected selectors or tail"],
        ),
        (
            "receiver slot outside the certificate bound",
            CorruptedRead::PartialFlows(0),
            Damage::Cell(
                0,
                Table::PartialPorts,
                &[("port", 16)],
                vec![("b", json!(64))],
            ),
            &["semantic_ir_ports", "outside the supported bound"],
        ),
        (
            "a guarded candidate with a missing linked gap",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::GuardedPatternProjections,
                &[("ordinal", 0)],
                vec![("gap", json!(999))],
            ),
            &["guarded_pattern_projections row 0 gap names gap 999 of"],
        ),
        (
            "a guarded candidate with a wrong linked point or binder",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::GuardedPatternProjections,
                &[("ordinal", 0)],
                vec![("gap", json!(0))],
            ),
            &[
                "semantic_ir_guarded_pattern_projections",
                "invalid unevaluated pattern projection 0",
            ],
        ),
        (
            "a guarded candidate with a unrelated co-located linked gap",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::GuardedPatternProjections,
                &[("ordinal", 0)],
                vec![("gap", json!(2))],
            ),
            &[
                "semantic_ir_guarded_pattern_projections",
                "invalid unevaluated pattern projection 0",
            ],
        ),
        (
            "a guarded candidate with a mismatched path length",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::GuardedPatternProjections,
                &[("ordinal", 0)],
                vec![("path_len", json!(3))],
            ),
            &["semantic_ir_guarded_pattern_steps", "is incomplete"],
        ),
        (
            "a guarded path with a non-dense step",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::GuardedPatternSteps,
                &[("candidate", 0), ("step", 1)],
                vec![("step", json!(2))],
            ),
            &[
                "semantic_ir_guarded_pattern_steps",
                "expected the dense id 1",
            ],
        ),
        (
            "a value id that skips one",
            CorruptedRead::Ir,
            Damage::Delete(0, Table::Values, &[("value", 3)]),
            &[
                "semantic_ir_values row of blob {blob} with key [0, 4] does not decode: column value is 4; expected the dense id 3",
            ],
        ),
        (
            "a locator table that lost a row",
            CorruptedRead::Ir,
            Damage::DeleteIdentity(Table::Locators, &[("locator", 1)]),
            &[
                "semantic_ir_locators row of blob {blob} with key [2] does not decode: column locator is 2; expected the dense id 1",
            ],
        ),
        (
            "a value whose kind lost its payload",
            CorruptedRead::Ir,
            Damage::Cell(0, Table::Values, &[("value", 9)], vec![("kind", json!(9))]),
            &[
                "semantic_ir_values row of blob {blob} with key [0, 9] does not decode: column magnitude is NULL but the row's variant requires it",
            ],
        ),
        (
            "a malformed decimal magnitude",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::Values,
                &[("value", 10)],
                vec![("magnitude", json!("12x"))],
            ),
            &[
                "semantic_ir_values row of blob {blob} with key [0, 10] does not decode: column magnitude is not a u128 magnitude",
            ],
        ),
        (
            "an id beyond u32",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::Allocations,
                &[("allocation", 0)],
                vec![("point", json!(4_294_967_296_i64))],
            ),
            &[
                "semantic_ir_allocations row of blob {blob} with key [0, 0] does not decode: column point is not a u32",
            ],
        ),
        (
            "a cell of the wrong JSON type",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::Allocations,
                &[("allocation", 0)],
                vec![("point", json!("x"))],
            ),
            &[
                "semantic_ir_allocations row of blob {blob} with key [0, 0] does not decode: column point is not an integer",
            ],
        ),
        (
            "a missing text",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::Values,
                &[("value", 18)],
                vec![("text", json!(999))],
            ),
            &[
                "semantic_ir_values row of blob {blob} with key [0, 18] does not decode: names missing text 999",
            ],
        ),
        (
            "a member selection whose name text is missing",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::CallSites,
                &[("call_site", 0)],
                vec![("member", json!(999))],
            ),
            &[
                "semantic_ir_call_sites row of blob {blob} with key [0, 0] does not decode: names missing text 999",
            ],
        ),
        (
            "a missing locator",
            CorruptedRead::Ir,
            Damage::Sql(
                "UPDATE semantic_ir_procedures SET locator = 999 WHERE blob_id = {blob} AND procedure = 1",
            ),
            &[
                "semantic_ir_procedures row of blob {blob} with key [1] does not decode: names missing locator 999",
            ],
        ),
        (
            "an unknown procedure kind",
            CorruptedRead::Ir,
            Damage::Sql(
                "UPDATE semantic_ir_procedures SET kind = 99 WHERE blob_id = {blob} AND procedure = 1",
            ),
            &[
                "semantic_ir_procedures row of blob {blob} with key [1] does not decode: column kind holds 99, not a ",
            ],
        ),
        (
            "a target group claimed twice",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::CallSites,
                &[("call_site", 4)],
                vec![("targets", json!(0))],
            ),
            &[
                "semantic_ir_call_sites row of blob {blob} with key [0, 4] does not decode: takes target group 0 a second time",
            ],
        ),
        (
            "a target group nobody claims",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::CallSites,
                &[("call_site", 5)],
                vec![("target_resolution", json!(2)), ("targets", Json::Null)],
            ),
            &["semantic IR blob {blob}: procedure 0 has unclaimed target groups"],
        ),
        (
            "a proven resolution with three candidates",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::CallSites,
                &[("call_site", 1)],
                vec![("target_resolution", json!(0))],
            ),
            &[
                "semantic_ir_call_sites row of blob {blob} with key [0, 1] does not decode: proves 3 targets",
            ],
        ),
        (
            "a side row for no event",
            CorruptedRead::Ir,
            Damage::Insert(
                0,
                Table::EventTransfers,
                json!([4, 0, 0, null, 0, null, null]),
            ),
            &[
                "semantic IR blob {blob}: semantic_ir_event_transfers has rows for no matching event",
            ],
        ),
        (
            "an event whose side row is gone",
            CorruptedRead::Ir,
            Damage::Delete(0, Table::EventOffsets, &[("negative", 1)]),
            &[
                "semantic_ir_events row of blob {blob} with key [0, 0, ",
                "] does not decode: has no offset row",
            ],
        ),
        (
            "half of a guard arm",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::GuardFacts,
                &[("guard", 0)],
                vec![("true_kind", Json::Null)],
            ),
            &[
                "semantic_ir_guard_facts row of blob {blob} with key [0, 0] does not decode: column true_target holds half of a guard arm",
            ],
        ),
        (
            "a code outside its enumeration",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::GuardFacts,
                &[("guard", 0)],
                vec![("false_kind", json!(99))],
            ),
            &[
                "semantic_ir_guard_facts row of blob {blob} with key [0, 0] does not decode: column false_kind holds 99, not a ",
            ],
        ),
        (
            "a partial gap budget",
            CorruptedRead::Ir,
            Damage::Cell(
                0,
                Table::Gaps,
                &[("gap", 1)],
                vec![("budget_limit", Json::Null)],
            ),
            &[
                "semantic_ir_gaps row of blob {blob} with key [0, 1] does not decode: column budget_dimension holds a partial budget",
            ],
        ),
        (
            "a head that counts another number of procedures",
            CorruptedRead::Ir,
            Damage::Sql(
                "UPDATE semantic_ir_publications SET procedure_count = 6 WHERE blob_id = {blob}",
            ),
            &["semantic IR blob {blob}: head counts 6 procedures"],
        ),
        (
            "a head of other content",
            CorruptedRead::Ir,
            Damage::Sql(
                "UPDATE semantic_ir_publications SET content_digest = zeroblob(32) WHERE blob_id = {blob}",
            ),
            &["semantic IR blob {blob}: rows are read for another content"],
        ),
        (
            "a head still building",
            CorruptedRead::Ir,
            Damage::Sql(
                "UPDATE semantic_ir_publications SET publication_state = 'building' WHERE blob_id = {blob}",
            ),
            &[
                "semantic IR blob {blob}: rows are read but the head has outcome 0 in state building",
            ],
        ),
        (
            "an unknown Go builtin",
            CorruptedRead::Ir,
            Damage::Sql(
                "UPDATE semantic_ir_publications SET go_predeclared_builtins = jsonb('[\"append\",\"nope\"]') WHERE blob_id = {blob}",
            ),
            &["semantic IR blob {blob}: stores unknown Go builtin \"nope\""],
        ),
        (
            "a heap port rooted at itself",
            CorruptedRead::PartialFlows(0),
            Damage::Cell(
                0,
                Table::PartialPorts,
                &[("port", 11)],
                vec![("root", json!(11))],
            ),
            &[
                "semantic_ir_ports row of blob {blob} with key [0, 11] does not decode: is a heap port whose root is not an earlier port",
            ],
        ),
        (
            "a heap selector token of the wrong shape",
            CorruptedRead::PartialFlows(0),
            Damage::Cell(
                0,
                Table::PartialPorts,
                &[("port", 11)],
                vec![("selectors", json!([[4, 1]]))],
            ),
            &[
                "semantic_ir_ports row of blob {blob} with key [0, 11] does not decode: has the selector token (4, Some(1))",
            ],
        ),
        (
            "a partial-flow head that counts another number of ports",
            CorruptedRead::PartialFlows(0),
            Damage::Cell(
                0,
                Table::PartialFlowHeads,
                &[],
                vec![("port_count", json!(2))],
            ),
            &["semantic IR partial-flow head of blob {blob} procedure 0 counts 2 ports"],
        ),
        (
            "stored partial flows without a head",
            CorruptedRead::PartialFlows(0),
            Damage::Edit(0, Table::PartialFlowHeads, |rows| rows.clear()),
            &["procedure 0 stored flows without a head"],
        ),
        (
            "an error head without its message",
            CorruptedRead::PartialFlows(2),
            Damage::Cell(
                2,
                Table::PartialFlowHeads,
                &[],
                vec![("detail", Json::Null)],
            ),
            &[
                "semantic IR partial-flow head of blob {blob} procedure 2 is an error without a message",
            ],
        ),
        (
            "a truncated head with text",
            CorruptedRead::PartialFlows(3),
            Damage::Cell(3, Table::PartialFlowHeads, &[], vec![("detail", json!(0))]),
            &[
                "semantic IR partial-flow head of blob {blob} procedure 3 carries text it cannot have",
            ],
        ),
    ];

    cases.extend(dangling_reference_cases());

    let fixture = fixture();
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut accepted = Vec::new();
    for (index, (name, read, damage, expected)) in cases.iter().enumerate() {
        let (_, blob_id) = insert(&store, &format!("corruption {index}"), &prepared);
        let blob = blob_id.to_string();
        {
            let conn = store.conn.lock().unwrap();
            let side = stored_edit::Side::Ordinary;
            match damage {
                Damage::Cell(procedure, table, key, values) => {
                    stored_edit::set(&conn, side, blob_id, *procedure, *table, key, values);
                }
                Damage::CellWhere(procedure, table, column, values) => {
                    stored_edit::edit(&conn, side, blob_id, *procedure, *table, |rows| {
                        let found = rows
                            .iter()
                            .position(|row| !row[stored_edit::cell(*table, column)].is_null())
                            .unwrap_or_else(|| panic!("{name}: no {table:?} row has {column}"));
                        for (cell, value) in values {
                            rows[found][stored_edit::cell(*table, cell)] = value.clone();
                        }
                    });
                }
                Damage::IdentityCell(table, key, values) => {
                    stored_edit::edit_identity(&conn, side, blob_id, *table, |rows| {
                        let found = stored_edit::matching(*table, rows, key);
                        assert_eq!(found.len(), 1, "{name}");
                        for (cell, value) in values {
                            rows[found[0]][stored_edit::cell(*table, cell)] = value.clone();
                        }
                    });
                }
                Damage::Edit(procedure, table, edit) => {
                    stored_edit::edit(&conn, side, blob_id, *procedure, *table, edit);
                }
                Damage::Delete(procedure, table, key) => {
                    stored_edit::delete(&conn, side, blob_id, *procedure, *table, key);
                }
                Damage::Insert(procedure, table, row) => {
                    stored_edit::edit(&conn, side, blob_id, *procedure, *table, |rows| {
                        rows.push(row.clone());
                    });
                }
                Damage::DeleteIdentity(table, key) => {
                    stored_edit::edit_identity(&conn, side, blob_id, *table, |rows| {
                        let found = stored_edit::matching(*table, rows, key);
                        assert_eq!(found.len(), 1, "{name}");
                        rows.remove(found[0]);
                    });
                }
                Damage::Sql(statement) => {
                    assert_eq!(
                        conn.execute(&statement.replace("{blob}", &blob), [])
                            .unwrap(),
                        1,
                        "{name}: the corruption must change one row"
                    );
                }
            }
        }
        let outcome = match read {
            CorruptedRead::Ir => store.read_semantic_ir(blob_id, &fixture.scope).map(drop),
            CorruptedRead::PartialFlows(procedure) => store
                .read_partial_flows(blob_id, ProcedureId::new(*procedure), &fixture.scope)
                .map(drop),
        };
        let Err(error) = outcome else {
            accepted.push(*name);
            continue;
        };
        assert!(error.is_corrupt(), "{name}: {error:?}");
        let message = error.to_string();
        for fragment in *expected {
            let fragment = fragment.replace("{blob}", &blob);
            assert!(
                message.contains(&fragment),
                "{name}: the error {message:?} does not contain {fragment:?}"
            );
        }
    }
    assert!(
        accepted.is_empty(),
        "the decoder accepted corrupted rows: {accepted:?}"
    );
}

type CorruptionCase = (&'static str, CorruptedRead, Damage, &'static [&'static str]);

/// Ids that name no row of the arena they index, tags outside their
/// enumeration and a duplicated guarded gap. The relational schema refused
/// the dangling ids with foreign keys; the decoder is the only check now
/// (#15587 M3b), for the ordinary rows and the partial flows.
fn dangling_reference_cases() -> Vec<CorruptionCase> {
    use CorruptedRead::{Ir, PartialFlows};
    use serde_json::json;

    /// The first row of `table` of procedure 0 whose `column` is set, with
    /// `values` written over it.
    fn first(
        name: &'static str,
        table: Table,
        column: &'static str,
        values: Vec<(&'static str, serde_json::Value)>,
        expected: &'static [&'static str],
    ) -> CorruptionCase {
        (
            name,
            Ir,
            Damage::CellWhere(0, table, column, values),
            expected,
        )
    }

    let bad = json!(9999);
    let mut cases = vec![
        // Ids of the procedure arenas.
        first(
            "a receiver place naming a missing memory location",
            Table::CallSites,
            "call_site",
            vec![
                ("member", json!(0)),
                ("receiver_place_kind", json!(1)),
                ("receiver_place_locator", serde_json::Value::Null),
                ("receiver_place_location", bad.clone()),
            ],
            &[
                "call_sites row ",
                "receiver_place_location names memory location 9999 of",
            ],
        ),
        first(
            "a call site at a missing point",
            Table::CallSites,
            "call_site",
            vec![("point", bad.clone())],
            &["call_sites row ", "point names point 9999 of"],
        ),
        first(
            "a call site with a missing callee value",
            Table::CallSites,
            "call_site",
            vec![("callee", bad.clone())],
            &["call_sites row ", "callee names value 9999 of"],
        ),
        first(
            "a call site continuing at a missing point",
            Table::CallSites,
            "call_site",
            vec![
                ("normal_continuation", json!(0)),
                ("normal_target", bad.clone()),
            ],
            &["call_sites row ", "normal_target names point 9999 of"],
        ),
        first(
            "a call site with a target on an absent continuation",
            Table::CallSites,
            "call_site",
            vec![
                ("normal_continuation", json!(1)),
                ("normal_target", json!(0)),
            ],
            &[
                "call_sites row ",
                "has a target its continuation tag does not allow",
            ],
        ),
        first(
            "a call argument of a missing value",
            Table::CallArguments,
            "value",
            vec![("value", bad.clone())],
            &["call_arguments row ", "value names value 9999 of"],
        ),
        first(
            "a callable target naming a missing procedure",
            Table::CallableTargets,
            "local_procedure",
            vec![("local_procedure", bad.clone())],
            &["names procedure 9999 of"],
        ),
        first(
            "an allocation of a missing value",
            Table::Allocations,
            "allocation",
            vec![("result", bad.clone())],
            &["allocations row ", "result names value 9999 of"],
        ),
        first(
            "a memory location based on a missing value",
            Table::MemoryLocations,
            "base",
            vec![("base", bad.clone())],
            &["memory_locations row ", "base names value 9999 of"],
        ),
        first(
            "a capture environment that is no allocation",
            Table::Captures,
            "point",
            vec![("environment", bad.clone())],
            &["captures row ", "environment names allocation 9999 of"],
        ),
        first(
            "evidence of a missing source mapping",
            Table::Evidence,
            "sources",
            vec![("sources", json!([9999]))],
            &["evidence row ", "sources names source mapping 9999 of"],
        ),
        first(
            "a statement entry at a missing point",
            Table::StatementEntries,
            "point",
            vec![("point", bad.clone())],
            &["statement_entries row ", "point names point 9999 of"],
        ),
        first(
            "a loop header at a missing point",
            Table::LoopSites,
            "header",
            vec![("header", bad.clone())],
            &["loop_sites row ", "header names point 9999 of"],
        ),
        first(
            "a gap at a missing point",
            Table::Gaps,
            "point",
            vec![("point", bad.clone())],
            &["gaps row ", "point names point 9999 of"],
        ),
        first(
            "a gap with missing evidence",
            Table::Gaps,
            "point",
            vec![("evidence", bad.clone())],
            &["gaps row ", "evidence names evidence 9999 of"],
        ),
        first(
            "a block listing a missing point",
            Table::Blocks,
            "points",
            vec![("points", json!([9999]))],
            &["blocks row ", "points names point 9999 of"],
        ),
        first(
            "a point in a missing block",
            Table::Points,
            "block",
            vec![("block", bad.clone())],
            &["points row ", "block names block 9999 of"],
        ),
        first(
            "a control edge to a missing point",
            Table::ControlEdges,
            "target_point",
            vec![("target_point", bad.clone())],
            &["control_edges row ", "target_point names point 9999 of"],
        ),
        first(
            "a guard arm at a missing point",
            Table::GuardFacts,
            "true_target",
            vec![("true_target", bad.clone())],
            &["guard_facts row ", "true_target names point 9999 of"],
        ),
        first(
            "a guard operand that is no value",
            Table::GuardFacts,
            "operand_a",
            vec![("operand_a", bad.clone())],
            &["guard_facts row ", "operand_a names value 9999 of"],
        ),
        first(
            "a switch case on a missing value",
            Table::SwitchCases,
            "value",
            vec![("value", bad.clone())],
            &["switch_facts row ", "value names value 9999 of"],
        ),
        first(
            "a drop of a missing memory location",
            Table::Drops,
            "place_location",
            vec![("place_location", bad.clone())],
            &["drops row ", "place_location names memory location 9999 of"],
        ),
        first(
            "a move-out from a missing value",
            Table::MoveOuts,
            "source_value",
            vec![("source_value", bad.clone())],
            &["move_outs row ", "source_value names value 9999 of"],
        ),
        first(
            "a scope end at a missing point",
            Table::ScopeEnds,
            "at_point",
            vec![("at_point", bad.clone())],
            &["scope_ends row ", "point names point 9999 of"],
        ),
        first(
            "a pointer alias of a missing origin",
            Table::PointerAliases,
            "origin",
            vec![("origin", bad.clone())],
            &[
                "pointer_aliases row ",
                "origin names pointer origin 9999 of",
            ],
        ),
        first(
            "a pointer access through a missing value",
            Table::PointerAccesses,
            "pointer",
            vec![("pointer", bad.clone())],
            &["pointer_accesses row ", "pointer names value 9999 of"],
        ),
        first(
            "an invalidation of a missing origin",
            Table::PointerInvalidations,
            "target_origin",
            vec![("target_origin", bad.clone())],
            &["pointer_invalidations row ", "names pointer origin 9999 of"],
        ),
        first(
            "an incomplete fact about a missing value",
            Table::IncompleteFacts,
            "value",
            vec![("value", bad.clone())],
            &["incomplete_facts row ", "subject names value 9999 of"],
        ),
        first(
            "a receiver type fact of a missing call site",
            Table::ReceiverTypeFacts,
            "member",
            vec![("call_site", bad.clone())],
            &[
                "receiver_type_facts row ",
                "call_site names call site 9999 of",
            ],
        ),
        // Ids of the events.
        first(
            "an allocation event of a missing allocation",
            Table::Events,
            "allocation",
            vec![("allocation", bad.clone())],
            &["events row ", "names allocation 9999 of"],
        ),
        first(
            "a memory event at a missing location",
            Table::Events,
            "location",
            vec![("location", bad.clone())],
            &["events row ", "location names memory location 9999 of"],
        ),
        first(
            "an invocation of a missing call site",
            Table::Events,
            "call_site",
            vec![("call_site", bad.clone())],
            &["events row ", "call_site names call site 9999 of"],
        ),
        first(
            "a capture binding of a missing capture",
            Table::Events,
            "capture",
            vec![("capture", bad.clone())],
            &["events row ", "capture names capture 9999 of"],
        ),
        first(
            "a gap event of a missing gap",
            Table::Events,
            "gap",
            vec![("gap", bad.clone())],
            &["events row ", "gap names gap 9999 of"],
        ),
        first(
            "a resume of a missing suspend point",
            Table::Events,
            "suspend_point",
            vec![("suspend_point", bad.clone())],
            &["events row ", "suspend_point names point 9999 of"],
        ),
        first(
            "an assignment to a missing value",
            Table::Events,
            "value_a",
            vec![("value_a", bad.clone())],
            &["events row ", "value_a names value 9999 of"],
        ),
        (
            "a procedure with a missing lexical parent",
            Ir,
            Damage::Sql(
                "UPDATE semantic_ir_procedures SET lexical_parent = 9999 WHERE blob_id = {blob} AND procedure = 1",
            ),
            &["procedures row 1 lexical_parent names procedure 9999 of"],
        ),
        (
            "a procedure with a missing source mapping",
            Ir,
            Damage::Sql(
                "UPDATE semantic_ir_procedures SET source = 9999 WHERE blob_id = {blob} AND procedure = 1",
            ),
            &["procedures row 1 source names source mapping 9999 of"],
        ),
        // Ids of the blob-wide arenas.
        (
            "a declaration segment naming a missing text",
            Ir,
            Damage::IdentityCell(
                Table::DeclarationSegments,
                &[("declaration", 0), ("ordinal", 0)],
                vec![("name", json!(99999))],
            ),
            &["names missing text 99999"],
        ),
        (
            "a locator in a missing declaration",
            Ir,
            Damage::IdentityCell(
                Table::Locators,
                &[("locator", 0)],
                vec![("declaration", json!(99999))],
            ),
            &["column declaration names a missing declaration"],
        ),
        (
            "a locator in a negative declaration",
            Ir,
            Damage::IdentityCell(
                Table::Locators,
                &[("locator", 0)],
                vec![("declaration", json!(-1))],
            ),
            &["column declaration names a missing declaration"],
        ),
        (
            "a locator with a missing path text",
            Ir,
            Damage::IdentityCell(
                Table::Locators,
                &[("locator", 0)],
                vec![("path", json!(99999))],
            ),
            &["names missing text 99999"],
        ),
        (
            "a heap selector naming a missing locator",
            PartialFlows(0),
            Damage::Cell(
                0,
                Table::PartialPorts,
                &[("port", 11)],
                vec![("selectors", json!([[0, 99999]]))],
            ),
            &["names missing locator 99999"],
        ),
        (
            "a flow to a missing port",
            PartialFlows(0),
            Damage::CellWhere(
                0,
                Table::PartialFlows,
                "from_port",
                vec![("to_port", json!(9999))],
            ),
            &["names missing port 9999"],
        ),
        (
            "two flows with the same endpoints",
            PartialFlows(0),
            Damage::Edit(0, Table::PartialFlows, |rows| {
                let cell = |name| stored_edit::cell(Table::PartialFlows, name);
                assert!(rows.len() >= 2, "the fixture procedure stores two flows");
                for name in ["from_port", "to_port"] {
                    rows[1][cell(name)] = rows[0][cell(name)].clone();
                }
            }),
            &["repeats the flow from port"],
        ),
        (
            "two event transfers with the same key",
            Ir,
            Damage::Edit(0, Table::EventTransfers, |rows| {
                let cell = |name| stored_edit::cell(Table::EventTransfers, name);
                assert!(
                    rows.len() >= 2,
                    "the fixture procedure stores two event transfers"
                );
                for name in ["point", "ordinal"] {
                    rows[1][cell(name)] = rows[0][cell(name)].clone();
                }
            }),
            &[
                "semantic_ir_event_transfers",
                "repeats the transfer for point",
            ],
        ),
        (
            "two event offsets with the same key",
            Ir,
            Damage::Edit(0, Table::EventOffsets, |rows| {
                let cell = |name| stored_edit::cell(Table::EventOffsets, name);
                assert!(
                    rows.len() >= 2,
                    "the fixture procedure stores two event offsets"
                );
                for name in ["point", "ordinal"] {
                    rows[1][cell(name)] = rows[0][cell(name)].clone();
                }
            }),
            &["semantic_ir_event_offsets", "repeats the offset for point"],
        ),
        (
            "two event callables with the same key",
            Ir,
            Damage::Edit(0, Table::EventCallables, |rows| {
                let cell = |name| stored_edit::cell(Table::EventCallables, name);
                assert!(
                    rows.len() >= 2,
                    "the fixture procedure stores two event callables"
                );
                for name in ["point", "ordinal"] {
                    rows[1][cell(name)] = rows[0][cell(name)].clone();
                }
            }),
            &[
                "semantic_ir_event_callables",
                "repeats the callable row for point",
            ],
        ),
        (
            "two event synchronizations with the same key",
            Ir,
            Damage::Edit(0, Table::EventSynchronizations, |rows| {
                let cell = |name| stored_edit::cell(Table::EventSynchronizations, name);
                assert!(
                    rows.len() >= 2,
                    "the fixture procedure stores two event synchronizations"
                );
                for name in ["point", "ordinal"] {
                    rows[1][cell(name)] = rows[0][cell(name)].clone();
                }
            }),
            &[
                "semantic_ir_event_synchronizations",
                "repeats the synchronization for point",
            ],
        ),
        (
            "two event async suspends with the same key",
            Ir,
            Damage::Edit(0, Table::EventAsyncSuspends, |rows| {
                let cell = |name| stored_edit::cell(Table::EventAsyncSuspends, name);
                assert!(
                    rows.len() >= 2,
                    "the fixture procedure stores two event async suspends"
                );
                for name in ["point", "ordinal"] {
                    rows[1][cell(name)] = rows[0][cell(name)].clone();
                }
            }),
            &[
                "semantic_ir_event_async_suspends",
                "repeats the async suspend for point",
            ],
        ),
        (
            "two receiver type facts for the same call site",
            Ir,
            Damage::Edit(0, Table::ReceiverTypeFacts, |rows| {
                let cell = |name| stored_edit::cell(Table::ReceiverTypeFacts, name);
                assert!(
                    rows.len() >= 2,
                    "the fixture procedure stores two receiver type facts"
                );
                rows[1][cell("call_site")] = rows[0][cell("call_site")].clone();
            }),
            &[
                "semantic_ir_receiver_type_facts",
                "repeats the receiver type fact of call site",
            ],
        ),
        (
            "a guarded gap linked to two candidates",
            Ir,
            Damage::Edit(0, Table::GuardedPatternProjections, |rows| {
                let cell = |name| stored_edit::cell(Table::GuardedPatternProjections, name);
                for row in rows.iter_mut() {
                    row[cell("gap")] = json!(0);
                }
                if rows.len() == 1 {
                    let mut copy = rows[0].clone();
                    copy[cell("ordinal")] = json!(1);
                    rows.push(copy);
                }
            }),
            &["links gap 0 twice"],
        ),
    ];

    // Tags outside their enumeration fail closed, whichever table holds them.
    let tags: [(&'static str, CorruptedRead, Damage, &'static [&'static str]); 14] = [
        (
            "a value of an unknown kind",
            Ir,
            Damage::Cell(0, Table::Values, &[("value", 0)], vec![("kind", json!(99))]),
            &["column kind holds 99"],
        ),
        (
            "a locator of an unknown role",
            Ir,
            Damage::IdentityCell(
                Table::Locators,
                &[("locator", 0)],
                vec![("role", json!(99))],
            ),
            &["column role holds 99"],
        ),
        (
            "a declaration segment of an unknown kind",
            Ir,
            Damage::IdentityCell(
                Table::DeclarationSegments,
                &[("declaration", 0), ("ordinal", 0)],
                vec![("kind", json!(99))],
            ),
            &["column kind holds 99"],
        ),
        (
            "a call site of an unknown resolution",
            Ir,
            Damage::Cell(
                0,
                Table::CallSites,
                &[("call_site", 0)],
                vec![("target_resolution", json!(99))],
            ),
            &["column target_resolution holds 99"],
        ),
        first(
            "an event of an unknown effect",
            Table::Events,
            "effect",
            vec![("effect", json!(99))],
            &["column effect holds 99"],
        ),
        first(
            "a control edge of an unknown kind",
            Table::ControlEdges,
            "kind",
            vec![("kind", json!(99))],
            &["column kind holds 99"],
        ),
        first(
            "evidence of an unknown proof",
            Table::Evidence,
            "proof",
            vec![("proof", json!(99))],
            &["column proof holds 99"],
        ),
        first(
            "a capture of an unknown mode",
            Table::Captures,
            "mode",
            vec![("mode", json!(99))],
            &["column mode holds 99"],
        ),
        first(
            "a memory location of an unknown kind",
            Table::MemoryLocations,
            "kind",
            vec![("kind", json!(99))],
            &["column kind holds 99"],
        ),
        first(
            "a gap of an unknown subject",
            Table::Gaps,
            "subject",
            vec![("subject", json!(99))],
            &["unknown gap subject"],
        ),
        first(
            "a gap of an unknown capability",
            Table::Gaps,
            "capability",
            vec![("capability", json!(99))],
            &["column capability holds 99"],
        ),
        first(
            "a drop of an unknown behavior",
            Table::Drops,
            "behavior",
            vec![("behavior", json!(99))],
            &["column behavior holds 99"],
        ),
        (
            "a partial-flow port of an unknown kind",
            PartialFlows(0),
            Damage::Cell(
                0,
                Table::PartialPorts,
                &[("port", 0)],
                vec![("kind", json!(99))],
            ),
            &["column kind holds 99"],
        ),
        (
            "a partial-flow head of an unknown outcome",
            PartialFlows(0),
            Damage::Cell(
                0,
                Table::PartialFlowHeads,
                &[],
                vec![("outcome", json!(99))],
            ),
            &["has outcome 99"],
        ),
    ];
    cases.extend(tags);
    cases
}

/// A stored value that is not valid for its place is an error at the boundary,
/// before any row is decoded; it never panics.
#[test]
fn semantic_ir_decoder_returns_errors_for_malformed_stored_json() {
    use row_fixture::{fixture, insert, prepare};

    // Each statement runs on a fresh blob; `{blob}` is the blob id.
    let statements = [
        "UPDATE semantic_ir_procedures SET body = jsonb('{\"not\":\"an array\"}') WHERE blob_id = {blob} AND procedure = 0",
        "UPDATE semantic_ir_procedures SET body = jsonb('[]') WHERE blob_id = {blob} AND procedure = 0",
        "UPDATE semantic_ir_procedures SET body = jsonb('[1]') WHERE blob_id = {blob} AND procedure = 0",
        "UPDATE semantic_ir_procedures SET body = jsonb(json_set(json(body), '$[1][0]', json('[1]'))) WHERE blob_id = {blob} AND procedure = 0",
        "UPDATE semantic_ir_publications SET texts = jsonb('\"text\"') WHERE blob_id = {blob}",
        "UPDATE semantic_ir_publications SET locators = jsonb('[[1]]') WHERE blob_id = {blob}",
        "UPDATE semantic_ir_publications SET declaration_segments = jsonb('[[\"x\"]]') WHERE blob_id = {blob}",
    ];
    let fixture = fixture();
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    for (index, statement) in statements.iter().enumerate() {
        let (_, blob_id) = insert(&store, &format!("malformed json {index}"), &prepared);
        let changed = store
            .conn
            .lock()
            .unwrap()
            .execute(&statement.replace("{blob}", &blob_id.to_string()), [])
            .unwrap();
        assert_eq!(changed, 1, "{statement}");
        let error = store
            .read_semantic_ir(blob_id, &fixture.scope)
            .expect_err(statement);
        assert!(error.is_corrupt(), "{statement}: {error:?}");
        let error = store.read_semantic_ir_procedure(
            blob_id,
            &fixture.scope,
            crate::analyzer::semantic::ProcedureId::new(0),
        );
        // The identity arenas and procedure 0's body are read for a one-procedure read as well.
        assert!(
            error.as_ref().is_err_and(|error| error.is_corrupt()),
            "{statement}: {error:?}"
        );
    }
}

/// A complete scoped claim is independent of the full-footprint claim; all
/// eight child classes and the separate source boundary must be present.
#[test]
fn call_control_coverage_reader_requires_complete_scoped_publication() {
    use super::{StoredFootprintCoverage, StoredFootprintRefusal};
    use crate::analyzer::semantic::ProcedureId;
    use row_fixture::{fixture, insert, prepare};
    use serde_json::json;
    use stored_edit::Side::Ordinary;

    let mut fixture = fixture();
    for procedure in &mut fixture.parts[..4] {
        procedure.call_control_coverage.source_boundary = Ok(());
        procedure.call_control_coverage.admission = Ok(());
    }
    let prepared = prepare(&fixture);
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, blob_id) = insert(&store, "scoped call control", &prepared);
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
    {
        let conn = store.conn.lock().unwrap();
        stored_edit::edit(
            &conn,
            Ordinary,
            blob_id,
            1,
            Table::CallControlCoverage,
            |rows| rows.clear(),
        );
        stored_edit::set(
            &conn,
            Ordinary,
            blob_id,
            2,
            Table::CallControlCoverage,
            &[],
            &[("contract_version", json!(2))],
        );
        stored_edit::delete(
            &conn,
            Ordinary,
            blob_id,
            3,
            Table::CallControlClasses,
            &[("class", 8)],
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0
        );
    }
    let read = |id| {
        store
            .read_call_control_coverage(&key, fixture.scope.content, ProcedureId::new(id))
            .unwrap()
    };
    assert!(matches!(read(0), StoredFootprintCoverage::Admitted { .. }));
    {
        let conn = store.conn.lock().unwrap();
        stored_edit::edit(
            &conn,
            Ordinary,
            blob_id,
            0,
            Table::CallControlObligations,
            |rows| rows.clear(),
        );
    }
    assert_eq!(
        read(0),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage)
    );
    assert_eq!(
        read(1),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::CoverageUnavailable)
    );
    assert_eq!(
        read(2),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::OldContract)
    );
    assert_eq!(
        read(3),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::MissingClass)
    );
    {
        let conn = store.conn.lock().unwrap();
        stored_edit::set(
            &conn,
            Ordinary,
            blob_id,
            0,
            Table::CallControlCoverage,
            &[],
            &[("source_boundary", json!(3)), ("source_reason", json!(5))],
        );
    }
    assert_eq!(
        read(0),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage)
    );
}

/// Exercise the shared typed decoder with a sparse guarded procedure ID and
/// populated child rows, retaining references to ordinary procedures. Guarded
/// alternates store no partial flows (#10379), so none are copied.
#[test]
fn guarded_semantic_ir_sparse_typed_rows_round_trip() {
    use row_fixture::{fixture, insert, prepare};
    use serde_json::json;
    use stored_edit::Side::Candidate;
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut fixture = fixture();
    // Retain a non-null omitted-projection obligation in the candidate namespace.
    let mut projection_gap = fixture.parts[0].gaps[2].clone();
    projection_gap.id = crate::analyzer::semantic::SemanticGapId::new(
        u32::try_from(fixture.parts[0].gaps.len()).unwrap(),
    );
    projection_gap.kind = crate::analyzer::semantic::SemanticGapKind::Unsupported;
    projection_gap.discharge = crate::analyzer::semantic::SemanticGapDischarge::None;
    fixture.parts[0].guarded_pattern_projections[0].gap = Some(projection_gap.id);
    let mut events = std::mem::take(&mut fixture.parts[0].points[2].events).into_vec();
    events.push(crate::analyzer::semantic::SemanticEvent::new(
        crate::analyzer::semantic::SemanticEffect::Gap {
            gap: projection_gap.id,
        },
        projection_gap.source,
        projection_gap.evidence,
    ));
    fixture.parts[0].points[2].events = events.into_boxed_slice();
    fixture.parts[0].gaps.push(projection_gap);
    let (_, blob_id) = insert(&store, "guarded sparse rows", &prepare(&fixture));
    let conn = store.conn.lock().unwrap();
    let mut expected = super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
        .unwrap()
        .unwrap()
        .remove(0);
    expected.id = crate::analyzer::semantic::ProcedureId::new(7);
    expected.go_predeclared_builtin_assumptions.clear();
    // Copy ordinary procedure 0 under the sparse id 7: the candidate side keeps
    // its own copies of the arenas, the header and the body, and nothing else.
    conn.execute(
        "INSERT INTO candidate_macro_semantic_ir_publications
           (blob_id, texts, declaration_segments, locators)
         SELECT blob_id, texts, declaration_segments, locators
           FROM semantic_ir_publications WHERE blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO candidate_macro_semantic_ir_procedures
           (blob_id, procedure, locator, lexical_parent, kind, is_async, is_generator,
            is_static, is_synthetic, invocation, dispatch_extensibility, call_boundary,
            receiver_binding, construction_return, source, evidence, has_declared_results, body)
         SELECT blob_id, 7, locator, lexical_parent, kind, is_async, is_generator,
                is_static, is_synthetic, invocation, dispatch_extensibility, call_boundary,
                receiver_binding, construction_return, source, evidence, has_declared_results, body
           FROM semantic_ir_procedures WHERE blob_id = ?1 AND procedure = 0",
        [blob_id],
    )
    .unwrap();
    let record = crate::analyzer::semantic::CandidateRecord::same_call(
        &fixture.parts[0],
        crate::analyzer::semantic::CallSiteId::new(0),
    );
    conn.execute(
        "INSERT INTO candidate_macro_semantic_ir_candidates VALUES (?1, 7, ?2, ?3, 0, 'call', 0)",
        rusqlite::params![blob_id, record.anchor.start_byte, record.anchor.end_byte],
    )
    .unwrap();
    assert_eq!(
        super::decode::read_and_decode(&conn, blob_id, &fixture.scope)
            .unwrap()
            .unwrap()[0]
            .gaps,
        fixture.parts[0].gaps,
    );
    let mut decoded = super::decode::read_guarded(&conn, blob_id, &fixture.scope).unwrap();
    assert_eq!(decoded.len(), 1);
    let decoded = decoded.remove(0);
    assert_eq!(format!("{:?}", expected), format!("{:?}", decoded.parts));
    assert_eq!(decoded.candidates, vec![record]);
    for side in [stored_edit::Side::Ordinary, Candidate] {
        let gaps = stored_edit::read(
            &conn,
            side,
            blob_id,
            if matches!(side, stored_edit::Side::Ordinary) {
                0
            } else {
                7
            },
            Table::Gaps,
        );
        let subject = stored_edit::cell(Table::Gaps, "subject");
        assert_eq!(
            gaps.iter()
                .filter(|row| row[subject].as_i64() == Some(8))
                .count(),
            3,
            "retains compact segment rows"
        );
    }
    for mutation in [
        &[("subject", json!(99))][..],
        &[("subject", json!(0)), ("segment_head", json!(0))],
        &[("segment_head", json!(99))],
        &[("segment_head", json!(0)), ("segment_stop", json!(1))],
        &[
            ("segment_head", serde_json::Value::Null),
            ("segment_stop", json!(0)),
        ],
    ] {
        conn.execute_batch("SAVEPOINT damage").unwrap();
        stored_edit::set(
            &conn,
            Candidate,
            blob_id,
            7,
            Table::Gaps,
            &[("gap", 8)],
            mutation,
        );
        assert!(
            super::decode::read_guarded(&conn, blob_id, &fixture.scope)
                .err()
                .expect("damaged candidate gaps must fail")
                .is_corrupt(),
            "{mutation:?}"
        );
        conn.execute_batch("ROLLBACK TO damage; RELEASE damage")
            .unwrap();
    }

    // The candidate side checks the ids of its rows as the ordinary side does,
    // and the candidate records name calls of the alternate that exist.
    conn.execute_batch("SAVEPOINT damage").unwrap();
    stored_edit::set(
        &conn,
        Candidate,
        blob_id,
        7,
        Table::CallSites,
        &[("call_site", 0)],
        &[("callee", json!(9999))],
    );
    let error = super::decode::read_guarded(&conn, blob_id, &fixture.scope)
        .err()
        .expect("a dangling candidate id must fail");
    assert!(error.is_corrupt(), "{error:?}");
    assert!(
        error.to_string().contains("callee names value 9999 of"),
        "{error}"
    );
    conn.execute_batch("ROLLBACK TO damage; RELEASE damage")
        .unwrap();
    conn.execute_batch("SAVEPOINT damage").unwrap();
    conn.execute(
        "UPDATE candidate_macro_semantic_ir_candidates SET alternate_call = 999 WHERE blob_id = ?1",
        [blob_id],
    )
    .unwrap();
    let error = super::decode::read_guarded(&conn, blob_id, &fixture.scope)
        .err()
        .expect("a candidate realized by a missing call must fail");
    assert!(error.is_corrupt(), "{error:?}");
    assert!(
        error.to_string().contains("missing call site 999"),
        "{error}"
    );
    conn.execute_batch("ROLLBACK TO damage; RELEASE damage")
        .unwrap();
}

#[test]
fn semantic_ir_base_decoder_rejects_sparse_procedure_heads() {
    use row_fixture::{fixture, insert, prepare};
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let fixture = fixture();
    let (_, blob) = insert(&store, "sparse base head", &prepare(&fixture));
    let conn = store.conn.lock().unwrap();
    // Simulate on-disk corruption without allowing foreign keys to repair it.
    conn.pragma_update(None, "foreign_keys", false).unwrap();
    assert_eq!(
        conn.execute(
            "UPDATE semantic_ir_procedures SET procedure = 99 WHERE blob_id = ?1 AND procedure = 3",
            [blob],
        )
        .unwrap(),
        1
    );
    for selected in [None, Some(0)] {
        let error = match selected {
            None => super::decode::read_and_decode(&conn, blob, &fixture.scope).map(drop),
            Some(id) => {
                super::decode::read_one_procedure(&conn, blob, &fixture.scope, id).map(drop)
            }
        }
        .expect_err("base head must be dense");
        assert!(error.is_corrupt(), "{error:?}");
        assert!(
            error.to_string().contains("expected the dense id 3"),
            "{error}"
        );
    }
}

/// Guard every Rust source file, including macro arguments and local constants.
/// The allowlist names operations, rather than granting whole codec files access.
#[test]
fn candidate_macro_rows_have_one_guarded_reader() {
    use syn::visit::Visit;
    struct Audit {
        file: String,
        function: String,
        violations: Vec<String>,
    }
    impl Audit {
        fn check(&mut self, reference: &str) {
            if !(reference.contains("candidate_macro_semantic_ir_")
                || reference.contains("candidate_macro_")
                || reference == "candidate_spec"
                || reference == "read_guarded")
            {
                return;
            }
            let codec = self.file.ends_with("/store/semantic_ir/mod.rs");
            // Test-only publication audits enumerate physical tables and
            // compare raw rows; they never decode candidate IR for answers.
            // `derived_rows` is the enumerator over the module-level list.
            let publication_audit = (self
                .file
                .ends_with("/store/derived_publication_test_support.rs")
                && matches!(self.function.as_str(), "" | "derived_rows")
                && reference.starts_with("candidate_macro_semantic_ir_")
                && reference
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_'))
                || (self
                    .file
                    .ends_with("/tests/suite_persistence/source_preserving_producer_upgrade.rs")
                    && self.function == "rust_producer_upgrades_preserve_source"
                    && reference == "candidate_macro_semantic_ir_candidates");
            // The parity fixture compares the bytes of two completed writes.
            let staged_candidate_parity = self.file.ends_with(
                "/bifrost-tools/src/engine_tests/rust_analyzer_store_semantic_ir_tests.rs",
            ) && self.function
                == "parse_time_candidate_publication_matches_legacy_cells_and_seal"
                && matches!(
                    reference,
                    "candidate_macro_semantic_ir_publications"
                        | "candidate_macro_semantic_ir_procedures"
                        | "candidate_macro_semantic_ir_candidates"
                );
            let allowed = publication_audit
                || staged_candidate_parity
                || (codec && self.function == "candidate_census"
                    && matches!(reference, "candidate_spec" | "candidate_macro_semantic_ir_candidates"))
                || (codec
                    && matches!(
                        self.function.as_str(),
                        "prepare"
                            | "logical_rows"
                            | "logical_columns"
                            | "insert_semantic_ir_tx"
                            | "sealed_publication_digest"
                    ))
                // The decoder names the guarded relations once, in `Layout`, and
                // reads them through `read_guarded` alone.
                || (self.file.ends_with("/store/semantic_ir/decode.rs")
                    && matches!(
                        self.function.as_str(),
                        "read_guarded" | "spec" | "relations" | "logical_rows"
                    ))
                // The measurement harness counts the stored rows of both sides.
                || (self.file.ends_with("/store/semantic_ir/measure.rs")
                    && matches!(
                        self.function.as_str(),
                        "ir_bytes" | "blob_row_counts" | "measure_semantic_ir_storage"
                    ))
                || (self.file.ends_with("/store/semantic_ir/tests.rs")
                    && matches!(
                        self.function.as_str(),
                        "guarded_semantic_ir_sparse_typed_rows_round_trip"
                            | "indexed_write_certificates_round_trip_and_reject_corruption"
                            | "closed_call_dispositions_and_slot_ports_survive_cold_and_repeated_reads"
                            | "candidate_macro_rows_have_one_guarded_reader"
                            | "candidate_macro_rows_cascade_with_publication_deletion"
                            | "candidate_macro_ir_shares_no_row_or_arena_with_ordinary_ir"
                            | "semantic_ir_rows_round_trip_every_table_and_variant"
                            | "publication_failure_rolls_back_all_relations"
                            | "procedures"
                            | "publications"
                    ))
                || (self.file.ends_with("/store/semantic_ir/mod.rs")
                    && matches!(
                        self.function.as_str(),
                        "semantic_ir_candidate_macro_alternate"
                            | "semantic_ir_candidate_macro_presence"
                    ));
            if !allowed {
                self.violations
                    .push(format!("{}::{}: {reference}", self.file, self.function));
            }
        }
    }
    impl<'ast> Visit<'ast> for Audit {
        fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
            let previous = std::mem::replace(&mut self.function, item.sig.ident.to_string());
            // The audit's own strings describe its access policy.
            if item.sig.ident != "candidate_macro_rows_have_one_guarded_reader" {
                syn::visit::visit_item_fn(self, item);
            }
            self.function = previous;
        }
        fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
            let previous = std::mem::replace(&mut self.function, item.sig.ident.to_string());
            syn::visit::visit_impl_item_fn(self, item);
            self.function = previous;
        }
        fn visit_ident(&mut self, ident: &'ast syn::Ident) {
            let name = ident.to_string();
            if name == "candidate_spec" || name == "read_guarded" {
                self.check(&name);
            }
        }
        fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
            if literal.value().contains("candidate_macro_semantic_ir_") {
                self.check(&literal.value());
            }
        }
        fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
            if self.file.ends_with("/store/semantic_ir/mod.rs")
                && item.mac.path.is_ident("macro_rules")
                && item.ident.as_ref().is_some_and(|ident| ident == "tables")
            {
                return;
            }
            syn::visit::visit_item_macro(self, item);
        }
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            use syn::parse::Parser;
            if let Ok(args) =
                syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                    .parse2(mac.tokens.clone())
            {
                for arg in &args {
                    self.visit_expr(arg);
                }
            } else {
                // Non-expression macros cannot conceal a table name or accessor.
                let tokens = mac.tokens.to_string();
                for marker in [
                    "candidate_macro_semantic_ir_",
                    "candidate_spec",
                    "read_guarded",
                ] {
                    if tokens.contains(marker) {
                        self.check(marker);
                    }
                }
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let repository = root.parent().unwrap();
    let mut pending = ["crates", "src", "tests", "examples", "benches", "scripts"]
        .into_iter()
        .map(|directory| repository.join(directory))
        .filter(|directory| directory.is_dir())
        .collect::<Vec<_>>();
    let mut audit = Audit {
        file: String::new(),
        function: String::new(),
        violations: Vec::new(),
    };
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                // Fixture projects are inputs, not linked application/test code.
                if path.file_name().is_none_or(|name| name != "fixtures") {
                    pending.push(path);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                audit.file = path.to_string_lossy().replace('\\', "/");
                audit
                    .visit_file(&syn::parse_file(&std::fs::read_to_string(path).unwrap()).unwrap());
            }
        }
    }
    assert!(
        audit.violations.is_empty(),
        "unauthorized guarded row access: {:?}",
        audit.violations
    );
    audit.file = "crates/bifrost-store/src/analyzer/store/semantic_ir/decode.rs".into();
    for forbidden in [
        "fn second_reader() { let rows = Table::candidate_spec; }",
        "fn second_reader() { let rows = read_guarded; }",
        "fn second_reader() { const SQL: &str = \"SELECT * FROM candidate_macro_semantic_ir_calls\"; }",
    ] {
        audit.violations.clear();
        audit.visit_file(&syn::parse_file(forbidden).unwrap());
        assert!(!audit.violations.is_empty(), "audit missed {forbidden}");
    }
}

#[test]
fn candidate_macro_rows_cascade_with_publication_deletion() {
    use super::SemanticIrLoweringOutcome;
    use crate::analyzer::semantic::CallSiteId;
    use row_fixture::{EPOCH, fixture, insert};

    let mut fixture = fixture();
    let source_sites = fixture.parts[0].program_point_sources.len();
    let alternate = fixture.parts[0].clone();
    let record =
        crate::analyzer::semantic::CandidateRecord::same_call(&alternate, CallSiteId::new(0));
    fixture.parts[0].attach_candidate_macro_alternate(alternate, vec![record].into_boxed_slice());
    let prepared = super::PreparedSemanticIr::prepare(
        SemanticIrLoweringOutcome::Complete {
            parts: fixture.parts,
        },
        Some(&fixture.flows),
        EPOCH,
        fixture.scope.content,
        row_fixture::SOURCE_BYTES,
        Some(0),
    );
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (_, blob_id) = insert(&store, "candidate macro publication cascade", &prepared);

    let conn = store.conn.lock().unwrap();
    // The guarded relations are exactly the three candidate tables, and the
    // blob-wide arenas of the candidate side are not the ordinary ones.
    let tables = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'candidate_macro_%' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        tables,
        [
            "candidate_macro_semantic_ir_candidates",
            "candidate_macro_semantic_ir_procedures",
            "candidate_macro_semantic_ir_publications",
        ]
    );
    assert_eq!(
        tables.iter().map(String::as_str).collect::<Vec<_>>(),
        super::GUARDED_ROW_RELATIONS
    );
    let counts = tables
        .iter()
        .map(|table| {
            let count = conn
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE blob_id=?1"),
                    [blob_id],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap();
            (table, count)
        })
        .collect::<Vec<_>>();
    assert!(counts.iter().all(|(_, count)| *count > 0), "{counts:?}");
    assert_eq!(
        super::logical_rows(&conn, "candidate_macro_semantic_ir_program_point_sources")
            .unwrap()
            .len(),
        source_sites
    );

    conn.execute(
        "DELETE FROM semantic_ir_publications WHERE blob_id=?1",
        [blob_id],
    )
    .unwrap();
    for table in tables
        .iter()
        .map(String::as_str)
        .chain(["semantic_ir_procedures"])
    {
        let count = conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE blob_id=?1"),
                [blob_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        assert_eq!(count, 0, "{table} retains rows after publication deletion");
    }
    drop(conn);
    let (_, blob_id) = insert(&store, "candidate macro blob cascade", &prepared);
    let conn = store.conn.lock().unwrap();
    let _cascade = crate::analyzer::store::sealed_families::CascadeDelete::new(&conn);
    conn.execute("DELETE FROM blobs WHERE id=?1", [blob_id])
        .unwrap();
    for table in ["semantic_ir_publications", "semantic_ir_procedures"]
        .into_iter()
        .chain(tables.iter().map(String::as_str))
    {
        let count: i64 = conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE blob_id=?1"),
                [blob_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "{table} retains rows after blob deletion");
    }
}

/// Candidate-macro IR is isolated from the ordinary IR (#15587 M3b): the two
/// sides store their own texts, declaration segments and locators; no
/// ordinary table references a candidate table; a candidate table references
/// only candidate tables and the ordinary head, which owns the blob's
/// lifetime; and losing either side's rows leaves the other side decodable.
#[test]
fn candidate_macro_ir_shares_no_row_or_arena_with_ordinary_ir() {
    use super::SemanticIrLoweringOutcome;
    use crate::analyzer::semantic::CallSiteId;
    use row_fixture::{EPOCH, fixture, insert};

    let mut fixture = fixture();
    let alternate = fixture.parts[0].clone();
    let record =
        crate::analyzer::semantic::CandidateRecord::same_call(&alternate, CallSiteId::new(0));
    fixture.parts[0].attach_candidate_macro_alternate(alternate, vec![record].into_boxed_slice());
    let scope = fixture.scope.clone();
    let prepared = super::PreparedSemanticIr::prepare(
        SemanticIrLoweringOutcome::Complete {
            parts: fixture.parts,
        },
        Some(&fixture.flows),
        EPOCH,
        fixture.scope.content,
        row_fixture::SOURCE_BYTES,
        Some(0),
    );
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, blob_id) = insert(&store, "candidate isolation", &prepared);
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
    // The candidate side round-trips through its own arenas under the same seal.
    let (observation, guarded) = store
        .semantic_ir_candidate_macro_alternate(&key, &scope, None)
        .unwrap();
    assert!(matches!(
        observation,
        super::SemanticIrHeadObservation::Present { .. }
    ));
    let brokk_bifrost_store_api::semantic_ir::GuardedBaseRead::Fresh((base, guarded)) =
        guarded.expect("a sealed publication decodes")
    else {
        panic!("a read without a resident base decodes the base afresh");
    };
    assert_eq!(base.len(), 5);
    assert_eq!(guarded.len(), 1);
    assert_eq!(guarded[0].candidates, vec![record]);
    {
        let conn = store.conn.lock().unwrap();
        let references = |table: &str| -> Vec<String> {
            conn.prepare(
                r#"SELECT DISTINCT "table" FROM pragma_foreign_key_list(?1) ORDER BY "table""#,
            )
            .unwrap()
            .query_map([table], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        };
        for ordinary in [
            "semantic_ir_producer_epochs",
            "semantic_ir_publications",
            "semantic_ir_procedures",
        ] {
            assert!(
                references(ordinary)
                    .iter()
                    .all(|parent| !parent.starts_with("candidate_macro_")),
                "{ordinary} references a candidate table"
            );
        }
        assert_eq!(
            references("candidate_macro_semantic_ir_publications"),
            ["semantic_ir_publications"]
        );
        assert_eq!(
            references("candidate_macro_semantic_ir_procedures"),
            ["candidate_macro_semantic_ir_publications"]
        );
        assert_eq!(
            references("candidate_macro_semantic_ir_candidates"),
            ["candidate_macro_semantic_ir_procedures"]
        );
        // Each side owns its arenas: changing the candidate's text arena does
        // not change the ordinary one.
        stored_edit::edit_identity(
            &conn,
            stored_edit::Side::Candidate,
            blob_id,
            Table::Texts,
            |rows| rows[0][1] = serde_json::json!("candidate-only text"),
        );
        let ordinary_texts: String = conn
            .query_row(
                "SELECT json(texts) FROM semantic_ir_publications WHERE blob_id = ?1",
                [blob_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!ordinary_texts.contains("candidate-only text"));
    }
    // Without the candidate rows the ordinary IR decodes unchanged and the
    // guarded reader finds no alternates; the digest then refuses the guarded
    // read, because the sealed rows changed.
    {
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM candidate_macro_semantic_ir_publications WHERE blob_id = ?1",
            [blob_id],
        )
        .unwrap();
    }
    let (_, ordinary) = store
        .read_semantic_ir_with_observation(&key, &scope)
        .unwrap();
    assert_eq!(ordinary.unwrap().len(), 5);
    let guarded = store.semantic_ir_candidate_macro_alternate(&key, &scope, None);
    assert!(
        guarded.as_ref().is_err_and(|error| error.is_corrupt()),
        "guarded read must fail corrupt, got ok={}",
        guarded.is_ok()
    );
}

/// Dispatch metadata is a stored scalar; unspecified producers keep NULL.
#[test]
fn call_target_dispatch_rows_preserve_explicit_kinds_and_legacy_null() {
    use crate::analyzer::semantic::CallTargetDispatch;
    use row_fixture::{fixture, insert, prepare};
    for dispatch in [
        CallTargetDispatch::Unspecified,
        CallTargetDispatch::Static,
        CallTargetDispatch::Special,
        CallTargetDispatch::Virtual,
        CallTargetDispatch::Interface,
    ] {
        let mut fixture = fixture();
        fixture.parts[0].gaps[5].dispatch = dispatch;
        let prepared = prepare(&fixture);
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let (_, blob_id) = insert(&store, "dispatch round trip", &prepared);
        let rows = stored_edit::read(
            &store.conn.lock().unwrap(),
            stored_edit::Side::Ordinary,
            blob_id,
            0,
            Table::Gaps,
        );
        let found = stored_edit::matching(Table::Gaps, &rows, &[("gap", 5)]);
        let stored = &rows[found[0]][stored_edit::cell(Table::Gaps, "subject_b")];
        assert_eq!(
            stored.is_null(),
            dispatch == CallTargetDispatch::Unspecified
        );
        let decoded = store.read_semantic_ir(blob_id, &fixture.scope).unwrap();
        assert_eq!(decoded[0].gaps[5].dispatch, dispatch);
    }
}

#[test]
fn cleanup_rows_reject_damage_with_typed_corruption() {
    use row_fixture::{fixture, insert, prepare};
    use serde_json::{Value as Json, json};

    /// Set the named cells of every stored row of `table` whose cells equal
    /// `filter`, in every procedure; returns the number of rows changed.
    fn update(
        conn: &rusqlite::Connection,
        blob_id: i64,
        table: Table,
        filter: &[(&str, i64)],
        values: &[(&str, Json)],
    ) -> usize {
        let mut changed = 0;
        for procedure in 0..5 {
            stored_edit::edit(
                conn,
                stored_edit::Side::Ordinary,
                blob_id,
                procedure,
                table,
                |rows| {
                    for index in stored_edit::matching(table, rows, filter) {
                        for (name, value) in values {
                            rows[index][stored_edit::cell(table, name)] = value.clone();
                        }
                        changed += 1;
                    }
                },
            );
        }
        changed
    }
    type Mutation = (
        &'static str,
        Box<dyn Fn(&rusqlite::Connection, i64) -> usize>,
    );
    let mutation =
        |name, run: fn(&rusqlite::Connection, i64) -> usize| -> Mutation { (name, Box::new(run)) };
    let mutations: Vec<Mutation> = vec![
        mutation("gap subject beyond the enumeration", |conn, blob| {
            update(
                conn,
                blob,
                Table::Gaps,
                &[("gap", 0)],
                &[("subject", json!(99))],
            )
        }),
        mutation("a segment on a gap that carries none", |conn, blob| {
            update(
                conn,
                blob,
                Table::Gaps,
                &[("gap", 0)],
                &[("segment_head", json!(0))],
            )
        }),
        mutation("a segment head beyond the arena", |conn, blob| {
            update(
                conn,
                blob,
                Table::Gaps,
                &[("subject", 8)],
                &[("segment_head", json!(99))],
            )
        }),
        mutation("a segment stop before its head", |conn, blob| {
            update(
                conn,
                blob,
                Table::Gaps,
                &[("subject", 8)],
                &[("segment_head", json!(0)), ("segment_stop", json!(1))],
            )
        }),
        mutation("a segment stop without a head", |conn, blob| {
            update(
                conn,
                blob,
                Table::Gaps,
                &[("subject", 8)],
                &[("segment_head", Json::Null), ("segment_stop", json!(0))],
            )
        }),
        mutation("a node that is its own parent", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupNodes,
                &[("node", 0)],
                &[("parent", json!(0))],
            )
        }),
        mutation("a parent beyond the arena", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupNodes,
                &[("node", 1)],
                &[("parent", json!(99))],
            )
        }),
        mutation("a non-dense action ordinal", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupActions,
                &[("node", 0)],
                &[("ordinal", json!(3))],
            )
        }),
        mutation("an unknown action kind", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupActions,
                &[("node", 0)],
                &[("kind", json!(99))],
            )
        }),
        mutation("an incomplete evidence beyond the rows", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupActions,
                &[("node", 0)],
                &[("incomplete_evidence", json!(99))],
            )
        }),
        mutation("an owner target beyond the values", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupOwners,
                &[],
                &[("target_value", json!(99))],
            )
        }),
        mutation("an unknown owner lifecycle", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupOwners,
                &[],
                &[("lifecycle", json!(99))],
            )
        }),
        mutation(
            "an anchor segment with a stop before its head",
            |conn, blob| {
                update(
                    conn,
                    blob,
                    Table::CleanupAnchors,
                    &[],
                    &[("head", json!(0)), ("stop", json!(1))],
                )
            },
        ),
        mutation("an anchor head beyond the arena", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupAnchors,
                &[],
                &[("head", json!(99))],
            )
        }),
        mutation("an anchor projection beyond the arena", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupAnchors,
                &[],
                &[("projection", json!(99))],
            )
        }),
        mutation("an anchor offset beyond the direct rows", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupAnchors,
                &[],
                &[("drop_offset", json!(99_999))],
            )
        }),
        mutation("a non-dense projection", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupProjections,
                &[],
                &[("projection", json!(4))],
            )
        }),
        mutation("a non-dense projection member", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupProjectionMembers,
                &[],
                &[("ordinal", json!(4))],
            )
        }),
        mutation(
            "a projection member action beyond the node",
            |conn, blob| {
                update(
                    conn,
                    blob,
                    Table::CleanupProjectionMembers,
                    &[],
                    &[("action_ordinal", json!(99))],
                )
            },
        ),
        mutation("an anchor stop without a head", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupAnchors,
                &[],
                &[("stop", json!(0))],
            )
        }),
        mutation("a repeated projection member", |conn, blob| {
            let mut changed = 0;
            for procedure in 0..5 {
                stored_edit::edit(
                    conn,
                    stored_edit::Side::Ordinary,
                    blob,
                    procedure,
                    Table::CleanupProjectionMembers,
                    |rows| {
                        let ordinal = stored_edit::cell(Table::CleanupProjectionMembers, "ordinal");
                        let copies = rows
                            .iter()
                            .map(|row| {
                                let mut copy = row.clone();
                                copy[ordinal] = json!(1);
                                copy
                            })
                            .collect::<Vec<_>>();
                        changed += copies.len();
                        rows.extend(copies);
                    },
                );
            }
            changed
        }),
        mutation("an unknown anchor purpose", |conn, blob| {
            update(
                conn,
                blob,
                Table::CleanupAnchors,
                &[],
                &[("purpose", json!(99))],
            )
        }),
    ];
    for (name, run) in mutations {
        let fixture = fixture();
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let (_, blob_id) = insert(&store, name, &prepare(&fixture));
        let conn = store.conn.lock().unwrap();
        assert!(run(&conn, blob_id) > 0, "{name}");
        let error = super::decode::read_and_decode(&conn, blob_id, &fixture.scope).unwrap_err();
        assert!(error.is_corrupt(), "{name}: {error:?}");
    }
}

#[test]
fn publication_failure_rolls_back_all_relations() {
    use row_fixture::{EPOCH, LANG, fixture, prepare};
    let store = AnalyzerStore::open_ephemeral().unwrap();
    store
        .ensure_semantic_ir_producer_epoch(LANG, EPOCH)
        .unwrap();
    let fixture = fixture();
    let prepared = prepare(&fixture);
    let mut conn = store.conn.lock().unwrap();
    conn.execute(
        "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, ?2, 1)",
        rusqlite::params!["1111111111111111111111111111111111111111", LANG],
    )
    .unwrap();
    let blob_id = conn.last_insert_rowid();
    conn.execute_batch("CREATE TEMP TRIGGER reject_procedure BEFORE INSERT ON semantic_ir_procedures WHEN NEW.procedure = 3 BEGIN SELECT RAISE(ABORT, 'injected publication failure'); END;").unwrap();
    let tx = conn.transaction().unwrap();
    let error = super::insert_semantic_ir_tx(
        &tx,
        blob_id,
        LANG,
        &prepared,
        &crate::CancellationToken::default(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("injected publication failure"));
    tx.rollback().unwrap();
    for table in [
        "semantic_ir_publications",
        "semantic_ir_procedures",
        "candidate_macro_semantic_ir_publications",
        "candidate_macro_semantic_ir_procedures",
        "candidate_macro_semantic_ir_candidates",
    ] {
        let count: i64 = conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE blob_id = ?1"),
                [blob_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
}

#[test]
fn coverage_readers_keep_the_deferred_call_result_conversion() {
    use super::{StoredFootprintCoverage, StoredFootprintRefusal};
    use crate::analyzer::semantic::{
        FootprintClass, FootprintDisposition, FootprintRefusal, ProcedureId,
        ResidualConversionKind, ResidualConversionSite,
    };
    use row_fixture::{fixture, insert, prepare};
    use serde_json::json;
    use stored_edit::Side::Ordinary;

    let mut fixture = fixture();
    let deferred_class =
        FootprintDisposition::Refused(FootprintRefusal::DeferredCallResultConversion);
    fixture.parts[0].footprint_coverage.boundary =
        Err(FootprintRefusal::DeferredCallResultConversion);
    fixture.parts[0].footprint_coverage.classes = [FootprintDisposition::Represented; 15];
    fixture.parts[0].footprint_coverage.classes
        [(FootprintClass::ConversionInitialization.code() - 1) as usize] = deferred_class;
    fixture.parts[0].call_control_coverage.source_boundary = Ok(());
    fixture.parts[0].call_control_coverage.admission =
        Err(FootprintRefusal::DeferredCallResultConversion);
    let write = ResidualConversionSite {
        start: 20,
        end: 21,
        kind: ResidualConversionKind::Write,
    };
    let call = ResidualConversionSite {
        start: 21,
        end: 22,
        kind: ResidualConversionKind::Call,
    };
    fixture.parts[0].footprint_coverage.residual_conversions = vec![write, call];
    fixture.parts[0].call_control_coverage.residual_conversions = vec![write, call];
    let expected_footprint_obligations = fixture.parts[0]
        .footprint_coverage
        .call_target_obligations
        .clone();
    let expected_call_control_obligations = fixture.parts[0]
        .call_control_coverage
        .call_target_obligations
        .clone();
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (oid, blob) = insert(
        &store,
        "deferred call-result conversion",
        &prepare(&fixture),
    );
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
    assert_eq!(
        store
            .read_footprint_coverage(&key, fixture.scope.content, ProcedureId::new(0))
            .unwrap(),
        StoredFootprintCoverage::DeferredCallResultConversion {
            call_target_obligations: expected_footprint_obligations,
            residual_conversions: vec![write, call],
        }
    );
    assert_eq!(
        store
            .read_call_control_coverage(&key, fixture.scope.content, ProcedureId::new(0))
            .unwrap(),
        StoredFootprintCoverage::DeferredCallResultConversion {
            call_target_obligations: expected_call_control_obligations,
            residual_conversions: vec![write, call],
        }
    );
    for damaged in [
        json!([]),
        json!([[20, 21, 1], [20, 21, 1]]),
        json!([[20, 5000, 1]]),
        json!([[141, 142, 1]]),
        json!([[20, 21, 2]]),
    ] {
        {
            let conn = store.conn.lock().unwrap();
            stored_edit::set(
                &conn,
                Ordinary,
                blob,
                0,
                Table::CallControlCoverage,
                &[],
                &[("residual_conversions", damaged)],
            );
        }
        assert!(
            store
                .read_call_control_coverage(&key, fixture.scope.content, ProcedureId::new(0))
                .is_err()
        );
    }
    for damaged in [
        json!([]),
        json!([[20, 21, 1]]),
        json!([[21, 22, 2]]),
        json!([[21, 22, 2], [20, 21, 1]]),
        json!([[20, 21, 1], [20, 21, 2]]),
    ] {
        {
            let conn = store.conn.lock().unwrap();
            stored_edit::set(
                &conn,
                Ordinary,
                blob,
                0,
                Table::FootprintCoverage,
                &[],
                &[("residual_conversions", damaged)],
            );
        }
        assert!(
            store
                .read_footprint_coverage(&key, fixture.scope.content, ProcedureId::new(0))
                .is_err()
        );
    }
    {
        let conn = store.conn.lock().unwrap();
        stored_edit::set(
            &conn,
            Ordinary,
            blob,
            0,
            Table::FootprintCoverage,
            &[],
            &[("residual_conversions", json!([[20, 21, 1], [21, 22, 2]]))],
        );
    }
    // A different class refusal keeps the whole coverage fail-closed even when
    // the head names the deferrable conversion.
    {
        let conn = store.conn.lock().unwrap();
        stored_edit::set(
            &conn,
            Ordinary,
            blob,
            0,
            Table::FootprintCoverageClasses,
            &[("class", FootprintClass::ConversionInitialization.code())],
            &[("reason", json!(FootprintRefusal::RelevantGap.code()))],
        );
    }
    assert_eq!(
        store
            .read_footprint_coverage(&key, fixture.scope.content, ProcedureId::new(0))
            .unwrap(),
        StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage)
    );
}

#[test]
fn coverage_readers_refuse_admitted_head_with_reason() {
    use super::{StoredFootprintCoverage, StoredFootprintRefusal};
    use crate::analyzer::semantic::{FootprintDisposition, FootprintRefusal, ProcedureId};
    use row_fixture::{fixture, insert, prepare};
    use serde_json::json;
    use stored_edit::Side::Ordinary;

    for (table, field) in [
        (Table::FootprintCoverage, "boundary_reason"),
        (Table::CallControlCoverage, "admission_reason"),
    ] {
        let mut fixture = fixture();
        fixture.parts[0].footprint_coverage.boundary = Ok(());
        fixture.parts[0].footprint_coverage.classes = [FootprintDisposition::Represented; 15];
        fixture.parts[0].call_control_coverage.source_boundary = Ok(());
        fixture.parts[0].call_control_coverage.admission = Ok(());
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let (oid, blob) = insert(&store, "contradictory admitted reason", &prepare(&fixture));
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
        {
            let conn = store.conn.lock().unwrap();
            stored_edit::set(
                &conn,
                Ordinary,
                blob,
                0,
                table,
                &[],
                &[(
                    field,
                    json!(FootprintRefusal::DeferredCallResultConversion.code()),
                )],
            );
        }
        let result = if table == Table::FootprintCoverage {
            store.read_footprint_coverage(&key, fixture.scope.content, ProcedureId::new(0))
        } else {
            store.read_call_control_coverage(&key, fixture.scope.content, ProcedureId::new(0))
        };
        assert_eq!(
            result.unwrap(),
            StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage)
        );
    }
}

#[test]
fn coverage_readers_refuse_body_obligation_tampering() {
    use super::{StoredFootprintCoverage, StoredFootprintRefusal};
    use crate::analyzer::semantic::{FootprintDisposition, ProcedureId};
    use row_fixture::{fixture, insert, prepare};
    use serde_json::json;
    use stored_edit::Side::Ordinary;

    for damage in 0..7 {
        let mut fixture = fixture();
        fixture.parts[0].footprint_coverage.boundary = Ok(());
        fixture.parts[0].footprint_coverage.classes = [FootprintDisposition::Represented; 15];
        fixture.parts[0].call_control_coverage.source_boundary = Ok(());
        fixture.parts[0].call_control_coverage.admission = Ok(());
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let (oid, blob) = insert(&store, "body obligation damage", &prepare(&fixture));
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
        let read = || {
            [
                store
                    .read_footprint_coverage(&key, fixture.scope.content, ProcedureId::new(0))
                    .unwrap(),
                store
                    .read_call_control_coverage(&key, fixture.scope.content, ProcedureId::new(0))
                    .unwrap(),
            ]
        };
        for result in read() {
            assert!(matches!(result, StoredFootprintCoverage::Admitted { .. }));
        }
        {
            let conn = store.conn.lock().unwrap();
            match damage {
                0 | 1 => stored_edit::delete(
                    &conn,
                    Ordinary,
                    blob,
                    0,
                    if damage == 0 {
                        Table::CallSites
                    } else {
                        Table::Gaps
                    },
                    if damage == 0 {
                        &[("call_site", 1)]
                    } else {
                        &[("gap", 5)]
                    },
                ),
                2..=4 => stored_edit::set(
                    &conn,
                    Ordinary,
                    blob,
                    0,
                    Table::Gaps,
                    &[("gap", 5)],
                    &[(
                        match damage {
                            2 => "impacts",
                            3 => "subject",
                            _ => "subject_a",
                        },
                        json!(0),
                    )],
                ),
                _ => {}
            }
        }
        // Duplicate the obligated key, rather than an unrelated row.
        if damage >= 5 {
            let conn = store.conn.lock().unwrap();
            let table = if damage == 5 {
                Table::CallSites
            } else {
                Table::Gaps
            };
            let key_name = if damage == 5 { "call_site" } else { "gap" };
            let key_value = if damage == 5 { 1 } else { 5 };
            stored_edit::edit(&conn, Ordinary, blob, 0, table, |rows| {
                let row = rows
                    .iter()
                    .find(|row| row[stored_edit::cell(table, key_name)] == json!(key_value))
                    .unwrap()
                    .clone();
                rows.push(row);
            });
        }
        for result in read() {
            assert_eq!(
                result,
                StoredFootprintCoverage::Refused(StoredFootprintRefusal::RefusedCoverage),
                "damage {damage}"
            );
        }
    }
}

#[test]
fn singleton_headers_reject_contradictory_duplicate_rows() {
    use crate::analyzer::semantic::{FootprintDisposition, ProcedureId};
    use row_fixture::{fixture, insert, prepare};
    use serde_json::json;
    use stored_edit::Side::Ordinary;

    for table in [
        Table::FootprintCoverage,
        Table::CallControlCoverage,
        Table::PartialFlowHeads,
    ] {
        let mut fixture = fixture();
        fixture.parts[0].footprint_coverage.boundary = Ok(());
        fixture.parts[0].footprint_coverage.classes = [FootprintDisposition::Represented; 15];
        fixture.parts[0].call_control_coverage.source_boundary = Ok(());
        fixture.parts[0].call_control_coverage.admission = Ok(());
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let (oid, blob) = insert(&store, "duplicate singleton", &prepare(&fixture));
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
        {
            let conn = store.conn.lock().unwrap();
            stored_edit::edit(&conn, Ordinary, blob, 0, table, |rows| {
                let mut duplicate = rows[0].clone();
                duplicate[0] = json!(99);
                rows.push(duplicate);
            });
        }
        let conn = store.conn.lock().unwrap();
        let error = match table {
            Table::FootprintCoverage => super::decode::read_footprint_coverage(
                &conn,
                &key,
                fixture.scope.content,
                ProcedureId::new(0),
            )
            .unwrap_err(),
            Table::CallControlCoverage => super::decode::read_call_control_coverage(
                &conn,
                &key,
                fixture.scope.content,
                ProcedureId::new(0),
            )
            .unwrap_err(),
            Table::PartialFlowHeads => {
                assert!(
                    super::decode::read_blob_partial_flows(&conn, blob, &fixture.scope)
                        .unwrap_err()
                        .is_corrupt()
                );
                super::decode::read_partial_flows(&conn, blob, &fixture.scope, 0).unwrap_err()
            }
            _ => unreachable!(),
        };
        assert!(error.is_corrupt(), "{table:?}: {error:?}");
    }
}

#[test]
fn coverage_readers_refuse_unknown_impact_bits() {
    use super::{StoredFootprintCoverage, StoredFootprintRefusal};
    use crate::analyzer::semantic::{FootprintDisposition, ProcedureId};
    use row_fixture::{fixture, insert, prepare};
    use serde_json::json;
    use stored_edit::Side::Ordinary;

    for unknown_bits in [128_i64, -1_i64] {
        let mut fixture = fixture();
        fixture.parts[0].footprint_coverage.boundary = Ok(());
        fixture.parts[0].footprint_coverage.classes = [FootprintDisposition::Represented; 15];
        fixture.parts[0].call_control_coverage.source_boundary = Ok(());
        fixture.parts[0].call_control_coverage.admission = Ok(());
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let (oid, blob) = insert(&store, "unknown impact bits", &prepare(&fixture));
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, row_fixture::LANG);
        {
            let conn = store.conn.lock().unwrap();
            stored_edit::edit(&conn, Ordinary, blob, 0, Table::Gaps, |rows| {
                for row in rows {
                    row[6] = json!(unknown_bits);
                }
            });
            for table in [
                Table::FootprintCallTargetObligations,
                Table::CallControlObligations,
            ] {
                stored_edit::edit(&conn, Ordinary, blob, 0, table, |rows| {
                    for row in rows {
                        row[2] = json!(unknown_bits);
                        row[3] = json!(unknown_bits);
                    }
                });
            }
        }
        let conn = store.conn.lock().unwrap();
        assert_eq!(
            super::decode::read_footprint_coverage(
                &conn,
                &key,
                fixture.scope.content,
                ProcedureId::new(0),
            )
            .unwrap(),
            StoredFootprintCoverage::Refused(StoredFootprintRefusal::UnknownCode),
            "footprint unknown_bits={unknown_bits}"
        );
        assert_eq!(
            super::decode::read_call_control_coverage(
                &conn,
                &key,
                fixture.scope.content,
                ProcedureId::new(0),
            )
            .unwrap(),
            StoredFootprintCoverage::Refused(StoredFootprintRefusal::UnknownCode),
            "call_control unknown_bits={unknown_bits}"
        );
    }
}

/// The staged writer must preserve the bytes produced by the one-pass writer.
/// This fixture forms a valid artifact, unlike the exhaustive row fixture above.
#[test]
fn staged_preparation_preserves_stored_cells_and_seal() {
    use crate::CancellationToken;
    use crate::analyzer::semantic::partial_flow::fixpoint::{
        PartialFlow, PartialFlowOutcome, ProcedurePartialFlows,
    };
    use crate::analyzer::semantic::partial_flow::ports::{HeapSelector, PartialFlowPort, PortId};
    use crate::analyzer::semantic::*;
    use rusqlite::types::Value;

    let mount = WorkspaceMountId::hash_bytes(b"staged-ir-parity");
    let path = WorkspaceRelativePath::new("fixture.rs").unwrap();
    let language = SemanticLanguage::Standard(crate::analyzer::model::Language::Rust);
    let content = ContentIdentity::hash_bytes(b"staged-ir-parity");
    let anchor = SourceAnchor::new(
        SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap(),
        0,
    );
    let declaration = DeclarationLocator::new(vec![
        DeclarationSegment::named(DeclarationSegmentKind::Function, "fixture", anchor, 0).unwrap(),
    ])
    .unwrap();
    let locator = SemanticLocator::new(
        mount,
        path.clone(),
        language,
        declaration,
        SemanticRole::Procedure,
        anchor,
    );
    let (source, evidence) = (SourceMappingId::new(0), EvidenceId::new(0));
    let mut parts = ProcedureSemanticsParts::new(
        ProcedureId::new(0),
        locator.clone(),
        ProcedureKind::Function,
        source,
        evidence,
        ProcedureSemanticsParts::may_replace_properties(),
    );
    parts.source_mappings.push(SourceMapping {
        id: source,
        locator,
        kind: SourceMappingKind::Exact,
        ast_identity: None,
    });
    parts.evidence_rows.push(Evidence {
        id: evidence,
        proof: ProofStatus::Proven,
        completeness: EvidenceCompleteness::Complete,
        sources: Box::new([source]),
    });
    let cancellation = CancellationToken::default();
    let entry = ProgramPointId::new(0);
    let gap_point = ProgramPointId::new(1);
    let normal = ProgramPointId::new(2);
    let exceptional = ProgramPointId::new(3);
    for (index, effect) in [
        SemanticEffect::Entry,
        SemanticEffect::Gap {
            gap: SemanticGapId::new(0),
        },
        SemanticEffect::NormalExit,
        SemanticEffect::ExceptionalExit,
    ]
    .into_iter()
    .enumerate()
    {
        let id = ProgramPointId::new(index as u32);
        let block = BlockId::new(index as u32);
        parts.blocks.push(BasicBlock {
            id: block,
            points: Box::new([id]),
            source,
            evidence,
        });
        parts.points.push(ProgramPoint {
            id,
            block,
            events: Box::new([SemanticEvent::new(effect, source, evidence)]),
            source,
            evidence,
        });
    }
    for (from, to, kind) in [
        (entry, gap_point, ControlEdgeKind::Normal),
        (gap_point, normal, ControlEdgeKind::Normal),
        (gap_point, exceptional, ControlEdgeKind::Exceptional),
    ] {
        parts.control_edges.push(ControlEdge {
            source_point: from,
            target_point: to,
            kind,
            source,
            evidence,
        });
    }
    let mut parts = vec![parts];
    let gap_subject = SemanticGapSubject::Point;
    let gap_capability = SemanticCapability::NormalControlFlow;
    parts[0].gaps.push(SemanticGap {
        id: SemanticGapId::new(0),
        point: gap_point,
        subject: gap_subject,
        capability: gap_capability,
        impacts: SemanticGapImpacts::for_gap(gap_capability, gap_subject),
        kind: SemanticGapKind::Unknown,
        budget: None,
        discharge: SemanticGapDischarge::None,
        dispatch: Default::default(),
        detail: "fixture".into(),
        source,
        evidence,
    });
    let second_subject = SemanticGapSubject::Procedure;
    let second_capability = SemanticCapability::Calls;
    parts[0].gaps.push(SemanticGap {
        id: SemanticGapId::new(1),
        point: gap_point,
        subject: second_subject,
        capability: second_capability,
        impacts: SemanticGapImpacts::for_gap(second_capability, second_subject),
        kind: SemanticGapKind::Unknown,
        budget: None,
        discharge: SemanticGapDischarge::None,
        dispatch: Default::default(),
        detail: "another gap".into(),
        source,
        evidence,
    });
    parts[0].points[gap_point.index()].events = vec![
        SemanticEvent::new(
            SemanticEffect::Gap {
                gap: SemanticGapId::new(0),
            },
            source,
            evidence,
        ),
        SemanticEvent::new(
            SemanticEffect::Gap {
                gap: SemanticGapId::new(1),
            },
            source,
            evidence,
        ),
    ]
    .into_boxed_slice();
    let expected_gaps = parts[0].gaps.clone();
    let overlapping_locator = SemanticLocator::new(
        mount,
        path.clone(),
        language,
        parts[0].locator.declaration().clone(),
        SemanticRole::MemoryLocation,
        anchor,
    );
    parts[0].source_mappings.push(SourceMapping {
        id: SourceMappingId::new(1),
        locator: overlapping_locator.clone(),
        kind: SourceMappingKind::Exact,
        ast_identity: None,
    });
    let novel_locator = SemanticLocator::new(
        mount,
        path.clone(),
        language,
        DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Type, "flow-only-field", anchor, 0)
                .unwrap(),
        ])
        .unwrap(),
        SemanticRole::MemoryLocation,
        anchor,
    );
    // An excluded exit contradicts the actual NormalExit event. Both writers
    // must publish the same refused footprint boundary.
    parts[0].footprint_coverage.boundary = Ok(());
    parts[0].footprint_coverage.classes[(FootprintClass::NormalExit.code() - 1) as usize] =
        FootprintDisposition::Excluded(FootprintExclusion::NoInstance);
    assert!(super::has_contradictory_footprint_rows(&parts[0]));
    let key = SemanticArtifactKey::new(
        mount,
        path,
        language,
        SourceRevision::Disk { content },
        AdapterSemanticsVersion::new("staged-ir-parity", StableDigest::sha256(b"fixture")).unwrap(),
        SemanticIrVersion::current(),
        ConfigurationFingerprint::hash_bytes(b"fixture"),
        DependencyFingerprint::hash_bytes(b"fixture"),
    );
    let capabilities = tree_sitter_adapter_capabilities().build();
    let flows = vec![ProcedurePartialFlows::new(
        PartialFlowOutcome::Complete,
        None,
        vec![
            PartialFlowPort::NormalReturn,
            PartialFlowPort::Heap {
                root: Box::new(PartialFlowPort::NormalReturn),
                selectors: vec![
                    HeapSelector::Field(overlapping_locator),
                    HeapSelector::Field(novel_locator),
                    HeapSelector::Property("fixture".into()),
                    HeapSelector::Property("flow-only-property".into()),
                ]
                .into_boxed_slice(),
                tail: AccessPathTail::Exact,
            },
        ],
        vec![PartialFlow {
            from: PortId::new(0),
            to: PortId::new(1),
            uncertain: false,
            crossed: vec![Box::<[CallSiteId]>::default()].into_boxed_slice(),
        }],
        false,
        true,
        vec![
            GapKey::Gap(SemanticGapId::new(0)),
            GapKey::Gap(SemanticGapId::new(1)),
        ],
    )];
    let legacy = super::PreparedSemanticIr::prepare(
        super::SemanticIrLoweringOutcome::Complete {
            parts: parts.clone(),
        },
        Some(&flows),
        row_fixture::EPOCH,
        content,
        1,
        Some(0),
    );
    let original_flow_digest = super::flow_input_digest(&parts[0], content, anchor, &cancellation);
    assert!(original_flow_digest.is_some());
    let mut reference_budget = SemanticBudget::producer();
    let reference_artifact = SemanticArtifact::try_new_with_budget(
        key.clone(),
        capabilities.clone(),
        parts.clone(),
        &mut reference_budget,
        &cancellation,
    )
    .unwrap();
    let mut dangling_flows = flows.clone();
    dangling_flows[0]
        .discharged_gaps
        .push(GapKey::Gap(SemanticGapId::new(u32::MAX)));
    let old_dangling = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        super::PreparedSemanticIr::prepare(
            super::SemanticIrLoweringOutcome::Complete {
                parts: parts.clone(),
            },
            Some(&dangling_flows),
            row_fixture::EPOCH,
            content,
            1,
            Some(0),
        )
    }));
    let staged_dangling = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        super::PreparedSemanticIr::stage(&parts, content, &cancellation)
            .unwrap()
            .finish(
                &reference_artifact,
                &dangling_flows,
                &[],
                row_fixture::EPOCH,
                1,
            )
    }));
    assert!(
        old_dangling.is_err(),
        "legacy writer rejects a dangling gap"
    );
    assert!(
        staged_dangling.is_err(),
        "staged writer rejects a dangling gap"
    );
    let mut budget = SemanticBudget::producer();
    let (artifact, (staged, observed_flow_digest)) =
        SemanticArtifact::try_new_with_budget_observing(
            key,
            capabilities,
            parts,
            &mut budget,
            &cancellation,
            |parts| {
                (
                    super::PreparedSemanticIr::stage(parts, content, &cancellation).unwrap(),
                    super::flow_input_digest(&parts[0], content, anchor, &cancellation),
                )
            },
        )
        .unwrap();
    assert_eq!(budget.used(), reference_budget.used());
    assert_eq!(artifact.procedures()[0].gaps(), expected_gaps.as_slice());
    assert_eq!(
        reference_artifact.procedures()[0].gaps(),
        expected_gaps.as_slice()
    );
    assert_eq!(original_flow_digest, observed_flow_digest);
    assert_eq!(
        artifact.materialization_id(),
        reference_artifact.materialization_id()
    );
    let staged = staged.finish(&artifact, &flows, &[], row_fixture::EPOCH, 1);
    assert_eq!(staged.table_census(), legacy.table_census());
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let (_, old_id) = row_fixture::insert(&store, "staged parity old", &legacy);
    let (_, new_id) = row_fixture::insert(&store, "staged parity new", &staged);
    let conn = store.conn.lock().unwrap();
    // Compare raw SQLite values, including JSONB bytes and the sealed digest.
    // Blob ids differ by construction and are not part of the publication.
    for table in ["semantic_ir_publications", "semantic_ir_procedures"] {
        let mut pragma = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap();
        let columns: Vec<String> = pragma
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .filter(|column| column != "blob_id")
            .collect();
        let sql = format!(
            "SELECT {} FROM {table} WHERE blob_id = ?1 ORDER BY {}",
            columns.join(", "),
            (1..=columns.len())
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        let mut statement = conn.prepare(&sql).unwrap();
        let read = |statement: &mut rusqlite::Statement<'_>, id| {
            statement
                .query_map([id], |row| {
                    (0..columns.len())
                        .map(|index| row.get::<_, Value>(index))
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let old = read(&mut statement, old_id);
        let new = read(&mut statement, new_id);
        assert_eq!(old, new, "{table}");
    }
}

#[test]
fn staged_candidate_rows_match_legacy_candidate_rows() {
    use crate::analyzer::semantic::{CallSiteId, CandidateRecord};

    let mut fixture = row_fixture::fixture();
    let alternate = fixture.parts[0].clone();
    let record = CandidateRecord::same_call(&alternate, CallSiteId::new(0));
    fixture.parts[0].attach_candidate_macro_alternate(alternate, vec![record].into_boxed_slice());
    let old = row_fixture::prepare(&fixture);
    let staged = super::PreparedSemanticIr::stage(
        &fixture.parts,
        fixture.scope.content,
        &crate::CancellationToken::default(),
    )
    .unwrap();
    assert!(!staged.candidate_stored.procedures.is_empty());
    assert_eq!(old.candidate_stored, staged.candidate_stored);
    assert_eq!(old.candidates, staged.candidates);
}

/// Fixtures for the additive source-preserving IR publication API. A canonical
/// blob here has complete source facts but no resolution bundle: the missing
/// query only inspects canonical source completeness and IR heads.
#[cfg(test)]
mod backfill_api {
    use super::super::before_semantic_ir_commit_for_test;
    use super::super::{PreparedSemanticIr, SemanticIrLoweringOutcome};
    use super::row_fixture::{EPOCH, fixture, prepare};
    use crate::analyzer::store::AnalyzerStore;
    use crate::analyzer::store::BlobKey;
    use brokk_bifrost_resolution::store_api::{
        CompleteAnalysisBlobRequest, PreparedSemanticIrRows,
        SemanticIrPublicationOutcome as WriteOutcome, SourcePublicationWitness,
    };
    use brokk_bifrost_store_api::snapshot::GenerationId;
    use git2::Oid;
    use rusqlite::OptionalExtension;
    use rusqlite::params;

    const LANG: &str = "java";

    fn canonical_blob_with_oid(store: &AnalyzerStore, oid: Oid, lang: &str) -> BlobKey {
        let key = BlobKey::unvaried(oid, lang);
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, ?2, 0)",
            params![oid.to_string(), lang],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO blob_meta(
               blob_id, lang, contains_tests, content_package, stored_unit_count,
               range_count, signature_count, signature_metadata_count, supertype_count,
               child_count, import_statement_count, type_identifier_count, is_complete,
               publication_witness)
             VALUES(?1, ?2, 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1, 1)",
            params![blob_id, lang],
        )
        .unwrap();
        key
    }

    fn canonical_blob(store: &AnalyzerStore, seed: &str, lang: &str) -> BlobKey {
        let oid = Oid::hash_object(git2::ObjectType::Blob, seed.as_bytes()).unwrap();
        canonical_blob_with_oid(store, oid, lang)
    }

    /// A sealed Java blob that declares a source requirement with no matching
    /// marker, so the readiness view reports `available = 0`.
    fn unready_java_blob(store: &AnalyzerStore, seed: &str) -> BlobKey {
        let oid = Oid::hash_object(git2::ObjectType::Blob, seed.as_bytes()).unwrap();
        let key = BlobKey::unvaried(oid, LANG);
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO blobs(blob_oid, lang, generation) VALUES(?1, ?2, 0)",
            params![oid.to_string(), LANG],
        )
        .unwrap();
        let blob_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO blob_meta(
               blob_id, lang, contains_tests, content_package, stored_unit_count,
               range_count, signature_count, signature_metadata_count, supertype_count,
               child_count, import_statement_count, type_identifier_count, is_complete,
               publication_witness, java_source_version)
             VALUES(?1, ?2, 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1)",
            params![blob_id, LANG],
        )
        .unwrap();
        key
    }

    fn blob_id(store: &AnalyzerStore, key: &BlobKey) -> i64 {
        store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = ?2 AND parse_variant = ?3",
                params![key.oid.to_string(), key.lang, key.variant],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn insert_prepared(store: &AnalyzerStore, key: &BlobKey, prepared: &PreparedSemanticIr) {
        let id = blob_id(store, key);
        let mut conn = store.conn.lock().unwrap();
        let tx = conn.transaction().unwrap();
        assert!(
            super::super::insert_semantic_ir_tx(
                &tx,
                id,
                &key.lang,
                prepared,
                &crate::CancellationToken::default()
            )
            .unwrap()
        );
        tx.commit().unwrap();
    }

    fn prepared_rows(key: &BlobKey, prepared: PreparedSemanticIr) -> PreparedSemanticIrRows {
        let logical_rows = prepared.logical_rows();
        let payload_bytes = prepared.payload_bytes();
        PreparedSemanticIrRows::new(key.clone(), prepared, logical_rows, payload_bytes)
    }

    fn requests(keys: &[BlobKey]) -> Vec<CompleteAnalysisBlobRequest> {
        keys.iter()
            .cloned()
            .map(|key| CompleteAnalysisBlobRequest::new(key, std::iter::empty()))
            .collect()
    }

    fn generations(languages: &[&str]) -> crate::hash::HashMap<String, GenerationId> {
        languages
            .iter()
            .map(|language| ((*language).to_owned(), GenerationId(0)))
            .collect()
    }

    fn install_epoch(store: &AnalyzerStore, epoch: &str) {
        store
            .ensure_semantic_ir_producer_epoch(LANG, epoch)
            .unwrap();
    }

    fn active_epoch(store: &AnalyzerStore) -> Option<String> {
        store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT producer_epoch FROM semantic_ir_producer_epochs WHERE lang = ?1",
                [LANG],
                |row| row.get(0),
            )
            .optional()
            .unwrap()
    }

    type Head = (String, String, i64, Vec<u8>, i64);

    fn head(store: &AnalyzerStore, key: &BlobKey) -> Option<Head> {
        let id = blob_id(store, key);
        store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT producer_epoch, publication_state, outcome, row_digest, payload_bytes
                 FROM semantic_ir_publications WHERE blob_id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .unwrap()
    }

    fn payload_cost(store: &AnalyzerStore, key: &BlobKey) -> Option<i64> {
        let id = blob_id(store, key);
        store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT payload_bytes FROM blob_payload_costs WHERE blob_id = ?1",
                [id],
                |row| row.get(0),
            )
            .optional()
            .unwrap()
    }

    fn complete_rows(fixture: &super::row_fixture::Fixture, epoch: &str) -> PreparedSemanticIr {
        PreparedSemanticIr::prepare(
            SemanticIrLoweringOutcome::Complete {
                parts: fixture.parts.clone(),
            },
            Some(&fixture.flows),
            epoch,
            fixture.scope.content,
            super::row_fixture::SOURCE_BYTES,
            Some(0),
        )
    }

    #[test]
    fn missing_published_semantic_ir_counts_terminal_outcomes_and_skips_projections() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let present = canonical_blob(&store, "present", LANG);
        let terminal = canonical_blob(&store, "terminal", LANG);
        let missing = canonical_blob(&store, "missing", LANG);
        let incomplete = canonical_blob(&store, "incomplete", LANG);
        // A selected blob with no `blobs` row at all.
        let absent = BlobKey::unvaried(
            Oid::hash_object(git2::ObjectType::Blob, b"absent").unwrap(),
            LANG,
        );
        // A complete blob row whose source facts are not ready: the readiness
        // view requires the Java marker when `java_source_version` is set.
        let unready = unready_java_blob(&store, "unready");
        // The second C++ reading shares the primary's source oid.
        let projection = canonical_blob_with_oid(&store, present.oid, "java:projection");

        let fixture = fixture();
        insert_prepared(&store, &present, &prepare(&fixture));
        let terminal_rows = PreparedSemanticIr::prepare(
            SemanticIrLoweringOutcome::ExceededBudget(
                crate::analyzer::semantic::SemanticBudgetExceeded::new(
                    crate::analyzer::semantic::SemanticBudgetDimension::ControlEdges,
                    1,
                    2,
                ),
            ),
            None,
            EPOCH,
            fixture.scope.content,
            1,
            Some(0),
        );
        insert_prepared(&store, &terminal, &terminal_rows);
        let incomplete_id = blob_id(&store, &incomplete);
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE blob_meta SET is_complete = 0 WHERE blob_id = ?1",
                [incomplete_id],
            )
            .unwrap();

        let mut all = requests(&[
            present.clone(),
            terminal.clone(),
            missing.clone(),
            incomplete.clone(),
            absent.clone(),
            unready.clone(),
        ]);
        // Declaring the projection language for the primary makes the
        // projection's own primary request ineligible.
        all.push(CompleteAnalysisBlobRequest::new(
            present.clone(),
            [projection.lang.clone()],
        ));
        all.push(CompleteAnalysisBlobRequest::new(
            projection.clone(),
            std::iter::empty(),
        ));
        let generations = generations(&[LANG, "java:projection"]);
        let query = |epoch: &str| {
            store
                .missing_semantic_ir_publication_blob_keys_at_generation(
                    &all,
                    &generations,
                    crate::analyzer::model::Language::Java,
                    epoch,
                )
                .unwrap()
        };

        // The active epoch row must match the queried epoch: heads at that
        // epoch are present, and a missing or stale epoch row makes every
        // canonical blob look unprepared.
        install_epoch(&store, EPOCH);
        assert_eq!(
            query(EPOCH),
            [
                missing.clone(),
                incomplete.clone(),
                absent.clone(),
                unready.clone()
            ],
            "incomplete, absent and unready selected blobs are unprepared; projections stay excluded"
        );

        install_epoch(&store, "semantic-ir-row-fixture-stale");
        assert_eq!(
            query(EPOCH),
            [
                present.clone(),
                terminal.clone(),
                missing.clone(),
                incomplete.clone(),
                absent.clone(),
                unready.clone()
            ]
        );

        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM semantic_ir_producer_epochs WHERE lang = ?1",
                [LANG],
            )
            .unwrap();
        assert_eq!(
            query(EPOCH),
            [
                present.clone(),
                terminal.clone(),
                missing.clone(),
                incomplete.clone(),
                absent.clone(),
                unready.clone()
            ]
        );

        install_epoch(&store, EPOCH);
        assert_eq!(query(EPOCH), [missing, incomplete, absent, unready]);
    }

    /// The old parse-path duplicate-fragment comparison omitted semantic IR
    /// content (2532c07e7fa2). IR no longer flows through a prepared parsed
    /// blob, so that conflict rule lives on the source-preserving publisher:
    /// a second payload claiming an active complete epoch is never silently
    /// written over the head the first publication sealed.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "2532c07e7fa2: duplicate fragment comparison omitted semantic IR content"
    )]
    fn same_epoch_conflicting_ir_content_is_not_silently_replaced() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let key = canonical_blob(&store, "conflicting IR content", LANG);
        let witness = store
            .source_publications(std::slice::from_ref(&key))
            .unwrap()
            .pop()
            .expect("canonical source witness")
            .1;
        let fixture = fixture();
        install_epoch(&store, EPOCH);
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &witness,
                    prepared_rows(&key, complete_rows(&fixture, EPOCH)),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::Published
        );
        let published_head = head(&store, &key).expect("published head");
        let published_cost = payload_cost(&store, &key);

        // A distinct but valid payload for the same content identity: the
        // procedure property row changes, and every source-mapping identity
        // still names the fixture's own content so encoding succeeds.
        let mut conflicting_parts = fixture.parts.clone();
        conflicting_parts[0].properties.is_async = !conflicting_parts[0].properties.is_async;
        let conflicting = PreparedSemanticIr::prepare(
            SemanticIrLoweringOutcome::Complete {
                parts: conflicting_parts,
            },
            Some(&fixture.flows),
            EPOCH,
            fixture.scope.content,
            super::row_fixture::SOURCE_BYTES,
            Some(0),
        );
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &witness,
                    prepared_rows(&key, conflicting),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::UnchangedComplete
        );
        assert_eq!(
            head(&store, &key),
            Some(published_head),
            "the sealed head is untouched by conflicting same-epoch content"
        );
        assert_eq!(payload_cost(&store, &key), published_cost);

        // Head-only terminal publications follow the same rule: the first
        // sealed failure detail wins at the active epoch.
        let error_key = canonical_blob(&store, "conflicting error detail", LANG);
        let error_witness = store
            .source_publications(std::slice::from_ref(&error_key))
            .unwrap()
            .pop()
            .expect("canonical source witness")
            .1;
        let error = |detail: &str| {
            PreparedSemanticIr::prepare(
                SemanticIrLoweringOutcome::Error(detail.to_owned()),
                None,
                EPOCH,
                fixture.scope.content,
                super::row_fixture::SOURCE_BYTES,
                Some(0),
            )
        };
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &error_witness,
                    prepared_rows(&error_key, error("short")),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::Published
        );
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &error_witness,
                    prepared_rows(&error_key, error("a longer error detail")),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::UnchangedTerminalFailure
        );
        let detail: String = {
            let head = head(&store, &error_key).expect("sealed terminal head");
            let id = blob_id(&store, &error_key);
            assert_eq!(head.2, 4, "an Error outcome is sealed");
            store
                .conn
                .lock()
                .unwrap()
                .query_row(
                    "SELECT detail FROM semantic_ir_publications WHERE blob_id = ?1",
                    [id],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(detail, "short");
    }

    /// #16114 A-5: semantic IR is persisted on demand, so canonical adoption
    /// and resolution-only replacement must carry any already-ensured IR bytes
    /// through `blob_payload_costs` instead of overwriting them.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16114: deleting parse-time IR accounting dropped ensured IR bytes from blob payload costs"
    )]
    fn canonical_adoption_and_resolution_replacement_preserve_ensured_ir_bytes() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, b"a5 payload cost").unwrap();
        let key = BlobKey::unvaried(oid, LANG);
        let initial = super::super::super::tests::empty_publication(oid, LANG);
        store
            .ensure_prepared_resolution_row_epochs_iter(std::iter::once(&initial))
            .unwrap();
        let (outcomes, _) = store.persist_prepared_blob_rows(
            vec![initial],
            crate::analyzer::store::PersistBatchTargets::PRODUCTION,
        );
        assert!(
            outcomes.iter().all(|outcome| outcome.error.is_none()),
            "{outcomes:?}"
        );
        let canonical_cost = payload_cost(&store, &key).expect("canonical payload cost");

        let witness = store
            .source_publications(std::slice::from_ref(&key))
            .unwrap()
            .pop()
            .expect("canonical source witness")
            .1;
        let fixture = fixture();
        install_epoch(&store, EPOCH);
        let ir = complete_rows(&fixture, EPOCH);
        let ir_bytes = ir.payload_bytes() as i64;
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &witness,
                    prepared_rows(&key, ir),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::Published
        );
        // The canonical row already carries canonical source plus the stored
        // resolution bundle; the publisher adds exactly the IR head bytes.
        let expected = canonical_cost.saturating_add(ir_bytes);
        assert_eq!(payload_cost(&store, &key), Some(expected));

        // Adopting a healthy canonical source writes nothing and must keep the
        // IR term in the shared payload row.
        let adoption = super::super::super::tests::empty_publication(oid, LANG)
            .preserve_source_publications(std::slice::from_ref(&witness))
            .unwrap();
        let (outcomes, _) = store.persist_prepared_analysis_publication_rows_with_cancellation(
            vec![adoption],
            &crate::CancellationToken::default(),
            crate::analyzer::store::PersistBatchTargets::PRODUCTION,
        );
        assert!(
            outcomes.iter().all(|outcome| outcome.error.is_none()),
            "{outcomes:?}"
        );
        assert_eq!(
            payload_cost(&store, &key),
            Some(expected),
            "canonical adoption preserves canonical + resolution + IR bytes"
        );
        assert_eq!(head(&store, &key).expect("IR head").4, ir_bytes);

        // A resolution-only replacement recomputes the shared payload row and
        // must not drop the already-ensured IR bytes either.
        {
            let id = blob_id(&store, &key);
            let conn = store.conn.lock().unwrap();
            // The writer connection carries the sealed-family guard after its
            // first publication; this fixture opens the same explicit window
            // the other store tests use to edit persisted producer state.
            let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
            conn.execute(
                "UPDATE resolution_fragment_interiors
                    SET producer_epoch = 'a5-predecessor-resolution'
                  WHERE blob_id = ?1",
                [id],
            )
            .unwrap();
        }
        let replacement = super::super::super::tests::empty_publication(oid, LANG)
            .preserve_source_publications(std::slice::from_ref(&witness))
            .unwrap();
        let (outcomes, _) = store.persist_prepared_analysis_publication_rows_with_cancellation(
            vec![replacement],
            &crate::CancellationToken::default(),
            crate::analyzer::store::PersistBatchTargets::PRODUCTION,
        );
        assert!(
            outcomes.iter().all(|outcome| outcome.error.is_none()),
            "{outcomes:?}"
        );
        assert_eq!(
            payload_cost(&store, &key),
            Some(expected),
            "resolution-only replacement preserves canonical + resolution + IR bytes"
        );
        assert_eq!(
            head(&store, &key).expect("IR head").4,
            ir_bytes,
            "resolution replacement leaves the IR head in place"
        );
    }

    #[test]
    fn publish_replaces_heads_updates_costs_and_preserves_the_source_witness() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let key = canonical_blob(&store, "publish", LANG);
        let id = blob_id(&store, &key);
        let witness = store
            .source_publications(std::slice::from_ref(&key))
            .unwrap()
            .pop()
            .expect("canonical source witness")
            .1;
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO blob_payload_costs(blob_id, payload_bytes) VALUES(?1, 1000)",
                [id],
            )
            .unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE blobs SET cascade_logical_rows = 5, cascade_payload_bytes = 50 WHERE id = ?1",
                [id],
            )
            .unwrap();
        let cascade = |store: &AnalyzerStore| -> (Option<i64>, Option<i64>) {
            store
                .conn
                .lock()
                .unwrap()
                .query_row(
                    "SELECT cascade_logical_rows, cascade_payload_bytes FROM blobs WHERE id = ?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap()
        };

        let fixture = fixture();
        let first = complete_rows(&fixture, EPOCH);
        let first_bytes = first.payload_bytes() as i64;
        install_epoch(&store, EPOCH);
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &witness,
                    prepared_rows(&key, first),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::Published
        );
        assert_eq!(payload_cost(&store, &key), Some(1000 + first_bytes));
        assert_eq!(cascade(&store), (None, None));

        // A complete head at the same producer epoch is never rewritten.
        let before: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT total_changes()", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &witness,
                    prepared_rows(&key, complete_rows(&fixture, EPOCH)),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::UnchangedComplete
        );
        let after: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT total_changes()", [], |row| row.get(0))
            .unwrap();
        assert_eq!(before, after, "an unchanged head must not write");

        // A sealed terminal failure at the active epoch is present, and the
        // next epoch replaces the old head and its cost.
        let terminal = PreparedSemanticIr::prepare(
            SemanticIrLoweringOutcome::Unsupported(
                crate::analyzer::semantic::SemanticCapability::SwitchFacts,
            ),
            None,
            "semantic-ir-row-fixture-next",
            fixture.scope.content,
            super::row_fixture::SOURCE_BYTES,
            Some(0),
        );
        let terminal_bytes = terminal.payload_bytes() as i64;
        install_epoch(&store, "semantic-ir-row-fixture-next");
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &witness,
                    prepared_rows(&key, terminal),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::Published
        );
        assert_eq!(payload_cost(&store, &key), Some(1000 + terminal_bytes));

        let terminal = PreparedSemanticIr::prepare(
            SemanticIrLoweringOutcome::Unsupported(
                crate::analyzer::semantic::SemanticCapability::SwitchFacts,
            ),
            None,
            "semantic-ir-row-fixture-next",
            fixture.scope.content,
            super::row_fixture::SOURCE_BYTES,
            Some(0),
        );
        let before: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT total_changes()", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &witness,
                    prepared_rows(&key, terminal),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::UnchangedTerminalFailure
        );
        let after: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row("SELECT total_changes()", [], |row| row.get(0))
            .unwrap();
        assert_eq!(before, after, "a terminal failure head must not write");

        // The canonical source publication witness did not move.
        let preserved = store
            .source_publications(std::slice::from_ref(&key))
            .unwrap()
            .pop()
            .expect("canonical source witness")
            .1;
        assert_eq!(preserved, witness);

        // A witness whose source publication moved fails closed.
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE blob_meta SET publication_witness = 2 WHERE blob_id = ?1",
                [id],
            )
            .unwrap();
        let moved = PreparedSemanticIr::prepare(
            SemanticIrLoweringOutcome::Error("moved".to_owned()),
            None,
            "semantic-ir-row-fixture-next",
            fixture.scope.content,
            super::row_fixture::SOURCE_BYTES,
            Some(0),
        );
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &witness,
                    prepared_rows(&key, moved),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::StaleSource
        );
    }

    #[test]
    fn publish_batches_keep_input_order_and_terminal_epochs() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let keys = ["batch a", "batch b", "batch c"].map(|seed| canonical_blob(&store, seed, LANG));
        let witnesses: Vec<(BlobKey, SourcePublicationWitness)> =
            store.source_publications(&keys).unwrap();
        assert_eq!(witnesses.len(), keys.len());
        let fixture = fixture();
        let batch_epoch = format!("{EPOCH}-batch");
        install_epoch(&store, &batch_epoch);
        let mut prepared = Vec::new();
        let mut expected = Vec::new();
        for (key, witness) in witnesses {
            expected.push(WriteOutcome::Published);
            prepared.push((
                witness,
                prepared_rows(&key, complete_rows(&fixture, &batch_epoch)),
            ));
        }
        let outcomes = store
            .publish_prepared_semantic_irs(
                prepared,
                &crate::CancellationToken::default(),
                crate::analyzer::store::PersistBatchTargets::PRODUCTION,
            )
            .unwrap();
        assert_eq!(outcomes, expected);
        for key in &keys {
            assert!(
                head(&store, key).is_some(),
                "every batched head is published"
            );
        }
        // A cancelled batch returns Cancelled without committing.
        let mut second = Vec::new();
        for key in &keys {
            let witness = store
                .source_publications(std::slice::from_ref(key))
                .unwrap()
                .pop()
                .unwrap()
                .1;
            second.push((
                witness,
                prepared_rows(key, complete_rows(&fixture, &batch_epoch)),
            ));
        }
        let cancelled = crate::CancellationToken::new();
        cancelled.cancel();
        let outcomes = store
            .publish_prepared_semantic_irs(
                second,
                &cancelled,
                crate::analyzer::store::PersistBatchTargets::PRODUCTION,
            )
            .unwrap();
        assert_eq!(
            outcomes,
            vec![
                WriteOutcome::Cancelled,
                WriteOutcome::Cancelled,
                WriteOutcome::Cancelled
            ]
        );
    }

    #[test]
    fn publish_rejects_a_stale_active_epoch_and_preserves_the_active_head() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let key = canonical_blob(&store, "stale epoch", LANG);
        let witness = store
            .source_publications(std::slice::from_ref(&key))
            .unwrap()
            .pop()
            .unwrap()
            .1;
        let fixture = fixture();
        install_epoch(&store, EPOCH);
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &witness,
                    prepared_rows(&key, complete_rows(&fixture, EPOCH)),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::Published
        );
        let active_head = head(&store, &key).expect("active head");
        let active_cost = payload_cost(&store, &key);

        // Another binary advances the epoch while these rows are in flight.
        install_epoch(&store, "semantic-ir-row-fixture-next");
        let stale_bytes = complete_rows(&fixture, EPOCH).payload_bytes() as i64;
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &witness,
                    prepared_rows(&key, complete_rows(&fixture, EPOCH)),
                    &crate::CancellationToken::default(),
                )
                .unwrap(),
            WriteOutcome::StaleEpoch
        );
        assert_eq!(
            active_epoch(&store).as_deref(),
            Some("semantic-ir-row-fixture-next")
        );
        assert_eq!(
            head(&store, &key),
            Some(active_head),
            "the previously active head is untouched"
        );
        assert_eq!(payload_cost(&store, &key), active_cost);
        assert!(stale_bytes > 0);
    }

    #[test]
    fn publish_rejects_rows_prepared_for_another_blob() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let rows_key = canonical_blob(&store, "rows blob", LANG);
        let witness_key = canonical_blob(&store, "witness blob", LANG);
        let witness = store
            .source_publications(std::slice::from_ref(&witness_key))
            .unwrap()
            .pop()
            .unwrap()
            .1;
        let fixture = fixture();
        install_epoch(&store, EPOCH);
        let error = store
            .publish_prepared_semantic_ir(
                &witness,
                prepared_rows(&rows_key, complete_rows(&fixture, EPOCH)),
                &crate::CancellationToken::default(),
            )
            .unwrap_err();
        assert!(error.is_corrupt(), "{error}");
        assert!(head(&store, &witness_key).is_none());
        assert_eq!(payload_cost(&store, &witness_key), None);
        assert!(head(&store, &rows_key).is_none());
    }

    #[test]
    fn publish_cancelled_before_commit_rolls_back_and_reports_cancelled() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let store = AnalyzerStore::open_ephemeral().unwrap();
        let key = canonical_blob(&store, "cancel before commit", LANG);
        let witness = store
            .source_publications(std::slice::from_ref(&key))
            .unwrap()
            .pop()
            .unwrap()
            .1;
        let fixture = fixture();
        install_epoch(&store, EPOCH);
        let cancellation = crate::CancellationToken::default();
        let fired = Arc::new(AtomicBool::new(false));
        let hook_fired = Arc::clone(&fired);
        let hook_token = cancellation.clone();
        before_semantic_ir_commit_for_test(move || {
            hook_fired.store(true, Ordering::SeqCst);
            hook_token.cancel();
        });
        assert_eq!(
            store
                .publish_prepared_semantic_ir(
                    &witness,
                    prepared_rows(&key, complete_rows(&fixture, EPOCH)),
                    &cancellation,
                )
                .unwrap(),
            WriteOutcome::Cancelled
        );
        assert!(fired.load(Ordering::SeqCst), "the pre-commit hook fired");
        assert!(head(&store, &key).is_none(), "the transaction rolled back");
        assert_eq!(payload_cost(&store, &key), None);
        assert_eq!(
            active_epoch(&store).as_deref(),
            Some(EPOCH),
            "the epoch row is untouched"
        );
    }

    #[test]
    fn candidate_fence_owner_publishes_semantic_ir_and_unowned_callers_stay_blocked() {
        use brokk_bifrost_store_api::snapshot::{WorkspaceId, WorkspaceSnapshots};

        for commit in [true, false] {
            let store = std::sync::Arc::new(AnalyzerStore::open_ephemeral().unwrap());
            let key = canonical_blob(
                &store,
                if commit {
                    "fenced commit"
                } else {
                    "fenced discard"
                },
                LANG,
            );
            let witness = store
                .source_publications(std::slice::from_ref(&key))
                .unwrap()
                .pop()
                .expect("canonical source witness")
                .1;
            let fixture = fixture();
            // Candidate builds verify/install their epochs through
            // `initialize_candidate_build_epochs`; global epoch rotation stays
            // blocked while any candidate fence is active.
            install_epoch(&store, EPOCH);
            let workspace = WorkspaceId("c".repeat(64));
            let mut fence = store
                .begin_pending_candidate_fence(&workspace, &WorkspaceSnapshots::default())
                .expect("arm the candidate fence");
            assert!(store.writer_has_active_candidate_fence());

            // An unowned caller cannot rotate the epoch or publish IR while the
            // candidate fence is pending.
            assert!(
                store
                    .ensure_semantic_ir_producer_epoch(LANG, "other-epoch")
                    .unwrap_err()
                    .is_incompatible_epoch()
            );
            assert_eq!(
                store
                    .publish_prepared_semantic_ir(
                        &witness,
                        prepared_rows(&key, complete_rows(&fixture, EPOCH)),
                        &crate::CancellationToken::default(),
                    )
                    .unwrap(),
                WriteOutcome::CandidateBuildActive
            );

            // The fence owner confirms the active epoch without mutating global
            // epoch authority and publishes content-addressed IR rows before
            // the candidate's final publication, keeping durable and resident
            // heads aligned if preparation fails.
            let scope = fence.enter_read_scope();
            assert!(
                !store
                    .ensure_semantic_ir_producer_epoch(LANG, EPOCH)
                    .unwrap()
            );
            assert!(
                store
                    .ensure_semantic_ir_producer_epoch(LANG, "other-epoch")
                    .unwrap_err()
                    .is_incompatible_epoch()
            );
            assert_eq!(
                store
                    .publish_prepared_semantic_ir(
                        &witness,
                        prepared_rows(&key, complete_rows(&fixture, EPOCH)),
                        &crate::CancellationToken::default(),
                    )
                    .unwrap(),
                WriteOutcome::Published
            );

            // A second concurrent workspace fence remains unowned from this
            // caller's perspective, so it still blocks publication.
            let other_workspace = WorkspaceId("d".repeat(64));
            let mut other = store
                .begin_pending_candidate_fence(&other_workspace, &WorkspaceSnapshots::default())
                .expect("arm a second workspace fence");
            assert_eq!(
                store
                    .publish_prepared_semantic_ir(
                        &witness,
                        prepared_rows(&key, complete_rows(&fixture, EPOCH)),
                        &crate::CancellationToken::default(),
                    )
                    .unwrap(),
                WriteOutcome::CandidateBuildActive
            );
            other.discard().unwrap();
            drop(scope);

            if commit {
                fence.commit().unwrap();
            } else {
                fence.discard().unwrap();
            }
            assert!(!store.writer_has_active_candidate_fence());
            assert!(
                head(&store, &key).is_some(),
                "the published IR head survives the fence outcome"
            );
        }
    }
}

#[test]
fn exceeded_partial_flow_summary_is_sealed_and_validated() {
    use super::SemanticIrHeadObservation;
    use crate::analyzer::semantic::partial_flow::fixpoint::{
        PartialFlowOutcome, ProcedurePartialFlows,
    };
    use brokk_bifrost_core::gitblob::BlobKey;
    use row_fixture::{LANG, fixture, insert, prepare};

    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut fixture = fixture();
    for flow in &mut fixture.flows {
        *flow = ProcedurePartialFlows::without_flows(PartialFlowOutcome::Truncated);
    }
    fixture.flows[0] = ProcedurePartialFlows::without_flows(PartialFlowOutcome::ExceededBudget);
    let (empty_oid, empty_id) = insert(&store, "empty exceeded summary", &prepare(&fixture));
    let listed = super::PreparedSemanticIr::prepare_with_exceeded_partial_flows(
        super::SemanticIrLoweringOutcome::Complete {
            parts: fixture.parts.clone(),
        },
        Some(&fixture.flows),
        &[0],
        row_fixture::EPOCH,
        fixture.scope.content,
        row_fixture::SOURCE_BYTES,
        Some(0),
    );
    let (oid, id) = insert(&store, "exceeded summary", &listed);
    let key = BlobKey::unvaried(oid, LANG);
    let fields = super::SemanticIrMountFields {
        mount: fixture.scope.mount,
        path: fixture.scope.path.clone(),
        language: fixture.scope.language,
    };
    let decode =
        |key: &BlobKey| store.read_semantic_ir_with_peak_admitted(key, &fields, &mut |_| Ok(()));
    let (_, empty) = decode(&BlobKey::unvaried(empty_oid, LANG)).unwrap();
    assert!(empty.unwrap().unwrap().2.is_empty());
    let (head, rows) = decode(&key).unwrap();
    let SemanticIrHeadObservation::Present {
        row_digest: digest, ..
    } = head
    else {
        panic!("expected present")
    };
    assert_eq!(&*rows.unwrap().unwrap().2, &[0]);
    {
        let conn = store.conn.lock().unwrap();
        let (is_null, empty_bytes): (bool, i64) = conn.query_row("SELECT exceeded_partial_flow_procedures IS NULL, decoded_reservation_bytes FROM semantic_ir_publications WHERE blob_id=?1", [empty_id], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert!(is_null);
        let listed_bytes: i64 = conn
            .query_row(
                "SELECT decoded_reservation_bytes FROM semantic_ir_publications WHERE blob_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(listed_bytes > empty_bytes);
        conn.execute("UPDATE semantic_ir_publications SET exceeded_partial_flow_procedures=jsonb('[]') WHERE blob_id=?1", [id]).unwrap();
        assert_ne!(super::sealed_publication_digest(&conn, id).unwrap(), digest);
    }
    for invalid in [
        "[]",
        "{}",
        "[0,0]",
        "[1,0]",
        "[-1]",
        "[4294967296]",
        "[99999]",
        "null",
    ] {
        {
            let conn = store.conn.lock().unwrap();
            conn.execute("UPDATE semantic_ir_publications SET exceeded_partial_flow_procedures=jsonb(?1) WHERE blob_id=?2", rusqlite::params![invalid, id]).unwrap();
        }
        assert!(matches!(
            store.semantic_ir_head_observation(&key).unwrap(),
            SemanticIrHeadObservation::Present { .. }
        ));
        assert!(decode(&key).is_err(), "invalid summary {invalid}");
    }
    {
        let conn = store.conn.lock().unwrap();
        conn.execute_batch("PRAGMA ignore_check_constraints=ON")
            .unwrap();
        conn.execute("UPDATE semantic_ir_publications SET exceeded_partial_flow_procedures=x'ff' WHERE blob_id=?1", [id]).unwrap();
    }
    assert!(matches!(
        store.semantic_ir_head_observation(&key).unwrap(),
        SemanticIrHeadObservation::Present { .. }
    ));
    assert!(
        decode(&key)
            .unwrap_err()
            .to_string()
            .contains(&format!("semantic IR blob {id}:"))
    );
}

#[test]
fn fixed_limit_summary_rejects_unlisted_or_misaligned_outcomes() {
    use crate::analyzer::semantic::partial_flow::fixpoint::{
        PartialFlowOutcome, ProcedurePartialFlows,
    };
    let flows = [
        ProcedurePartialFlows::without_flows(PartialFlowOutcome::ExceededBudget),
        ProcedurePartialFlows::without_flows(PartialFlowOutcome::Truncated),
    ];
    assert!(super::exceeded_partial_flow_summary(Some(&flows), &[0], 2).is_some());
    for indices in [&[1][..], &[0, 0][..], &[2][..]] {
        assert!(
            std::panic::catch_unwind(|| {
                super::exceeded_partial_flow_summary(Some(&flows), indices, 2)
            })
            .is_err()
        );
    }
}

#[test]
#[hardwon("#22039: selected semantic IR reads retain each procedure's Go assumptions")]
fn go_predeclared_builtins_round_trip_per_procedure() {
    use crate::analyzer::semantic::{GoPredeclaredBuiltin, ProcedureId};
    use brokk_bifrost_core::analyzer::model::Language;
    use row_fixture::{fixture_for_language, insert_for_language, prepare};
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let mut fixture = fixture_for_language(Language::Go);
    for part in &mut fixture.parts {
        part.go_predeclared_builtin_assumptions.clear();
    }
    fixture.parts[1].go_predeclared_builtin_assumptions = vec![GoPredeclaredBuiltin::Len];
    fixture.parts[2].go_predeclared_builtin_assumptions = vec![GoPredeclaredBuiltin::Panic];
    let (oid, blob) = insert_for_language(&store, "22039-go", &prepare(&fixture), "go");
    let full = store.read_semantic_ir(blob, &fixture.scope).unwrap();
    for (id, expected) in [
        (0, vec![]),
        (1, vec![GoPredeclaredBuiltin::Len]),
        (2, vec![GoPredeclaredBuiltin::Panic]),
    ] {
        assert_eq!(
            full[id as usize].go_predeclared_builtin_assumptions,
            expected
        );
        let selected = store
            .read_semantic_ir_procedure(blob, &fixture.scope, ProcedureId::new(id))
            .unwrap();
        assert_eq!(selected.go_predeclared_builtin_assumptions, expected);
    }
    let mut other = fixture_for_language(Language::Rust);
    for part in &mut other.parts {
        part.go_predeclared_builtin_assumptions.clear();
    }
    let (_, rust_blob) = insert_for_language(&store, "22039-rust", &prepare(&other), "rust");
    let conn = store.conn.lock().unwrap();
    let count: i64 = conn.query_row("SELECT count(*) FROM semantic_ir_procedures WHERE blob_id=?1 AND go_predeclared_builtins IS NOT NULL", [rust_blob], |r| r.get(0)).unwrap();
    assert_eq!(count, 0);
    conn.execute(
        "UPDATE semantic_ir_procedures SET go_predeclared_builtins=NULL
         WHERE blob_id=?1 AND procedure=1",
        [blob],
    )
    .unwrap();
    let error = super::decode::read_and_decode(&conn, blob, &fixture.scope).unwrap_err();
    assert!(
        error.to_string().contains("builtin union differs"),
        "{error}"
    );
    conn.execute("UPDATE semantic_ir_procedures SET go_predeclared_builtins=jsonb('[\"not-a-builtin\"]') WHERE blob_id=?1 AND procedure=1", [blob]).unwrap();
    assert!(
        super::decode::read_one_procedure(&conn, blob, &fixture.scope, 1)
            .unwrap_err()
            .is_corrupt()
    );
    conn.execute_batch("PRAGMA ignore_check_constraints=ON")
        .unwrap();
    conn.execute("UPDATE semantic_ir_procedures SET go_predeclared_builtins=x'ff' WHERE blob_id=?1 AND procedure=1", [blob]).unwrap();
    assert!(
        super::decode::read_one_procedure(&conn, blob, &fixture.scope, 1)
            .unwrap_err()
            .is_corrupt()
    );
    drop(conn);
    store
        .ensure_semantic_ir_producer_epoch("go", "22039-new-epoch")
        .unwrap();
    let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "go");
    assert_eq!(
        store.semantic_ir_head_observation(&key).unwrap(),
        super::SemanticIrHeadObservation::StaleEpoch
    );
}
