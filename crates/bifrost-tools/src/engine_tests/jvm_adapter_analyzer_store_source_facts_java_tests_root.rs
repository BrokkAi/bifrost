#[cfg(test)]
mod jvm_extraction_tests {
    use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;

    use brokk_bifrost_store::analyzer::store::source_facts::java_tests::SOURCE;

    use brokk_bifrost_jvm_analysis::analyzer::java::source_storage::JavaSourceStorage;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_jvm_analysis::analyzer::java::adapter::JavaAdapter;

    use brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore;

    use brokk_bifrost_store::analyzer::store::test_blob_oid as oid_for;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::store::test_support::parse_state;
    #[test]
    fn java_source_reader_rejects_corrupt_arenas_without_panicking() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("Types.java", SOURCE)
            .build();
        let file = fixture.file("Types.java");
        let state = parse_state(&JavaAdapter, &file);
        let oid = oid_for(SOURCE.as_bytes());
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "java");
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store.current_generation("java").unwrap();
        store.write_parsed_blob(&key, &JavaAdapter, &state).unwrap();
        assert!(
            store
                .java_source_facts(oid, generation, &JavaAdapter, &file, &|| true)
                .unwrap()
                .is_some()
        );
        // The first array type (`T[][]`) in arena order.
        let array_type = "(SELECT entry.key FROM json_each(source_java_arenas.payload_jsonb, '$[0]') \
             AS entry WHERE entry.value ->> '$[1]' = 2 LIMIT 1)";
        let array_element = format!("'$[0][' || {array_type} || '][2]'");
        let corruptions = [
            // An array whose element is itself, an unknown kind, a wrong tuple
            // length and a non-numeric id in the type arena.
            format!("jsonb_set(payload_jsonb, {array_element}, {array_type})"),
            "jsonb_set(payload_jsonb, '$[0][0][1]', 99)".to_owned(),
            "jsonb_set(payload_jsonb, '$[0][0]', jsonb('[1]'))".to_owned(),
            "jsonb_set(payload_jsonb, '$[0][0][0]', 'x')".to_owned(),
            // A bound outside the type arena and a negative ordinal.
            "jsonb_set(payload_jsonb, '$[1][0][4]', jsonb('[999999]'))".to_owned(),
            "jsonb_set(payload_jsonb, '$[1][0][2]', -1)".to_owned(),
            // Declaration ids outside the published declarations.
            "jsonb_set(payload_jsonb, '$[2][0][0]', 999999)".to_owned(),
            "jsonb_set(payload_jsonb, '$[5][0][0]', 999999)".to_owned(),
            // A repeated declaration key and a wrong tuple length.
            "jsonb_set(payload_jsonb, '$[5][1]', jsonb(payload_jsonb -> '$[5][0]'))".to_owned(),
            "jsonb_set(payload_jsonb, '$[3]', jsonb('[[1]]'))".to_owned(),
            // A non-array root and a missing family.
            "jsonb('{}')".to_owned(),
            "jsonb('[]')".to_owned(),
        ];
        for corruption in corruptions {
            let statement = format!("UPDATE source_java_arenas SET payload_jsonb = {corruption}");
            store
                .conn
                .execute_fixture(move |conn| {
                    assert_eq!(conn.execute(&statement, [])?, 1, "{statement}");
                    Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
                })
                .unwrap();
            assert!(
                store
                    .java_source_facts(oid, generation, &JavaAdapter, &file, &|| true)
                    .is_err(),
                "corrupt arena was accepted: {corruption}"
            );
            store
                .conn
                .execute_fixture(|conn| {
                    conn.execute("DELETE FROM blobs", [])?;
                    Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
                })
                .unwrap();
            store.write_parsed_blob(&key, &JavaAdapter, &state).unwrap();
        }
        assert!(
            store
                .java_source_facts(oid, generation, &JavaAdapter, &file, &|| true)
                .unwrap()
                .is_some()
        );
    }
    #[test]
    fn java_source_reader_rejects_manifest_accounting_that_disagrees_with_the_arena() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("Types.java", SOURCE)
            .build();
        let file = fixture.file("Types.java");
        let state = parse_state(&JavaAdapter, &file);
        let oid = oid_for(SOURCE.as_bytes());
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "java");
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store.current_generation("java").unwrap();
        store.write_parsed_blob(&key, &JavaAdapter, &state).unwrap();
        store
            .conn
            .execute_fixture(|conn| {
                // The SQL cost view prices the arena exactly as the writer
                // priced the manifest.
                let (manifests, equal): (i64, i64) = conn.query_row(
                    "SELECT COUNT(*), COALESCE(SUM(cost.logical_rows = marker.logical_rows
                                                   AND cost.payload_bytes = marker.payload_bytes), 0)
                     FROM source_java_declaration_manifests AS marker
                     JOIN source_java_declaration_costs AS cost ON cost.blob_id = marker.blob_id",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                assert_eq!((manifests, equal), (1, 1));
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
        for tamper in [
            "logical_rows = logical_rows + 1",
            "payload_bytes = payload_bytes + 1",
        ] {
            store
                .conn
                .execute_fixture(move |conn| {
                    // Simulate damaged storage, not an allowed publication operation.
                    conn.execute_batch(&format!(
                        "UPDATE source_language_manifests SET {tamper} WHERE family=3;"
                    ))?;
                    Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
                })
                .unwrap();
            let Err(error) =
                store.java_source_facts(oid, generation, &JavaAdapter, &file, &|| true)
            else {
                panic!("manifest accounting was accepted: {tamper}");
            };
            assert!(error.is_corrupt(), "{tamper}: {error:?}");
            store
                .conn
                .execute_fixture(|conn| {
                    conn.execute("DELETE FROM blobs", [])?;
                    Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
                })
                .unwrap();
            store.write_parsed_blob(&key, &JavaAdapter, &state).unwrap();
        }
    }
    #[test]
    fn java_source_lookup_seeks_populated_publications_before_and_after_statistics() {
        use rusqlite::params;
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("types.java", SOURCE)
            .build();
        let file = fixture.file("types.java");
        let state = parse_state(&JavaAdapter, &file);
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store.current_generation("java").unwrap();
        let oid = oid_for(SOURCE.as_bytes());
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "java"),
                &JavaAdapter,
                &state,
            )
            .unwrap();
        // Distinct content identities populate the publication inventory without
        // introducing extra parser work into a query-planner regression.
        for index in 0..32 {
            let other = oid_for(format!("planner publication {index}").as_bytes());
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(other, "java"),
                    &JavaAdapter,
                    &state,
                )
                .unwrap();
        }
        brokk_bifrost_store::analyzer::store::source_facts::assert_source_lookup_plan(
            &store,
            |conn| {
                conn.prepare(&format!(
                "EXPLAIN QUERY PLAN {}",
                brokk_bifrost_jvm_analysis::analyzer::java::source_storage::JAVA_SOURCE_HEADER_SQL
            ))
                .unwrap()
                .query_map(
                    params![
                        oid.to_string(),
                        generation.get(),
                        brokk_bifrost_core::analyzer::java_facts::JAVA_SOURCE_FACTS_VERSION,
                        brokk_bifrost_store::analyzer::store::structural_vocabulary::structural_format_identity(brokk_bifrost_core::analyzer::model::Language::Java).facts_version,
                            brokk_bifrost_store::analyzer::store::structural_vocabulary::structural_format_identity(brokk_bifrost_core::analyzer::model::Language::Java).witness.as_ref().map(|w| w.as_slice())
                    ],
                    |row| row.get::<_, String>(3),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
            },
            || {
                store
                    .java_source_facts(oid, generation, &JavaAdapter, &file, &|| true)
                    .unwrap()
                    .is_some()
            },
        );
        store
            .conn
            .execute_fixture(|conn| {
                conn.execute("DELETE FROM blobs", [])?;
                for table in ["source_java_arenas", "source_java_declaration_manifests"] {
                    let count: i64 =
                        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                            row.get(0)
                        })?;
                    assert_eq!(
                        count, 0,
                        "blob deletion must cascade sealed source publication {table}"
                    );
                }
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
    }
    #[test]
    fn java_declaration_source_facts_reopen_without_source_and_mount_exact_bridges() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("first/types.java", SOURCE)
            .file("second/types.java", SOURCE)
            .build();
        let file = fixture.file("first/types.java");
        let second = fixture.file("second/types.java");
        let state = parse_state(&JavaAdapter, &file);
        let expected = state.source_facts.as_ref().unwrap().java.as_ref().unwrap();
        assert!(!expected.callable_returns.is_empty());
        assert!(!expected.type_parameters.is_empty());
        use brokk_bifrost_core::analyzer::java_facts::{
            JavaAnonymousReturnStatus, JavaTypeSyntaxShape,
        };
        assert!(
            expected.anonymous_returns.iter().any(|fact| {
                fact.status == JavaAnonymousReturnStatus::AllAnonymous && !fact.returns.is_empty()
            }),
            "earlier incomplete generic syntax must not poison an unrelated anonymous return"
        );
        assert!(
            expected.types.iter().any(|fact| match &fact.shape {
                JavaTypeSyntaxShape::Generic { base, arguments } => {
                    matches!(&expected.types[base.index()].shape,
                JavaTypeSyntaxShape::Named { name, .. } if name.path() == ["List"])
                        && arguments.iter().any(|id| {
                            matches!(
                                expected.types[id.index()].shape,
                                JavaTypeSyntaxShape::Unknown
                            )
                        })
                }
                _ => false,
            }),
            "an unknown wildcard must not erase its known generic base"
        );
        assert!(
            expected
                .types
                .iter()
                .any(|fact| matches!(fact.shape, JavaTypeSyntaxShape::Array { dimensions: 2, .. })),
            "source arrays must preserve every written dimension"
        );
        let oid = oid_for(SOURCE.as_bytes());
        let path = fixture.root().join("java-source.db");
        {
            let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "java"),
                    &JavaAdapter,
                    &state,
                )
                .unwrap();
        }
        std::fs::remove_file(file.abs_path()).unwrap();
        let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        let generation = store.current_generation("java").unwrap();
        let (first, mounted) = brokk_bifrost_store::analyzer::store::source_facts::assert_source_facts_match_across_mounts(
        &store,
        generation,
        &file,
        &second,
        |store, generation, file, cancellation| {
            store.java_source_facts(oid, generation, &JavaAdapter, file, cancellation)
        },
        |read| &read.facts,
    );
        assert_eq!(&first.facts, expected);
        assert_eq!(
            first.source,
            state.source_facts.as_ref().unwrap().occurrences
        );
        assert!(
            first
                .declaration_units
                .values()
                .flatten()
                .all(|unit| unit.source() == &file)
        );
        assert!(
            mounted
                .declaration_units
                .values()
                .flatten()
                .all(|unit| unit.source() == &second)
        );
        brokk_bifrost_store::analyzer::store::source_facts::assert_source_read_cancellation_retries(
            |cancellation| {
                store.java_source_facts(oid, generation, &JavaAdapter, &file, cancellation)
            },
        );
    }
    #[test]
    fn java_source_publication_distinguishes_empty_missing_and_sealed() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file("empty.java", "package example;\n")
            .build();
        let file = fixture.file("empty.java");
        let mut state = parse_state(&JavaAdapter, &file);
        let oid = oid_for(state.source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store.current_generation("java").unwrap();
        let facts = state.source_facts.as_mut().unwrap().java.take().unwrap();
        assert!(
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "java"),
                    &JavaAdapter,
                    &state
                )
                .is_err()
        );
        state.source_facts.as_mut().unwrap().java = Some(facts);
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "java"),
                &JavaAdapter,
                &state,
            )
            .unwrap();
        let read = store
            .java_source_facts(oid, generation, &JavaAdapter, &file, &|| true)
            .unwrap()
            .unwrap();
        assert!(read.facts.type_parameters.is_empty());
        assert!(read.facts.callable_returns.is_empty());
        store
            .conn
            .execute_fixture(|conn| {
                conn.execute("UPDATE blob_meta SET is_complete = 0", [])?;
                assert!(
                    conn.execute("UPDATE blob_meta SET java_source_version = NULL", [])
                        .is_err()
                );
                conn.execute("UPDATE blob_meta SET is_complete = 1", [])?;
                conn.execute_batch("DELETE FROM source_language_manifests WHERE family=3;")?;
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
        brokk_bifrost_store::analyzer::store::source_facts::assert_missing_then_republished(
            || store.java_source_facts(oid, generation, &JavaAdapter, &file, &|| true),
            || {
                store.write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "java"),
                    &JavaAdapter,
                    &state,
                )
            },
        );
    }
    #[test]
    fn writer_rejects_invalid_java_manifest_inputs() {
        let fixture = InlineTestProject::with_language(Language::Java)
            .file(
                "Source.java",
                "class Box<T> { T value; T get() { class Local {} return value; } }",
            )
            .build();
        let state = parse_state(&JavaAdapter, &fixture.file("Source.java"));
        brokk_bifrost_store::analyzer::store::source_facts::java_tests::assert_invalid_manifest_inputs(state.source_facts.unwrap());
    }
}
