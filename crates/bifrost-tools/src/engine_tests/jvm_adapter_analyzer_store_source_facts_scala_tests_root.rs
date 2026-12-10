#[cfg(test)]
mod jvm_extraction_tests {
    use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;

    use brokk_bifrost_store::analyzer::store::source_facts::scala_tests::SOURCE;

    use brokk_bifrost_jvm_analysis::analyzer::scala::source_storage::ScalaSourceStorage;

    use std::cell::Cell;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_jvm_analysis::analyzer::scala::adapter::ScalaAdapter;

    use brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore;

    use brokk_bifrost_store::analyzer::store::test_blob_oid as oid_for;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::store::test_support::parse_state;
    use brokk_bifrost_core::analyzer::scala_facts::{
        ScalaDeclarationKind, ScalaDeclarationVisibility,
    };

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16766: foreign Scala facts withdrew the owner publication"
    )]
    fn scala_foreign_source_format_is_unavailable() {
        use brokk_bifrost_store::analyzer::store::structural_vocabulary::{
            StructuralFormatIdentity, structural_format_identity,
        };
        let fixture = InlineTestProject::with_language(Language::Scala)
            .file("Source.scala", SOURCE)
            .build();
        let file = fixture.file("Source.scala");
        let state = parse_state(&ScalaAdapter, &file);
        let oid = oid_for(SOURCE.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "scala"),
                &ScalaAdapter,
                &state,
            )
            .unwrap();
        let generation = store.current_generation("scala").unwrap();
        let expected = structural_format_identity(Language::Scala);
        let global = if expected.witness.is_some() {
            expected.facts_version - StructuralFormatIdentity::TOKENIZED_MARKER
        } else {
            expected.facts_version
        };
        let foreign = StructuralFormatIdentity::new(global + 1, expected.witness);
        store.conn.execute(move |conn| {
            conn.execute_batch("DROP TRIGGER source_fact_manifests_declared_fields_are_immutable; DROP TRIGGER common_source_requirements_are_immutable;").unwrap();
            conn.execute("UPDATE source_fact_manifests SET facts_version=?1,structural_format_identity=?2", rusqlite::params![foreign.facts_version,foreign.witness.as_ref().map(|w| w.as_slice())]).unwrap();
            conn.execute("UPDATE blob_meta SET source_facts_version=?1", [foreign.facts_version]).unwrap();
        });
        let error = match store.scala_source_facts(oid, generation, &ScalaAdapter, &file, &|| true)
        {
            Err(error) => error,
            Ok(_) => panic!("foreign format must be unavailable"),
        };
        assert!(error.is_missing_required_source_facts(), "{error}");
        assert!(store.conn.execute(|conn| {
            conn.query_row("SELECT is_complete FROM blob_meta", [], |r| {
                r.get::<_, bool>(0)
            })
            .unwrap()
        }));
    }

    #[test]
    fn scala_declaration_source_facts_reopen_without_source_and_preserve_expression_shape() {
        let fixture = InlineTestProject::with_language(Language::Scala)
            .file("first/Source.scala", SOURCE)
            .file("second/Source.scala", SOURCE)
            .build();
        let file = fixture.file("first/Source.scala");
        let second = fixture.file("second/Source.scala");
        let state = parse_state(&ScalaAdapter, &file);
        let expected = state
            .source_facts
            .as_ref()
            .and_then(|facts| facts.scala.as_ref())
            .expect("Scala source facts");
        assert!(!expected.declarations.is_empty());
        assert!(expected.declarations.iter().any(|fact| fact.is_term_field));
        assert!(expected.declarations.iter().any(|fact| {
            fact.is_term_field
                && !state
                    .source_declaration_units
                    .iter()
                    .any(|(declaration, _)| *declaration == fact.declaration)
        }));
        assert!(
            expected
                .declarations
                .iter()
                .filter_map(|fact| fact.callable.as_ref())
                .any(|callable| callable
                    .parameter_function_type_paths
                    .iter()
                    .flatten()
                    .flatten()
                    .any(|paths| paths.len() == 2))
        );
        assert!(
            expected
                .declarations
                .iter()
                .any(|fact| fact.type_alias_path.is_some())
        );
        assert!(expected.declarations.iter().any(|fact| {
            fact.callable.as_ref().is_some_and(|callable| {
                callable
                    .parameter_type_expressions
                    .iter()
                    .flatten()
                    .flatten()
                    .any(|expression| !expression.arguments.is_empty())
            })
        }));
        assert!(expected.declarations.iter().any(|fact| {
            fact.callable
                .as_ref()
                .is_some_and(|callable| callable.return_type_is_singleton)
        }));
        assert!(expected.declarations.iter().any(|fact| {
            fact.callable.as_ref().is_some_and(|callable| {
                callable.shape.len() == 1
                    && callable.parameter_defaults.len() == 1
                    && callable.parameter_type_paths.is_empty()
                    && callable.parameter_type_expressions.is_empty()
                    && callable.parameter_function_type_paths.is_empty()
            })
        }));
        for kind in [
            ScalaDeclarationKind::Other,
            ScalaDeclarationKind::Class,
            ScalaDeclarationKind::Trait,
            ScalaDeclarationKind::Object,
            ScalaDeclarationKind::Enum,
            ScalaDeclarationKind::EnumCase,
            ScalaDeclarationKind::TypeAlias,
        ] {
            assert!(
                expected.declarations.iter().any(|fact| fact.kind == kind),
                "missing Scala declaration kind {kind:?}"
            );
        }
        for visibility in [
            ScalaDeclarationVisibility::Public,
            ScalaDeclarationVisibility::Protected,
            ScalaDeclarationVisibility::NonApi,
        ] {
            assert!(
                expected
                    .declarations
                    .iter()
                    .any(|fact| fact.visibility == visibility),
                "missing Scala declaration visibility {visibility:?}"
            );
        }
        assert!(
            expected
                .declarations
                .iter()
                .any(|fact| fact.is_explicitly_abstract)
        );
        assert!(expected.declarations.iter().any(|fact| fact.is_sealed));
        assert!(expected.declarations.iter().any(|fact| fact.is_final));

        let oid = oid_for(SOURCE.as_bytes());
        let path = fixture.root().join("scala-source.db");
        {
            let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "scala"),
                    &ScalaAdapter,
                    &state,
                )
                .unwrap();
        }
        std::fs::remove_file(file.abs_path()).unwrap();
        let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        let generation = store.current_generation("scala").unwrap();
        let first = store
            .scala_source_facts(oid, generation, &ScalaAdapter, &file, &|| true)
            .unwrap()
            .unwrap();
        let mounted = store
            .scala_source_facts(oid, generation, &ScalaAdapter, &second, &|| true)
            .unwrap()
            .unwrap();
        assert_eq!(&first.facts, expected);
        assert_eq!(first.facts, mounted.facts);
        assert_eq!(
            first.source,
            state.source_facts.as_ref().unwrap().occurrences
        );
        assert!(
            first
                .declaration_units
                .values()
                .flatten()
                .all(|unit| { unit.source() == &file })
        );
        assert!(
            mounted
                .declaration_units
                .values()
                .flatten()
                .all(|unit| { unit.source() == &second })
        );

        let visits = Cell::new(0);
        assert!(
            store
                .scala_source_facts(oid, generation, &ScalaAdapter, &file, &|| {
                    visits.set(visits.get() + 1);
                    visits.get() < 5
                })
                .unwrap()
                .is_none()
        );
        store
            .conn
            .execute_fixture(|conn| {
                conn.execute("DELETE FROM blobs", [])?;
                let remaining: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM source_scala_declarations",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(
                    remaining, 0,
                    "sealed Scala rows must cascade with their blob"
                );
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
    }
    #[test]
    fn scala_declaration_source_facts_distinguish_missing_marker_and_cascade_delete() {
        let fixture = InlineTestProject::with_language(Language::Scala)
            .file("Source.scala", "package example\n")
            .build();
        let file = fixture.file("Source.scala");
        let state = parse_state(&ScalaAdapter, &file);
        let oid = oid_for(state.source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store.current_generation("scala").unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "scala"),
                &ScalaAdapter,
                &state,
            )
            .unwrap();
        assert!(
            store
                .scala_source_facts(oid, generation, &ScalaAdapter, &file, &|| true)
                .unwrap()
                .is_some()
        );

        store
            .conn
            .execute_fixture(move |conn| {
                assert!(
                    conn.execute("UPDATE blob_meta SET scala_source_version = NULL", [])
                        .is_err()
                );
                conn.execute_batch("DELETE FROM source_language_manifests WHERE family=8;")?;
                let available: i64 = conn.query_row(
                    "SELECT COALESCE((SELECT available FROM source_fact_readiness
                                  WHERE blob_id = (SELECT id FROM blobs WHERE blob_oid = ?1)), 0)",
                    [oid.to_string()],
                    |row| row.get(0),
                )?;
                assert_eq!(available, 0, "missing Scala marker must not be ready");
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
        assert!(
            store
                .scala_source_facts(oid, generation, &ScalaAdapter, &file, &|| true)
                .is_err()
        );

        store
            .conn
            .execute_fixture(|conn| {
                conn.execute("DELETE FROM blobs", [])?;
                let remaining: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM source_scala_declarations",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(remaining, 0);
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
    }
    #[test]
    fn scala_sealed_children_are_immutable_and_corrupt_arenas_are_rejected() {
        let fixture = InlineTestProject::with_language(Language::Scala)
            .file("Source.scala", SOURCE)
            .build();
        let file = fixture.file("Source.scala");
        let state = parse_state(&ScalaAdapter, &file);
        let oid = oid_for(SOURCE.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store.current_generation("scala").unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "scala"),
                &ScalaAdapter,
                &state,
            )
            .unwrap();
        assert!(
            store
                .scala_source_facts(oid, generation, &ScalaAdapter, &file, &|| true)
                .unwrap()
                .is_some()
        );

        let blob_id: i64 = store
            .conn
            .execute_fixture(move |conn| {
                let blob_id: i64 = conn.query_row(
                    "SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = 'scala'",
                    [oid.to_string()],
                    |row| row.get(0),
                )?;
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(blob_id)
            })
            .unwrap();

        // Each corruption rewrites one positional row of the arena (see the
        // layout in `source_publication.rs`) in a way the old child-table
        // validator rejected at seal time. The reader must now refuse it, since
        // SQL no longer checks the arena.
        let original: Vec<u8> = store
            .conn
            .execute(move |conn| {
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(conn.query_row(
                    "SELECT payload_jsonb FROM source_scala_arenas WHERE blob_id = ?1",
                    [blob_id],
                    |row| row.get(0),
                )?)
            })
            .unwrap();
        let corruptions: [(&str, &str); 4] = [
            (
                "callable parameter count",
                // callable_lists: [declaration_id, ordinal, kind, required, total, repeated]
                "UPDATE source_scala_arenas SET payload_jsonb = jsonb_set(payload_jsonb,
                   '$[3][0][4]', payload_jsonb ->> '$[3][0][4]' + 1) WHERE blob_id = ?1",
            ),
            (
                "singleton return expression",
                // callables: return_type_is_singleton is [11], return_expression_id [12]
                "UPDATE source_scala_arenas SET payload_jsonb = jsonb_set(payload_jsonb,
                   '$[7][' || (SELECT key FROM json_each(payload_jsonb, '$[7]')
                               WHERE value ->> '$[11]' = 1 ORDER BY key LIMIT 1) || '][12]',
                   json('null')) WHERE blob_id = ?1",
            ),
            (
                "type expression ownership",
                // parameters: type_expression_id is [6]; give the first the second's expression
                "UPDATE source_scala_arenas SET payload_jsonb = jsonb_set(payload_jsonb,
                   '$[5][' || (SELECT key FROM json_each(payload_jsonb, '$[5]')
                               WHERE value ->> '$[6]' IS NOT NULL ORDER BY key LIMIT 1) || '][6]',
                   (SELECT value ->> '$[6]' FROM json_each(payload_jsonb, '$[5]')
                    WHERE value ->> '$[6]' IS NOT NULL ORDER BY key LIMIT 1 OFFSET 1))
                 WHERE blob_id = ?1",
            ),
            (
                "function path cell segments",
                // function_path_cells: present is [4]
                "UPDATE source_scala_arenas SET payload_jsonb = jsonb_set(payload_jsonb,
                   '$[0][' || (SELECT key FROM json_each(payload_jsonb, '$[0]')
                               WHERE value ->> '$[4]' = 1 ORDER BY key LIMIT 1) || '][4]', 0)
                 WHERE blob_id = ?1",
            ),
        ];
        for (label, corrupt) in corruptions {
            store
                .conn
                .execute_fixture(move |conn| {
                    let changed = conn.execute(corrupt, [blob_id])?;
                    assert_eq!(changed, 1, "{label}: arena fixture row is missing");
                    Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
                })
                .unwrap();
            assert!(
                store
                    .scala_source_facts(oid, generation, &ScalaAdapter, &file, &|| true)
                    .is_err(),
                "{label}: a corrupted Scala arena must not be read"
            );
            let original = original.clone();
            store
                .conn
                .execute_fixture(move |conn| {
                    conn.execute(
                        "UPDATE source_scala_arenas SET payload_jsonb = ?2 WHERE blob_id = ?1",
                        rusqlite::params![blob_id, original],
                    )?;
                    Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
                })
                .unwrap();
            assert!(
                store
                    .scala_source_facts(oid, generation, &ScalaAdapter, &file, &|| true)
                    .unwrap()
                    .is_some(),
                "{label}: restoring the arena must restore the facts"
            );
        }
    }
    #[test]
    fn writer_rejects_invalid_scala_manifest_inputs() {
        let fixture = InlineTestProject::with_language(Language::Scala)
            .file(
                "Source.scala",
                "class Box { def get(value: String): String = value }",
            )
            .build();
        let state = parse_state(&ScalaAdapter, &fixture.file("Source.scala"));
        brokk_bifrost_store::analyzer::store::source_facts::scala_tests::assert_invalid_manifest_inputs(state.source_facts.unwrap());
    }
}
