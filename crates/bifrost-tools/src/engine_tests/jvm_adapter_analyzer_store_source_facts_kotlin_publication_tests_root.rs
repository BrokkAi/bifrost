#[cfg(test)]
mod jvm_extraction_tests {
    use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_jvm_analysis::analyzer::kotlin::adapter::KotlinAdapter;

    use brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore;

    use brokk_bifrost_store::analyzer::store::test_blob_oid as oid_for;

    use brokk_bifrost_analysis::analyzer::store::test_support::parse_state;

    use brokk_bifrost_analysis::analyzer::structural::facts::FileFacts;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::structural::code::VocabularyCode;
    use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
    use brokk_bifrost_test_macros::hardwon;
    #[test]
    fn kotlin_metadata_bridges_are_required_sealed_and_repairable_without_visibility() {
        let source = "class Box { fun read(value: Int): Int = value }\n";
        let fixture = InlineTestProject::with_language(Language::Kotlin)
            .file("Box.kt", source)
            .build();
        let file = fixture.file("Box.kt");
        let state = parse_state(&KotlinAdapter, &file);
        assert!(!state.source_declaration_metadata.is_empty());
        assert!(
            state
                .source_facts
                .as_ref()
                .unwrap()
                .declaration_visibilities
                .is_none()
        );
        let oid = oid_for(source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().expect("open store");
        let mut missing_links = state.clone();
        missing_links.source_declaration_metadata.clear();
        assert!(
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "kotlin"),
                    &KotlinAdapter,
                    &missing_links
                )
                .is_err()
        );
        let mut missing_source = state.clone();
        missing_source.source_facts = None;
        assert!(
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "kotlin"),
                    &KotlinAdapter,
                    &missing_source
                )
                .is_err()
        );

        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "kotlin"),
                &KotlinAdapter,
                &state,
            )
            .unwrap();
        let expected_metadata_links = state.source_declaration_metadata.len() as i64;
        store.conn.execute_fixture(move |conn| {
        let (expected, actual): (i64, i64) = conn.query_row(
            "SELECT metadata_bridge_count, (SELECT COUNT(*) FROM source_declaration_metadata_bridges)
             FROM source_fact_manifests", [], |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(expected, expected_metadata_links);
        assert_eq!(actual, expected);
        assert!(conn.execute("UPDATE source_fact_manifests SET metadata_bridge_count = 0", []).is_err());
        // Simulate damaged storage independently of the declared count. Readers
        // must reject the publication even though visibility is not requested.
        conn.execute_batch("DELETE FROM source_declaration_metadata_bridges;")?;
        assert_eq!(conn.query_row("SELECT MAX(metadata_available) FROM unit_signature_metadata_values", [], |row| row.get::<_, i64>(0))?, 0);
        conn.execute_batch("DROP TRIGGER source_fact_manifests_no_reopen;
            UPDATE source_fact_manifests SET publication_state = 'building';")?;
        let blob_id: i64 = conn.query_row("SELECT blob_id FROM source_fact_manifests", [], |row| row.get(0))?;
        let error = brokk_bifrost_core::cache_db::seal_validation::validate_source_fact_seal(conn, blob_id).unwrap_err();
        assert_eq!(error.kind(), brokk_bifrost_core::analyzer::store_error::StoreErrorKind::Corrupt);
        assert!(error.to_string().contains("source metadata bridge coverage is incomplete"), "{error}");
        conn.execute("DELETE FROM blobs", [])?;
        assert_eq!(conn.query_row("SELECT COUNT(*) FROM source_declaration_metadata_bridges", [], |row| row.get::<_, i64>(0))?, 0);
        Ok::<(), brokk_bifrost_store::analyzer::store::StoreError>(())
    }).unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "kotlin"),
                &KotlinAdapter,
                &state,
            )
            .unwrap();
        assert_eq!(
            store
                .hydrate_file_state(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "kotlin"),
                    &KotlinAdapter,
                    &file,
                    String::from_utf8(
                        brokk_bifrost_core::contained_read::read(file.root(), file.rel_path())
                            .unwrap()
                    )
                    .unwrap()
                )
                .unwrap()
                .unwrap()
                .signature_metadata,
            state.signature_metadata
        );
        store
            .conn
            .execute_fixture(|conn| {
                conn.execute_batch(
                    "DROP TRIGGER source_fact_manifests_no_direct_delete;
            DELETE FROM source_fact_manifests;",
                )?;
                assert_eq!(
                    conn.query_row("SELECT available FROM source_fact_readiness", [], |row| row
                        .get::<_, i64>(0))?,
                    0
                );
                Ok::<(), brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
    }
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn kotlin_canonical_publication_reopens_metadata_imports_and_structural_rows() {
        let source = "package sample\nimport other.Widget as Alias\nclass Box(val seed: Int) {\nconstructor(): this(0)\nfun read(value: Int = seed): Int = value\n}\n";
        let fixture = InlineTestProject::with_language(Language::Kotlin)
            .file("sample/Box.kt", source)
            .build();
        let file = fixture.file("sample/Box.kt");
        let state = parse_state(&KotlinAdapter, &file);
        let facts = state
            .source_facts
            .as_ref()
            .expect("canonical Kotlin source");
        let expected = FileFacts::from_source_and_rows(
            state.source.clone(),
            facts.occurrences.clone(),
            facts.structural.clone(),
        )
        .persisted_rows()
        .expect("structural publication");
        let constructors = expected
            .nodes
            .iter()
            .filter(|node| node.kind == NormalizedKind::Constructor.code())
            .collect::<Vec<_>>();
        assert_eq!(constructors.len(), 2, "primary and secondary constructors");
        for constructor in constructors {
            let name = constructor.name.expect("borrowed class name");
            assert_eq!(&source[name.start as usize..name.end as usize], "Box");
            assert!(
                name.end <= constructor.span.start,
                "class name precedes constructor"
            );
        }
        FileFacts::from_persisted_rows(source.to_owned(), expected.clone())
            .expect("constructor names hydrate through their recorded ancestors");
        let mut unrelated_name = expected.clone();
        let method_name = unrelated_name
            .nodes
            .iter()
            .find(|node| node.kind == NormalizedKind::Method.code())
            .expect("read method")
            .name;
        unrelated_name
            .nodes
            .iter_mut()
            .find(|node| node.kind == NormalizedKind::Constructor.code())
            .expect("constructor")
            .name = method_name;
        assert!(
            FileFacts::from_persisted_rows(source.to_owned(), unrelated_name).is_err(),
            "a contained token that is not an ancestor name must not hydrate"
        );
        let oid = oid_for(source.as_bytes());
        let path = fixture.root().join("canonical-kotlin.db");
        let store = ConcreteAnalyzerStore::open_persistent(&path).expect("open store");
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "kotlin"),
                &KotlinAdapter,
                &state,
            )
            .expect("publish Kotlin");
        drop(store);
        let store = ConcreteAnalyzerStore::open_persistent(&path).expect("reopen store");
        let generation = store.current_generation("kotlin").expect("generation");
        assert_eq!(
            store
                .load_structural_facts_rows(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "kotlin"),
                    generation,
                )
                .expect("canonical structural read"),
            Some(expected)
        );
        let hydrated = store
            .hydrate_file_state(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "kotlin"),
                &KotlinAdapter,
                &file,
                String::from_utf8(
                    brokk_bifrost_core::contained_read::read(file.root(), file.rel_path()).unwrap(),
                )
                .unwrap(),
            )
            .expect("hydrate Kotlin")
            .expect("published Kotlin state");
        assert_eq!(hydrated.imports, state.imports);
        assert_eq!(hydrated.signature_metadata, state.signature_metadata);
        let conn = store.read_conn().expect("read store");
        let (canonical, links, metadata_links): (i64, i64, i64) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM source_fact_manifests),
                (SELECT count(*) FROM source_declaration_units),
                (SELECT count(*) FROM source_declaration_metadata_bridges)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("publication authority census");
        assert_eq!(canonical, 1);
        assert_eq!(links, state.source_declaration_units.len() as i64);
        assert_eq!(
            metadata_links,
            state.source_declaration_metadata.len() as i64
        );
        drop(conn);
    }
    /// A structural name outside its node's span is valid only when it is an
    /// ancestor's name, as a Kotlin constructor borrows its class name. The store
    /// writer checks this over the facts in memory before it inserts them.
    #[cfg(debug_assertions)]
    #[test]
    #[hardwon("83a47468335d: constructor names must come from an ancestor")]
    #[should_panic(expected = "is no ancestor's name")]
    fn kotlin_constructor_cannot_store_an_unrelated_name() {
        use brokk_bifrost_core::analyzer::structural::facts::StructuralFactRows;
        let source = "package sample\nclass Box(val seed: Int) {\nconstructor(): this(0)\nfun read(value: Int = seed): Int = value\n}\n";
        let fixture = InlineTestProject::with_language(Language::Kotlin)
            .file("sample/Box.kt", source)
            .build();
        let state = parse_state(&KotlinAdapter, &fixture.file("sample/Box.kt"));
        let mut facts = state.source_facts.clone().expect("canonical Kotlin source");
        // The real facts store: both constructors carry the class name.
        facts.assert_storable();
        let (mut nodes, roles, occurrence_roles, coverage, recovered_regions) =
            facts.structural.into_parts();
        let method_name = nodes
            .iter()
            .find(|node| node.kind == NormalizedKind::Method)
            .and_then(|node| node.name)
            .expect("read method name");
        nodes
            .iter_mut()
            .find(|node| node.kind == NormalizedKind::Constructor)
            .expect("constructor")
            .name = Some(method_name);
        facts.structural =
            StructuralFactRows::new(nodes, roles, occurrence_roles, recovered_regions)
                .with_coverage(coverage);
        facts.assert_storable();
    }
    /// Recovered regions publish as rows, and hydration answers in SQL whether a
    /// callable fact contains each one (#3777). The class-body `ERROR` is outside
    /// every callable; the `ERROR` that swallows the `if` and the zero-width
    /// `MISSING` `)` are inside one.
    #[test]
    #[hardwon("#3777: recovered syntax made structural selection falsely complete")]
    fn kotlin_recovered_regions_hydrate_with_callable_containment() {
        let source = "class A {\n    val x: Int = 1 +\n}\n\nfun f(c: Boolean): Boolean {\n    if c return true else return false\n}\n\nfun g(): Int {\n    val x = listOf(1, 2\n    return x.size\n}\n";
        let fixture = InlineTestProject::with_language(Language::Kotlin)
            .file("Sample.kt", source)
            .build();
        let state = parse_state(&KotlinAdapter, &fixture.file("Sample.kt"));
        let parsed = state
            .source_facts
            .as_ref()
            .expect("canonical Kotlin source")
            .structural
            .recovered_regions()
            .iter()
            .map(|span| &source[span.start_byte..span.end_byte])
            .collect::<Vec<_>>();
        assert_eq!(parsed, ["+", "if c return true else", ""]);
        assert!(
            !state
                .source_facts
                .as_ref()
                .unwrap()
                .structural
                .nodes()
                .iter()
                .any(|node| node.kind == NormalizedKind::If),
            "recovery left the swallowed `if` without a fact"
        );

        let oid = oid_for(source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().expect("open store");
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "kotlin"),
                &KotlinAdapter,
                &state,
            )
            .expect("publish Kotlin");
        let generation = store.current_generation("kotlin").expect("generation");
        let rows = store
            .load_structural_facts_rows(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "kotlin"),
                generation,
            )
            .expect("canonical structural read")
            .expect("published structural rows");
        let facts = FileFacts::from_persisted_rows(source.to_owned(), rows).expect("hydrate");
        let hydrated = facts
            .recovered_regions()
            .iter()
            .map(|region| {
                (
                    &source[region.range.start_byte..region.range.end_byte],
                    region.range.start_line,
                    region.inside_callable,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            hydrated,
            [
                ("+", 2, Some(false)),
                ("if c return true else", 6, Some(true)),
                ("", 11, Some(true)),
            ]
        );
    }
}
