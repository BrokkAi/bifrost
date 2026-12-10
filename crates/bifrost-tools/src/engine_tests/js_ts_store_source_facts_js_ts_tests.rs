#[cfg(test)]
mod js_ts_extraction_root {
    use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;
    use brokk_bifrost_js_ts_analysis::analyzer::js_ts::source_storage::JsTsSourceStorage;

    use brokk_bifrost_test_macros::hardwon;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore;

    use brokk_bifrost_store::analyzer::store::test_blob_oid as oid_for;

    use brokk_bifrost_analysis::analyzer::store::test_support::parse_state;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_js_ts_analysis::analyzer::typescript::TypescriptAdapter;
    const SOURCE: &str = "import * as M from './module'; interface Props { title: string } type Alias<T = string> = Props; export function run(cb: (props: Alias) => void): Props { throw 0; } function empty(): Props { throw 0; } const Tools = { parse(value: Props): Props { return value; } }; export { Tools }; export * from './other';";
    #[test]
    fn js_ts_source_facts_reopen_without_source_and_mount_exact_bridges() {
        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .file("first/types.ts", SOURCE)
            .file("second/types.ts", SOURCE)
            .build();
        let file = fixture.file("first/types.ts");
        let second = fixture.file("second/types.ts");
        let state = parse_state(&TypescriptAdapter, &file);
        let expected = state.source_facts.as_ref().unwrap().js_ts.as_ref().unwrap();
        assert!(!expected.types.is_empty());
        assert!(!expected.declaration_bindings.is_empty());
        assert!(!expected.property_receivers.is_empty());
        assert!(
            expected
                .declarations
                .iter()
                .any(|declaration| declaration.parameters.as_ref().is_some_and(Vec::is_empty))
        );
        let oid = oid_for(SOURCE.as_bytes());
        let path = fixture.root().join("js-ts-source.db");
        {
            let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "typescript:ts"),
                    &TypescriptAdapter,
                    &state,
                )
                .unwrap();
        }
        std::fs::remove_file(file.abs_path()).unwrap();
        std::fs::remove_file(second.abs_path()).unwrap();
        let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        let generation = store.current_generation("typescript:ts").unwrap();
        let (first, mounted) = brokk_bifrost_store::analyzer::store::source_facts::assert_source_facts_match_across_mounts(
        &store,
        generation,
        &file,
        &second,
        |store, generation, file, cancellation| {
            store.js_ts_source_facts(oid, generation, &TypescriptAdapter, file, cancellation)
        },
        |read| &read.facts,
    );
        assert_eq!(&first.facts, expected);
        assert_eq!(
            first.source,
            state.source_facts.as_ref().unwrap().occurrences
        );
        assert_eq!(first.imports, state.source_facts.as_ref().unwrap().imports);
        assert!(!first.declaration_units.is_empty());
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
                store.js_ts_source_facts(oid, generation, &TypescriptAdapter, &file, cancellation)
            },
        );
        store
            .conn
            .execute_fixture(move |conn| {
                conn.execute("DELETE FROM blobs", [])?;
                let count: i64 =
                    conn.query_row("SELECT COUNT(*) FROM source_js_ts_manifests", [], |row| {
                        row.get(0)
                    })?;
                assert_eq!(count, 0, "blob deletion must cascade sealed source facts");
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
    }
    #[test]
    fn js_ts_source_publication_distinguishes_empty_missing_and_sealed() {
        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .file("empty.ts", "")
            .build();
        let file = fixture.file("empty.ts");
        let mut state = parse_state(&TypescriptAdapter, &file);
        let oid = oid_for(state.source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store.current_generation("typescript:ts").unwrap();
        let family = state.source_facts.as_mut().unwrap().js_ts.take().unwrap();
        assert!(
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "typescript:ts"),
                    &TypescriptAdapter,
                    &state
                )
                .is_err()
        );
        state.source_facts.as_mut().unwrap().js_ts = Some(family);
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "typescript:ts"),
                &TypescriptAdapter,
                &state,
            )
            .unwrap();
        let read = store
            .js_ts_source_facts(oid, generation, &TypescriptAdapter, &file, &|| true)
            .unwrap()
            .unwrap();
        assert!(read.facts.declarations.is_empty());
        assert!(read.facts.types.is_empty());
        store
            .conn
            .execute_fixture(|conn| {
                assert!(
                    conn.execute("UPDATE blob_meta SET js_ts_source_version = NULL", [])
                        .is_err()
                );
                conn.execute_batch("DELETE FROM source_language_manifests WHERE family=4;")?;
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
        assert!(
            store
                .js_ts_source_facts(oid, generation, &TypescriptAdapter, &file, &|| true)
                .is_err()
        );
    }
    #[test]
    #[hardwon("#15587: arena writers sealed payloads that the reader rejects as corrupt")]
    fn js_ts_source_writer_rejects_invalid_manifest_inputs() {
        use brokk_bifrost_core::analyzer::js_ts_facts::{
            JsTsComponentPropsFact, JsTsExportKind, JsTsSourceTypeId, JsTsTypeShape,
        };
        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .file("types.ts", SOURCE)
            .build();
        let file = fixture.file("types.ts");
        let state = parse_state(&TypescriptAdapter, &file);
        let oid = oid_for(SOURCE.as_bytes());
        let mut cases = Vec::new();
        // A type-member component with no members would publish component
        // kind 3 with no component member rows.
        let mut empty_members = state.clone();
        empty_members
            .source_facts
            .as_mut()
            .unwrap()
            .js_ts
            .as_mut()
            .unwrap()
            .declarations[0]
            .component_props = Some(JsTsComponentPropsFact::TypeMember {
            owner_type: JsTsSourceTypeId::new(0),
            members: Vec::new(),
        });
        cases.push(("invalid dense rows", empty_members));
        // A named type with no path components would publish type kind 0 with
        // no type name rows.
        let mut empty_names = state.clone();
        empty_names
            .source_facts
            .as_mut()
            .unwrap()
            .js_ts
            .as_mut()
            .unwrap()
            .types[0]
            .shape = JsTsTypeShape::Named(Vec::new());
        cases.push(("named type has no path components", empty_names));
        // A star re-export has no export name; the dropped exports table
        // enforced that with a CHECK, so the decoder does now.
        let mut star_with_name = state.clone();
        let star = star_with_name
            .source_facts
            .as_mut()
            .unwrap()
            .js_ts
            .as_mut()
            .unwrap()
            .exports
            .iter_mut()
            .find(|export| matches!(export.kind, JsTsExportKind::Star { .. }))
            .expect("the source has a star export");
        star.name = Some("named".to_owned());
        cases.push(("invalid JS/TS export name", star_with_name));
        // The dropped tables had UNIQUE keys on a type's occurrence and on a
        // declaration id; a duplicate would otherwise be sealed and the reader
        // could silently keep one of the two.
        let mut shared_occurrence = state.clone();
        let types = &mut shared_occurrence
            .source_facts
            .as_mut()
            .unwrap()
            .js_ts
            .as_mut()
            .unwrap()
            .types;
        assert!(types.len() > 1);
        types[1].occurrence = types[0].occurrence;
        cases.push(("JS/TS type occurrence repeats", shared_occurrence));
        let mut repeated_declaration = state.clone();
        let declarations = &mut repeated_declaration
            .source_facts
            .as_mut()
            .unwrap()
            .js_ts
            .as_mut()
            .unwrap()
            .declarations;
        let repeated = declarations[0].clone();
        declarations.push(repeated);
        cases.push(("JS/TS declaration repeats", repeated_declaration));
        // The dropped tables had FOREIGN KEYs from declaration bindings and
        // property receivers to the JS/TS declaration facts. A declaration
        // that exists only in the generic arena must not be accepted.
        let mut unbound_binding = state.clone();
        let facts = unbound_binding
            .source_facts
            .as_mut()
            .unwrap()
            .js_ts
            .as_mut()
            .unwrap();
        let declaration = facts.declaration_bindings[0].declaration;
        facts
            .declarations
            .retain(|fact| fact.declaration != declaration);
        cases.push((
            "JS/TS declaration binding names declaration",
            unbound_binding,
        ));
        let mut unbound_receiver = state.clone();
        let facts = unbound_receiver
            .source_facts
            .as_mut()
            .unwrap()
            .js_ts
            .as_mut()
            .unwrap();
        let declaration = facts.property_receivers[0].declaration;
        facts
            .declarations
            .retain(|fact| fact.declaration != declaration);
        facts
            .declaration_bindings
            .retain(|binding| binding.declaration != declaration);
        cases.push((
            "JS/TS property receiver names declaration",
            unbound_receiver,
        ));
        for (expected, case) in cases {
            let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
            let error = store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "typescript:ts"),
                    &TypescriptAdapter,
                    &case,
                )
                .expect_err(expected);
            assert!(error.is_corrupt(), "{expected}: {error}");
            assert!(error.to_string().contains(expected), "{expected}: {error}");
            store
                .conn
                .execute_fixture(move |conn| {
                    for table in ["source_js_ts_manifests", "source_js_ts_arenas"] {
                        let count: i64 =
                            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                                row.get(0)
                            })?;
                        assert_eq!(count, 0, "{expected}: a rejected write left a {table} row");
                    }
                    Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
                })
                .unwrap();
        }
    }
    #[test]
    #[hardwon(
        "#15587: a name that starts with NUL was rejected, but the dropped JS/TS CHECKs counted bytes and accepted it"
    )]
    fn js_ts_source_facts_with_leading_nul_names_round_trip() {
        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .file("types.ts", SOURCE)
            .build();
        let file = fixture.file("types.ts");
        let mut state = parse_state(&TypescriptAdapter, &file);
        let oid = oid_for(SOURCE.as_bytes());
        let facts = state.source_facts.as_mut().unwrap().js_ts.as_mut().unwrap();
        // `obj["\u{0}key"].value = 1` yields a receiver member that starts with NUL.
        let receiver = facts
            .property_receivers
            .first_mut()
            .expect("the fixture has a property receiver");
        receiver.members.push("\u{0}key".to_owned());
        receiver.receiver_root = "\u{0}root".to_owned();
        let expected = facts.clone();
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store.current_generation("typescript:ts").unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "typescript:ts"),
                &TypescriptAdapter,
                &state,
            )
            .expect("names that start with NUL publish: the old CHECKs counted bytes");
        let read = store
            .js_ts_source_facts(oid, generation, &TypescriptAdapter, &file, &|| true)
            .unwrap()
            .expect("the published facts are readable");
        assert_eq!(read.facts.property_receivers, expected.property_receivers);
    }
    #[test]
    #[hardwon("#15587: a repeated binding import survived read and hid another import's binding")]
    fn js_ts_source_reader_rejects_a_repeated_binding_import() {
        const TWO_IMPORTS: &str = "import a from './a'; import b from './b'; export { a, b };";
        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .file("two.ts", TWO_IMPORTS)
            .build();
        let file = fixture.file("two.ts");
        let state = parse_state(&TypescriptAdapter, &file);
        assert!(
            state
                .source_facts
                .as_ref()
                .unwrap()
                .js_ts
                .as_ref()
                .unwrap()
                .bindings
                .len()
                >= 2
        );
        let oid = oid_for(TWO_IMPORTS.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store.current_generation("typescript:ts").unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "typescript:ts"),
                &TypescriptAdapter,
                &state,
            )
            .unwrap();
        // Bindings are `[import, kind, is_static]`. Pointing the second at the
        // first's import keeps every count and byte total unchanged.
        store
            .conn
            .execute_fixture(move |conn| {
                let text: String = conn.query_row(
                    "SELECT json(payload_jsonb) FROM source_js_ts_arenas",
                    [],
                    |row| row.get(0),
                )?;
                let mut arena: serde_json::Value = serde_json::from_str(&text).unwrap();
                let first = arena[0][0][0].clone();
                arena[0][1][0] = first;
                conn.execute(
                    "UPDATE source_js_ts_arenas SET payload_jsonb = jsonb(?1)",
                    [arena.to_string()],
                )?;
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
        let error = store
            .js_ts_source_facts(oid, generation, &TypescriptAdapter, &file, &|| true)
            .expect_err("a repeated binding import must not be returned");
        assert!(error.is_corrupt(), "{error}");
    }
    #[test]
    #[hardwon(
        "#15587: a declaration binding named a declaration without a JS/TS fact and was returned"
    )]
    fn js_ts_source_reader_rejects_a_binding_without_a_declaration_fact() {
        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .file("types.ts", SOURCE)
            .build();
        let file = fixture.file("types.ts");
        let state = parse_state(&TypescriptAdapter, &file);
        let oid = oid_for(SOURCE.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store.current_generation("typescript:ts").unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "typescript:ts"),
                &TypescriptAdapter,
                &state,
            )
            .unwrap();
        // Declaration facts are `[declaration, .., parameters, component]` and
        // declaration bindings `[declaration, binder, name, is_program]`. Drop
        // the fact of a bound declaration that has no parameters or component
        // props, and correct the manifest's declaration count and row total, so
        // every count and byte total still matches the arena.
        store
            .conn
            .execute_fixture(move |conn| {
                let text: String = conn.query_row(
                    "SELECT json(payload_jsonb) FROM source_js_ts_arenas",
                    [],
                    |row| row.get(0),
                )?;
                let mut arena: serde_json::Value = serde_json::from_str(&text).unwrap();
                let bound: Vec<serde_json::Value> = arena[4]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|binding| binding[0].clone())
                    .collect();
                let simple = |entry: &serde_json::Value| {
                    entry[7].as_array().is_none_or(Vec::is_empty) && entry[8].is_null()
                };
                let position = arena[2]
                    .as_array()
                    .unwrap()
                    .iter()
                    .position(|entry| bound.contains(&entry[0]) && simple(entry))
                    .expect("the fixture binds a declaration with a simple fact");
                arena[2].as_array_mut().unwrap().remove(position);
                conn.execute_batch(
                    "DROP TRIGGER source_fact_manifests_no_reopen;
                     UPDATE source_fact_manifests SET publication_state = 'building';",
                )?;
                conn.execute(
                    "UPDATE source_js_ts_arenas SET payload_jsonb = jsonb(?1)",
                    [arena.to_string()],
                )?;
                conn.execute_batch(
                    "UPDATE source_language_manifests
                        SET expected_counts = jsonb_set(expected_counts, '$[2]', json_extract(expected_counts, '$[2]') - 1),
                            logical_rows = logical_rows - 1 WHERE family=4;
                     UPDATE source_fact_manifests SET publication_state = 'complete';",
                )?;
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
        let error = store
            .js_ts_source_facts(oid, generation, &TypescriptAdapter, &file, &|| true)
            .expect_err("a binding without a declaration fact must not be returned");
        assert!(error.is_corrupt(), "{error}");
    }
    #[test]
    #[hardwon("b56b2a445578: irrelevant JS/TS type links survived publication and read")]
    fn js_ts_source_reader_rejects_invalid_type_links() {
        let fixture = InlineTestProject::with_language(Language::TypeScript)
            .file("types.ts", SOURCE)
            .build();
        let file = fixture.file("types.ts");
        let state = parse_state(&TypescriptAdapter, &file);
        let oid = oid_for(SOURCE.as_bytes());
        // Type entries are `[occurrence, kind, ...]`; kinds 1, 2, 5 and 8 link a
        // base or child at position 2, kind 6 links its result at position 3.
        // Every link must name an earlier type, so a self link is corrupt.
        for (kinds, position) in [(vec![1, 2, 5, 8], 2), (vec![6], 3)] {
            let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
            let generation = store.current_generation("typescript:ts").unwrap();
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "typescript:ts"),
                    &TypescriptAdapter,
                    &state,
                )
                .unwrap();
            let corrupted_kinds = kinds.clone();
            store
                .conn
                .execute_fixture(move |conn| {
                    let kinds = corrupted_kinds;
                    let text: String = conn.query_row(
                        "SELECT json(payload_jsonb) FROM source_js_ts_arenas",
                        [],
                        |row| row.get(0),
                    )?;
                    let mut arena: serde_json::Value = serde_json::from_str(&text).unwrap();
                    let mut corrupted = 0;
                    for (type_id, entry) in arena[3].as_array_mut().unwrap().iter_mut().enumerate()
                    {
                        if kinds.contains(&entry[1].as_u64().unwrap()) && !entry[position].is_null()
                        {
                            entry[position] = serde_json::json!(type_id);
                            corrupted += 1;
                        }
                    }
                    assert!(corrupted > 0, "the fixture has no type of kinds {kinds:?}");
                    conn.execute(
                        "UPDATE source_js_ts_arenas SET payload_jsonb = jsonb(?1)",
                        [arena.to_string()],
                    )?;
                    Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
                })
                .unwrap();
            assert!(
                store
                    .js_ts_source_facts(oid, generation, &TypescriptAdapter, &file, &|| true)
                    .is_err(),
                "corrupted type links were accepted for kinds {kinds:?}"
            );
        }
    }
}
