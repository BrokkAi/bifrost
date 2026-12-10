#[cfg(test)]
mod python_tests {
    use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_python_analysis::analyzer::python::PythonAdapter;

    use brokk_bifrost_python_analysis::analyzer::python::source_storage::PythonSourceStorage;

    use brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore;

    use brokk_bifrost_store::analyzer::store::test_blob_oid as oid_for;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::store::test_support::parse_state;
    use std::cell::Cell;

    const SOURCE: &str = "class Widget: pass\nif outer_condition:\n    if inner_condition:\n        def hidden() -> Widget:\n            return Widget()\ndef outer():\n    return hidden()\ndef visible() -> Widget:\n    return Widget()\ndef unsupported() -> tuple[Widget, int]:\n    pass\ndef plain():\n    pass\ndef qualified() -> package.Widget:\n    pass\ndef forward() -> 'package.Widget':\n    pass\ndef unavailable() -> factory().Widget:\n    pass\ndef unicode_name() -> '\u{0394}.Widget':\n    pass\n";

    #[test]
    fn python_return_facts_reopen_source_free_at_two_mounts_and_cancel_hydration() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("first/source.py", SOURCE)
            .file("second/source.py", SOURCE)
            .build();
        let file = fixture.file("first/source.py");
        let other = fixture.file("second/source.py");
        let state = parse_state(&PythonAdapter::for_test_file(&file), &file);
        let expected = state.source_facts.as_ref().unwrap();
        let facts = expected.python.as_ref().unwrap();
        assert_eq!(facts.callable_returns.len(), 9);
        assert!(
            facts.callable_returns.iter().any(|fact| !state
                .source_declaration_units
                .iter()
                .any(|(id, _)| *id == fact.declaration)),
            "nested callable remains source-only"
        );
        assert!(
            facts
                .callable_returns
                .iter()
                .any(|fact| fact.return_annotation.is_some() && fact.runtime_type.is_none())
        );
        assert!(
            facts
                .callable_returns
                .iter()
                .any(|fact| fact.return_annotation.is_none())
        );
        let oid = oid_for(SOURCE.as_bytes());
        let path = fixture.root().join("python-source.db");
        {
            let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                    &PythonAdapter::for_test_file(&file),
                    &state,
                )
                .unwrap();
        }
        std::fs::remove_file(file.abs_path()).unwrap();
        std::fs::remove_file(other.abs_path()).unwrap();
        let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        let generation = store.current_generation("python").unwrap();
        for mount in [&file, &other] {
            let read = store
                .python_source_facts(oid, generation, mount, &|| true)
                .unwrap()
                .unwrap();
            assert_eq!(&read.facts, facts);
            assert_eq!(read.occurrences, expected.occurrences);
        }
        let visits = Cell::new(0);
        assert!(
            store
                .python_source_facts(oid, generation, &file, &|| {
                    visits.set(visits.get() + 1);
                    visits.get() < 5
                })
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .python_source_facts(oid, generation, &file, &|| true)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn python_return_publication_requires_empty_marker_and_seals_rows() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("empty.py", "")
            .build();
        let file = fixture.file("empty.py");
        let mut state = parse_state(&PythonAdapter::for_test_file(&file), &file);
        let oid = oid_for(b"");
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store.current_generation("python").unwrap();
        let facts = state.source_facts.as_mut().unwrap().python.take().unwrap();
        assert!(
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                    &PythonAdapter::for_test_file(&file),
                    &state
                )
                .is_err()
        );
        state.source_facts.as_mut().unwrap().python = Some(facts);
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                &PythonAdapter::for_test_file(&file),
                &state,
            )
            .unwrap();
        assert!(
            store
                .python_source_facts(oid, generation, &file, &|| true)
                .unwrap()
                .unwrap()
                .facts
                .callable_returns
                .is_empty()
        );
        store
            .conn
            .execute_fixture(|conn| {
                assert!(
                    conn.execute("UPDATE blob_meta SET python_source_version=NULL", [])
                        .is_err()
                );
                conn.execute_batch("DELETE FROM source_language_manifests WHERE family=6;")?;
                Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
            })
            .unwrap();
        assert!(
            store
                .python_source_facts(oid, generation, &file, &|| true)
                .is_err()
        );
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                &PythonAdapter::for_test_file(&file),
                &state,
            )
            .unwrap();
        assert!(
            store
                .python_source_facts(oid, generation, &file, &|| true)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn python_return_rows_have_indexed_access_exact_accounting_and_immutable_links() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("source.py", SOURCE)
            .build();
        let file = fixture.file("source.py");
        let state = parse_state(&PythonAdapter::for_test_file(&file), &file);
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let oid = oid_for(SOURCE.as_bytes());
        let generation = store.current_generation("python").unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                &PythonAdapter::for_test_file(&file),
                &state,
            )
            .unwrap();
        for index in 0..32 {
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(
                        oid_for(format!("publication {index}").as_bytes()),
                        "python",
                    ),
                    &PythonAdapter::for_test_file(&file),
                    &state,
                )
                .unwrap();
        }
        for refreshed in [false, true] {
            if refreshed {
                store.refresh_planner_statistics().unwrap();
            }
            let conn = store.read_conn().unwrap();
            let plan = conn
                .prepare(&format!(
                "EXPLAIN QUERY PLAN {}",
                brokk_bifrost_python_analysis::analyzer::python::source_storage::PYTHON_SOURCE_HEADER_SQL
            ))
                .unwrap()
                .query_map(
                    rusqlite::params![
                        oid.to_string(),
                        generation.get(),
                        brokk_bifrost_core::analyzer::python_facts::PYTHON_SOURCE_FACTS_VERSION,
                        brokk_bifrost_store::analyzer::store::structural_vocabulary::structural_format_identity(brokk_bifrost_core::analyzer::model::Language::Python).facts_version,
                            brokk_bifrost_store::analyzer::store::structural_vocabulary::structural_format_identity(brokk_bifrost_core::analyzer::model::Language::Python).witness.as_ref().map(|w| w.as_slice())
                    ],
                    |row| row.get::<_, String>(3),
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                plan.iter()
                    .any(|step| step.contains("SEARCH blob") && step.contains("INDEX")),
                "{plan:?}"
            );
            assert!(
                plan.iter().all(|step| !step.starts_with("SCAN ")),
                "{plan:?}"
            );
        }
        // Corrupt arenas fail closed: a declaration outside the occurrence
        // arena, a malformed reference list, and payloads of the wrong shape.
        for corruption in [
            "jsonb_set(payload_jsonb, '$[0][0]', 99999)",
            "jsonb_set(payload_jsonb, '$[0][3]', jsonb('{}'))",
            "jsonb_set(payload_jsonb, '$[0][1]', jsonb('\"x\"'))",
            "jsonb('{}')",
            "jsonb('[[0]]')",
        ] {
            store
                .conn
                .execute_fixture(move |conn| {
                    conn.execute_batch(&format!(
                        "UPDATE source_python_arenas SET payload_jsonb = {corruption}
                         WHERE blob_id = (SELECT id FROM blobs WHERE blob_oid = '{oid}');"
                    ))?;
                    Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
                })
                .unwrap();
            assert!(
                store
                    .python_source_facts(oid, generation, &file, &|| true)
                    .is_err(),
                "corrupt arena was accepted: {corruption}"
            );
            store
                .conn
                .execute_fixture(move |conn| {
                    conn.execute("DELETE FROM blobs WHERE blob_oid = ?1", [oid.to_string()])?;
                    Ok::<_, brokk_bifrost_store::analyzer::store::StoreError>(())
                })
                .unwrap();
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                    &PythonAdapter::for_test_file(&file),
                    &state,
                )
                .unwrap();
        }
        store.conn.execute_fixture(|conn| {
        let costs=conn.prepare("SELECT marker.logical_rows,marker.payload_bytes,cost.logical_rows,cost.payload_bytes FROM source_python_manifests marker JOIN source_python_costs cost ON cost.blob_id=marker.blob_id").unwrap()
            .query_map([],|row|Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?,row.get::<_,i64>(2)?,row.get::<_,i64>(3)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert!(costs.iter().all(|(a,b,c,d)|(a,b)==(c,d)),"{costs:?}");
        conn.execute("DELETE FROM blobs",[])?;
        for table in ["source_python_manifests","source_python_arenas"] {
            let count:i64=conn.query_row(&format!("SELECT COUNT(*) FROM {table}"),[],|row|row.get(0))?;
            assert_eq!(count,0,"blob deletion must cascade {table}");
        }
        Ok::<_,brokk_bifrost_store::analyzer::store::StoreError>(())
    }).unwrap();
    }
}
