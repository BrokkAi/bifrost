#[cfg(test)]
mod rust_item_source_tests {
    //! Canonical Rust item/type publication through the real producer and store.

    use brokk_bifrost_store::analyzer::store::test_support::assert_rust_source_read_cancellation_retries;

    use brokk_bifrost_store::analyzer::store::test_blob_oid as oid_for;

    use brokk_bifrost_analysis::analyzer::store::test_support::parse_state;

    use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;

    use brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore;

    use std::sync::Arc;

    use brokk_bifrost_core::cancellation::CancellationToken;

    use brokk_bifrost_core::hash::HashMap;

    use brokk_bifrost_core::hash::HashSet;

    use brokk_bifrost_store::analyzer::store::PersistBatchTargets;

    use brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRouteGap;
    use brokk_bifrost_core::analyzer::rust_facts::{
        RustItemMacroExpansion, RustItemMacroSourcePosition, RustItemSourceFacts,
        RustTypeSourceFact,
    };
    use brokk_bifrost_rust::hierarchy::RustHierarchySourceFacts;
    use brokk_bifrost_rust_analysis::analyzer::rust::source_storage::RustSourceStorage;
    use brokk_bifrost_test_macros::hardwon;

    const ITEM_SOURCE: &str = concat!(
        "struct Caf\u{e9}; type Unicode = Caf\u{e9};\n",
        r#"
struct Item;
struct Fields<T> { value: Option<Result<T, Error>> }
union GenericUnion<T> { value: T }
type GenericAlias<T> = Option<T>;
const VALUE: Item = Item;
static STATIC_VALUE: Item = Item;
enum Variants<T> { Unit, Tuple(T), Named { value: T } }
fn annotated<T>() -> Result<Option<T>, Error> { todo!() }
trait Trait<T> {
    type Required<'a>;
    type Defaulted = Item;
    fn required(&self, r#type: u8);
    members!{}
}
impl<'a, T: Bound, const N: usize> Trait<T> for Item {
    fn required(&self, r#type: u8) {}
    type Value = &[Outer<Item>];
}
impl !Trait<Item> for Missing {}
type Unsupported = (Item, Item);
extern "C" { fn variadic(value: u8, /* parameter trivia */ ...); }
mod outer {
    use crate::{Item as Alias, Trait};
    wrap! {
        impl Trait<Item> for Alias { fn embedded(&self) -> Option<Self> { todo!() } }
        struct Embedded<T> { value: Result<T, Error> }
    }
    helper::wrap! { use crate::Hidden; type RawAlias = Outer<Item>::Assoc; }
    broken! { impl Trait<Item> for Missing { fn bad(&self, value: ); } }
    empty!{}
}
"#
    );

    #[test]
    #[hardwon("#14077: stored unread item regions must agree with canonical macro positions")]
    fn unread_item_macro_spans_read_the_published_census() {
        let source =
            "outer! { inner! { fn generated() {} } }\nfn ordinary() { call!(matches!(x, 1)); }\n";
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let facts = state.source_facts.as_ref().unwrap();
        let expected = vec![(0, source.find('\n').unwrap())];
        let projected =
            brokk_bifrost_rust::declarations::rust_structural_unread_item_regions(facts)
                .into_iter()
                .map(|range| (range.start_byte, range.end_byte))
                .collect::<Vec<_>>();
        assert_eq!(projected, expected);
        let oid = oid_for(source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        let store_api: &brokk_bifrost_analysis::analyzer::store::AnalyzerStore = &store;
        let mut actual = store_api
            .rust_unread_item_macro_spans(oid, generation, &|| true)
            .unwrap()
            .unwrap();
        actual.sort();
        assert_eq!(actual, expected);
        assert!(
            store_api
                .rust_unread_item_macro_spans(oid, generation, &|| false)
                .unwrap()
                .is_none()
        );
        assert!(
            store_api
                .rust_unread_item_macro_spans(oid_for(b"missing"), generation, &|| true)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    #[hardwon("#16766: foreign Rust facts withdrew the owner publication")]
    fn rust_readers_refuse_foreign_formats_without_withdrawing_healthy_publication() {
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_store::analyzer::store::structural_vocabulary::{
            StructuralFormatIdentity, structural_format_identity,
        };
        let source = "emit_items! {}\n";
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let file = fixture.file("src/lib.rs");
        let adapter = RustAdapter::for_tests();
        let state = parse_state(&adapter, &file);
        let oid = oid_for(source.as_bytes());
        let expected = structural_format_identity(Language::Rust);
        let tag = StructuralFormatIdentity::TOKENIZED_MARKER;
        let global = if expected.witness.is_some() {
            expected.facts_version - tag
        } else {
            expected.facts_version
        };
        let foreign_witness = if expected.witness == Some([7; 32]) {
            [8; 32]
        } else {
            [7; 32]
        };
        let formats = [
            StructuralFormatIdentity::new(global + 1, expected.witness),
            StructuralFormatIdentity::new(global, Some(foreign_witness)),
        ];
        if expected.witness.is_some() {
            assert_eq!(
                formats[1].facts_version, expected.facts_version,
                "same-marker full-witness refusal"
            );
        }
        for foreign in formats {
            let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                    &adapter,
                    &state,
                )
                .unwrap();
            let generation = store.current_generation("rust").unwrap();
            store.conn.execute(move |conn| {
                conn.execute_batch("DROP TRIGGER source_fact_manifests_declared_fields_are_immutable; DROP TRIGGER common_source_requirements_are_immutable;").unwrap();
                conn.execute("UPDATE source_fact_manifests SET facts_version=?1, structural_format_identity=?2", rusqlite::params![foreign.facts_version, foreign.witness.as_ref().map(|w| w.as_slice())]).unwrap();
                conn.execute("UPDATE blob_meta SET source_facts_version=?1", [foreign.facts_version]).unwrap();
            });
            let before = store.conn.execute(|conn| {
                conn.query_row(
                    "SELECT is_complete, publication_witness, source_facts_version, (SELECT structural_format_identity FROM source_fact_manifests) FROM blob_meta",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, bool>(0)?,
                            r.get::<_, Option<i64>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Option<Vec<u8>>>(3)?,
                        ))
                    },
                )
                .unwrap()
            });
            let unread = store
                .rust_unread_item_macro_spans(oid, generation, &|| true)
                .unwrap_err();
            assert!(unread.is_missing_required_source_facts(), "{unread}");
            let hierarchy =
                match store.rust_hierarchy_source_facts(oid, generation, &adapter, &file, &|| true)
                {
                    Err(error) => error,
                    Ok(_) => panic!("foreign format must be unavailable"),
                };
            assert!(hierarchy.is_missing_required_source_facts(), "{hierarchy}");
            let after = store.conn.execute(|conn| {
                conn.query_row(
                    "SELECT is_complete, publication_witness, source_facts_version, (SELECT structural_format_identity FROM source_fact_manifests) FROM blob_meta",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, bool>(0)?,
                            r.get::<_, Option<i64>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Option<Vec<u8>>>(3)?,
                        ))
                    },
                )
                .unwrap()
            });
            assert_eq!(before, after);
            assert!(after.0);
        }
    }

    #[test]
    #[hardwon("#16766: malformed Rust format tuples must remain corruption")]
    fn rust_readers_withdraw_invalid_format_tuples() {
        let source = "emit_items! {}\n";
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let file = fixture.file("src/lib.rs");
        let adapter = RustAdapter::for_tests();
        let state = parse_state(&adapter, &file);
        let oid = oid_for(source.as_bytes());
        for hierarchy in [false, true] {
            let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                    &adapter,
                    &state,
                )
                .unwrap();
            let generation = store.current_generation("rust").unwrap();
            store.conn.execute(|conn| conn.execute_batch("DROP TRIGGER source_fact_manifests_declared_fields_are_immutable; UPDATE source_fact_manifests SET structural_format_identity=x'01';").unwrap());
            let error = if hierarchy {
                match store.rust_hierarchy_source_facts(oid, generation, &adapter, &file, &|| true)
                {
                    Err(error) => error,
                    Ok(_) => panic!("invalid tuple"),
                }
            } else {
                store
                    .rust_unread_item_macro_spans(oid, generation, &|| true)
                    .unwrap_err()
            };
            assert!(error.is_corrupt(), "{error}");
            assert!(!store.conn.execute(|conn| {
                conn.query_row("SELECT is_complete FROM blob_meta", [], |r| {
                    r.get::<_, bool>(0)
                })
                .unwrap()
            }));
        }
    }

    #[test]
    #[hardwon("#16766: a missing Rust family marker must remain corruption")]
    fn rust_hierarchy_invalid_current_format_marker_withdraws_publication() {
        let source = "emit_items! {}\n";
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let file = fixture.file("src/lib.rs");
        let adapter = RustAdapter::for_tests();
        let state = parse_state(&adapter, &file);
        let oid = oid_for(source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &adapter,
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        store.conn.execute_fixture(|conn| {
            conn.execute_batch("DROP TRIGGER source_fact_manifests_no_reopen; UPDATE source_fact_manifests SET publication_state='building'; PRAGMA ignore_check_constraints=ON; UPDATE source_rust_manifests SET macro_facts_version=0; PRAGMA ignore_check_constraints=OFF; UPDATE source_fact_manifests SET publication_state='complete';").unwrap();
        });
        let error =
            match store.rust_hierarchy_source_facts(oid, generation, &adapter, &file, &|| true) {
                Err(error) => error,
                Ok(_) => panic!("invalid marker must be corrupt"),
            };
        assert!(error.is_corrupt(), "{error}");
        assert!(!store.conn.execute(|conn| {
            conn.query_row("SELECT is_complete FROM blob_meta", [], |r| {
                r.get::<_, bool>(0)
            })
            .unwrap()
        }));
    }

    #[test]
    #[hardwon("#16766: the unread item census admitted a missing metadata format version")]
    fn unread_item_census_rejects_inconsistent_source_format_metadata() {
        let source = "emit_items! {}\n";
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let oid = oid_for(source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        assert!(
            !store
                .rust_unread_item_macro_spans(oid, generation, &|| true)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        store.conn.execute(|conn| {
            // Simulate a corrupt on-disk publication despite the normal sealing guard.
            conn.execute_batch("DROP TRIGGER common_source_requirements_are_immutable; UPDATE blob_meta SET source_facts_version = NULL;").unwrap();
        });
        let error = store
            .rust_unread_item_macro_spans(oid, generation, &|| true)
            .unwrap_err();
        assert!(error.is_corrupt(), "{error}");
        assert!(
            error
                .to_string()
                .contains("inconsistent source format metadata"),
            "{error}"
        );
    }

    #[test]
    #[hardwon("#14077: an unpublished item census withdrew a complete source blob")]
    fn unread_item_census_distinguishes_unpublished_and_corrupt_markers() {
        let source = "emit_items! {}\n";
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let oid = oid_for(source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "DROP TRIGGER source_fact_manifests_no_reopen;
                 UPDATE source_fact_manifests SET publication_state = 'building';",
            )
            .unwrap();
        });
        assert!(
            store
                .rust_unread_item_macro_spans(oid, generation, &|| true)
                .unwrap()
                .is_none()
        );
        store.conn.execute_fixture(|conn| {
            let complete: bool = conn
                .query_row("SELECT is_complete FROM blob_meta", [], |row| row.get(0))
                .unwrap();
            assert!(complete, "an unpublished census must not withdraw the blob");
            conn.execute_batch(
                "PRAGMA ignore_check_constraints = ON;
                 UPDATE source_rust_manifests SET macro_facts_version = 0;
                 PRAGMA ignore_check_constraints = OFF;
                 UPDATE source_fact_manifests SET publication_state = 'complete';",
            )
            .unwrap();
        });
        assert!(
            store
                .rust_unread_item_macro_spans(oid, generation, &|| true)
                .is_err()
        );
        store.conn.execute(|conn| {
            let complete: bool = conn
                .query_row("SELECT is_complete FROM blob_meta", [], |row| row.get(0))
                .unwrap();
            assert!(
                !complete,
                "a malformed marker is corrupt and withdraws its publication"
            );
        });
    }

    #[test]
    #[hardwon("#14077: reading each macro rescanned the occurrence arena")]
    fn many_unread_item_macros_read_one_filtered_arena_pass() {
        use std::cell::Cell;

        let source = (0..1000)
            .map(|index| format!("emit_{index}! {{ fn hidden_{index}() {{}} }}\n"))
            .collect::<String>();
        let fixture = InlineTestProject::new().file("src/lib.rs", &source).build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let facts = state.source_facts.as_ref().unwrap();
        let expected = brokk_bifrost_rust::declarations::rust_structural_unread_item_regions(facts)
            .into_iter()
            .map(|range| (range.start_byte, range.end_byte))
            .collect::<Vec<_>>();
        assert_eq!(expected.len(), 1000);
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let oid = oid_for(source.as_bytes());
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        let polls = Cell::new(0);
        let actual = store
            .rust_unread_item_macro_spans(oid, generation, &|| {
                polls.set(polls.get() + 1);
                true
            })
            .unwrap()
            .unwrap();
        assert_eq!(actual, expected);
        // Poll each matching arena row to avoid returning a partially read census.
        assert_eq!(
            polls.get(),
            3 + facts.rust_items.macros.len() + expected.len() * 2,
            "one cancellation poll per macro, matching arena row, and projected item"
        );
        let polls = Cell::new(0);
        assert!(
            store
                .rust_unread_item_macro_spans(oid, generation, &|| {
                    polls.set(polls.get() + 1);
                    polls.get() <= facts.rust_items.macros.len() + 2
                })
                .unwrap()
                .is_none(),
            "cancellation during the filtered arena traversal refuses the census"
        );
        assert_eq!(
            store
                .rust_unread_item_macro_spans(oid, generation, &|| true)
                .unwrap()
                .unwrap(),
            expected
        );
    }

    #[test]
    fn unread_macro_provenance_filter_and_corruption() {
        use serde_json::json;
        for (count, value, missing) in [
            (1, json!(0), false),
            (2, json!(1), false),
            (4, json!(2), false),
            (5, json!(0), false),
            (65, json!(0), false),
            (1, json!(null), false),
            (1, json!(true), false),
            (1, json!("0"), false),
            (1, json!(0.5), false),
            (1, json!(3), false),
            (1, json!(0), true),
            (1, json!("out-of-range"), false),
            (5, json!(false), false),
        ] {
            let source = (0..count)
                .map(|i| format!("emit_{i}! {{}}\n"))
                .collect::<String>();
            let fixture = InlineTestProject::new().file("src/lib.rs", &source).build();
            let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
            let oid = oid_for(source.as_bytes());
            let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                    &RustAdapter::for_tests(),
                    &state,
                )
                .unwrap();
            let generation = store.current_generation("rust").unwrap();
            let v = value.clone();
            store.conn.execute_fixture(move |conn| {
                let mut stmt = conn.prepare("SELECT invocation_occurrence_id FROM source_rust_item_macro_expansions WHERE source_position IN (0,1) ORDER BY invocation_occurrence_id").unwrap();
                let ids: Vec<usize> = stmt.query_map([], |row| row.get(0)).unwrap().map(|r| r.unwrap()).collect();
                assert_eq!(ids.len(), count);
                if missing {
                    conn.execute("DELETE FROM source_occurrence_arenas", []).unwrap();
                } else {
                    let len = if v == json!("out-of-range") { ids[0] } else { ids[ids.len()-1]+1 };
                    let mut arena = vec![json!([0, 1, 1, 1, 0]); len];
                    if v != json!("out-of-range") {
                        for id in ids { arena[id][4] = v.clone(); }
                    }
                    conn.execute("UPDATE source_occurrence_arenas SET spans=jsonb(?1)", [serde_json::to_string(&arena).unwrap()]).unwrap();
                }
            });
            let result = store.rust_unread_item_macro_spans(oid, generation, &|| true);
            if !missing && value == json!(0) {
                assert_eq!(result.unwrap().unwrap().len(), count);
            } else if !missing && (value == json!(1) || value == json!(2)) {
                assert!(result.unwrap().unwrap().is_empty());
            } else {
                let error = result.unwrap_err();
                assert!(error.is_corrupt(), "{value}: {error}");
            }
        }
    }

    #[test]
    #[hardwon("#16766: macro arguments admitted a foreign structural witness")]
    fn rust_macro_argument_keys_cross_the_source_store_boundary() {
        use brokk_bifrost_core::analyzer::rust_facts::{
            RustImplCensusBoundaryKind, RustMacroArgumentKey,
        };
        use brokk_bifrost_core::gitblob::BlobKey;
        let source = include_str!("fixtures/rust-macro-arguments/lib.rs");
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let facts = &state.source_facts.as_ref().unwrap().rust_items;
        let boundaries = facts.impl_census_boundaries.clone();
        let expected_arguments = facts.macro_arguments.clone();
        let key = BlobKey::unvaried(oid_for(source.as_bytes()), "rust");
        let database = fixture.root().join("macro-arguments.db");
        let store = ConcreteAnalyzerStore::open_persistent(&database).unwrap();
        store
            .write_parsed_blob(&key, &RustAdapter::for_tests(), &state)
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        drop(store);
        drop(state);
        let store = ConcreteAnalyzerStore::open_persistent(&database).unwrap();
        let restored = store
            .rust_hierarchy_source_facts(
                key.oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("src/lib.rs"),
                &|| true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(restored.items.macro_arguments, expected_arguments);
        let mut derives = Vec::new();
        let mut expanding = Vec::new();
        for (ordinal, boundary) in boundaries.iter().enumerate() {
            let attributes = store
                .rust_macro_argument_attributes(
                    &key,
                    generation,
                    ordinal,
                    &CancellationToken::new(),
                )
                .unwrap()
                .unwrap();
            let rendered = attributes
                .iter()
                .map(|attribute| {
                    (
                        attribute
                            .path
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>(),
                        attribute.from_cfg_attr,
                        attribute
                            .keys
                            .iter()
                            .map(|key| match key {
                                RustMacroArgumentKey::Ident(name) => name.as_str(),
                                RustMacroArgumentKey::Unparsed => "<unparsed>",
                            })
                            .collect::<Vec<_>>(),
                    )
                })
                .collect::<Vec<_>>();
            if boundary.kind == RustImplCensusBoundaryKind::Derive {
                derives.push(
                    rendered
                        .iter()
                        .map(|(path, cfg, keys)| {
                            (
                                path.join("::"),
                                *cfg,
                                keys.iter().map(|key| (*key).to_owned()).collect::<Vec<_>>(),
                            )
                        })
                        .collect::<Vec<_>>(),
                );
            }
            if boundary.kind == RustImplCensusBoundaryKind::ExpandingAttribute
                && rendered
                    .iter()
                    .any(|(path, _, _)| path == &["fixture", "test"])
            {
                expanding.push(
                    rendered
                        .iter()
                        .map(|(path, cfg, keys)| {
                            (
                                path.join("::"),
                                *cfg,
                                keys.iter().map(|key| (*key).to_owned()).collect::<Vec<_>>(),
                            )
                        })
                        .collect::<Vec<_>>(),
                );
            }
        }
        let expected = |path: &str, cfg: bool, keys: &[&str]| {
            (
                path.to_owned(),
                cfg,
                keys.iter().map(|key| (*key).to_owned()).collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            derives,
            vec![
                vec![
                    expected("fx", false, &["rename", "default"]),
                    expected("fx", true, &["crate"]),
                    expected("fx", false, &["<unparsed>", "<unparsed>"]),
                    expected("marker", false, &[]),
                    expected("fx", false, &["<unparsed>"]),
                    expected("fx", true, &["<unparsed>"]),
                    expected("fx", false, &["skip"])
                ],
                vec![
                    expected("fx", false, &["rename"]),
                    expected("fx", false, &["skip"]),
                    expected("fx", false, &["default"])
                ],
                vec![expected("fx", false, &["skip"])],
            ]
        );
        assert_eq!(
            expanding,
            vec![
                vec![expected("fixture::test", false, &["flavor", "start"])],
                vec![expected("fixture::test", false, &[])]
            ]
        );
        let assert_denied = |statement: &str| {
            let statement = statement.to_owned();
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                store.conn.execute(move |conn| conn.execute(&statement, []))
            }))
            .expect_err("sealed-family writer unexpectedly allowed a write");
            let message = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic.downcast_ref::<&'static str>().copied())
                .unwrap_or("non-string panic");
            assert!(message.contains("sealed family"), "{message}");
            assert!(message.contains("expected"), "{message}");
        };
        for statement in [
            "UPDATE source_rust_macro_attributes SET from_cfg_attr=0",
            "UPDATE source_rust_macro_attribute_paths SET segment='changed'",
            "DELETE FROM source_rust_macro_argument_keys",
        ] {
            assert_denied(statement);
        }
        assert!(
            store
                .rust_macro_argument_attributes(
                    &key,
                    generation,
                    boundaries.len(),
                    &CancellationToken::new()
                )
                .unwrap()
                .is_none()
        );
        // Recreate a same-generation publication produced by a different
        // structural-format branch without changing its valid Rust census.
        use brokk_bifrost_store::analyzer::store::structural_vocabulary::{
            StructuralFormatIdentity, structural_format_identity,
        };
        let expected =
            structural_format_identity(brokk_bifrost_core::analyzer::model::Language::Rust);
        let tag = StructuralFormatIdentity::TOKENIZED_MARKER;
        let global = if expected.witness.is_some() {
            expected.facts_version - tag
        } else {
            expected.facts_version
        };
        let witness = if expected.witness == Some([0x5a; 32]) {
            [0x5b; 32]
        } else {
            [0x5a; 32]
        };
        let foreign = StructuralFormatIdentity::new(global, Some(witness));
        store.conn.execute(move |conn| {
            conn.execute_batch("DROP TRIGGER source_fact_manifests_declared_fields_are_immutable; DROP TRIGGER common_source_requirements_are_immutable;").unwrap();
            conn.execute("UPDATE source_fact_manifests SET facts_version=?1, structural_format_identity=?2", rusqlite::params![foreign.facts_version, witness.as_slice()]).unwrap();
            conn.execute("UPDATE blob_meta SET source_facts_version=?1", [foreign.facts_version]).unwrap();
        });
        assert!(
            store
                .rust_macro_argument_attributes(&key, generation, 0, &CancellationToken::new())
                .unwrap()
                .is_none(),
            "foreign structural facts must not supply macro arguments"
        );
        store.conn.execute(move |conn| {
            conn.execute(
                "UPDATE source_fact_manifests SET facts_version=?1, structural_format_identity=?2",
                rusqlite::params![
                    expected.facts_version,
                    expected.witness.as_ref().map(|w| w.as_slice())
                ],
            )
            .unwrap();
            conn.execute(
                "UPDATE blob_meta SET source_facts_version=?1",
                [expected.facts_version],
            )
            .unwrap();
        });
        assert!(
            store
                .rust_macro_argument_attributes(&key, generation, 0, &CancellationToken::new())
                .unwrap()
                .is_some()
        );
        let oid_text = key.oid.to_string();
        store.conn.execute_fixture(move |conn| {
            // M3a cannot represent a missing marker in its non-NULL manifest.
            // A malformed marker must fail closed as corruption.
            conn.execute_batch("PRAGMA ignore_check_constraints = ON")
                .unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE source_rust_manifests SET arguments_version=0
                 WHERE blob_id=(SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust')",
                    [oid_text],
                )
                .unwrap(),
                1
            );
            conn.execute_batch("PRAGMA ignore_check_constraints = OFF")
                .unwrap();
        });
        assert!(
            store
                .rust_macro_argument_attributes(&key, generation, 0, &CancellationToken::new())
                .unwrap()
                .is_none()
        );
        let unavailable = store
            .rust_hierarchy_source_facts(
                key.oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("src/lib.rs"),
                &|| true,
            )
            .unwrap_err();
        assert_eq!(
            unavailable.kind(),
            brokk_bifrost_core::analyzer::store_error::StoreErrorKind::Corrupt
        );
        assert!(
            unavailable
                .to_string()
                .contains("unavailable macro argument facts marker Some(0)"),
            "{unavailable}"
        );
    }

    fn canonical_order(items: &mut RustItemSourceFacts, types: &mut [RustTypeSourceFact]) {
        // Family roots are sets keyed by source identity. Context and nested-child
        // vector order is part of the publication contract and is not normalized.
        items.syntax.sort_by_key(|row| row.occurrence.get());
        items.impls.sort_by_key(|row| row.declaration.get());
        items.traits.sort_by_key(|row| row.declaration.get());
        items.aliases.sort_by_key(|row| row.declaration.get());
        items.callables.sort_by_key(|row| row.declaration.get());
        items.values.sort_by_key(|row| row.declaration.get());
        items.generics.sort_by_key(|row| row.declaration.get());
        items.macros.sort_by_key(|row| row.invocation.get());
        items
            .import_contexts
            .sort_by_key(|row| row.declaration.get());
        types.sort_by_key(|row| row.occurrence.get());
    }

    #[test]
    fn rust_primary_query_occurrences_reopen_without_equal_range_provenance_aliasing() {
        use brokk_bifrost_core::analyzer::source_facts::{
            SourceFactRows, SourceOccurrence, SourceOccurrenceId, SourceOccurrenceProvenance,
        };

        let fixture = InlineTestProject::new()
            .file("src/lib.rs", ITEM_SOURCE)
            .build();
        let file = fixture.file("src/lib.rs");
        let mut state = parse_state(&RustAdapter::for_tests(), &file);
        let facts = state.source_facts.as_mut().unwrap();
        let alias = &facts.rust_items.aliases[0];
        let selected = facts.occurrences.declaration(alias.declaration).occurrence;
        let range = facts.occurrences.occurrence(selected).range;
        assert_eq!(
            facts.occurrences.occurrence(selected).provenance,
            SourceOccurrenceProvenance::PrimaryNode
        );
        let expected = facts
            .occurrences
            .occurrences()
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                row.range.start_byte == range.start_byte
                    && row.range.end_byte == range.end_byte
                    && row.provenance == SourceOccurrenceProvenance::PrimaryNode
            })
            .map(|(index, _)| SourceOccurrenceId::try_from_index(index).unwrap())
            .collect::<HashSet<_>>();
        // Exact equal spans are legal for distinct provenance. Publish the extra
        // source-only rows through the normal writer to exercise that boundary.
        let mut occurrences = facts.occurrences.occurrences().to_vec();
        for provenance in [
            SourceOccurrenceProvenance::ExplicitSubspan,
            SourceOccurrenceProvenance::Embedded,
        ] {
            occurrences.push(SourceOccurrence { range, provenance });
        }
        facts.occurrences =
            SourceFactRows::new(occurrences, facts.occurrences.declarations().to_vec());
        let oid = oid_for(ITEM_SOURCE.as_bytes());
        let path = fixture.root().join("primary-query-source.db");
        let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        drop(state);
        drop(store);
        std::fs::remove_file(file.abs_path()).unwrap();
        let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        let query_range = range.start_byte..range.end_byte;
        assert!(
            store
                .rust_primary_occurrences_at(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                    generation,
                    query_range.clone(),
                    &|| false
                )
                .unwrap()
                .is_none()
        );
        let actual = store
            .rust_primary_occurrences_at(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                generation,
                query_range.clone(),
                &|| true,
            )
            .unwrap()
            .unwrap()
            .into_iter()
            .collect::<HashSet<_>>();
        assert_eq!(actual, expected);
        assert!(
            store
                .rust_primary_occurrences_at(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                    generation,
                    ITEM_SOURCE.len() + 1..ITEM_SOURCE.len() + 2,
                    &|| true
                )
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .rust_primary_occurrences_at(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(
                        oid_for(b"unpublished query"),
                        "rust"
                    ),
                    generation,
                    query_range.clone(),
                    &|| true
                )
                .is_err()
        );
        store.drop_rust_modules_table_for_test();
        assert!(
            store
                .rust_primary_occurrences_at(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                    generation,
                    query_range,
                    &|| true
                )
                .is_err()
        );
    }

    #[test]
    fn rust_item_type_source_inventory_reopens_with_exact_ids_and_ordered_children() {
        let fixture = InlineTestProject::new()
            .file("src/lib.rs", ITEM_SOURCE)
            .file("other/lib.rs", ITEM_SOURCE)
            .build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let source = state.source_facts.as_ref().expect("Rust source facts");
        let mut expected_items = source.rust_items.clone();
        assert!(!expected_items.native_impl_scopes.is_empty());
        // Native scopes are parsed publication inputs, not source-inventory readback.
        expected_items.native_impl_scopes.clear();
        let mut expected_types = source.rust_types.clone();
        let expected_declarations = source.occurrences.declarations().to_vec();
        let expected_imports = source.imports.clone();
        let expected_modules: HashMap<_, _> = source
            .rust_modules
            .as_ref()
            .unwrap()
            .declarations
            .iter()
            .map(|module| (module.declaration, module.name.clone()))
            .collect();
        canonical_order(&mut expected_items, &mut expected_types);
        assert!(expected_items.syntax.iter().any(|row| row.has_error));
        assert!(expected_items.syntax.iter().any(|row| !row.has_error));
        assert!(
            expected_items
                .impls
                .iter()
                .any(|row| row.negation.is_some())
        );
        assert!(
            expected_items
                .aliases
                .iter()
                .any(|row| row.target_type.is_none())
        );
        assert!(!expected_items.import_contexts.is_empty());
        assert!(
            expected_items
                .callables
                .iter()
                .any(|row| row.return_type.is_some())
        );
        assert!(
            expected_items
                .callables
                .iter()
                .any(|row| row.return_type.is_none())
        );
        assert!(
            expected_items
                .values
                .iter()
                .any(|row| row.declared_type.is_some())
        );
        assert!(
            expected_items
                .values
                .iter()
                .any(|row| row.declared_type.is_none())
        );
        let type_ids: HashSet<_> = expected_types.iter().map(|ty| ty.occurrence).collect();
        for group in &expected_items.generics {
            assert!(!group.parameters.is_empty());
            assert!(
                expected_items
                    .contexts
                    .iter()
                    .any(|context| context.owner == Some(group.declaration)),
                "generic owner lacks a source context: {group:?}"
            );
        }
        assert!(
            expected_items.contexts.iter().any(|context| {
                context.kind
                    == brokk_bifrost_core::analyzer::rust_facts::RustSourceContextKind::Type
                    && expected_items
                        .values
                        .iter()
                        .any(|value| value.context == context.context)
                    && expected_items
                        .generics
                        .iter()
                        .any(|group| Some(group.declaration) == context.owner)
            }),
            "generic fields must retain their type-owner context"
        );
        for ty in &expected_types {
            if let brokk_bifrost_core::analyzer::rust_facts::RustTypeSourceShape::Path {
                segments,
                ..
            } = &ty.shape
            {
                for argument in segments
                    .iter()
                    .filter_map(|segment| segment.generic_arguments.as_ref())
                    .flat_map(|arguments| &arguments.arguments)
                {
                    assert!(type_ids.contains(argument), "missing nested type: {ty:?}");
                }
            }
        }
        let expected_usage = state.rust_usage_facts.clone();
        let expected_links: HashSet<_> = state.source_declaration_units.iter().cloned().collect();
        let oid = oid_for(ITEM_SOURCE.as_bytes());
        let path = fixture.root().join("rust-item-source.db");
        let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        drop(state);
        drop(store);

        // Readback must depend only on the sealed publication and mounted path,
        // even when the temporary project's original source is no longer readable.
        std::fs::remove_file(fixture.file("src/lib.rs").abs_path()).unwrap();

        let reopened = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        let actual = reopened
            .rust_hierarchy_source_facts(
                oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("src/lib.rs"),
                &|| true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(actual.items, expected_items);
        assert_eq!(actual.types, expected_types);
        assert_eq!(actual.declarations, expected_declarations);
        assert_eq!(actual.imports, expected_imports);
        assert_eq!(actual.module_names, expected_modules);
        assert!(!actual.declaration_units.is_empty());
        assert_eq!(
            actual
                .declaration_units
                .iter()
                .cloned()
                .collect::<HashSet<_>>(),
            expected_links
        );
        for (declaration, unit) in &actual.declaration_units {
            assert!(actual.declarations.get(declaration.index()).is_some());
            assert_eq!(unit.source(), &fixture.file("src/lib.rs"));
        }
        let other = reopened
            .rust_hierarchy_source_facts(
                oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("other/lib.rs"),
                &|| true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(other.items, actual.items);
        assert_eq!(other.types, actual.types);
        assert_eq!(other.declarations, actual.declarations);
        assert_eq!(other.imports, actual.imports);
        assert_eq!(other.module_names, actual.module_names);
        assert_eq!(
            other.declaration_units.len(),
            actual.declaration_units.len()
        );
        for (_, unit) in &other.declaration_units {
            assert_eq!(unit.source(), &fixture.file("other/lib.rs"));
        }
        let checks = std::cell::Cell::new(0usize);
        let completed = reopened
            .rust_hierarchy_source_facts(
                oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("src/lib.rs"),
                &|| {
                    checks.set(checks.get() + 1);
                    true
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(completed, actual);
        let final_checks = checks.get();
        for stop_at in [final_checks / 2, final_checks - 2, final_checks] {
            checks.set(0);
            let cancelled = reopened
                .rust_hierarchy_source_facts(
                    oid,
                    generation,
                    &RustAdapter::for_tests(),
                    &fixture.file("src/lib.rs"),
                    &|| {
                        checks.set(checks.get() + 1);
                        checks.get() < stop_at
                    },
                )
                .unwrap();
            assert!(
                cancelled.is_none(),
                "no partial hierarchy bundle at check {stop_at}"
            );
        }
        assert_eq!(
            reopened
                .rust_usage_facts(&brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"))
                .unwrap(),
            expected_usage,
            "source item publication does not change current Rust projection membership"
        );
    }

    #[test]
    fn rust_item_macro_descriptors_reopen_with_source_positions_and_outcomes() {
        let source = r#"
direct! { struct Embedded; }
statement!();
empty!{}
fn nested() { qualified::nested!(); }
<unrequested!()>::invoke!{}
"#;
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let source_facts = state.source_facts.as_ref().expect("Rust source facts");
        let text = |occurrence| {
            let range = source_facts.occurrences.occurrence(occurrence).range;
            &source[range.start_byte..range.end_byte]
        };
        let expected = source_facts.rust_items.macros.clone();
        let descriptor = |prefix: &str| {
            expected
                .iter()
                .find(|macro_fact| text(macro_fact.invocation).starts_with(prefix))
                .unwrap_or_else(|| panic!("missing macro descriptor {prefix:?}: {expected:?}"))
        };
        assert_eq!(
            descriptor("direct!").position,
            RustItemMacroSourcePosition::DirectItem
        );
        assert!(matches!(
            descriptor("direct!").expansion,
            RustItemMacroExpansion::Parsed(_)
        ));
        assert_eq!(
            descriptor("statement!").position,
            RustItemMacroSourcePosition::ItemStatement
        );
        assert_eq!(
            descriptor("statement!").expansion,
            RustItemMacroExpansion::EmptyInterior
        );
        assert_eq!(
            descriptor("empty!").position,
            RustItemMacroSourcePosition::DirectItem
        );
        assert_eq!(
            descriptor("empty!").expansion,
            RustItemMacroExpansion::EmptyInterior
        );
        assert_eq!(
            descriptor("qualified::nested!").position,
            RustItemMacroSourcePosition::Other
        );
        assert_eq!(
            descriptor("qualified::nested!").expansion,
            RustItemMacroExpansion::EmptyInterior
        );
        assert_eq!(
            descriptor("unrequested!").position,
            RustItemMacroSourcePosition::Other
        );
        assert_eq!(
            descriptor("unrequested!").expansion,
            RustItemMacroExpansion::NotRequested
        );

        let oid = oid_for(source.as_bytes());
        let path = fixture.root().join("rust-item-macro-source.db");
        let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        drop(state);
        drop(store);
        std::fs::remove_file(fixture.file("src/lib.rs").abs_path()).unwrap();

        let reopened = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        let actual = reopened
            .rust_hierarchy_source_facts(
                oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("src/lib.rs"),
                &|| true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(actual.items.macros, expected);
    }

    #[test]
    fn rust_macro_source_definitions_reopen_with_exact_nested_rows() {
        let source = r#"
macro_rules! evaluate {
    ($expression:expr) => { $expression };
    ($name:ident, $value:literal) => { $name = $value };
    ($( [$nested:ident] ),*) => { $($nested);* };
    () => { fixed_target(); };
}
fn use_macro() { evaluate!(answer, 42); }
"#;
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let file = fixture.file("src/lib.rs");
        let state = parse_state(&RustAdapter::for_tests(), &file);
        let expected = state
            .source_facts
            .as_ref()
            .expect("Rust source facts")
            .rust_items
            .macro_definitions
            .clone();
        assert_eq!(expected.len(), 1, "macro source facts={expected:?}");
        assert_eq!(expected[0].arms.len(), 4, "macro source facts={expected:?}");
        assert!(
            expected
                .iter()
                .flat_map(|definition| &definition.arms)
                .any(|arm| { !arm.patterns.is_empty() && !arm.ident_roles.is_empty() })
        );
        assert!(
            expected
                .iter()
                .flat_map(|definition| &definition.arms)
                .any(|arm| {
                    arm.transcriber_identifiers
                        .as_ref()
                        .is_some_and(|identifiers| {
                            identifiers.iter().any(|name| name == "fixed_target")
                        })
                }),
            "macro transcriber identifiers are captured structurally: {expected:#?}"
        );

        let oid = oid_for(source.as_bytes());
        let path = fixture.root().join("rust-macro-source-facts.db");
        let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        drop(state);
        drop(store);
        std::fs::remove_file(file.abs_path()).unwrap();

        let reopened = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        let actual = reopened
            .rust_hierarchy_source_facts(oid, generation, &RustAdapter::for_tests(), &file, &|| {
                true
            })
            .unwrap()
            .unwrap();
        assert_eq!(actual.items.macro_definitions, expected);
    }

    #[test]
    fn rust_macro_source_marker_is_required_and_fresh_empty_family_is_readable() {
        let fixture = InlineTestProject::new().file("src/lib.rs", "").build();
        let file = fixture.file("src/lib.rs");
        let state = parse_state(&RustAdapter::for_tests(), &file);
        let oid = oid_for(b"");
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        let fresh = store
            .rust_hierarchy_source_facts(oid, generation, &RustAdapter::for_tests(), &file, &|| {
                true
            })
            .unwrap()
            .unwrap();
        assert!(fresh.items.macro_definitions.is_empty());

        store.conn.execute_fixture(|conn| {
            conn.execute_batch(
                "DROP TRIGGER source_fact_manifests_no_reopen;
             UPDATE source_fact_manifests SET publication_state = 'building';
             PRAGMA ignore_check_constraints = ON;
             UPDATE source_rust_manifests SET macro_facts_version = 0;
             PRAGMA ignore_check_constraints = OFF;
             UPDATE source_fact_manifests SET publication_state = 'complete';",
            )
            .unwrap();
        });
        assert!(
            store
                .rust_hierarchy_source_facts(
                    oid,
                    generation,
                    &RustAdapter::for_tests(),
                    &file,
                    &|| true
                )
                .is_err()
        );

        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let repaired = store
            .rust_hierarchy_source_facts(oid, generation, &RustAdapter::for_tests(), &file, &|| {
                true
            })
            .unwrap()
            .unwrap();
        assert!(repaired.items.macro_definitions.is_empty());
    }

    #[test]
    fn rust_macro_source_read_cancellation_retries_after_all_rows() {
        let source = r#"
macro_rules! many {
    ($a:ident) => { $a };
    ($b:ident) => { $b };
    ($c:ident) => { $c };
    ($d:ident) => { $d };
    ($e:ident) => { $e };
    ($f:ident) => { $f };
}
fn invoke() { many!(value); }
"#;
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let file = fixture.file("src/lib.rs");
        let state = parse_state(&RustAdapter::for_tests(), &file);
        let oid = oid_for(source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();

        assert_rust_source_read_cancellation_retries(
            |cancellation| {
                store
                    .rust_hierarchy_source_facts(
                        oid,
                        generation,
                        &RustAdapter::for_tests(),
                        &file,
                        cancellation,
                    )
                    .unwrap()
            },
            20,
            |complete, retried| {
                assert_eq!(complete.items.macro_definitions.len(), 1);
                assert!(complete.items.macro_definitions[0].arms.len() >= 6);
                assert_eq!(
                    retried.items.macro_definitions,
                    complete.items.macro_definitions
                );
            },
        );
    }

    #[test]
    fn repeated_embedded_macro_definitions_keep_exact_source_unit_bridges() {
        let source = r#"
macro_rules! passthrough { ($($item:item)*) => { $($item)* }; }
passthrough! { macro_rules! first { ($name:ident) => {}; } }
passthrough! { macro_rules! second { ($name:ident) => {}; } }
"#;
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let file = fixture.file("src/lib.rs");
        let state = parse_state(&RustAdapter::for_tests(), &file);
        let parsed = state.source_facts.as_ref().expect("Rust source facts");
        let definitions = &parsed.rust_items.macro_definitions;
        let embedded_definitions = definitions
            .iter()
            .filter(|definition| {
                let occurrence = parsed
                    .occurrences
                    .declaration(definition.declaration)
                    .occurrence;
                parsed.occurrences.occurrence(occurrence).provenance
                == brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance::Embedded
            })
            .collect::<Vec<_>>();
        assert_eq!(
            embedded_definitions.len(),
            2,
            "embedded definitions={definitions:?}"
        );
        let expected_definitions = definitions.clone();
        let definition_ids: HashSet<_> = embedded_definitions
            .iter()
            .map(|definition| definition.declaration)
            .collect();
        assert_eq!(definition_ids.len(), embedded_definitions.len());
        for definition in embedded_definitions {
            let occurrence = parsed
                .occurrences
                .declaration(definition.declaration)
                .occurrence;
            assert_eq!(
                parsed.occurrences.occurrence(occurrence).provenance,
                brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance::Embedded
            );
        }
        let expected_links: HashSet<_> = state
            .source_declaration_units
            .iter()
            .filter(|(declaration, _)| definition_ids.contains(declaration))
            .cloned()
            .collect();
        for declaration in &definition_ids {
            assert!(
                expected_links
                    .iter()
                    .any(|(linked_declaration, _)| linked_declaration == declaration),
                "embedded macro definition has no source-unit bridge: {declaration:?}"
            );
        }

        let oid = oid_for(source.as_bytes());
        let store = ConcreteAnalyzerStore::open_persistent(
            &fixture.root().join("embedded-macro-source.db"),
        )
        .unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        drop(state);
        drop(store);
        std::fs::remove_file(file.abs_path()).unwrap();
        let reopened = ConcreteAnalyzerStore::open_persistent(
            &fixture.root().join("embedded-macro-source.db"),
        )
        .unwrap();
        let actual = reopened
            .rust_hierarchy_source_facts(oid, generation, &RustAdapter::for_tests(), &file, &|| {
                true
            })
            .unwrap()
            .unwrap();
        assert_eq!(actual.items.macro_definitions, expected_definitions);
        assert_eq!(
            actual
                .declaration_units
                .iter()
                .filter(|(declaration, _)| definition_ids.contains(declaration))
                .cloned()
                .collect::<HashSet<_>>(),
            expected_links
        );
    }

    #[test]
    fn declaration_annotations_cannot_cross_source_owners_when_sealing() {
        let fixture = InlineTestProject::new()
            .file("src/lib.rs", ITEM_SOURCE)
            .build();
        let file = fixture.file("src/lib.rs");
        let state = parse_state(&RustAdapter::for_tests(), &file);
        let oid = oid_for(ITEM_SOURCE.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        let before = store
            .rust_hierarchy_source_facts(oid, generation, &RustAdapter::for_tests(), &file, &|| {
                true
            })
            .unwrap()
            .unwrap();
        for (item_kind, column) in [
            ("callable", "return_type_occurrence_id"),
            ("value", "declared_type_occurrence_id"),
        ] {
            store.conn.execute_fixture(move |conn| {
                conn.execute_batch(
                    "SAVEPOINT annotation_fault;
                 DROP TRIGGER source_fact_manifests_no_reopen;
                 UPDATE source_fact_manifests SET publication_state = 'building';",
                )
                .unwrap();
                let changed = conn
                    .execute(
                        &format!(
                            "UPDATE source_rust_items SET {column} = (
                   SELECT target_type_occurrence_id FROM source_rust_alias_items
                   WHERE target_type_occurrence_id IS NOT NULL ORDER BY declaration_id LIMIT 1
                 ) WHERE item_kind = ?1 AND {column} IS NOT NULL"
                        ),
                        [item_kind],
                    )
                    .unwrap();
                assert!(changed > 0, "annotation fixture has no {item_kind} rows");
                let blob_id: i64 = conn
                    .query_row("SELECT blob_id FROM source_fact_manifests", [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                let error =
                    brokk_bifrost_core::cache_db::seal_validation::validate_source_fact_seal(
                        conn, blob_id,
                    )
                    .expect_err("annotation from another source owner cannot seal");
                assert_eq!(
                    error.kind(),
                    brokk_bifrost_core::analyzer::store_error::StoreErrorKind::Corrupt
                );
                assert!(
                    error
                        .to_string()
                        .contains("canonical Rust declaration annotations are inconsistent"),
                    "{error}"
                );
                conn.execute_batch("ROLLBACK TO annotation_fault; RELEASE annotation_fault;")
                    .unwrap();
            });
            assert_eq!(
                store
                    .rust_hierarchy_source_facts(
                        oid,
                        generation,
                        &RustAdapter::for_tests(),
                        &file,
                        &|| true
                    )
                    .unwrap()
                    .unwrap(),
                before
            );
        }
    }

    #[test]
    fn malformed_macro_descriptor_shape_cannot_seal_or_change_the_publication() {
        let source = r#"
direct! { struct Embedded; }
statement!();
empty!{}
fn nested() { qualified::nested!(); }
"#;
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let oid = oid_for(source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        let before = store
            .rust_hierarchy_source_facts(
                oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("src/lib.rs"),
                &|| true,
            )
            .unwrap()
            .unwrap();

        for (label, mutation) in [
            (
                "missing source position",
                "UPDATE source_rust_item_macro_expansions
             SET source_position = NULL
             WHERE blob_id = ?1 AND source_position = 0",
            ),
            (
                "direct item without replay outcome",
                "UPDATE source_rust_item_macro_expansions
             SET expansion_kind = 4, root_occurrence_id = NULL
             WHERE blob_id = ?1 AND source_position = 0",
            ),
        ] {
            let label = label.to_owned();
            let mutation = mutation.to_owned();
            store.conn.execute_fixture(move |conn| {
                let id: i64 = conn
                    .query_row(
                        "SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = 'rust'",
                        [oid.to_string()],
                        |row| row.get(0),
                    )
                    .unwrap();
                conn.execute_batch(
                    "SAVEPOINT rust_macro_descriptor_fault;
                 DROP TRIGGER source_fact_manifests_no_reopen;",
                )
                .unwrap();
                conn.execute(
                    "UPDATE source_fact_manifests
                 SET publication_state = 'building'
                 WHERE blob_id = ?1",
                    [id],
                )
                .unwrap();
                let changed = conn.execute(mutation.as_str(), [id]).unwrap();
                assert!(changed > 0, "{label} fixture mutation changed no rows");
                let error =
                    brokk_bifrost_core::cache_db::seal_validation::validate_source_fact_seal(
                        conn, id,
                    )
                    .expect_err("incomplete macro descriptors must not seal");
                assert_eq!(
                    error.kind(),
                    brokk_bifrost_core::analyzer::store_error::StoreErrorKind::Corrupt
                );
                // Removing a parsed root also leaves its embedded context without
                // expansion evidence. Both sealing constraints reject that state;
                // their execution order is not part of the schema contract.
                let message = error.to_string();
                assert!(
                    message.contains("canonical Rust macro position is incomplete")
                        || message.contains("canonical Rust item or type facts are inconsistent"),
                    "{label}: {error}"
                );
                conn.execute_batch(
                    "ROLLBACK TO rust_macro_descriptor_fault;
                 RELEASE rust_macro_descriptor_fault;",
                )
                .unwrap();
            });
            assert_eq!(
                store
                    .rust_hierarchy_source_facts(
                        oid,
                        generation,
                        &RustAdapter::for_tests(),
                        &fixture.file("src/lib.rs"),
                        &|| true,
                    )
                    .unwrap()
                    .unwrap(),
                before,
                "failed descriptor seal changed the published facts"
            );
        }
    }

    #[test]
    fn empty_rust_item_inventory_is_complete_but_cancellation_and_stale_generation_are_not() {
        let fixture = InlineTestProject::new().file("src/lib.rs", "").build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let oid = oid_for(b"");
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        assert_eq!(
            store
                .rust_unread_item_macro_spans(oid, generation, &|| true)
                .unwrap(),
            Some(Vec::new())
        );
        assert!(
            store
                .rust_unread_item_macro_spans(oid, generation, &|| false)
                .unwrap()
                .is_none()
        );
        let RustHierarchySourceFacts { items, types, .. } = store
            .rust_hierarchy_source_facts(
                oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("src/lib.rs"),
                &|| true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(items.contexts.len(), 1);
        assert_eq!(items.syntax.len(), 1);
        assert!(!items.syntax[0].has_error);
        assert!(items.impls.is_empty() && items.traits.is_empty() && types.is_empty());
        assert!(
            store
                .rust_hierarchy_source_facts(
                    oid,
                    generation,
                    &RustAdapter::for_tests(),
                    &fixture.file("src/lib.rs"),
                    &|| false
                )
                .unwrap()
                .is_none()
        );
        let checks = std::cell::Cell::new(0);
        assert!(
            store
                .rust_hierarchy_source_facts(
                    oid,
                    generation,
                    &RustAdapter::for_tests(),
                    &fixture.file("src/lib.rs"),
                    &|| {
                        checks.set(checks.get() + 1);
                        checks.get() < 4
                    }
                )
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .rust_hierarchy_source_facts(
                    oid,
                    generation,
                    &RustAdapter::for_tests(),
                    &fixture.file("src/lib.rs"),
                    &|| true
                )
                .unwrap()
                .is_some()
        );
        store
            .ensure_language_epoch_value("rust", "item-source-stale-generation")
            .unwrap();
        assert!(
            store
                .rust_hierarchy_source_facts(
                    oid,
                    generation,
                    &RustAdapter::for_tests(),
                    &fixture.file("src/lib.rs"),
                    &|| true
                )
                .is_err()
        );
    }

    #[test]
    fn unpublished_rust_item_inventory_is_not_a_valid_empty_result() {
        let fixture = InlineTestProject::new()
            .file("src/lib.rs", "struct Pending;")
            .build();
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("rust", "item-source-unpublished")
            .unwrap();
        let oid = oid_for(b"struct Pending;");
        store
            .register_blobs(
                &[brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust")],
                generation,
            )
            .unwrap();
        assert!(
            store
                .rust_hierarchy_source_facts(
                    oid,
                    generation,
                    &RustAdapter::for_tests(),
                    &fixture.file("src/lib.rs"),
                    &|| true
                )
                .is_err()
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#5780: empty use groups have contexts but no named declaration properties"
    )]
    #[test]
    #[hardwon("#5968: empty import groups panicked and opened nonexistent binder surfaces")]
    fn empty_import_groups_publish_contexts_without_import_leaf_rows() {
        let source = "use crate::{}; helper::wrap! { use crate::{}; }";
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        assert!(state.source_facts.as_ref().unwrap().imports.is_empty());
        assert!(
            state
                .resolution_facts
                .gaps
                .iter()
                .all(|gap| !matches!(gap.route(), Some(ResolutionRouteGap::UnknownBinder { .. })))
        );
        for source in [
            "use crate::{nested::{}};",
            "helper::wrap! { use crate::{nested::{}}; }",
            "use a::{};",
        ] {
            let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
            let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
            assert!(state.source_facts.as_ref().unwrap().imports.is_empty());
            assert!(
                state.resolution_facts.gaps.iter().all(|gap| !matches!(
                    gap.route(),
                    Some(ResolutionRouteGap::UnknownBinder { .. })
                )),
                "empty groups bind no names: {source}"
            );
            if source == "use a::{};" {
                assert!(
                    state.resolution_facts.gaps.iter().any(|gap| matches!(
                        gap.route(),
                        Some(ResolutionRouteGap::OmittedReference { terminal: Some(name), .. })
                            if state.resolution_facts.names[name.index()].spelling == "a"
                    )),
                    "empty group prefix retains its reference obligation"
                );
            }
        }
        let oid = oid_for(source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        let RustHierarchySourceFacts { items, types, .. } = store
            .rust_hierarchy_source_facts(
                oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("src/lib.rs"),
                &|| true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(items.import_contexts.len(), 2);
        assert_eq!(items.contexts.len(), 2);
        assert!(types.is_empty());
        assert!(
            store
                .rust_usage_facts(&brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"))
                .unwrap()
                .import_targets
                .is_empty()
        );
    }

    #[test]
    fn invalid_item_source_replacement_rolls_back_to_the_old_publication() {
        let fixture = InlineTestProject::new()
            .file("src/lib.rs", ITEM_SOURCE)
            .build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let oid = oid_for(ITEM_SOURCE.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        let before = store
            .rust_hierarchy_source_facts(
                oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("src/lib.rs"),
                &|| true,
            )
            .unwrap()
            .unwrap();

        let mut missing_syntax = state.clone();
        missing_syntax
            .source_facts
            .as_mut()
            .unwrap()
            .rust_items
            .syntax
            .clear();
        assert!(
            crate::engine_tests::repair_parsed_source(
                &store,
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &missing_syntax
            )
            .is_err()
        );
        assert_eq!(
            store
                .rust_hierarchy_source_facts(
                    oid,
                    generation,
                    &RustAdapter::for_tests(),
                    &fixture.file("src/lib.rs"),
                    &|| true
                )
                .unwrap()
                .unwrap(),
            before
        );

        let mut cycle = state.clone();
        let context = &mut cycle.source_facts.as_mut().unwrap().rust_items.contexts[1];
        context.parent = Some(context.context);
        assert!(
            crate::engine_tests::repair_parsed_source(
                &store,
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &cycle
            )
            .is_err()
        );
        assert_eq!(
            store
                .rust_hierarchy_source_facts(
                    oid,
                    generation,
                    &RustAdapter::for_tests(),
                    &fixture.file("src/lib.rs"),
                    &|| true
                )
                .unwrap()
                .unwrap(),
            before
        );

        let mut wrong_owner = state.clone();
        let items = &mut wrong_owner.source_facts.as_mut().unwrap().rust_items;
        let replacement = items.traits[0].declaration;
        items.callables[0].declaration = replacement;
        assert!(
            crate::engine_tests::repair_parsed_source(
                &store,
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &wrong_owner
            )
            .is_err()
        );
        assert_eq!(
            store
                .rust_hierarchy_source_facts(
                    oid,
                    generation,
                    &RustAdapter::for_tests(),
                    &fixture.file("src/lib.rs"),
                    &|| true
                )
                .unwrap()
                .unwrap(),
            before
        );
    }

    #[test]
    fn macro_definition_replay_contexts_publish_with_source_identity() {
        let source = r#"
macro_rules! evaluate { ($expression:expr) => { $expression }; }
const EXACT: usize = 1;
struct Other;
impl Other { const EXACT: usize = 2; }
fn module_reference() -> usize { evaluate!(EXACT) + evaluate!(EXACT | 8) }
fn associated_decoy() -> usize { evaluate!(Other::EXACT) }
fn lexical_decoy() -> usize { let EXACT = 3; evaluate!(EXACT) }
fn local_item_decoy() -> usize { const EXACT: usize = 4; evaluate!(EXACT) }
"#;
        let fixture = InlineTestProject::new().file("src/lib.rs", source).build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let oid = oid_for(source.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap_or_else(|error| {
                panic!(
                    "{error}; items={:?}",
                    state.source_facts.as_ref().unwrap().rust_items
                )
            });
        let generation = store.current_generation("rust").unwrap();
        let RustHierarchySourceFacts { items, .. } = store
            .rust_hierarchy_source_facts(
                oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("src/lib.rs"),
                &|| true,
            )
            .unwrap()
            .unwrap();
        let expected = &state.source_facts.as_ref().unwrap().rust_items;
        assert_eq!(items.contexts, expected.contexts);
        assert_eq!(items.macros, expected.macros);
        assert!(items.syntax.iter().any(|row| row.has_error));
    }

    #[test]
    fn cancelled_item_replacement_preserves_the_complete_inventory() {
        let fixture = InlineTestProject::new()
            .file("src/lib.rs", ITEM_SOURCE)
            .build();
        let state = Arc::new(parse_state(
            &RustAdapter::for_tests(),
            &fixture.file("src/lib.rs"),
        ));
        let oid = oid_for(ITEM_SOURCE.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let generation = store.current_generation("rust").unwrap();
        let before = store
            .rust_hierarchy_source_facts(
                oid,
                generation,
                &RustAdapter::for_tests(),
                &fixture.file("src/lib.rs"),
                &|| true,
            )
            .unwrap()
            .unwrap();
        for checks in [4, 40, 200] {
            let prepared = ConcreteAnalyzerStore::prepare_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                generation,
                &RustAdapter::for_tests(),
                Arc::clone(&state),
            )
            .unwrap();
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let (outcomes, stats) =
                brokk_bifrost_store::analyzer::store::test_support::repair_prepared_blobs(
                    &store,
                    vec![prepared],
                    &cancellation,
                    PersistBatchTargets::PRODUCTION,
                )
                .unwrap();
            assert!(
                cancellation.is_cancelled(),
                "cancellation checkpoint {checks}"
            );
            assert!(
                outcomes[0].error.is_some(),
                "cancellation checkpoint {checks}"
            );
            assert_eq!(stats.failed_blobs, 1);
            assert_eq!(
                store
                    .rust_hierarchy_source_facts(
                        oid,
                        generation,
                        &RustAdapter::for_tests(),
                        &fixture.file("src/lib.rs"),
                        &|| true
                    )
                    .unwrap()
                    .unwrap(),
                before
            );
        }
    }

    #[test]
    fn damaged_item_publication_is_rejected_and_repaired_by_normal_replacement() {
        for table in ["source_rust_manifests", "source_rust_type_segments"] {
            let fixture = InlineTestProject::new()
                .file("src/lib.rs", ITEM_SOURCE)
                .build();
            let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
            let oid = oid_for(ITEM_SOURCE.as_bytes());
            let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                    &RustAdapter::for_tests(),
                    &state,
                )
                .unwrap();
            let generation = store.current_generation("rust").unwrap();
            let original_blob: i64 = store.conn.execute(move |conn| {
                conn.query_row(
                    "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust'",
                    [oid.to_string()],
                    |row| row.get(0),
                )
                .unwrap()
            });
            let before = store
                .rust_hierarchy_source_facts(
                    oid,
                    generation,
                    &RustAdapter::for_tests(),
                    &fixture.file("src/lib.rs"),
                    &|| true,
                )
                .unwrap()
                .unwrap();
            store.conn.execute_fixture(move |conn| {
                // Fault injection deliberately bypasses sealing and FK protection.
                // Normal publication must still reject a missing witness or child.
                if table == "source_rust_manifests" {
                    let blob_id: i64 = conn
                        .query_row(
                            "SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = 'rust'",
                            [oid.to_string()],
                            |row| row.get(0),
                        )
                        .unwrap();
                    conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
                    let mut statement = conn
                        .prepare(
                            "SELECT name FROM sqlite_schema
                             WHERE type = 'table' AND name GLOB 'source_rust_*'
                             ORDER BY name",
                        )
                        .unwrap();
                    let tables = statement
                        .query_map([], |row| row.get::<_, String>(0))
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    drop(statement);
                    for rust_table in tables {
                        if rust_table != "source_rust_manifests" {
                            if matches!(
                                rust_table.as_str(),
                                "source_rust_macro_argument_keys" | "source_rust_macro_attribute_paths"
                            ) {
                                conn.execute(
                                    &format!(
                                        "DELETE FROM \"{rust_table}\"
                                         WHERE attribute_id IN (
                                             SELECT id FROM source_rust_macro_attributes WHERE blob_id = ?1
                                         )"
                                    ),
                                    [blob_id],
                                )
                                .unwrap();
                            } else {
                                conn.execute(
                                    &format!("DELETE FROM \"{rust_table}\" WHERE blob_id = ?1"),
                                    [blob_id],
                                )
                                .unwrap();
                            }
                        }
                    }
                    conn.execute(
                        "DELETE FROM source_rust_manifests WHERE blob_id = ?1",
                        [blob_id],
                    )
                    .unwrap();
                    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
                } else {
                    conn.execute_batch(&format!(
                        "PRAGMA foreign_keys = OFF;
                     DELETE FROM {table};
                     PRAGMA foreign_keys = ON;"
                    ))
                    .unwrap();
                }
            });
            if table == "source_rust_type_segments" {
                let orphans: i64 = store.conn.execute(|conn| {
                    conn.query_row("SELECT count(*) FROM pragma_foreign_key_check WHERE \"table\"='source_rust_type_generic_lists'", [], |row| row.get(0)).unwrap()
                });
                assert!(
                    orphans > 0,
                    "deleting type segments must orphan generic lists"
                );
            }
            assert!(
                store
                    .rust_hierarchy_source_facts(
                        oid,
                        generation,
                        &RustAdapter::for_tests(),
                        &fixture.file("src/lib.rs"),
                        &|| true
                    )
                    .is_err(),
                "{table}"
            );
            store
                .write_parsed_blob(
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                    &RustAdapter::for_tests(),
                    &state,
                )
                .unwrap();
            assert_eq!(
                store
                    .rust_hierarchy_source_facts(
                        oid,
                        generation,
                        &RustAdapter::for_tests(),
                        &fixture.file("src/lib.rs"),
                        &|| true
                    )
                    .unwrap()
                    .unwrap(),
                before,
                "{table}"
            );
            store.conn.execute(move |conn| {
                let repaired_blob: i64 = conn
                    .query_row(
                        "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust'",
                        [oid.to_string()],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    repaired_blob, original_blob,
                    "same-content repair preserves the blob id"
                );
                let violations: i64 = conn
                    .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                assert_eq!(violations, 0);
            });
        }
    }

    #[test]
    #[hardwon(
        "6402bbb96f71: pre-existing orphans underflowed SQLite's deferred FK counter, so repair COMMIT failed 787"
    )]
    fn damaged_repair_rolls_back_if_another_foreign_key_violation_remains() {
        let fixture = InlineTestProject::new()
            .file("src/lib.rs", ITEM_SOURCE)
            .build();
        let file = fixture.file("src/lib.rs");
        let adapter = RustAdapter::for_tests();
        let state = parse_state(&adapter, &file);
        let oid = oid_for(ITEM_SOURCE.as_bytes());
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust");
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store.write_parsed_blob(&key, &adapter, &state).unwrap();
        let generation = store.current_generation("rust").unwrap();
        store.conn.execute(|conn| {
            let _fixture = brokk_bifrost_store::analyzer::store::sealed_families::Fixture::new(conn);
            conn.execute_batch(
                "PRAGMA foreign_keys=OFF;
                UPDATE source_rust_manifests SET impl_count=impl_count+1;
                ATTACH DATABASE ':memory:' AS repair_probe;
                CREATE TABLE repair_probe.parent(id INTEGER PRIMARY KEY);
                CREATE TABLE repair_probe.child(parent_id INTEGER REFERENCES parent(id));
                INSERT INTO repair_probe.child VALUES(123);
                PRAGMA foreign_keys=ON;",
            )
            .unwrap();
            assert!(conn.query_row(
                "SELECT impl_count=(SELECT count(*) FROM source_rust_impl_items WHERE blob_id=manifest.blob_id)+1 FROM source_rust_manifests manifest",
                [], |row| row.get::<_, bool>(0),
            ).unwrap(), "the census must be damaged");
            let remaining: i64 = conn.query_row(
                "SELECT count(*) FROM pragma_foreign_key_check('child','repair_probe')",
                [], |row| row.get(0),
            ).unwrap();
            assert_eq!(remaining, 1, "the unrelated attached-schema orphan must exist");
        });
        assert!(
            store
                .rust_hierarchy_source_facts(oid, generation, &adapter, &file, &|| true)
                .is_err()
        );
        let before = store.conn.execute(|conn| {
            conn.query_row("SELECT id, (SELECT is_complete FROM blob_meta WHERE blob_id=blobs.id), (SELECT count(*) FROM source_rust_item_manifests WHERE blob_id=blobs.id) FROM blobs WHERE lang='rust'", [], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?))).unwrap()
        });
        let error = store.write_parsed_blob(&key, &adapter, &state).unwrap_err();
        assert!(error.is_corrupt(), "{error:?}");
        let after = store.conn.execute(|conn| {
            conn.query_row("SELECT id, (SELECT is_complete FROM blob_meta WHERE blob_id=blobs.id), (SELECT count(*) FROM source_rust_item_manifests WHERE blob_id=blobs.id) FROM blobs WHERE lang='rust'", [], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?))).unwrap()
        });
        assert_eq!(
            before, after,
            "failed repair must roll back all publication changes"
        );
        assert_eq!(before.1, 0, "the corrupt publication was withdrawn");
        assert_eq!(before.2, 1, "the damaged manifest remains on failure");
    }

    #[test]
    fn version_one_rust_blob_is_reprepared_with_same_oid_and_census() {
        let fixture = InlineTestProject::new()
            .file("src/lib.rs", "struct Resource; impl Resource {}")
            .build();
        let file = fixture.file("src/lib.rs");
        let source = "struct Resource; impl Resource {}";
        let state = parse_state(&RustAdapter::for_tests(), &file);
        let oid = oid_for(source.as_bytes());
        let key = brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust");
        let path = fixture.root().join("copy-absence-upgrade.db");
        let store = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        store
            .write_parsed_blob(&key, &RustAdapter::for_tests(), &state)
            .unwrap();
        store.conn.execute_fixture(move |conn| {
            conn.execute_batch("PRAGMA ignore_check_constraints = ON").unwrap();
            conn.execute("UPDATE source_rust_manifests SET item_facts_version=1, census_version=0, arguments_version=0 WHERE blob_id=(SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust')", [oid.to_string()]).unwrap();
            conn.execute_batch("PRAGMA ignore_check_constraints = OFF").unwrap();
        });
        drop(store);

        let reopened = ConcreteAnalyzerStore::open_persistent(&path).unwrap();
        assert_eq!(
            reopened
                .missing_parsed_blob_keys(std::slice::from_ref(&key))
                .unwrap()
                .as_slice(),
            std::slice::from_ref(&key)
        );
        reopened
            .write_parsed_blob(&key, &RustAdapter::for_tests(), &state)
            .unwrap();
        assert!(
            reopened
                .missing_parsed_blob_keys(std::slice::from_ref(&key))
                .unwrap()
                .is_empty()
        );
        reopened.conn.execute(move |conn| {
            let (version, census_version, impl_count, boundary_count): (i64, i64, i64, i64) = conn.query_row(
                "SELECT item.facts_version,census.census_version,census.impl_count,census.boundary_count
                   FROM blobs AS b JOIN source_rust_item_manifests AS item ON item.blob_id=b.id
                   JOIN source_rust_impl_census_files AS census ON census.blob_id=b.id
                  WHERE b.blob_oid=?1 AND b.lang='rust'",
                [oid.to_string()],
                |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
            ).unwrap();
            assert_eq!((version, census_version, impl_count, boundary_count), (2, 1, 1, 0));
        });
    }

    #[test]
    fn sealed_item_rows_are_guarded_and_sparse_child_ordinals_cannot_reseal() {
        let fixture = InlineTestProject::new()
            .file("src/lib.rs", ITEM_SOURCE)
            .build();
        let state = parse_state(&RustAdapter::for_tests(), &fixture.file("src/lib.rs"));
        let oid = oid_for(ITEM_SOURCE.as_bytes());
        let store = ConcreteAnalyzerStore::open_ephemeral().unwrap();
        store
            .write_parsed_blob(
                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
                &RustAdapter::for_tests(),
                &state,
            )
            .unwrap();
        let assert_denied = |statement: &str| {
            let statement = statement.to_owned();
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                store.conn.execute(move |conn| conn.execute(&statement, []))
            }))
            .expect_err("sealed-family writer unexpectedly allowed a write");
            let message = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic.downcast_ref::<&'static str>().copied())
                .unwrap_or("non-string panic");
            assert!(message.contains("sealed family"), "{message}");
            assert!(message.contains("expected"), "{message}");
        };
        for (table, column) in [
            ("source_rust_item_syntax", "has_error"),
            ("source_rust_item_contexts", "context_kind"),
            ("source_rust_types", "path_kind"),
            ("source_rust_type_segments", "name"),
            ("source_rust_items", "return_type_occurrence_id"),
            ("source_rust_items", "declared_type_occurrence_id"),
            ("source_rust_item_macro_expansions", "expansion_kind"),
            ("source_rust_item_macro_expansions", "source_position"),
        ] {
            for statement in [
                format!("UPDATE {table} SET {column} = {column}"),
                format!("DELETE FROM {table}"),
            ] {
                assert_denied(&statement);
            }
        }
        store.conn.execute_fixture(|conn| {
        for table in ["source_rust_item_generic_parameters", "source_rust_item_body_children", "source_rust_callable_parameters", "source_rust_type_wrappers", "source_rust_type_segments", "source_rust_type_generic_arguments"] {
            conn.execute_batch("SAVEPOINT item_shape_fault; DROP TRIGGER source_fact_manifests_no_reopen; UPDATE source_fact_manifests SET publication_state = 'building';").unwrap();
            // Preserve row/payload accounting while making the last child sparse.
            let changed = conn.execute(&format!("UPDATE {table} SET ordinal = ordinal + 1 WHERE ordinal = (SELECT MAX(ordinal) FROM {table})"), []).unwrap();
            assert!(changed > 0, "fixture must populate {table}");
            let blob_id: i64 = conn.query_row("SELECT blob_id FROM source_fact_manifests", [], |row| row.get(0)).unwrap();
            let error = brokk_bifrost_core::cache_db::seal_validation::validate_source_fact_seal(conn, blob_id).expect_err("sparse ordinals must fail sealing");
            assert_eq!(error.kind(), brokk_bifrost_core::analyzer::store_error::StoreErrorKind::Corrupt);
            assert!(error.to_string().contains("canonical Rust item or type"), "{table}: {error}");
            conn.execute_batch("ROLLBACK TO item_shape_fault; RELEASE item_shape_fault;").unwrap();
        }
    });
    }
}
