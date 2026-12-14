// Included inside rust_crates::tests to reuse the real workspace fixture and
// the canonical live-row comparison, without another normalization oracle.
#[test]
#[hardwon("#11187: a literal edit in A left B on the old topology with stale exported coordinates")]
#[hardwon(
    "#11173: the v2 frontier producer was excluded from the fresh carried-consumer certificate"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn literal_edits_reuse_symbolic_consumers_with_current_answers() {
    use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned_queries;
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use std::collections::BTreeMap;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    fn source(value: u8) -> String {
        format!("pub struct Token;\npub trait Service {{}}\npub fn value() -> u8 {{ {value} }}\n")
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn summaries(store: &ConcreteAnalyzerStore) -> BTreeMap<String, Vec<u8>> {
        store
            .read_conn()
            .unwrap()
            .prepare(
                "SELECT context.crate_name,summary.output_digest
             FROM resolution_unit_summary_versions version
             JOIN resolution_unit_summaries summary USING(summary_id)
             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             WHERE version.valid_until IS NULL AND context.target_kind='lib'
               AND context.crate_name IN ('a','b','c','d') ORDER BY 1",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn topologies(store: &ConcreteAnalyzerStore) -> BTreeMap<String, Vec<u8>> {
        store
            .read_conn()
            .unwrap()
            .prepare(
                "SELECT context.crate_name,publication.digest
             FROM resolution_unit_summary_versions version JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             JOIN resolution_unit_summary_reads publication USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL AND context.target_kind='lib'
               AND context.crate_name IN ('a','b','c','d') AND publication.kind='context_publication' ORDER BY 1",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn published_references(store: &ConcreteAnalyzerStore) -> (i64, String) {
        let conn = store.read_conn().unwrap();
        let expected:BTreeMap<(String,String),(i64,i64)>=conn.prepare(
            "SELECT alternative.namespace,alternative.name,member.blob_id,alternative.target_site
             FROM resolution_unit_summary_versions version JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id)
             JOIN rust_resolution_unit_summary_binding_alternatives alternative USING(summary_id,owner_handle)
             JOIN resolution_unit_summary_members member ON member.summary_id=alternative.summary_id AND member.member_ordinal=alternative.target_member_ordinal
             WHERE version.lang='rust' AND version.valid_until IS NULL AND context.crate_name='a' AND context.target_kind='lib'
               AND owner.module_path='crate' AND alternative.origin='declaration' AND alternative.name IN ('Token','Service','value')"
        ).unwrap().query_map([],|row|Ok(((row.get(0)?,row.get(1)?),(row.get(2)?,row.get(3)?))))
            .unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert!(
            expected.contains_key(&("type".into(), "Service".into())),
            "{expected:?}"
        );
        let expected_symbols: BTreeSet<_> = expected.keys().cloned().collect();
        type BindingCoordinates = (String, String, String, Option<i64>, Option<i64>);
        let exports:Vec<BindingCoordinates>=conn.prepare(
            "SELECT context.crate_name,exports.namespace,exports.name,exports.declaration_member_ordinal,exports.declaration_site_surface_ordinal
             FROM resolution_unit_summary_versions version JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             JOIN rust_resolution_unit_summary_exports_surface exports USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL AND context.crate_name IN ('b','c','d') AND context.target_kind='lib'
               AND exports.module_path='crate' AND exports.name IN ('Token','Service','value')
               AND exports.target_unit_key=(SELECT v.unit_key FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND t.crate_name='a' AND t.target_kind='lib')
               AND exports.target_module_path='crate' AND exports.target_name=exports.name ORDER BY 1,2,3"
        ).unwrap().query_map([],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)))
            .unwrap().collect::<rusqlite::Result<_>>().unwrap();
        let mut exported = BTreeMap::<String, BTreeSet<(String, String)>>::new();
        for (unit, namespace, name, blob, site) in &exports {
            assert!(
                blob.is_none() && site.is_none(),
                "foreign export retained a coordinate: {exports:?}"
            );
            exported
                .entry(unit.clone())
                .or_default()
                .insert((namespace.clone(), name.clone()));
        }
        assert_eq!(
            exported.keys().map(String::as_str).collect::<Vec<_>>(),
            ["b", "c", "d"]
        );
        for (unit, symbols) in exported {
            assert_eq!(symbols, expected_symbols, "{unit} export inventory");
        }
        let bindings:Vec<BindingCoordinates>=conn.prepare(
            "SELECT context.crate_name,alternative.namespace,alternative.name,alternative.target_member_ordinal,alternative.target_site
             FROM resolution_unit_summary_versions version JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             JOIN rust_resolution_unit_summary_binding_owners owner USING(summary_id)
             JOIN rust_resolution_unit_summary_binding_alternatives alternative USING(summary_id,owner_handle)
             WHERE version.lang='rust' AND version.valid_until IS NULL AND context.crate_name IN ('b','c','d') AND context.target_kind='lib'
               AND owner.kind='module' AND owner.module_path='crate'
               AND alternative.name IN ('Token','Service','value') AND alternative.origin='named_import'
               AND alternative.target_unit_key=(SELECT v.unit_key FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND t.crate_name='a' AND t.target_kind='lib')
               AND alternative.target_module_path='crate' AND alternative.target_name=alternative.name
               AND alternative.target_form='foreign' ORDER BY 1,2,3"
        ).unwrap().query_map([],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?)))
            .unwrap().collect::<rusqlite::Result<_>>().unwrap();
        let mut dense = BTreeMap::<String, BTreeSet<(String, String)>>::new();
        for (unit, namespace, name, blob, site) in &bindings {
            assert!(
                blob.is_none() && site.is_none(),
                "foreign binding retained a coordinate: {bindings:?}"
            );
            dense
                .entry(unit.clone())
                .or_default()
                .insert((namespace.clone(), name.clone()));
        }
        for unit in ["b", "c", "d"] {
            let symbols = dense
                .get(unit)
                .unwrap_or_else(|| panic!("missing symbolic bindings for {unit}: {bindings:?}"));
            assert!(
                symbols.contains(&("type".into(), "Service".into())),
                "{bindings:?}"
            );
            assert!(
                symbols.contains(&("value".into(), "value".into())),
                "{bindings:?}"
            );
        }
        type ImplReference = (String, Option<i64>, String, String);
        let implementations:Vec<ImplReference>=conn.prepare(
            "SELECT context.crate_name,trait.local_target_member_ordinal,trait.target_module_path,identity.spelling
             FROM resolution_unit_summary_versions version JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             JOIN rust_resolution_unit_summary_trait_endpoints_surface trait USING(summary_id)
             JOIN rust_resolution_unit_summary_trait_endpoints_surface subject USING(summary_id,member_ordinal,owner_module_path,relation_surface_ordinal)
             JOIN resolution_identities identity ON identity.id=trait.target_identity_id
             WHERE version.lang='rust' AND version.valid_until IS NULL AND context.crate_name IN ('c','d') AND context.target_kind='lib'
             AND trait.endpoint_role='trait' AND trait.endpoint_state='resolved'
             AND subject.endpoint_role='subject' AND subject.endpoint_state='resolved'
             AND trait.target_unit_key=(SELECT v.unit_key FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL AND t.crate_name='a' AND t.target_kind='lib')
             AND subject.target_unit_key=version.unit_key AND subject.local_target_member_ordinal IS NOT NULL
             ORDER BY 1"
        ).unwrap().query_map([],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)))
            .unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(
            implementations
                .iter()
                .map(|row| row.0.as_str())
                .collect::<Vec<_>>(),
            ["c", "d"],
            "{implementations:?}"
        );
        for (_, member, module, name) in &implementations {
            assert!(
                member.is_none(),
                "foreign impl coordinate: {implementations:?}"
            );
            assert_eq!((module.as_str(), name.as_str()), ("crate", "Service"));
        }
        let blob = expected[&("type".into(), "Token".into())].0;
        let oid = conn
            .query_row("SELECT blob_oid FROM blobs WHERE id=?1", [blob], |row| {
                row.get(0)
            })
            .unwrap();
        (blob, oid)
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn reverse_consumers(store: &ConcreteAnalyzerStore) -> BTreeMap<String, Vec<u8>> {
        let mut conn = store.read_conn().unwrap();
        let (workspace, generation, revision): (String, i64, i64) = conn
            .query_row(
                "SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: brokk_bifrost_store::analyzer::store::WorkspaceId(workspace.clone()),
            lang: "rust".into(),
            generation: brokk_bifrost_store::analyzer::store::GenerationId::from_persisted(generation),
            revision,
        };
        store
            .select_workspace_snapshots(
                &mut conn,
                &WorkspaceSnapshots::from_iter([("rust".into(), snapshot)]),
            )
            .unwrap();
        let units:BTreeMap<String,Vec<u8>>=conn.prepare(
            "SELECT context.crate_name,version.unit_key FROM resolution_unit_summary_versions version
             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL AND context.target_kind='lib' AND context.crate_name IN ('a','b','c','d')"
        ).unwrap().query_map([],|row|Ok((row.get(0)?,row.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        let pin = pinned_queries()
            .into_iter()
            .find(|pin| pin.name == "rust_crate_content_consumers")
            .expect("batched content-consumer query is registered");
        let consumers: BTreeSet<Vec<u8>> = conn
            .prepare(&pin.sql)
            .unwrap()
            .query_map(
                params![
                    workspace,
                    generation,
                    serde_json::to_string(&[
                        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                            units["a"]
                                .as_slice()
                                .try_into()
                                .expect("crate keys have 32 bytes")
                        )
                    ])
                    .unwrap(),
                    brokk_bifrost_store::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity(),
                    "[]"
                ],
                |row| row.get(0),
            )
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let names: BTreeSet<_> = units
            .iter()
            .filter(|(_, key)| consumers.contains(*key))
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(
            names,
            BTreeSet::from(["b", "c", "d"]),
            "direct and foreign readers include all three consumer units: {consumers:?}"
        );
        let direct:BTreeSet<String>=conn.prepare(
            "SELECT DISTINCT context.crate_name FROM resolution_unit_summary_versions version JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             JOIN resolution_unit_summary_dependencies dependency USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL AND context.crate_name IN ('b','c','d') AND context.target_kind='lib'
               AND dependency.dependency_unit_key=?1"
        ).unwrap().query_map([&units["a"]],|row|row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(
            direct,
            BTreeSet::from(["b".to_owned()]),
            "direct Cargo edges must find B but not C/D"
        );
        units
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn compare_fresh(
        project: &BuiltInlineTestProject,
        warm: &WorkspaceAnalyzer,
        config: AnalyzerConfig,
    ) {
        let fresh = project.certified_workspace_analyzer(config);
        prepare_rust_for_test(&fresh);
        assert_eq!(
            topologies(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    warm.store().unwrap().as_ref()
                )
            ),
            topologies(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    fresh.store().unwrap().as_ref()
                )
            )
        );
        assert_eq!(
            summaries(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    warm.store().unwrap().as_ref()
                )
            ),
            summaries(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    fresh.store().unwrap().as_ref()
                )
            )
        );
        assert_eq!(
            live_crate_rows(
                &brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    warm.store().unwrap().as_ref()
                )
                .read_conn()
                .unwrap()
            ),
            live_crate_rows(
                &brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    fresh.store().unwrap().as_ref()
                )
                .read_conn()
                .unwrap()
            )
        );
        published_references(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                fresh.store().unwrap().as_ref(),
            ),
        );
        let paths = [
            "a/src/lib.rs",
            "b/src/lib.rs",
            "c/src/lib.rs",
            "d/src/lib.rs",
            "stable/src/lib.rs",
        ];
        assert_eq!(
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(warm, &paths),
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(&fresh, &paths),
            "#11187: literal edit answers, identities, byte ranges and completion match fresh"
        );
    }
    let project=InlineTestProject::new().with_git()
        .file("Cargo.toml","[workspace]\nmembers=['a','b','c','d','stable']\nresolver='2'\n")
        .file("a/Cargo.toml","[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
        .file("b/Cargo.toml","[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\nstable={path='../stable'}\n")
        .file("c/Cargo.toml","[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='../b'}\nstable={path='../stable'}\n")
        .file("d/Cargo.toml","[package]\nname='d'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nc={path='../c'}\nstable={path='../stable'}\n")
        // Each consumer also records reads from a provider untouched by the edit.
        .file("stable/Cargo.toml","[package]\nname='stable'\nversion='0.1.0'\nedition='2021'\n")
        .file("stable/src/lib.rs","pub struct Stable;\n")
        .file("a/src/lib.rs",source(1))
        .file("b/src/lib.rs","pub use stable::Stable;\npub use a::{Service,Token,value};\n")
        .file("c/src/lib.rs","pub use stable::Stable;\npub use b::{Service,Token,value};\npub struct LocalC;\nimpl Service for LocalC {}\n")
        .file("d/src/lib.rs","pub use stable::Stable;\npub use c::{Service,Token,value};\npub struct LocalD;\nimpl Service for LocalD {}\n")
        .build();
    let mut counts = Vec::new();
    for capacity in [None, Some(1)] {
        let config = AnalyzerConfig {
            retention_budget_bytes: capacity,
            ..AnalyzerConfig::default()
        };
        let file = project.file("a/src/lib.rs");
        file.write(source(1)).unwrap();
        // The raw updates below hold no session lease, so the #13960
        // opportunistic due rule could retire the revision they reconcile.
        // This test pins symbolic retention, not collection, so build without
        // automatic GC.
        let mut warm = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
            project.certified_project_dyn(),
            config.clone(),
        )
        .unwrap();
        prepare_rust_for_test(&warm);
        let initial = topologies(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                warm.store().unwrap().as_ref(),
            ),
        );
        assert_eq!(
            initial.keys().map(String::as_str).collect::<Vec<_>>(),
            ["a", "b", "c", "d"]
        );
        let mut previous_keys = initial;
        let a_output = summaries(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                warm.store().unwrap().as_ref(),
            ),
        )["a"]
            .clone();
        let mut previous = published_references(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                warm.store().unwrap().as_ref(),
            ),
        );
        let keys = reverse_consumers(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                warm.store().unwrap().as_ref(),
            ),
        );
        let mut case_counts = Vec::new();
        for literal in [2, 3] {
            let store_owner = std::sync::Arc::clone(warm.store().unwrap());
            let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                store_owner.as_ref(),
            );
            if capacity.is_none() && literal == 2 {
                store.observe_rust_content_consumer_queries_for_test();
            }
            let counter = Arc::new(AtomicUsize::new(0));
            *store.crate_statement_counter.lock().unwrap() = Some(counter.clone());
            file.write(source(literal)).unwrap();
            warm = warm.update(&BTreeSet::from([file.clone()]));
            prepare_rust_for_test(&warm);
            *store.crate_statement_counter.lock().unwrap() = None;
            let statements = counter.load(Ordering::Relaxed);
            assert!(statements > 0);
            case_counts.push(statements);
            assert_eq!(
                summaries(
                    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                        warm.store().unwrap().as_ref()
                    )
                )["a"],
                a_output,
                "literal edits keep A's symbolic output"
            );
            let current = published_references(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    warm.store().unwrap().as_ref(),
                ),
            );
            assert_ne!(
                current.0, previous.0,
                "the defining blob coordinate changed"
            );
            assert_eq!(
                current.1,
                Oid::hash_object(git2::ObjectType::Blob, source(literal).as_bytes())
                    .unwrap()
                    .to_string()
            );
            let moved = topologies(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    warm.store().unwrap().as_ref(),
                ),
            );
            assert_ne!(moved["a"], previous_keys["a"], "the defining unit changed");
            for unit in ["b", "c", "d"] {
                assert_eq!(
                    moved[unit], previous_keys[unit],
                    "#11187: {unit} reuses its symbolic topology"
                );
            }
            if capacity.is_none() && literal == 2 {
                let queries = store.take_rust_content_consumer_queries_for_test();
                let certificate = queries
                    .iter()
                    .find(|event| {
                        event
                            .changed
                            .iter()
                            .any(|key| key.as_slice() == keys["a"].as_slice())
                    })
                    .expect("literal provider edit reaches the actual consumer query");
                assert!(
                    certificate
                        .certified
                        .iter()
                        .any(|key| key.as_slice() == keys["b"].as_slice()),
                    "equal provider interface must certify dependent B: {certificate:?}"
                );
                assert!(
                    certificate
                        .candidates
                        .iter()
                        .all(|key| key.as_slice() != keys["b"].as_slice()),
                    "certified B must be excluded by the consumer query: {certificate:?}"
                );
            }
            drop(store_owner);
            previous_keys = moved;
            assert_eq!(
                reverse_consumers(
                    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                        warm.store().unwrap().as_ref()
                    )
                ),
                keys
            );
            compare_fresh(&project, &warm, config.clone());
            previous = current;
            if literal == 2 {
                let before = live_crate_rows(
                    &brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                        warm.store().unwrap().as_ref(),
                    )
                    .read_conn()
                    .unwrap(),
                );
                drop(warm);
                // Keep the same no-GC contract across the reopen and next update.
                warm = WorkspaceAnalyzer::build_persisted_without_automatic_gc(
                    project.certified_project_dyn(),
                    config.clone(),
                )
                .unwrap();
                assert_eq!(
                    live_crate_rows(
                        &brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                            warm.store().unwrap().as_ref()
                        )
                        .read_conn()
                        .unwrap()
                    ),
                    before,
                    "reopening cannot revive stale retained evidence"
                );
                published_references(
                    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                        warm.store().unwrap().as_ref(),
                    ),
                );
            }
        }
        counts.push((capacity, case_counts));
    }
    eprintln!("foreign-content topology statement counts: {counts:?}");
    // Store boundary tests measure digest-checked pressure rereads directly.
    // Aggregate SQL counts also include verification and full derivation paths.
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn dirty_frontier_chains_compare_current_pass_outputs_before_cutoff() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use std::collections::BTreeMap;

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn summaries(workspace: &WorkspaceAnalyzer) -> BTreeMap<String, (i64, Vec<u8>)> {
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .read_conn()
        .unwrap();
        conn.prepare(
            "SELECT context.crate_name,summary.summary_id,summary.output_digest
          FROM resolution_unit_summary_versions version
          JOIN resolution_unit_summaries summary USING(summary_id)
          JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
          WHERE version.valid_until IS NULL AND context.target_kind='lib'
            AND context.crate_name IN ('a','b','c') ORDER BY 1",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, (row.get(1)?, row.get(2)?))))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
    }
    for changed_output in [true, false] {
        let b = if changed_output {
            "pub use a::*;\n"
        } else {
            "pub fn exposed() { a::item(); }\n"
        };
        let project = InlineTestProject::new().with_git()
            .file("Cargo.toml", "[workspace]\nmembers=['a','b','c']\nresolver='2'\n")
            .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
            .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
            .file("c/Cargo.toml", "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='../b'}\n")
            .file("a/src/lib.rs", "pub fn item() {}\n")
            .file("b/src/lib.rs", b)
            .file("c/src/lib.rs", "pub use b::*;\n")
            .build();
        let config = AnalyzerConfig::default();
        let warm = project.certified_workspace_analyzer(config.clone());
        prepare_rust_for_test(&warm);
        let before = summaries(&warm);
        let file = project.file("a/src/lib.rs");
        file.write("pub fn item() {}\npub fn added() {}\n").unwrap();
        let updated = warm.update(&BTreeSet::from([file]));
        prepare_rust_for_test(&updated);
        let after = summaries(&updated);
        assert_eq!(
            before["b"].1 != after["b"].1,
            changed_output,
            "B's indirect output decides the frontier: {before:?} -> {after:?}"
        );
        assert_eq!(
            before["c"].0 != after["c"].0,
            changed_output,
            "C must see B's current-pass output, and cut off only when equal"
        );
        let fresh = project.certified_workspace_analyzer(config);
        prepare_rust_for_test(&fresh);
        assert_eq!(
            live_crate_rows(
                &brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    updated.store().unwrap().as_ref()
                )
                .read_conn()
                .unwrap()
            ),
            live_crate_rows(
                &brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    fresh.store().unwrap().as_ref()
                )
                .read_conn()
                .unwrap()
            )
        );
        assert_eq!(
            after
                .into_iter()
                .map(|(name, (_, digest))| (name, digest))
                .collect::<BTreeMap<_, _>>(),
            summaries(&fresh)
                .into_iter()
                .map(|(name, (_, digest))| (name, digest))
                .collect()
        );
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: diagnostic inspection of stored symbolic rows and incremental/fresh oracles"
)]
fn body_edits_reuse_symbolic_consumers_in_read_and_unread_files() {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn selected_b(workspace: &WorkspaceAnalyzer) -> (i64, Vec<u8>) {
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(workspace.store().unwrap().as_ref()).read_conn().unwrap().query_row(
            "SELECT version.summary_id,version.unit_key FROM resolution_unit_summary_versions version
             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
             WHERE version.lang='rust' AND version.valid_until IS NULL AND context.crate_name='b' AND context.target_kind='lib'",
            [], |row|Ok((row.get(0)?,row.get(1)?))).unwrap()
    }
    for changed_file in ["unread", "read"] {
        let project = InlineTestProject::new().with_git()
            .file("Cargo.toml", "[workspace]\nmembers=['a','b']\nresolver='2'\n")
            .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
            .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
            .file("a/src/lib.rs", "pub mod read;\npub mod unread;\n")
            .file("a/src/read.rs", "pub fn item() -> u8 { 1 }\n")
            .file("a/src/unread.rs", "pub fn unrelated() -> u8 { 7 }\n")
            .file("b/src/lib.rs", "pub use a::read::item;\n")
            .build();
        let config = AnalyzerConfig::default();
        let warm = project.certified_workspace_analyzer(config.clone());
        prepare_rust_for_test(&warm);
        let (before, _) = selected_b(&warm);
        let file = project.file(format!("a/src/{changed_file}.rs"));
        file.write(if changed_file == "read" {
            "pub fn item() -> u8 { 2 }\n"
        } else {
            "pub fn unrelated() -> u8 { 8 }\n"
        })
        .unwrap();
        let updated = warm.update(&BTreeSet::from([file]));
        prepare_rust_for_test(&updated);
        assert_eq!(
            selected_b(&updated).0,
            before,
            "#11187: {changed_file} body edit reuses the symbolic consumer"
        );
        let fresh = project.certified_workspace_analyzer(config);
        prepare_rust_for_test(&fresh);
        let paths = [
            "a/src/lib.rs",
            "a/src/read.rs",
            "a/src/unread.rs",
            "b/src/lib.rs",
        ];
        assert_eq!(
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(
                &updated, &paths
            ),
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(&fresh, &paths),
            "{changed_file}: warm and fresh answers, byte ranges and completion"
        );
        assert_eq!(
            live_crate_rows(
                &brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    updated.store().unwrap().as_ref()
                )
                .read_conn()
                .unwrap()
            ),
            live_crate_rows(
                &brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    fresh.store().unwrap().as_ref()
                )
                .read_conn()
                .unwrap()
            )
        );
    }
}

#[test]
#[hardwon(
    "#13317: frontier reloads forced dependent solves or pinned every consumer arena after a private edit"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn reopened_private_helper_insertion_reloads_frontiers_before_public_control() {
    fn refuse_consumed_count(conn: &Connection, key: &[u8; 32]) -> usize {
        // The M6-0 trigger invalidates own walk state on any header update.
        // Preserve that independent witness so this mutation isolates the
        // consumed-proof refusal rather than forcing an unknown-input walk.
        let walk: (i64, i64, i64, i64) = conn
            .query_row(
                "SELECT state.summary_id,state.forced,state.walk_unbounded,state.depth_capped
             FROM rust_resolution_unit_summary_walk_state state
             JOIN resolution_unit_summary_versions version USING(summary_id)
             WHERE version.unit_key=?1 AND version.valid_until IS NULL",
                [key.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        let changed = conn
            .execute(
                "UPDATE resolution_unit_summaries SET consumed_count=NULL WHERE summary_id=?1",
                [walk.0],
            )
            .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,?2,?3,?4)",
            params![walk.0, walk.1, walk.2, walk.3],
        )
        .unwrap();
        changed
    }
    for retention_bytes in [1, 256 * 1024 * 1024] {
        use brokk_bifrost_store::analyzer::store::rust_crates::derivation::take_selected_publication_events_for_test;
        use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
        use std::collections::BTreeMap;
        let original = "pub struct Token;\npub fn value(input:u8)->u8 { input }\n";
        let project=InlineTestProject::new().with_git()
        .file("Cargo.toml","[workspace]\nmembers=['a','b','c']\nresolver='2'\n")
        .file("a/Cargo.toml","[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
        .file("b/Cargo.toml","[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file("c/Cargo.toml","[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nb={path='../b'}\n")
        .file("a/src/lib.rs",original)
        .file("b/src/lib.rs","pub use a::{Token,value};\n")
        .file("c/src/lib.rs","pub use b::{Token,value};\npub fn run() { let _ = value(1); }\n")
        .build();
        let config = AnalyzerConfig {
            retention_budget_bytes: Some(retention_bytes),
            ..AnalyzerConfig::default()
        };
        // The raw updates below hold no session lease, so the #13960
        // opportunistic due rule could retire the revision the next
        // reconcile reads. This test pins frontier reloading, not
        // collection, so build without automatic GC (#15688).
        let workspace =
            WorkspaceAnalyzer::build_persisted_without_automatic_gc(project.certified_project_dyn(), config.clone())
                .unwrap();
        prepare_rust_for_test(&workspace);
        let store = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        );
        let keys:BTreeMap<String,[u8;32]>=store.read_conn().unwrap().prepare("SELECT t.crate_name,v.unit_key FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL").unwrap().query_map([],|row|Ok((row.get(0)?,row.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        let rows=store.read_conn().unwrap().query_row("SELECT (SELECT count(*) FROM rust_content_frontiers),(SELECT count(*) FROM rust_frontier_providers),(SELECT count(*) FROM rust_frontier_readers_v2),(SELECT count(*) FROM rust_frontier_footprints_v3)",[],|row|Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?,row.get::<_,i64>(2)?,row.get::<_,i64>(3)?))).unwrap();
        assert!(
            rows.0 > 0 && rows.1 > 0 && rows.2 > 0 && rows.3 > 0,
            "seed rows {rows:?}"
        );
        let database = store.db_path.clone().expect("persistent fixture store");
        drop(workspace);
        // A real populated store at the prior schema has no key proofs. Rotate
        // its currency certificate back too, so the first upgraded derivation
        // must seed evidence even when its immutable topology already exists.
        let conn = Connection::open(&database).unwrap();
        conn.execute(
            "UPDATE rust_crate_reconciliations SET derivation_identity=?1",
            [derivation_identity_before_last_token().as_slice()],
        )
        .unwrap();
        drop(conn);
        let upgraded =
            WorkspaceAnalyzer::build_persisted_without_automatic_gc(project.certified_project_dyn(), config.clone())
                .unwrap();
        prepare_rust_for_test(&upgraded);
        assert!(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                upgraded.store().unwrap().as_ref()
            )
            .read_conn()
            .unwrap()
            .query_row("SELECT count(*) FROM rust_content_frontiers", [], |row| row
                .get::<_, i64>(0))
            .unwrap()
                > 0,
            "first upgraded derivation must seed"
        );
        drop(upgraded);
        // An unknown count requires an ordinary producer retry while its
        // topology stays selected. B and its reader C must both wait for A;
        // deferring only direct readers used to send C to topology work after
        // it consumed unsettled B. No source or interface changes here.
        let conn = Connection::open(&database).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        assert!(refuse_consumed_count(&conn, &keys["a"]) > 0);
        let old_headers = conn
            .prepare(
                "SELECT versions.unit_key, versions.summary_id, summaries.interface_digest
             FROM resolution_unit_summary_versions versions
             JOIN resolution_unit_summaries summaries USING(summary_id)
             WHERE versions.valid_until IS NULL ORDER BY versions.unit_key",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        drop(conn);

        let recovered =
            WorkspaceAnalyzer::build_persisted_without_automatic_gc(project.certified_project_dyn(), config.clone())
                .unwrap();
        prepare_rust_for_test(&recovered);
        assert!(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                recovered.store().unwrap().as_ref()
            )
            .cache_budget
            .rust_frontier_counts_for_test()[0]
                <= 1,
            "only A can need recovery; B/C must wait then batch after its equal interface: {:?}",
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                recovered.store().unwrap().as_ref()
            )
            .cache_budget
            .rust_frontier_counts_for_test()
        );
        let recovered_headers = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            recovered.store().unwrap().as_ref(),
        )
        .read_conn()
        .unwrap()
        .prepare(
            "SELECT versions.unit_key, versions.summary_id, summaries.interface_digest
             FROM resolution_unit_summary_versions versions
             JOIN resolution_unit_summaries summaries USING(summary_id)
             WHERE versions.valid_until IS NULL ORDER BY versions.unit_key",
        )
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
        assert_eq!(
            old_headers, recovered_headers,
            "A's repair keeps its interface and the carried B/C headers"
        );
        drop(recovered);
        for damage in ["missing", "stale"] {
            let conn = Connection::open(&database).unwrap();
            conn.pragma_update(None, "foreign_keys", true).unwrap();
            let consumer: i64 = conn
                .query_row(
                    "SELECT summary_id FROM resolution_unit_summary_versions
                 WHERE unit_key=?1 AND valid_until IS NULL",
                    [keys["c"].as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            let expected: Vec<u8> = conn
                .query_row(
                    "SELECT consumed_interface_digest FROM resolution_unit_summary_consumed_units
                 WHERE summary_id=?1 AND consumed_unit_key=?2",
                    rusqlite::params![consumer, keys["a"].as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            let sql = if damage == "missing" {
                "DELETE FROM resolution_unit_summary_consumed_units
                 WHERE summary_id=?1 AND consumed_unit_key=?2"
            } else {
                "UPDATE resolution_unit_summary_consumed_units SET consumed_interface_digest=zeroblob(32)
                 WHERE summary_id=?1 AND consumed_unit_key=?2"
            };
            assert_eq!(
                conn.execute(sql, rusqlite::params![consumer, keys["a"].as_slice()])
                    .unwrap(),
                1
            );
            // Force retry through A -> B -> C even if C's missing consumed edge
            // can no longer participate in the dirty closure itself.
            conn.execute(
                "DELETE FROM resolution_unit_summary_versions WHERE unit_key=?1",
                [keys["a"].as_slice()],
            )
            .unwrap();
            drop(conn);
            let repaired =
                WorkspaceAnalyzer::build_persisted_without_automatic_gc(project.certified_project_dyn(), config.clone())
                    .unwrap();
            prepare_rust_for_test(&repaired);
            let actual: Vec<u8> = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(repaired.store().unwrap().as_ref()).read_conn().unwrap().query_row(
                "SELECT consumed.consumed_interface_digest FROM resolution_unit_summary_versions version
                 JOIN resolution_unit_summary_consumed_units consumed USING(summary_id)
                 WHERE version.unit_key=?1 AND version.valid_until IS NULL AND consumed.consumed_unit_key=?2",
                rusqlite::params![keys["c"].as_slice(),keys["a"].as_slice()], |row| row.get(0),
            ).unwrap();
            assert_eq!(
                actual, expected,
                "{damage} consumed proof was reused instead of repaired"
            );
            drop(repaired);
        }

        let workspace =
            WorkspaceAnalyzer::build_persisted_without_automatic_gc(project.certified_project_dyn(), config.clone())
                .unwrap();
        let before = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .cache_budget
        .rust_frontier_counts_for_test();
        assert_eq!(before[0], 0, "proven unchanged reopen must not load proofs");
        take_selected_publication_events_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                workspace.store().unwrap().as_ref(),
            ),
        );
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            workspace.store().unwrap().as_ref(),
        )
        .cache_budget
        .reset_rust_frontier_acquisition_peak_for_test();
        let source = format!("fn private_helper() {{\n}}\n{original}");
        let file = project.file("a/src/lib.rs");
        file.write(&source).unwrap();
        let updated = workspace.update(&BTreeSet::from([file.clone()]));
        prepare_rust_for_test(&updated);
        let events = take_selected_publication_events_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref(),
            ),
        );
        assert_eq!(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
            .cache_budget
            .rust_frontier_acquisition_peak_for_test(),
            1,
            "independent capture families must verify with at most one live arena"
        );
        // INTERFACE_EXPORTS_SQL hashes a's new private_helper declaration into
        // a's interface_digest, and both b and c directly consume a, so under
        // M6c staged-products ownership each derives staged products once (no
        // double handoff) after frontier verification.
        for name in ["b", "c"] {
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event.consumer == keys[name])
                    .count(),
                1,
                "dependent derive_exports runs once after private edit: {name}: {events:?}"
            );
        }
        let after = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        )
        .cache_budget
        .rust_frontier_counts_for_test();
        assert!(
            after[0] > before[0] && after[1] > before[1],
            "independent capture families must reload and verify: {before:?}->{after:?}"
        );
        let paths = ["a/src/lib.rs", "b/src/lib.rs", "c/src/lib.rs"];
        let fresh = project.certified_workspace_analyzer(config.clone());
        prepare_rust_for_test(&fresh);
        assert_eq!(
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(
                &updated, &paths
            ),
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(&fresh, &paths)
        );
        // Refuse ordinary reuse explicitly, after the same private helper
        // insertion. The damaged B summary must be replaced before a frontier
        // can authorize reuse. C still waits for B and uses its equal interface.
        drop(workspace);
        drop(updated);
        let conn = Connection::open(&database).unwrap();
        let damaged_summary: i64 = conn.query_row(
            "SELECT summary_id FROM resolution_unit_summary_versions WHERE unit_key=?1 AND valid_until IS NULL",
            [keys["b"].as_slice()], |row| row.get(0),
        ).unwrap();
        assert_eq!(refuse_consumed_count(&conn, &keys["b"]), 1);
        drop(conn);
        let updated =
            WorkspaceAnalyzer::build_persisted_without_automatic_gc(project.certified_project_dyn(), config.clone())
                .unwrap();
        prepare_rust_for_test(&updated);
        let recovered = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        )
        .cache_budget
        .rust_frontier_counts_for_test();
        let (replacement, intact): (i64, bool) = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.store().unwrap().as_ref(),
        ).read_conn().unwrap().query_row(
            "SELECT v.summary_id, s.publication_state='complete'
               AND s.member_count=(SELECT count(*) FROM resolution_unit_summary_members WHERE summary_id=s.summary_id)
               AND s.export_count=(SELECT count(*) FROM resolution_unit_summary_exports WHERE summary_id=s.summary_id)
               AND s.import_count=(SELECT count(*) FROM resolution_unit_summary_imports WHERE summary_id=s.summary_id)
               AND s.consumed_count IS NOT NULL
               AND s.consumed_count=(SELECT count(*) FROM resolution_unit_summary_consumed_units WHERE summary_id=s.summary_id)
               AND EXISTS(SELECT 1 FROM rust_resolution_unit_summary_walk_state WHERE summary_id=s.summary_id)
               AND EXISTS(SELECT 1 FROM rust_resolution_unit_summary_contexts WHERE summary_id=s.summary_id)
             FROM resolution_unit_summary_versions v JOIN resolution_unit_summaries s USING(summary_id)
             WHERE v.unit_key=?1 AND v.valid_until IS NULL",
            [keys["b"].as_slice()], |row| Ok((row.get(0)?,row.get(1)?)),
        ).unwrap();
        let events = brokk_bifrost_store::analyzer::store::rust_crates::take_s1_events_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref(),
            ),
        );
        use brokk_bifrost_store::analyzer::store::rust_crates::S1Event;
        let fresh_event_index = events.iter().position(|event| matches!(event,
            S1Event::ExporterStarted(key) | S1Event::SummaryDeriveStarted(key) if *key == keys["b"]
        )).expect("damaged B must be freshly derived");
        assert!(!events[..fresh_event_index].iter().any(|event| matches!(event,
            S1Event::Hit(key) | S1Event::LegacyTopologyVerified(key) if *key == keys["b"]
        )), "the damaged summary must not authorize a frontier: {events:?}");
        // The writer may repair a damaged summary in place after fresh derivation.
        assert!(intact, "damaged={damaged_summary}, replacement={replacement}");
        assert_eq!(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.store().unwrap().as_ref()
            )
            .cache_budget
            .rust_frontier_acquisition_peak_for_test(),
            1
        );
        assert_eq!(
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(
                &updated, &paths
            ),
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(&fresh, &paths)
        );
        eprintln!(
            "13317 private edit: seed rows={rows:?}; independent verification={after:?}; forced unknown B reloads={} frontier hits={}; peak=1",
            recovered[0], recovered[1]
        );
        // Signature changes re-derive the provider; the structural foreign
        // projection may remain equal, so dependent topology solves are optional.
        let public_source = source.replace("input:u8)->u8", "input:u64)->u64");
        file.write(&public_source).unwrap();
        let public = updated.update(&BTreeSet::from([file.clone()]));
        prepare_rust_for_test(&public);
        let events = take_selected_publication_events_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                public.store().unwrap().as_ref(),
            ),
        );
        assert!(
            events.iter().any(|event| event.consumer == keys["a"]),
            "signature control did not re-derive the edited provider: {events:?}"
        );
        let fresh = project.certified_workspace_analyzer(config.clone());
        prepare_rust_for_test(&fresh);
        assert_eq!(
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(&public, &paths),
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(&fresh, &paths)
        );
        // Reopen after replacing the durable producer so a retained v2 proof
        // cannot satisfy this control at either retention budget.
        let legacy =
            brokk_bifrost_store::analyzer::store::rust_crates::legacy_crate_identity_for_test();
        let dependent = keys["b"];
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            public.store().unwrap().as_ref(),
        )
        .conn
        .execute_fixture(move |conn| {
            conn.execute(
                "UPDATE rust_content_frontiers SET derivation_identity=?1",
                [legacy.as_slice()],
            )?;
            assert!(conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM rust_content_frontiers
                     WHERE consumer_unit=?1 AND derivation_identity=?2)",
                rusqlite::params![dependent.as_slice(), legacy.as_slice()],
                |row| row.get::<_, bool>(0),
            )?);
            Ok::<_, rusqlite::Error>(())
        })
        .unwrap();
        drop(public);
        drop(updated);
        let public =
            WorkspaceAnalyzer::build_persisted_without_automatic_gc(project.certified_project_dyn(), config.clone())
                .unwrap();
        prepare_rust_for_test(&public);
        take_selected_publication_events_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                public.store().unwrap().as_ref(),
            ),
        );
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            public.store().unwrap().as_ref(),
        )
        .observe_rust_content_consumer_queries_for_test();
        file.write(format!("fn another_private_helper() {{}}\n{public_source}"))
            .unwrap();
        let rebuilt = public.update(&BTreeSet::from([file.clone()]));
        prepare_rust_for_test(&rebuilt);
        let consumer_queries = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            rebuilt.store().unwrap().as_ref(),
        )
        .take_rust_content_consumer_queries_for_test();
        let legacy_certificate = consumer_queries
            .iter()
            .find(|event| event.changed.contains(&keys["a"]))
            .expect("legacy producer control reaches the actual consumer query");
        assert!(
            !legacy_certificate.certified.contains(&keys["b"]),
            "legacy producer must not certify dependent B: {legacy_certificate:?}"
        );
        assert!(
            legacy_certificate.candidates.contains(&keys["b"]),
            "uncertified B must remain a real fallback candidate: {legacy_certificate:?}"
        );
        let events = take_selected_publication_events_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                rebuilt.store().unwrap().as_ref(),
            ),
        );
        assert!(
            events.iter().any(|event| event.consumer == keys["b"]),
            "old frontier recipe authorized dependent reuse instead of full derivation: {events:?}"
        );
        let fresh = project.certified_workspace_analyzer(config.clone());
        prepare_rust_for_test(&fresh);
        assert_eq!(
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(
                &rebuilt, &paths
            ),
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(&fresh, &paths)
        );
        // Renaming an imported public item changes an actual dependent read.
        file.write(public_source.replace("pub struct Token;", "pub struct RenamedToken;"))
            .unwrap();
        let renamed = rebuilt.update(&BTreeSet::from([file]));
        prepare_rust_for_test(&renamed);
        let events = take_selected_publication_events_for_test(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                renamed.store().unwrap().as_ref(),
            ),
        );
        assert!(
            events.iter().any(|event| event.consumer == keys["b"]),
            "renamed imported item did not re-solve its dependent: {events:?}"
        );
        let fresh = project.certified_workspace_analyzer(config);
        prepare_rust_for_test(&fresh);
        assert_eq!(
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(
                &renamed, &paths
            ),
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(&fresh, &paths)
        );
    }
}

// A provider's obligations (open-inventory gaps, module name coverage) are read
// by a consumer's frontier proof. Equal inputs must derive equal obligations
// and equal summary identities in independent stores.
fn obligation_project() -> BuiltInlineTestProject {
    InlineTestProject::new().with_git()
        .file("Cargo.toml","[workspace]\nmembers=['a','b']\nresolver='2'\n")
        .file("a/Cargo.toml","[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
        .file("b/Cargo.toml","[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file("a/src/lib.rs","use missing_crate::thing;\nuse std::collections::*;\npub struct Token;\nmod hidden { pub fn x() {} }\npub use hidden::x;\n")
        .file("b/src/lib.rs","pub use a::{Token,x};\n")
        .build()
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn identical_inputs_derive_identical_obligations_in_independent_stores() {
    fn rows(conn: &Connection, sql: &str) -> Vec<Vec<rusqlite::types::Value>> {
        let mut statement = conn.prepare(sql).unwrap();
        let width = statement.column_count();
        statement
            .query_map([], |row| (0..width).map(|index| row.get(index)).collect())
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }
    let project = obligation_project();
    let mut observed = Vec::new();
    for _ in 0..2 {
        let analyzer = project.certified_workspace_analyzer(AnalyzerConfig::default());
        prepare_rust_for_test(&analyzer);
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.store().unwrap().as_ref(),
        )
        .read_conn()
        .unwrap();
        let gaps = rows(
            &conn,
            "SELECT t.crate_name,t.target_kind,g.gap_kind,g.subject,hex(g.detail)
            FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
            JOIN rust_resolution_unit_summary_gaps g USING(summary_id) WHERE v.valid_until IS NULL
            ORDER BY 1,2,3,4,5",
        );
        let names = rows(
            &conn,
            "SELECT t.crate_name,t.target_kind,o.module_path,o.kind,n.namespace,n.name,n.complete,
              (SELECT count(*) FROM rust_resolution_unit_summary_binding_alternatives a
               WHERE a.summary_id=o.summary_id AND a.owner_handle=o.owner_handle AND a.namespace=n.namespace AND a.name=n.name
                 AND a.origin IN ('declaration','named_import'))
            FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
            JOIN rust_resolution_unit_summary_binding_owners o USING(summary_id)
            JOIN rust_resolution_unit_summary_binding_names n USING(summary_id,owner_handle) WHERE v.valid_until IS NULL
            ORDER BY 1,2,3,4,5,6,7",
        );
        let digests = rows(
            &conn,
            "SELECT t.crate_name,t.target_kind,s.summary_digest
            FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
            JOIN resolution_unit_summaries s USING(summary_id)
            WHERE v.valid_until IS NULL ORDER BY 1,2",
        );
        observed.push((gaps, names, digests, live_crate_rows(&conn)));
    }
    assert!(
        !observed[0].1.is_empty() && !observed[0].2.is_empty(),
        "the fixture owes name coverage: {:?}",
        observed[0]
    );
    assert_eq!(
        observed[0].2, observed[1].2,
        "equal inputs, equal summary digests"
    );
    assert_eq!(observed[0].0, observed[1].0, "equal inputs, equal gap rows");
    assert_eq!(
        observed[0].1, observed[1].1,
        "equal inputs, equal name coverage"
    );
    assert_eq!(
        observed[0].3, observed[1].3,
        "equal inputs, equal summary rows"
    );
}

type ProviderIdentity = (Vec<u8>, Vec<u8>, Vec<u8>, i64);

/// What an obligation-only edit of provider `a` did: the live identities of the
/// units `a` and `b` (topology digest, summary digest, interface digest, summary
/// id) before and after, and the consumer-query event that carried the edit.
struct ObligationEdit {
    before: std::collections::BTreeMap<String, ProviderIdentity>,
    after: std::collections::BTreeMap<String, ProviderIdentity>,
    certified: Vec<[u8; 32]>,
    candidates: Vec<[u8; 32]>,
    event: String,
    keys: std::collections::BTreeMap<String, Vec<u8>>,
}

#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
fn obligation_only_edit(project: &BuiltInlineTestProject, edited: &str) -> ObligationEdit {
    use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
    use std::collections::BTreeMap;
    fn identities(store: &ConcreteAnalyzerStore) -> BTreeMap<String, ProviderIdentity> {
        store
            .read_conn()
            .unwrap()
            .prepare(
                "SELECT t.crate_name,publication.digest,s.summary_digest,s.interface_digest,s.summary_id
                 FROM resolution_unit_summary_versions v
                 JOIN resolution_unit_summaries s USING(summary_id)
                 JOIN resolution_unit_summary_reads publication USING(summary_id)
                 JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
                 WHERE v.lang='rust' AND v.valid_until IS NULL AND publication.kind='context_publication' AND t.target_kind='lib' ORDER BY 1",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(0)?, (row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }
    let file = project.file("a/src/lib.rs");
    let mut warm = WorkspaceAnalyzer::build_persisted(
        project.certified_project_dyn(),
        AnalyzerConfig::default(),
    )
    .unwrap();
    prepare_rust_for_test(&warm);
    let before = identities(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        ),
    );
    assert_eq!(
        before.keys().map(String::as_str).collect::<Vec<_>>(),
        ["a", "b"]
    );
    let keys: BTreeMap<String, Vec<u8>> =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        )
        .read_conn()
        .unwrap()
        .prepare(
            "SELECT t.crate_name,v.unit_key FROM resolution_unit_summary_versions v
             JOIN rust_resolution_unit_summary_contexts t USING(summary_id)
             WHERE v.lang='rust' AND v.valid_until IS NULL AND t.target_kind='lib' ORDER BY 1",
        )
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let store_owner = std::sync::Arc::clone(warm.store().unwrap());
    let store =
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store_owner.as_ref());
    store.observe_rust_content_consumer_queries_for_test();
    file.write(edited).unwrap();
    warm = warm.update(&BTreeSet::from([file.clone()]));
    prepare_rust_for_test(&warm);
    let queries = store.take_rust_content_consumer_queries_for_test();
    drop(store_owner);
    let after = identities(
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        ),
    );
    let event = queries
        .into_iter()
        .find(|event| {
            event
                .changed
                .iter()
                .any(|key| key.as_slice() == keys["a"].as_slice())
        })
        .expect("the provider edit reaches the consumer query");
    ObligationEdit {
        before,
        after,
        certified: event.certified.clone(),
        candidates: event.candidates.clone(),
        event: format!("{event:?}"),
        keys,
    }
}

/// Soundness of an obligation-only edit, in every fixture: the provider's
/// identity moved, and the frontier capture keyed on its OLD summary digest is
/// refused by the consumer query (provider a changed, dependent b NOT certified
/// by the family certificate because its obligations differ, and still a
/// candidate for full verification).
fn assert_old_capture_refused(edit: &ObligationEdit) {
    assert_ne!(
        edit.before["a"].0, edit.after["a"].0,
        "the provider topology digest moved"
    );
    assert_ne!(
        edit.before["a"].1, edit.after["a"].1,
        "the provider summary identity moved with it"
    );
    let b = edit.keys["b"].as_slice();
    assert!(
        edit.certified.iter().all(|key| key.as_slice() != b),
        "an obligation-only change must not certify the old capture of b: {}",
        edit.event
    );
    assert!(
        edit.candidates.iter().any(|key| key.as_slice() == b),
        "the refused consumer b is re-verified in full: {}",
        edit.event
    );
}

#[test]
fn an_obligation_only_edit_with_an_open_glob_refuses_the_old_capture() {
    // The edit adds a second private unresolved import to a root that has an
    // external glob. Its interface digest also moves here, which is NOT asserted:
    // the folded module-level OpenBoundary blocker names the glob by its import
    // ordinal, and the new import shifts that ordinal while the open-boundary
    // fact is unchanged (an over-approximation tracked in #14550).
    let edit = obligation_only_edit(
        &obligation_project(),
        "use missing_crate::thing;\nuse missing_crate::other;\nuse std::collections::*;\npub struct Token;\nmod hidden { pub fn x() {} }\npub use hidden::x;\n",
    );
    assert_old_capture_refused(&edit);
}

#[test]
fn an_obligation_only_edit_refuses_the_old_capture_but_keeps_interface_and_consumer() {
    let project = InlineTestProject::new().with_git()
        .file("Cargo.toml","[workspace]\nmembers=['a','b']\nresolver='2'\n")
        .file("a/Cargo.toml","[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n")
        .file("b/Cargo.toml","[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[dependencies]\na={path='../a'}\n")
        .file("a/src/lib.rs","pub fn item() -> u8 { 1 }\n")
        .file("b/src/lib.rs","pub use a::item;\n")
        .build();
    // A private unresolved import is invisible to dependents: the provider's
    // topology obligations change, nothing a consumer can see does.
    let edit = obligation_only_edit(
        &project,
        "use unknown_dep::Thing;\npub fn item() -> u8 { 1 }\n",
    );
    assert_old_capture_refused(&edit);
    assert_eq!(
        edit.before["a"].2, edit.after["a"].2,
        "the public interface did not move"
    );
    assert_eq!(
        edit.before["b"], edit.after["b"],
        "the consumer keeps its summary: nothing it can see changed"
    );
}

#[test]
#[hardwon(
    "#14219: every Rust crate derivation copied the whole Cargo target inventory into its TEMP schema under the scheduler mutex"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: diagnostic comparison of stored crate rows between warm and fresh stores"
)]
fn scheduled_targets_are_read_once_per_pass_and_answers_match_fresh() {
    fn star(crates: usize) -> BuiltInlineTestProject {
        let members = (0..crates)
            .map(|index| format!("\"p{index}\""))
            .collect::<Vec<_>>()
            .join(",");
        let mut project = InlineTestProject::new().with_git().file(
            "Cargo.toml",
            format!("[workspace]\nmembers=[{members}]\nresolver=\"2\"\n"),
        );
        project = project
            .file(
                "p0/Cargo.toml",
                "[package]\nname=\"p0\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("p0/src/lib.rs", "pub struct Shared;\npub fn base() {}\n");
        for index in 1..crates {
            project = project
                .file(
                    format!("p{index}/Cargo.toml"),
                    format!(
                        "[package]\nname=\"p{index}\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\np0={{path=\"../p0\"}}\n"
                    ),
                )
                .file(
                    format!("p{index}/src/lib.rs"),
                    format!("pub use p0::Shared;\npub fn f{index}() {{ p0::base(); }}\n"),
                );
        }
        project.build()
    }
    let mut per_target = Vec::new();
    for crates in [6usize, 12] {
        let project = star(crates);
        let config = AnalyzerConfig::default();
        let warm = project.certified_workspace_analyzer(config.clone());
        prepare_rust_for_test(&warm);
        let rows = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            warm.store().unwrap().as_ref(),
        )
        .cache_budget
        .rust_scheduled_unit_rows_for_test();
        assert!(
            rows > 0 && rows.is_multiple_of(crates as u64),
            "each pass reads every scheduled target once: crates={crates} rows={rows}"
        );
        per_target.push(rows / crates as u64);

        let file = project.file("p0/src/lib.rs");
        file.write("pub struct Shared;\npub fn base() {}\npub fn added() {}\n")
            .unwrap();
        let updated = warm.update(&BTreeSet::from([file]));
        prepare_rust_for_test(&updated);
        let fresh = project.certified_workspace_analyzer(config);
        prepare_rust_for_test(&fresh);
        let paths = (0..crates)
            .map(|index| format!("p{index}/src/lib.rs"))
            .collect::<Vec<_>>();
        let paths = paths.iter().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(
                &updated, &paths
            ),
            crate::engine_tests::rust_unit_summaries::tests::rendered_rust_answers(&fresh, &paths),
            "crates={crates}: warm and fresh answers"
        );
        assert_eq!(
            live_crate_rows(
                &brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    updated.store().unwrap().as_ref()
                )
                .read_conn()
                .unwrap()
            ),
            live_crate_rows(
                &brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    fresh.store().unwrap().as_ref()
                )
                .read_conn()
                .unwrap()
            ),
            "crates={crates}: warm and fresh crate rows"
        );
    }
    // Rows per target is the number of passes, independent of the width; a
    // per-crate copy would grow with the number of crates instead.
    assert_eq!(per_target[0], per_target[1], "{per_target:?}");
}
