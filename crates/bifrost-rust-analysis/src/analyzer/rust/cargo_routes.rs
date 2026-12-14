//! The Rust cargo-route tests that need a live analyzer.
//!
//! `RustCargoRouteIndex` and the canonical module-route fact reader it consumes
//! live in [`brokk_bifrost_rust::cargo_routes`]; only the assertions that reach
//! the analyzer's live summary queries and the store rows analysis wrote for
//! them to read -- have to be built from a real `RustAnalyzer`, so they stay
//! here (the Go block-2 precedent).
//!
//! The direct half of passthrough-macro discovery -- that coordinated
//! `parse_rust_file` facts plus `module_child_edges` replay only faithful item
//! macros -- is pinned inside the Rust crate by
//! `the_module_route_fixture_exercises_every_declaration_shape` and
//! `module_child_edges_use_coordinated_route_facts`, over the same shapes.

#[cfg(test)]
mod tests {
    fn replay_in_query(
        host: &brokk_bifrost_analysis::analyzer::derivation_host::AnalyzerDerivations,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
        kind: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
        question: &brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion,
    ) -> brokk_bifrost_analysis::analyzer::derivation_host::ReplayResult {
        let _scope = AnalyzerQueryScope::new(analyzer);
        host.replay(analyzer, kind, question)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9737: the route kinds were registered but their questions were not admitted by the persisted read codec"
    )]
    fn registered_derivation_questions_match_persisted_codec() {
        use brokk_bifrost_analysis::analyzer::derivation_host::AnalyzerDerivations;
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use brokk_bifrost_semantic::analyzer::semantic::read_ledger::PersistedDerivationFamily;
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let host = AnalyzerDerivations::new(&budget);
        let shapes = host.registered_question_shapes();
        assert!(
            shapes
                .iter()
                .any(|shape| shape.id.0 == "derivation:rust_file_units:v1")
        );
        assert!(
            shapes
                .iter()
                .any(|shape| shape.id.0 == "derivation:rust_unit_routes:v2")
        );
        for expected in shapes {
            let actual = PersistedDerivationFamily::of(expected.id.0)
                .unwrap_or_else(|| panic!("unpersisted registered derivation: {}", expected.id.0));
            assert_eq!(
                (
                    actual.language,
                    actual.subject,
                    actual.rel_path,
                    actual.name
                ),
                (
                    expected.language,
                    expected.subject,
                    expected.rel_path,
                    expected.name
                ),
                "wrong persisted question shape: {}",
                expected.id.0
            );
        }
    }

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationInput;

    use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOpenOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_publication::SelectedResolutionOverlayInputsOutcome;

    use brokk_bifrost_store::analyzer::store::resolution_selection::SelectedResolutionLanguage;

    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete;

    use crate::analyzer::RustAnalyzer;
    use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
    use brokk_bifrost_core::analyzer::CodeUnitIndex;
    use brokk_bifrost_rust::cargo_routes::RustCargoTargetRelation;
    use brokk_bifrost_rust::graph_support::RustCargoRouteError;
    use brokk_bifrost_rust::graph_support::RustSource;
    use brokk_bifrost_rust::test_helpers::write_fixture_file as write;
    use std::path::PathBuf;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13400: a claimed file's path-derived package answered complete and empty"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: regression inspects selected package naming authority"
    )]
    fn claimed_files_keep_path_derived_packages_incomplete() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[workspace]\nmembers=['a','b','c','good']\nresolver='2'\n")
            .file("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='../shared.rs'\n")
            .file("shared.rs", "mod child; pub fn shared() {}\n")
            .file("child.rs", "pub fn child() {}\n")
            .file("a/unowned.rs", "pub fn unowned() {}\n")
            .file("b/Cargo.toml", "[package]\nname='b'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='../libs/shared.rs'\n")
            .file("libs/shared.rs", "pub fn shared() {}\n")
            .file("c/Cargo.toml", "[package]\nname='c'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='../src/lib.rs'\n")
            .file("src/lib.rs", "pub fn root() {}\n")
            .file("good/Cargo.toml", "[package]\nname='good'\nversion='0.1.0'\nedition='2021'\n")
            .file("good/src/lib.rs", "pub fn healthy() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.certified_project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .read_conn_for_workspace(&snapshots)
        .unwrap();
        let naming = conn.prepare_cached("SELECT DISTINCT f.rel_path,n.package_name
            FROM selected_workspace_file_versions f JOIN workspace_file_package_rows n USING(file_version_id)
            WHERE f.lang='rust' AND f.rel_path IN ('shared.rs','src/lib.rs','libs/shared.rs','child.rs','a/unowned.rs')
            ORDER BY f.rel_path,n.package_name").unwrap()
            .query_map([], |row| Ok((row.get::<_, String>(0)?,row.get::<_, String>(1)?))).unwrap()
            .collect::<rusqlite::Result<Vec<_>>>().unwrap();
        drop(conn);
        assert!(
            naming
                .iter()
                .any(|(path, package)| path == "src/lib.rs" && package.is_empty()),
            "{naming:?}"
        );
        assert!(
            naming
                .iter()
                .any(|(path, package)| path == "libs/shared.rs" && !package.is_empty()),
            "{naming:?}"
        );
        assert!(
            !analyzer
                .package_view()
                .contains(&fixture.file("shared.rs"), None)
                .unwrap()
                .complete
        );
        for path in [
            "shared.rs",
            "src/lib.rs",
            "libs/shared.rs",
            "child.rs",
            "a/unowned.rs",
        ] {
            let packages: Vec<_> = naming
                .iter()
                .filter(|(file, _)| file == path)
                .map(|(_, package)| package.clone())
                .collect();
            assert!(!packages.is_empty(), "{path}: {naming:?}");
            for package in packages {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let answer = analyzer
                    .package_view()
                    .files_in_package(&package, None)
                    .unwrap();
                assert!(
                    answer.value.is_empty(),
                    "unavailable owners have no summary listing"
                );
                assert!(
                    !answer.complete,
                    "claimed package {package:?} must not certify absence; selected packages: {naming:?}"
                );
                let reasons = scope.captured_read_incompleteness();
                assert!(reasons.iter().any(|reason| matches!(reason,
                    QueryReadIncomplete::SemanticEvidenceGap(text) if text.contains("target_root_unavailable")
                )), "{package:?}: {reasons:?}");
                drop(scope);
                assert!(
                    analyzer
                        .package_view()
                        .certified_files_in_package(&package, None)
                        .is_err(),
                    "an unavailable owner cannot certify package {package:?}"
                );
                assert!(
                    !analyzer
                        .package_view()
                        .crate_packages(&package, None)
                        .unwrap()
                        .complete
                );
                if !package.is_empty() {
                    assert!(
                        !analyzer
                            .package_view()
                            .files_in_package(&format!("{package}.inner"), None)
                            .unwrap()
                            .complete
                    );
                }
            }
        }
        for package in ["good", "missing", "sharedness"] {
            assert!(
                analyzer
                    .package_view()
                    .files_in_package(package, None)
                    .unwrap()
                    .complete,
                "{package}"
            );
        }
    }

    struct OuterRouteWithUnpersistedChild {
        inner: brokk_bifrost_analysis::analyzer::derivation_host::AnalyzerDerivations,
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13400: a binary dropped its implicit dependency on an unavailable same-package library and reported complete"
    )]
    fn binary_retains_unavailable_same_package_library() {
        use brokk_bifrost_resolution::resolution::{
            ResolutionCompletion, ResolutionIncompleteReason,
        };
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[workspace]\nmembers=[\"app\"]\nresolver=\"2\"\n")
            .file("app/Cargo.toml", "[package]\nname=\"app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\npath=\"../shared.rs\"\n[[bin]]\nname=\"runner\"\npath=\"src/main.rs\"\n")
            .file("shared.rs", "pub fn run() {}\n")
            .file("app/src/main.rs", "fn main() { app::run(); }\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.certified_project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        let operation = match analyzer
            .open_selected_rust_operation_for_test(&cancellation)
            .outcome
            .unwrap()
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
            other => panic!("opening binary context: {other:?}"),
        };
        let context = match operation.rust_context_for_file(std::path::Path::new("app/src/main.rs"), &cancellation).unwrap() {
            brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustFileContextOutcome::Ready {context,..} => context,
            _ => panic!("binary context unexpectedly cancelled"),
        };
        let completion = context.inventory_completion();
        let identities = &operation.ready().context_identities;
        let ResolutionCompletion::Incomplete(reasons) = completion else {
            panic!("a binary cannot be complete without its enabled library");
        };
        assert!(
            reasons.iter().any(|reason| match reason {
                ResolutionIncompleteReason::UnsupportedSemantic(reason) => identities
                    .named_reason(*reason)
                    .is_some_and(|(kind, text)| kind == "RustTargetRootUnavailable"
                        && text.starts_with("target_root_unavailable:")),
                _ => false,
            }),
            "{reasons:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13400: escaping target roots became complete Detached owners and hid their package gap"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn unavailable_target_roots_keep_local_ownership_incomplete() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;
        use brokk_bifrost_store::analyzer::store::rust_unit_summaries::RustUnitAvailability;
        // Detached is native ownership, not a Cargo target root. Check its
        // selected owner and summary kind rather than target_roots(), which
        // deliberately excludes Detached from the Cargo-route surface.
        let detached_owners = |analyzer: &RustAnalyzer, file: &ProjectFile| {
            let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
            let operation = match analyzer
                .open_selected_rust_operation_for_test(&cancellation)
                .outcome
                .unwrap()
            {
                SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
                other => panic!("opening Detached context: {other:?}"),
            };
            let keys = operation
                .rust_crate_keys_for_file(file.rel_path(), &cancellation)
                .unwrap();
            assert!(
                !keys.is_empty(),
                "a genuinely unowned file has a native Detached owner"
            );
            match operation.rust_context_for_file(file.rel_path(), &cancellation).unwrap() {
                brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustFileContextOutcome::Ready {context,..} => assert!(matches!(context.inventory_completion(),brokk_bifrost_resolution::resolution::ResolutionCompletion::Complete)),
                _ => panic!("Detached context unexpectedly cancelled"),
            }
            drop(operation);
            let kinds = analyzer
                .with_selected_route_demands(None, |inventory| {
                    let snapshot =
                        brokk_bifrost_analysis::analyzer::derivation_host::selected_rust_snapshot(
                            inventory,
                        )
                        .map_err(|e| UnavailableCause::Failed(e.into()))?;
                    let mut kinds = Vec::new();
                    for key in &keys {
                        let rows = inventory
                            .rust_summary_cargo_route_rows_for_unit(&snapshot, key)
                            .map_err(|e| UnavailableCause::Failed(e.to_string().into()))?;
                        kinds.extend(rows.into_iter().map(|row| row.target_kind));
                    }
                    Ok::<_, UnavailableCause>(kinds)
                })
                .expect("Detached summary rows");
            assert!(
                !kinds.is_empty() && kinds.iter().all(|kind| kind == "detached"),
                "{kinds:?}"
            );
            keys
        };
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[workspace]\nmembers = [\"a\",\"b\",\"outside\",\"good\",\"consumer\"]\nresolver = \"2\"\n")
            .file("a/Cargo.toml", "[package]\nname=\"a\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\npath=\"../shared.rs\"\n[features]\nextra=[]\n")
            .file("a/src/main.rs", "fn main() {}\n")
            .file("b/Cargo.toml", "[package]\nname=\"b\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\npath=\"../shared.rs\"\n")
            .file("outside/Cargo.toml", "[package]\nname=\"outside\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\npath=\"../../../unavailable.rs\"\n")
            .file("outside/src/main.rs", "fn main() {}\n")
            .file("outside/unowned.rs", "pub fn unowned() {}\n")
            .file("shared.rs", "mod child;\n#[cfg(feature=\"extra\")] pub fn extra() {}\npub fn shared() {}\n")
            .file("child.rs", "pub fn child() {}\n")
            .file("good/Cargo.toml", "[package]\nname=\"good\"\nversion=\"0.1.0\"\nedition=\"2021\"\n")
            .file("good/src/lib.rs", "pub fn healthy() {}\n")
            .file("good/orphan.rs", "pub fn detached() {}\n")
            .file("consumer/Cargo.toml", "[package]\nname=\"consumer\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nalias_a={package=\"a\",path=\"../a\"}\n")
            .file("consumer/src/lib.rs", "pub fn consumer() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.certified_project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let normal_states: Vec<(String,bool,bool)> = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.analyzer_store().as_ref()).read_conn().unwrap().prepare("SELECT c.crate_name,c.broad_complete,c.inventory_complete FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL ORDER BY c.crate_name").unwrap().query_map([],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))).unwrap().collect::<Result<_,_>>().unwrap();
        let listing_failures: Vec<(String, String)> =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .read_conn()
            .unwrap()
            .prepare(
                "SELECT rel_path,reason FROM rust_source_listing_failures ORDER BY rel_path,reason",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let persisted_gaps: Vec<(String,String)> = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.analyzer_store().as_ref()).read_conn().unwrap().prepare("SELECT package.manifest_path,target.reason FROM rust_package_route_versions package JOIN rust_package_unavailable_targets target USING(route_set_id) WHERE package.valid_until IS NULL ORDER BY package.manifest_path,target.unit_key").unwrap().query_map([],|row|Ok((row.get(0)?,row.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
        let selected_manifests: Vec<String> = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.analyzer_store().as_ref()).read_conn().unwrap().prepare("SELECT rel_path FROM workspace_file_versions WHERE input_kind='configuration' AND valid_until IS NULL ORDER BY rel_path").unwrap().query_map([],|row|row.get(0)).unwrap().collect::<Result<_,_>>().unwrap();
        assert_eq!(
            persisted_gaps,
            vec![
                ("a/Cargo.toml".into(), "outside_package_unsupported".into()),
                ("b/Cargo.toml".into(), "outside_package_unsupported".into()),
                ("outside/Cargo.toml".into(), "outside_workspace".into())
            ],
            "selected configuration: {selected_manifests:?}"
        );
        for path in ["shared.rs", "child.rs", "outside/unowned.rs"] {
            let file = fixture.file(path);
            let routes = <RustAnalyzer as RustSource>::file_routes(&analyzer, &file, None)
                .expect("partial file routes");
            assert!(!routes.is_complete(), "{path} must retain its target gap");
            assert!(
                routes.target_roots(&file).is_empty(),
                "{path} must not become Detached"
            );
            assert!(
                !analyzer
                    .package_view()
                    .contains(&file, None)
                    .unwrap()
                    .complete
            );

            let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
            let operation = match analyzer
                .open_selected_rust_operation_for_test(&cancellation)
                .outcome
                .expect("selected operation")
            {
                SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
                other => panic!("opening local context: {other:?}"),
            };
            assert!(
                !operation
                    .rust_file_configuration_targets(file.rel_path(), &cancellation)
                    .unwrap()
                    .membership_complete
            );
            match operation.rust_context_for_file(file.rel_path(),&cancellation).unwrap() {
                brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustFileContextOutcome::Ready {context,crate_keys}=> {
                    assert!(crate_keys.is_empty(),"{path} cannot acquire a fabricated summary owner: {crate_keys:02x?}; gaps={persisted_gaps:?}; selected={selected_manifests:?}");
                    assert!(matches!(context.inventory_completion(),brokk_bifrost_resolution::resolution::ResolutionCompletion::Incomplete(_)));
                },
                _=>panic!("local context unexpectedly cancelled"),
            }
            drop(operation);
            let states = analyzer
                .with_selected_route_demands(None, |inventory| {
                    let snapshot =
                        brokk_bifrost_analysis::analyzer::derivation_host::selected_rust_snapshot(
                            inventory,
                        )
                        .map_err(|e| UnavailableCause::Failed(e.into()))?;
                    inventory
                        .rust_file_unit_availability(&snapshot, path)
                        .map_err(|e| UnavailableCause::Failed(e.to_string().into()))
                })
                .expect("selected target availability");
            assert!(states.iter().all(|(_, state)| matches!(
                state,
                RustUnitAvailability::IntentionallyUnavailable { .. }
            )));
            let expected = if path.starts_with("outside/") {
                "outside_workspace"
            } else {
                "outside_package_unsupported"
            };
            assert!(states.iter().any(|(_,state)|matches!(state,RustUnitAvailability::IntentionallyUnavailable {cause,..} if cause.reason.label()==expected)), "{states:?}");
        }
        assert!(
            !analyzer
                .package_view()
                .files_in_package("a", None)
                .unwrap()
                .complete
        );
        for path in ["good/src/lib.rs", "outside/src/main.rs", "a/src/main.rs"] {
            let file = fixture.file(path);
            assert_eq!(
                <RustAnalyzer as RustSource>::file_routes(&analyzer, &file, None)
                    .unwrap()
                    .is_complete(),
                path == "good/src/lib.rs",
                "{path}: normal units={normal_states:?}; listing={listing_failures:?}"
            );
            let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
            let operation = match analyzer
                .open_selected_rust_operation_for_test(&cancellation)
                .outcome
                .expect("healthy selected operation")
            {
                SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
                other => panic!("opening healthy context: {other:?}"),
            };
            assert_eq!(
                operation
                    .rust_file_configuration_targets(file.rel_path(), &cancellation)
                    .unwrap()
                    .membership_complete,
                path == "good/src/lib.rs",
                "{path}"
            );
            match operation.rust_context_for_file(file.rel_path(),&cancellation).unwrap() {
                brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustFileContextOutcome::Ready {context,..}=>assert_eq!(matches!(context.inventory_completion(),brokk_bifrost_resolution::resolution::ResolutionCompletion::Complete), path == "good/src/lib.rs", "{path}"),
                _=>panic!("healthy context unexpectedly cancelled"),
            }
        }
        assert!(
            !analyzer
                .unscoped_libraries_of("alias_a", None)
                .unwrap()
                .complete,
            "an alias to an unavailable library cannot prove complete absence"
        );
        let healthy = fixture.file("good/src/lib.rs");
        assert!(
            <RustAnalyzer as RustSource>::file_routes(&analyzer, &healthy, None)
                .unwrap()
                .is_complete()
        );
        let orphan = fixture.file("good/orphan.rs");
        let routes = <RustAnalyzer as RustSource>::file_routes(&analyzer, &orphan, None).unwrap();
        assert!(routes.is_complete());
        assert!(routes.target_roots(&orphan).is_empty());
        detached_owners(&analyzer, &orphan);

        // Removing the mounting edge releases a formerly claimed external
        // module. Incremental reconciliation must reconsider it for Detached.
        write(fixture.root(), "shared.rs", "pub fn shared() {}\n");
        let analyzer = analyzer.update(&std::collections::BTreeSet::from([
            fixture.file("shared.rs")
        ]));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let child = fixture.file("child.rs");
        let diagnostic = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let routes = <RustAnalyzer as RustSource>::file_routes(&analyzer, &child, None)
            .unwrap_or_else(|error| {
                panic!(
                    "child routes failed: {error:?}, store={:?}, incomplete={:?}",
                    diagnostic.store_error(),
                    diagnostic.captured_read_incompleteness()
                )
            });
        drop(diagnostic);
        assert!(routes.is_complete());
        assert!(routes.target_roots(&child).is_empty());
        let incremental_child_owners = detached_owners(&analyzer, &child);
        let fresh = RustAnalyzer::new(fixture.certified_project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&fresh);
        let fresh_routes = <RustAnalyzer as RustSource>::file_routes(&fresh, &child, None).unwrap();
        assert_eq!(routes.is_complete(), fresh_routes.is_complete());
        assert_eq!(
            routes.target_roots(&child),
            fresh_routes.target_roots(&child)
        );
        assert_eq!(incremental_child_owners, detached_owners(&fresh, &child));
        drop(fresh);
        // Repairing a package root closes its unavailable admission interval.
        write(
            fixture.root(),
            "outside/Cargo.toml",
            "[package]\nname=\"outside\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
        );
        write(
            fixture.root(),
            "outside/src/lib.rs",
            "pub fn repaired() {}\n",
        );
        let analyzer = analyzer.update(&std::collections::BTreeSet::from([
            fixture.file("outside/Cargo.toml"),
            fixture.file("outside/src/lib.rs"),
        ]));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let released = fixture.file("outside/unowned.rs");
        let routes = <RustAnalyzer as RustSource>::file_routes(&analyzer, &released, None).unwrap();
        assert!(routes.is_complete());
        assert!(routes.target_roots(&released).is_empty());
        detached_owners(&analyzer, &released);

        // Retain a normal topology/version but remove its summary publication.
        // Intentional gaps elsewhere must not mask this real store failure.
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer
            .analyzer_store().as_ref())
            .execute_selection_publication(|conn| {
                conn.execute(
                    "DELETE FROM resolution_unit_summary_versions WHERE lang='rust' AND summary_id IN (SELECT summary_id FROM rust_resolution_unit_summary_contexts WHERE crate_name='good' AND target_kind='lib')",
                    [],
                )
            })
            .unwrap();
        assert!(matches!(
            analyzer.check_route_membership_completeness(&|| true),
            Err(RustCargoRouteError::Unavailable)
        ));
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        let operation = match analyzer
            .open_selected_rust_operation_for_test(&cancellation)
            .outcome
            .unwrap()
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
            other => panic!("opening mixed-publication context: {other:?}"),
        };
        assert!(
            !operation
                .rust_file_configuration_targets(
                    std::path::Path::new("good/src/lib.rs"),
                    &cancellation
                )
                .unwrap()
                .membership_complete
        );
        match operation.rust_context_for_file(std::path::Path::new("good/src/lib.rs"), &cancellation).unwrap() {
            brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustFileContextOutcome::Ready { context, .. } => assert!(matches!(context.inventory_completion(), brokk_bifrost_resolution::resolution::ResolutionCompletion::Incomplete(_))),
            _ => panic!("missing publication must refuse ownership"),
        }
        let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        assert!(
            <RustAnalyzer as RustSource>::file_routes(
                &analyzer,
                &fixture.file("good/src/lib.rs"),
                None
            )
            .is_err()
        );
        let reasons = capture.captured_read_incompleteness();
        assert!(reasons.iter().any(|reason| reason.execution_cause() == Some(brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause::Provider)), "{reasons:?}");
        // An unpublished selected unit is partial for a cause other than an
        // unavailable target, so it keeps every file's membership incomplete.
        assert!(
            !operation
                .rust_file_configuration_targets(
                    std::path::Path::new("outside/src/main.rs"),
                    &cancellation
                )
                .unwrap()
                .membership_complete
        );
        match operation.rust_context_for_file(std::path::Path::new("outside/src/main.rs"), &cancellation).unwrap() {
            // Roster becomes unpublished when a selected summary is withdrawn; whole-roster fail closed.
            brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustFileContextOutcome::Ready {context,..} => assert!(matches!(context.inventory_completion(),brokk_bifrost_resolution::resolution::ResolutionCompletion::Incomplete(_))),
            _ => panic!("unrelated broken unit stopped a healthy local context"),
        }
        assert!(
            !operation
                .rust_file_configuration_targets(std::path::Path::new("shared.rs"), &cancellation)
                .unwrap()
                .membership_complete
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13400: per-file availability replaced the workspace-wide gate on units that are partial for a cause other than an unavailable target"
    )]
    fn non_target_partial_unit_keeps_workspace_membership_incomplete() {
        // x and y depend on each other, so the scheduler forces them: both are
        // broad-incomplete for a cause that is not an unavailable target. Neither
        // lists z/src/lib.rs, yet an incomplete unit could own it. The unavailable
        // `esc` target is still attributed to its own files.
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[workspace]\nmembers = [\"x\",\"y\",\"z\",\"esc\"]\nresolver = \"2\"\n")
            .file("x/Cargo.toml", "[package]\nname=\"x\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\ny={path=\"../y\"}\n")
            .file("x/src/lib.rs", "pub fn x() {}\n")
            .file("y/Cargo.toml", "[package]\nname=\"y\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nx={path=\"../x\"}\n")
            .file("y/src/lib.rs", "pub fn y() {}\n")
            .file("z/Cargo.toml", "[package]\nname=\"z\"\nversion=\"0.1.0\"\nedition=\"2021\"\n")
            .file("z/src/lib.rs", "pub fn z() {}\n")
            .file("esc/Cargo.toml", "[package]\nname=\"esc\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\npath=\"../../../unavailable.rs\"\n")
            .file("esc/src/main.rs", "fn main() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.certified_project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        let operation = match analyzer
            .open_selected_rust_operation_for_test(&cancellation)
            .outcome
            .expect("selected operation")
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
            other => panic!("opening context: {other:?}"),
        };
        for path in ["z/src/lib.rs", "x/src/lib.rs", "esc/src/main.rs"] {
            assert!(
                !operation
                    .rust_file_configuration_targets(std::path::Path::new(path), &cancellation)
                    .unwrap()
                    .membership_complete,
                "{path}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13400: scoped repair and removal lost package-admitted files that had no target claim"
    )]
    fn unavailable_package_admission_refresh_matches_fresh_unit_keys() {
        use brokk_bifrost_store::analyzer::store::WorkspaceConfigurationInput;
        use brokk_bifrost_store::analyzer::store::rust_crates::CrateReconcileScope;
        let base = "[package]
name='pkg'
version='0.1.0'
edition='2021'
autobins=false
[lib]
path='src/healthy.rs'
";
        let old_manifest = format!(
            "{base}[[bin]]
name='unavailable'
path='../../../missing.rs'
"
        );
        for repair in [true, false] {
            let fixture = InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[workspace]
members=['pkg','pkg/nested/member','other']
resolver='2'
",
                )
                .file("pkg/Cargo.toml", &old_manifest)
                .file(
                    "pkg/src/healthy.rs",
                    "pub fn healthy() {}
",
                )
                .file(
                    "pkg/src/repaired.rs",
                    "fn main() {}
",
                )
                .file(
                    "pkg/unowned.rs",
                    "pub fn unowned() {}
",
                )
                .file(
                    "pkg/nested/free.rs",
                    "pub fn nested() {}
",
                )
                .file(
                    "pkg/nested/member/Cargo.toml",
                    "[package]
name='member'
version='0.1.0'
edition='2021'
",
                )
                .file(
                    "pkg/nested/member/src/lib.rs",
                    "pub fn member() {}
",
                )
                .file(
                    "pkg/nested/member/orphan.rs",
                    "pub fn other_detached() {}
",
                )
                .file(
                    "other/Cargo.toml",
                    "[package]
name='other'
version='0.1.0'
edition='2021'
",
                )
                .file(
                    "other/src/lib.rs",
                    "pub fn other() {}
",
                )
                .build();
            let analyzer = RustAnalyzer::new(fixture.certified_project_dyn());
            crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
            let previous_snapshots = analyzer.inner.selected_workspace_snapshots();
            let previous = previous_snapshots["rust"].clone();
            let manifest = if repair {
                format!(
                    "{base}[[bin]]
name='unavailable'
path='src/repaired.rs'
"
                )
            } else {
                base.to_owned()
            };
            write(fixture.root(), "pkg/Cargo.toml", &manifest);
            let fresh = RustAnalyzer::new(fixture.certified_project_dyn());
            crate::analyzer::rust::test_support::prepare_rust_for_test(&fresh);
            let cargo_keys = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(fresh.analyzer_store().as_ref()).execute_selection_publication(|conn| {
                conn.prepare("SELECT version.unit_key FROM resolution_unit_summary_versions version JOIN rust_resolution_unit_summary_versions attachment USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id) JOIN rust_resolution_unit_summary_contexts context USING(summary_id) JOIN workspace_file_versions manifest ON manifest.file_version_id=attachment.manifest_file_version_id WHERE version.lang='rust' AND version.valid_until IS NULL AND context.target_kind<>'detached' AND manifest.rel_path='pkg/Cargo.toml'").unwrap().query_map([],|row|row.get::<_,[u8;32]>(0)).unwrap().collect::<rusqlite::Result<std::collections::HashSet<_>>>().unwrap()
            });
            assert!(!cargo_keys.is_empty());
            let generations = std::iter::once(("rust".to_owned(), previous.generation)).collect();
            let (snapshots, _) = analyzer.analyzer_store().replace_configuration_input(
                &previous.workspace_id,
                &previous_snapshots,
                &analyzer.analyzer_store().capture_workspace_projection_incarnations(&previous_snapshots).unwrap(),
                &["rust".into()],
                &generations,
                WorkspaceConfigurationInput::new("pkg/Cargo.toml".into(),manifest.as_bytes().into()),
                Some(&brokk_bifrost_store::analyzer::store::RustListingInput::new(
                    brokk_bifrost_store::analyzer::store::rust_source_listing_derivation_identity(),
                    Vec::new(),
                )),
            ).unwrap();
            let current = snapshots["rust"].clone();
            assert!(
                matches!(
                    brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                        analyzer.analyzer_store().as_ref()
                    )
                    .rust_crate_reconcile_scope(
                        &current,
                        previous.revision,
                        &["pkg/Cargo.toml".into()]
                    )
                    .unwrap(),
                    CrateReconcileScope::Everything
                ),
                "production manifest routing stays a full pass"
            );
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                analyzer.analyzer_store().as_ref(),
            )
            .reconcile_rust_crates_scoped_for_test(
                &current,
                CrateReconcileScope::Reached {
                    crates: cargo_keys.into_iter().collect(),
                    from_revision: previous.revision,
                    created: Vec::new(),
                },
            )
            .unwrap();
            let keys = |analyzer: &RustAnalyzer| {
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.analyzer_store().as_ref()).execute_selection_publication(|conn| {
                    conn.prepare("SELECT unit_key FROM resolution_unit_summary_versions WHERE lang='rust' AND valid_until IS NULL ORDER BY unit_key").unwrap().query_map([],|row|row.get::<_,[u8;32]>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
                })
            };
            assert_eq!(
                keys(&analyzer),
                keys(&fresh),
                "scoped {} must preserve every native unit key",
                if repair { "repair" } else { "removal" }
            );
            let detached = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.analyzer_store().as_ref()).execute_selection_publication(|conn| {
                conn.prepare("SELECT context.crate_name FROM resolution_unit_summary_versions version JOIN rust_resolution_unit_summary_contexts context USING(summary_id) WHERE version.lang='rust' AND version.valid_until IS NULL AND context.target_kind='detached' ORDER BY context.crate_name").unwrap().query_map([],|row|row.get::<_,String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
            });
            assert!(detached.iter().any(|name| name == "pkg/unowned.rs"));
            assert!(detached.iter().any(|name| name == "pkg/nested/free.rs"));
            if !repair {
                assert!(detached.iter().any(|name| name == "pkg/src/repaired.rs"));
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13400: a meaning-preserving manifest edit relinked crate intervals in place and made units stale"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: regression inspects persisted publication intervals"
    )]
    fn meaning_preserving_manifest_edit_preserves_selected_bindings() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_store::analyzer::store::rust_unit_summaries::{
            RustUnitAvailability, rust_file_unit_availability,
        };
        let good = "[package]\nname='good'\nversion='0.1.0'\nedition='2021'\n";
        let bad =
            "[package]\nname='bad'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='../shared.rs'\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[workspace]\nmembers=['good','bad']\nresolver='2'\n",
            )
            .file("good/Cargo.toml", good)
            .file("good/src/lib.rs", "pub fn good() {}\n")
            .file("bad/Cargo.toml", bad)
            .file("shared.rs", "pub fn shared() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.certified_project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let previous = analyzer.inner.selected_workspace_snapshots();
        let healthy = fixture.file("good/src/lib.rs");
        assert!(
            <RustAnalyzer as RustSource>::file_routes(&analyzer, &healthy, None)
                .unwrap()
                .is_complete()
        );
        write(
            fixture.root(),
            "good/Cargo.toml",
            &format!("{good}# comment only\n"),
        );
        write(
            fixture.root(),
            "bad/Cargo.toml",
            &format!("{bad}# comment only\n"),
        );
        let updated = analyzer.update(&std::collections::BTreeSet::from([
            fixture.file("good/Cargo.toml"),
            fixture.file("bad/Cargo.toml"),
        ]));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&updated);
        let current = updated.inner.selected_workspace_snapshots();
        assert!(current["rust"].revision > previous["rust"].revision);
        let mut publications = Vec::new();
        for snapshots in [&previous, &current] {
            // Select an earlier revision after the edit has committed; no held
            // SQLite read transaction can hide an in-place history rewrite.
            let conn = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                updated.analyzer_store().as_ref(),
            )
            .read_conn_for_workspace(snapshots)
            .unwrap();
            let snapshot = &snapshots["rust"];
            let states = rust_file_unit_availability(&conn, snapshot, "good/src/lib.rs").unwrap();
            assert!(!states.is_empty());
            assert!(
                states.iter().all(|(_, state)| matches!(
                    state,
                    RustUnitAvailability::Published { complete: true, .. }
                )),
                "{snapshot:?}: {states:?}"
            );
            let states = rust_file_unit_availability(&conn, snapshot, "shared.rs").unwrap();
            assert!(!states.is_empty());
            assert!(
                states.iter().all(|(_, state)| matches!(
                    state,
                    RustUnitAvailability::IntentionallyUnavailable { .. }
                )),
                "{snapshot:?}: {states:?}"
            );
            for (label, sql) in [
                (
                    "summary",
                    "SELECT count(*) FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_versions a USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id) JOIN workspace_file_versions f ON f.file_version_id=a.manifest_file_version_id WHERE v.workspace_id=?1 AND v.lang='rust' AND v.generation=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until) AND NOT (f.valid_from<=?3 AND (f.valid_until IS NULL OR ?3<f.valid_until))",
                ),
                (
                    "route",
                    "SELECT count(*) FROM rust_package_route_versions v JOIN workspace_file_versions f ON f.file_version_id=v.manifest_file_version_id WHERE v.workspace_id=?1 AND v.generation=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until) AND NOT (f.valid_from<=?3 AND (f.valid_until IS NULL OR ?3<f.valid_until))",
                ),
            ] {
                let stale: i64 = conn
                    .query_row(
                        sql,
                        rusqlite::params![
                            snapshot.workspace_id.as_str(),
                            snapshot.generation.0,
                            snapshot.revision
                        ],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(stale, 0, "{label} at {snapshot:?}");
            }
            let summary: i64 = conn.query_row("SELECT v.summary_id FROM resolution_unit_summary_versions v JOIN resolution_unit_summary_members m USING(summary_id) WHERE m.rel_path='good/src/lib.rs' AND v.workspace_id=?1 AND v.generation=?2 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until)", rusqlite::params![snapshot.workspace_id.as_str(),snapshot.generation.0,snapshot.revision], |row|row.get(0)).unwrap();
            publications.push(summary);
        }
        // Summary inputs deliberately include raw own/workspace manifest OIDs
        // (declare_configuration_inputs). A comment edit reuses the topology,
        // but publishes a new summary bound to the new configuration bytes.
        assert_ne!(
            publications[0], publications[1],
            "changed manifest bytes must have distinct summary inputs"
        );
        assert!(
            <RustAnalyzer as RustSource>::file_routes(&updated, &healthy, None)
                .unwrap()
                .is_complete()
        );
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
        let operation = match updated
            .open_selected_rust_operation_for_test(&cancellation)
            .outcome
            .unwrap()
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
            other => panic!("opening healthy context: {other:?}"),
        };
        match operation.rust_context_for_file(std::path::Path::new("good/src/lib.rs"), &cancellation).unwrap() {
            brokk_bifrost_store::analyzer::store::resolution_operation::SelectedRustFileContextOutcome::Ready { context, .. } => assert!(matches!(context.inventory_completion(), brokk_bifrost_resolution::resolution::ResolutionCompletion::Complete)),
            _ => panic!("healthy context unexpectedly cancelled"),
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13400: an unrelated package file rewrote every Rust package route set"
    )]
    fn unrelated_file_addition_writes_no_other_package_routes() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[workspace]
members=['a','b']
resolver='2'
",
            )
            .file(
                "a/Cargo.toml",
                "[package]
name='a'
version='0.1.0'
edition='2021'
",
            )
            .file(
                "a/src/lib.rs",
                "pub fn a() {}
",
            )
            .file(
                "b/Cargo.toml",
                "[package]
name='b'
version='0.1.0'
edition='2021'
",
            )
            .file(
                "b/src/lib.rs",
                "pub fn b() {}
",
            )
            .build();
        let analyzer = RustAnalyzer::new(fixture.certified_project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.analyzer_store().as_ref()).execute_selection_publication(|conn| {
            conn.execute_batch("CREATE TEMP TABLE package_route_writes(operation TEXT NOT NULL);
                CREATE TEMP TRIGGER observe_route_insert AFTER INSERT ON main.rust_package_route_versions WHEN NEW.manifest_path='a/Cargo.toml' BEGIN INSERT INTO package_route_writes VALUES('insert'); END;
                CREATE TEMP TRIGGER observe_route_update AFTER UPDATE ON main.rust_package_route_versions WHEN OLD.manifest_path='a/Cargo.toml' BEGIN INSERT INTO package_route_writes VALUES('update'); END;
                CREATE TEMP TRIGGER observe_route_delete AFTER DELETE ON main.rust_package_route_versions WHEN OLD.manifest_path='a/Cargo.toml' BEGIN INSERT INTO package_route_writes VALUES('delete'); END;")
        }).unwrap();
        let new_file = fixture.file("b/added.rs");
        write(
            fixture.root(),
            "b/added.rs",
            "pub fn added() {}
",
        );
        let updated = analyzer.update(&std::collections::BTreeSet::from([new_file]));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&updated);
        let writes: i64 = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.analyzer_store().as_ref(),
        )
        .execute_selection_publication(|conn| {
            conn.query_row(
                "SELECT count(*) FROM temp.package_route_writes",
                [],
                |row| row.get(0),
            )
        })
        .unwrap();
        println!("route-set row writes for a after an unrelated b file: {writes}");
        assert_eq!(
            writes, 0,
            "adding a file in b must write no route-set rows for a"
        );
    }

    impl brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKind
        for OuterRouteWithUnpersistedChild
    {
        type Key = String;
        type Output = u8;
        const ID: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId =
            brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId(
                "test:outer_route_unpersisted_child:v1",
            );
        const STRATUM: u16 = 2;
        const CHILDREN: &'static [(
            brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
            u16,
        )] = &[(super::super::route_kinds::RustFileUnits::ID, 1)];
        fn question(
            key: &String,
        ) -> brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion {
            super::super::route_kinds::RustFileUnits::question(key)
        }
        fn key_from_question(
            question: &brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion,
        ) -> Option<String> {
            super::super::route_kinds::RustFileUnits::key_from_question(question)
        }
        fn compute<
            R: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationRevision,
            A: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationAuthority,
        >(
            &self,
            _: &mut brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationFrame<
                '_,
                R,
                A,
            >,
            key: &String,
        ) -> brokk_bifrost_semantic::analyzer::semantic::derivation::Computed<u8> {
            use brokk_bifrost_analysis::analyzer::derivation_host::{
                with_bound_inventory, with_current_analyzer,
            };
            use brokk_bifrost_semantic::analyzer::semantic::derivation::{
                Computed, Demanded, ReuseValidity,
            };
            let answer = with_current_analyzer(|analyzer| {
                with_bound_inventory(|inventory| {
                    self.inner
                        .demand::<super::super::route_kinds::RustFileUnits>(
                            analyzer, inventory, key,
                        )
                })
            });
            assert!(
                matches!(answer, Demanded::Available { .. }),
                "inner demand unavailable"
            );
            Computed::Available {
                value: 1,
                complete: true,
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            }
        }
        fn output_projection(
            value: &u8,
            hash: &mut brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher,
        ) {
            hash.value(&[*value]);
        }
    }

    #[test]
    fn retained_outer_replay_refuses_inner_host_persistence_refusal() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            AnalyzerDerivations, ReplayMissing, ReplayResult,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::{
            Demanded, DerivationKind, Handle, ReuseValidity,
        };
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"replay\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn item() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let host = analyzer.inner.derivations().expect("derivation host");
        host.register(OuterRouteWithUnpersistedChild {
            inner: AnalyzerDerivations::without_declared_recipes(
                &RetentionBudget::for_test_capacity(16 * 1024 * 1024),
            ),
        });
        let key = "src/lib.rs".to_string();
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let operation = match analyzer
            .open_selected_rust_operation_for_test(&cancellation)
            .outcome
            .expect("selected operation")
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
            other => panic!("selected operation: {other:?}"),
        };
        let ledger = std::sync::Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
        let answer = host.demand::<OuterRouteWithUnpersistedChild>(
            &analyzer,
            &*operation.ready.inventory,
            &key,
        );
        assert!(
            matches!(
                answer,
                Demanded::Available {
                    value: Handle::Retained(_),
                    validity: ReuseValidity::Reusable,
                    ..
                }
            ),
            "outer demand was not retained and reusable"
        );
        assert!(ledger.persistence_refusals() > 0);
        drop(_scope);
        drop(operation);
        assert_eq!(
            replay_in_query(
                host,
                &analyzer,
                OuterRouteWithUnpersistedChild::ID,
                &OuterRouteWithUnpersistedChild::question(&key)
            ),
            ReplayResult::Missing(ReplayMissing::Refused)
        );
    }

    struct RefusingNestedRoute {
        analyzer: RustAnalyzer,
    }

    impl brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKind
        for RefusingNestedRoute
    {
        type Key = String;
        type Output = u8;
        const ID: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId =
            brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId(
                "test:refusing_nested_rust_route:v1",
            );
        const STRATUM: u16 = 2;
        const CHILDREN: &'static [(
            brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId,
            u16,
        )] = &[(super::super::route_kinds::RustFileUnits::ID, 1)];
        fn question(
            key: &String,
        ) -> brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion {
            super::super::route_kinds::RustFileUnits::question(key)
        }
        fn key_from_question(
            question: &brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationQuestion,
        ) -> Option<String> {
            super::super::route_kinds::RustFileUnits::key_from_question(question)
        }
        fn compute<
            R: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationRevision,
            A: brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationAuthority,
        >(
            &self,
            frame: &mut brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationFrame<
                '_,
                R,
                A,
            >,
            key: &String,
        ) -> brokk_bifrost_semantic::analyzer::semantic::derivation::Computed<u8> {
            use brokk_bifrost_semantic::analyzer::semantic::derivation::{
                Computed, Demanded, ReuseValidity, UnavailableCause,
            };
            if !matches!(
                frame.demand::<super::super::route_kinds::RustFileUnits>(key),
                Demanded::Available { .. }
            ) {
                return Computed::Unavailable(UnavailableCause::ChildUnavailable);
            }
            brokk_bifrost_analysis::analyzer::IAnalyzer::record_unattributed_read(&self.analyzer);
            Computed::Available {
                value: 1,
                complete: true,
                validity: ReuseValidity::Reusable,
                reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
            }
        }
        fn output_projection(
            value: &u8,
            hash: &mut brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher,
        ) {
            hash.value(&[*value]);
        }
    }

    #[test]
    fn nested_unattributed_receipt_refuses_replay() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::derivation_host::{ReplayMissing, ReplayResult};
        use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKind;
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"replay\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn item() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let host = analyzer.inner.derivations().expect("derivation host");
        host.register(RefusingNestedRoute {
            analyzer: analyzer.clone(),
        });
        let question = RefusingNestedRoute::question(&"src/lib.rs".to_string());
        assert_eq!(
            replay_in_query(host, &analyzer, RefusingNestedRoute::ID, &question),
            ReplayResult::Missing(ReplayMissing::Refused)
        );
    }

    #[test]
    fn recorded_route_question_replays_on_same_head_and_refuses_bad_questions() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            AnalyzerDerivations, ReplayMissing, ReplayResult,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId;
        use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
            LookupKind, LookupQuestion, ReadKey,
        };

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"replay\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn item() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let ledger = std::sync::Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
        <RustAnalyzer as RustSource>::file_routes(&analyzer, &fixture.file("src/lib.rs"), None)
            .expect("record route question");
        drop(scope);
        let (kind, question, identity) = ledger
            .keys()
            .into_iter()
            .find_map(|read| match read {
                ReadKey::Lookup {
                    kind: LookupKind::Derivation(kind),
                    question: LookupQuestion::Derivation(question),
                    digest,
                } => Some((kind, question, digest)),
                _ => None,
            })
            .expect("recorded derivation");
        let current = analyzer.inner.derivations().expect("derivation host");
        assert_eq!(
            replay_in_query(current, &analyzer, kind, &question),
            ReplayResult::Identity(
                brokk_bifrost_semantic::analyzer::semantic::derivation::OutputIdentity(identity)
            )
        );
        let fresh = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(16 * 1024 * 1024));
        assert_eq!(
            replay_in_query(&fresh, &analyzer, kind, &question),
            ReplayResult::Identity(
                brokk_bifrost_semantic::analyzer::semantic::derivation::OutputIdentity(identity)
            )
        );
        assert_eq!(
            replay_in_query(
                &fresh,
                &analyzer,
                DerivationKindId("unregistered"),
                &question
            ),
            ReplayResult::Missing(ReplayMissing::InvalidQuestion)
        );
        let mut malformed = question.clone();
        malformed.name = Some("unexpected".into());
        assert_eq!(
            replay_in_query(&fresh, &analyzer, kind, &malformed),
            ReplayResult::Missing(ReplayMissing::InvalidQuestion)
        );
        let snapshot = analyzer.inner.selected_workspace_snapshots()["rust"].clone();
        let frame = brokk_bifrost_analysis::analyzer::derivation_host::rust_route_question_identity(
            &analyzer,
            analyzer.analyzer_store().as_ref(),
            snapshot,
        );
        let in_frame =
            brokk_bifrost_analysis::analyzer::derivation_host::read_frame::with_query_read_frame(
                frame,
                || panic!("replay must refuse before opening the frame"),
                || replay_in_query(&fresh, &analyzer, kind, &malformed),
            );
        assert_eq!(
            in_frame,
            ReplayResult::Missing(ReplayMissing::ActiveSelection)
        );

        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let operation = match analyzer
            .open_selected_rust_operation_for_test(&cancellation)
            .outcome
            .expect("selected operation")
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
            other => panic!("selected operation: {other:?}"),
        };
        let mut operation_identity =
            brokk_bifrost_analysis::analyzer::derivation_host::rust_route_question_identity(
                &analyzer,
                analyzer.analyzer_store().as_ref(),
                brokk_bifrost_analysis::analyzer::derivation_host::selected_rust_snapshot(
                    &*operation.ready.inventory,
                )
                .expect("Rust snapshot"),
            );
        operation_identity.selection = Some(operation.ready.inventory.fingerprint());
        operation_identity.operation = Some(&operation as *const _ as usize);
        assert_eq!(
            brokk_bifrost_analysis::analyzer::derivation_host::read_frame::with_operation_read_frame(
                operation_identity,
                &operation,
                || replay_in_query(&fresh, &analyzer, kind, &malformed),
            ).expect("operation frame"),
            ReplayResult::Missing(ReplayMissing::ActiveSelection)
        );
        drop(operation);

        let tiny = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1));
        assert_eq!(
            replay_in_query(&tiny, &analyzer, kind, &question),
            ReplayResult::Missing(ReplayMissing::Refused)
        );
    }

    #[test]
    fn recorded_route_question_tracks_own_crate_but_not_unrelated_body() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            AnalyzerDerivations, ReplayResult,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
            LookupKind, LookupQuestion, ReadKey,
        };
        use std::collections::BTreeSet;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[workspace]\nmembers = [\"app\", \"other\"]\nresolver = \"2\"\n",
            )
            .file(
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("app/src/lib.rs", "mod missing;\n")
            .file(
                "other/Cargo.toml",
                "[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("other/src/lib.rs", "pub fn body() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let app = fixture.file("app/src/lib.rs");
        let other = fixture.file("other/src/lib.rs");
        let ledger = std::sync::Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
        <RustAnalyzer as RustSource>::file_routes(&analyzer, &app, None).expect("file routes");
        drop(scope);
        let (kind, question, digest) = ledger
            .keys()
            .into_iter()
            .find_map(|read| match read {
                ReadKey::Lookup {
                    kind: LookupKind::Derivation(kind),
                    question: LookupQuestion::Derivation(question),
                    digest,
                } if kind.0 == "derivation:rust_unit_routes:v2" => Some((kind, question, digest)),
                _ => None,
            })
            .expect("recorded derivation");
        let expected = ReplayResult::Identity(
            brokk_bifrost_semantic::analyzer::semantic::derivation::OutputIdentity(digest),
        );
        let replay =
            AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(16 * 1024 * 1024));
        assert_eq!(
            replay_in_query(&replay, &analyzer, kind, &question),
            expected
        );
        let retired = brokk_bifrost_semantic::analyzer::semantic::derivation::DerivationKindId(
            "derivation:rust_unit_routes:v1",
        );
        use brokk_bifrost_analysis::analyzer::derivation_host::ReplayMissing;
        assert_eq!(
            replay_in_query(&replay, &analyzer, retired, &question),
            ReplayResult::Missing(ReplayMissing::InvalidQuestion),
        );

        write(
            other.root(),
            "other/src/lib.rs",
            "pub fn body() { let _value = 1; }\n",
        );
        let analyzer = analyzer.update(&BTreeSet::from([other]));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert_eq!(
            replay_in_query(&replay, &analyzer, kind, &question),
            expected,
            "an unrelated crate body must preserve the route identity"
        );

        write(app.root(), "app/src/missing.rs", "pub struct Found;\n");
        let added = fixture.file("app/src/missing.rs");
        let analyzer = analyzer.update(&BTreeSet::from([added]));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let resolved = replay_in_query(&replay, &analyzer, kind, &question);
        assert!(matches!(resolved, ReplayResult::Identity(_)));
        assert_ne!(
            resolved, expected,
            "resolving the missing module must change the incomplete identity"
        );

        write(app.root(), "app/src/lib.rs", "mod missing;\nmod extra;\n");
        write(app.root(), "app/src/extra.rs", "pub struct Extra;\n");
        let analyzer = analyzer.update(&BTreeSet::from([app, fixture.file("app/src/extra.rs")]));
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let expanded = replay_in_query(&replay, &analyzer, kind, &question);
        assert!(matches!(expanded, ReplayResult::Identity(_)));
        assert_ne!(
            expanded, resolved,
            "a newly declared module changes membership"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9737: incomplete exports incorrectly blocked complete Rust route inventories"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn incomplete_exports_and_partial_membership_keep_file_routes_available() {
        let unresolved = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"routes\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "pub mod a;\npub use missing_dependency::Thing;\n",
            )
            .file("src/a.rs", "pub struct Item;\n")
            .build();
        let analyzer = RustAnalyzer::new(unresolved.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let file = unresolved.file("src/a.rs");
        let incomplete_exports: i64 = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer
            .analyzer_store().as_ref())
            .read_conn()
            .expect("summary reader")
            .query_row(
                "SELECT COUNT(*) FROM resolution_unit_summaries WHERE lang='rust' AND publication_state='complete' AND complete=0",
                [],
                |row| row.get(0),
            )
            .expect("incomplete export summary");
        assert!(
            incomplete_exports > 0,
            "fixture must publish incomplete exports"
        );
        let ledger = std::sync::Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
        let fragment = <RustAnalyzer as RustSource>::file_routes(&analyzer, &file, None)
            .expect("file routes despite incomplete exports");
        assert_eq!(
            fragment.target_roots(&file),
            vec![unresolved.file("src/lib.rs")]
        );
        assert!(ledger.keys().iter().any(|key| matches!(
            key,
            brokk_bifrost_semantic::analyzer::semantic::read_ledger::ReadKey::Lookup {
                kind:
                    brokk_bifrost_semantic::analyzer::semantic::read_ledger::LookupKind::Derivation(
                        _
                    ),
                ..
            }
        )));
        assert!(!ledger.reuse_refused());

        let missing = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"routes\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "mod missing;\n")
            .build();
        let analyzer = RustAnalyzer::new(missing.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert!(
            <RustAnalyzer as RustSource>::file_routes(&analyzer, &missing.file("src/lib.rs"), None)
                .is_ok()
        );

        let dependency = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[workspace]\nmembers = [\"app\", \"dep\"]\nresolver = \"2\"\n")
            .file("dep/Cargo.toml", "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
            .file("dep/src/lib.rs", "mod missing;\n")
            .file("app/Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = { path = \"../dep\" }\n")
            .file("app/src/lib.rs", "pub use dep::Item;\n")
            .build();
        let analyzer = RustAnalyzer::new(dependency.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert!(
            <RustAnalyzer as RustSource>::file_routes(
                &analyzer,
                &dependency.file("app/src/lib.rs"),
                None
            )
            .is_ok()
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn partial_file_routes_do_not_certify_negative_membership() {
        fn fixture(complete: bool) -> BuiltInlineTestProject {
            let project = InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[workspace]\nmembers = [\"app\", \"dep\"]\nresolver = \"2\"\n",
                )
                .file(
                    "app/Cargo.toml",
                    "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                )
                .file("app/src/lib.rs", "pub struct App;\n")
                .file(
                    "dep/Cargo.toml",
                    if complete {
                        "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
                    } else {
                        "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nmystery = true\n"
                    },
                )
                .file("dep/src/lib.rs", "#[cfg(test)] mod only;\nmod missing;\n")
                .file("dep/src/only.rs", "pub struct Only;\n");
            if complete {
                project
                    .file("dep/src/missing.rs", "pub struct Missing;\n")
                    .build()
            } else {
                project.build()
            }
        }
        for complete in [false, true] {
            let project = fixture(complete);
            let analyzer = RustAnalyzer::new(project.project_dyn());
            crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
            let app = project.file("app/src/lib.rs");
            let dep = project.file("dep/src/only.rs");
            let app_routes =
                <RustAnalyzer as RustSource>::file_routes(&analyzer, &app, None).unwrap();
            let dep_routes =
                <RustAnalyzer as RustSource>::file_routes(&analyzer, &dep, None).unwrap();
            let broad_complete: bool = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(analyzer.analyzer_store().as_ref()).read_conn().unwrap().query_row(
                "SELECT coalesce(min(c.broad_complete), 1) FROM resolution_unit_summary_versions v JOIN rust_resolution_unit_summary_contexts c USING(summary_id) WHERE v.lang='rust' AND v.valid_until IS NULL",
                [],
                |row| row.get(0),
            ).unwrap();
            let expected_complete = complete && broad_complete;
            assert_eq!(app_routes.is_complete(), expected_complete);
            assert_eq!(dep_routes.is_complete(), expected_complete);
            assert_eq!(
                app_routes.target_relation(&app, &dep_routes, &dep),
                if expected_complete {
                    RustCargoTargetRelation::Disjoint
                } else {
                    RustCargoTargetRelation::Unknown
                }
            );
            assert_eq!(dep_routes.file_is_test_only(&dep), expected_complete);
            let candidates: Vec<_> = analyzer.declarations(&dep).into_iter().collect();
            assert!(!candidates.is_empty());
            let candidate_routes = std::iter::once((dep.clone(), dep_routes)).collect();
            let filtered =
                app_routes.candidates_in_same_target_root(&app, candidates, &candidate_routes);
            assert_eq!(filtered.is_none(), !expected_complete);
            if expected_complete {
                assert!(filtered.unwrap().is_empty());
            }
        }
    }

    #[test]
    fn unit_route_memo_replays_receipts_across_files_and_retires_with_request() {
        use super::super::RustRouteRequestMemo;
        use std::sync::Arc;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"unit_memo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\nmystery = true\n")
            .file("src/lib.rs", "pub mod first; pub mod second; mod missing;\n")
            .file("src/first.rs", "pub fn one() {}\n")
            .file("src/second.rs", "pub fn two() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let first = fixture.file("src/first.rs");
        let second = fixture.file("src/second.rs");
        let read = |file: &ProjectFile| {
            let ledger = Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::new());
            let _scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
            let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let routes = analyzer.file_routes(file, None).expect("routes");
            let mut keys = ledger.keys();
            keys.sort_by_cached_key(|key| format!("{key:?}"));
            (
                routes.is_complete(),
                capture.captured_read_incompleteness(),
                keys,
            )
        };
        let cold = {
            let _request = AnalyzerQueryScope::new(&analyzer);
            read(&second)
        };
        assert!(
            !cold.0 && !cold.1.is_empty(),
            "the fixture must produce an incomplete route with a recorded gap"
        );
        let old_memo = {
            let request = AnalyzerQueryScope::new(&analyzer);
            let memo = analyzer
                .inner
                .active_query_request_memo::<RustRouteRequestMemo>()
                .unwrap();
            assert!(matches!(
                analyzer.file_routes(&first, Some(&|| false)),
                Err(RustCargoRouteError::Cancelled)
            ));
            let _ = read(&first);
            let hits = analyzer.walk_caches.route_memo_hits();
            let warm = read(&second);
            assert!(
                analyzer.walk_caches.route_memo_hits() > hits,
                "the second file must hit the unit memo"
            );
            assert_eq!(
                format!("{:?}", memo.unit_routes),
                "ReplayingStore(KeyedPoolSafeMemo { keys: 1, .. })"
            );
            assert_eq!(
                format!("{:?}", memo.file_routes),
                "ReplayingStore(KeyedPoolSafeMemo { keys: 2, .. })"
            );
            assert_eq!(
                warm, cold,
                "the unit memo must replay the same reads and gaps"
            );
            drop(request);
            memo
        };
        {
            let cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
            let _request = AnalyzerQueryScope::with_cancellation(&analyzer, &cancellation);
            analyzer
                .file_routes(&first, None)
                .expect("prime unit routes");
            cancellation.cancel();
            assert!(matches!(
                analyzer.file_routes(&second, None),
                Err(RustCargoRouteError::Cancelled)
            ));
        }
        let _request = AnalyzerQueryScope::new(&analyzer);
        let new_memo = analyzer
            .inner
            .active_query_request_memo::<RustRouteRequestMemo>()
            .unwrap();
        assert!(!Arc::ptr_eq(&old_memo, &new_memo));
        assert_eq!(
            format!("{:?}", new_memo.unit_routes),
            "ReplayingStore(KeyedPoolSafeMemo { keys: 0, .. })"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10594: partial route evidence must survive memo replay inside a borrowed read frame"
    )]
    fn borrowed_route_frame_replays_partial_route_evidence_on_memo_hit() {
        use brokk_bifrost_rust::graph_support::{RustSource, with_usage_read_frame};
        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"memo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nmystery = true\n")
            .file("src/lib.rs", "mod missing;\n")
            .build();
        let analyzer = RustAnalyzer::new(project.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let file = project.file("src/lib.rs");
        let _request = AnalyzerQueryScope::new(&analyzer);
        with_usage_read_frame(&analyzer, || {
            let read = || {
                let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                let routes =
                    <RustAnalyzer as RustSource>::file_routes(&analyzer, &file, None).unwrap();
                assert!(!routes.is_complete());
                capture.captured_read_incompleteness()
            };
            let first = read();
            let hits = analyzer.walk_caches.route_memo_hits();
            let second = read();
            assert!(analyzer.walk_caches.route_memo_hits() > hits);
            assert!(!first.is_empty(), "partial route must record evidence");
            assert_eq!(first, second, "memo hit must replay every reason");
        });
    }

    /// The per-file route memo and the package view's memos live in the request
    /// memos of the outermost query scope. A nested scope shares them, the end of
    /// the request drops them, and a hit replays the reasons its build recorded.
    #[test]
    fn route_request_memo_lives_for_one_request_and_replays_its_reasons() {
        use super::super::RustRouteRequestMemo;
        use brokk_bifrost_rust::graph_support::RustSource;
        use std::sync::Arc;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"memo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nmystery = true\n",
            )
            .file("src/lib.rs", "mod missing;\n")
            .build();
        let analyzer = RustAnalyzer::new(project.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let file = project.file("src/lib.rs");
        let keys = |memo: &RustRouteRequestMemo| {
            (
                format!("{:?}", memo.file_routes),
                format!("{:?}", memo.package_membership),
            )
        };
        let gap = super::super::route_kinds::route_evidence_gaps;
        assert!(
            analyzer
                .inner
                .active_query_request_memo::<RustRouteRequestMemo>()
                .is_none(),
            "outside a request scope nothing is retained"
        );

        let first_request = {
            let request = AnalyzerQueryScope::new(&analyzer);
            let memo = analyzer
                .inner
                .active_query_request_memo::<RustRouteRequestMemo>()
                .expect("a request scope has request memos");
            assert_eq!(
                keys(&memo),
                (
                    "ReplayingStore(KeyedPoolSafeMemo { keys: 0, .. })".into(),
                    "ReplayingStore(KeyedPoolSafeMemo { keys: 0, .. })".into()
                )
            );
            let read = |capture: &AnalyzerQueryScope<'_>| {
                let routes =
                    <RustAnalyzer as RustSource>::file_routes(&analyzer, &file, None).unwrap();
                let membership = analyzer.package_view().contains(&file, None).unwrap();
                (
                    routes.is_complete(),
                    membership.complete,
                    capture.captured_read_incompleteness(),
                )
            };
            let filled = {
                let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                read(&capture)
            };
            assert!(
                !filled.0 && !filled.1,
                "the unknown target key makes both answers partial"
            );
            use brokk_bifrost_core::analyzer::query_read_incomplete::RustRouteEvidenceGap;
            let unit = [
                0xa4, 0xde, 0x77, 0xeb, 0x78, 0x56, 0x6a, 0x64, 0x18, 0xfa, 0xc8, 0x41, 0x08, 0x79,
                0x73, 0x6c, 0xa6, 0xfc, 0x4d, 0x92, 0xee, 0xbf, 0xcf, 0x86, 0x41, 0x7f, 0xf3, 0x74,
                0xdc, 0xdd, 0xe8, 0xf9,
            ];
            let route_causes = filled
                .2
                .iter()
                .filter_map(|reason| match reason.base_cause() {
                    QueryReadIncomplete::RouteEvidenceGap(gap) => Some(gap.as_ref().clone()),
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(
                route_causes,
                vec![
                    RustRouteEvidenceGap::units(&[unit]),
                    RustRouteEvidenceGap::BroadFileUnitListing("src/lib.rs".into()),
                    RustRouteEvidenceGap::FileUnitListing("src/lib.rs".into())
                ],
                "the partial listing and unit route are distinct causes"
            );
            assert_eq!(gap(&filled.2).len(), route_causes.len());
            assert_eq!(
                keys(&memo),
                (
                    "ReplayingStore(KeyedPoolSafeMemo { keys: 1, .. })".into(),
                    "ReplayingStore(KeyedPoolSafeMemo { keys: 1, .. })".into()
                )
            );
            // A hit replays the receipt: the consumer's scope sees the same
            // reasons although no kind ran for it.
            let hit = {
                let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
                read(&capture)
            };
            assert_eq!((hit.0, hit.1), (false, false));
            assert_eq!(hit.2, filled.2, "a memo hit replays the stable reasons");
            // A nested scope is the same request.
            {
                let _nested = AnalyzerQueryScope::new(&analyzer);
                let nested = analyzer
                    .inner
                    .active_query_request_memo::<RustRouteRequestMemo>()
                    .unwrap();
                assert!(Arc::ptr_eq(&memo, &nested));
            }
            drop(request);
            memo
        };

        let _second = AnalyzerQueryScope::new(&analyzer);
        let second_memo = analyzer
            .inner
            .active_query_request_memo::<RustRouteRequestMemo>()
            .unwrap();
        assert!(
            !Arc::ptr_eq(&first_request, &second_memo),
            "the next request starts with fresh memos"
        );
        assert_eq!(
            keys(&second_memo),
            (
                "ReplayingStore(KeyedPoolSafeMemo { keys: 0, .. })".into(),
                "ReplayingStore(KeyedPoolSafeMemo { keys: 0, .. })".into()
            ),
            "no answer crosses the request boundary"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11599: an inherited operational stop (real-code 2-hour stops) kept the Rust route memo from publishing"
    )]
    fn route_memo_publishes_beside_an_enclosing_operational_stop() {
        use brokk_bifrost_rust::graph_support::RustSource;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"stop\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", "pub fn f() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(project.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let file = project.file("src/lib.rs");
        let _request = AnalyzerQueryScope::new(&analyzer);
        // An unrelated earlier read of the request stops operationally. The
        // route build reads none of that, so its memo must still publish and the
        // second consumer must hit it.
        analyzer
            .inner
            .record_query_incomplete(QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ResolutionUnsupportedSemantic),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            });
        for _ in 0..2 {
            let capture = AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
            let routes = <RustAnalyzer as RustSource>::file_routes(&analyzer, &file, None).unwrap();
            assert!(routes.is_complete());
            assert!(capture.captured_read_incompleteness().is_empty());
        }
        assert!(analyzer.walk_caches.route_memo_hits() > 0);
    }

    #[test]
    fn unavailable_route_demand_records_failure_without_publishing_receipt() {
        use super::super::route_kinds::{RustFileUnits, RustUnitRoutes};
        use brokk_bifrost_analysis::analyzer::derivation_host::AnalyzerDerivations;
        use brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo;
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use brokk_bifrost_semantic::analyzer::semantic::derivation::{Demanded, UnavailableCause};

        let fixture = readiness_fixture();
        let workspace = fixture.certified_workspace_analyzer(
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
        );
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer = brokk_bifrost_analysis::analyzer::resolve_analyzer::<RustAnalyzer>(
            workspace.analyzer(),
        )
        .expect("Rust analyzer");
        let host = AnalyzerDerivations::new(&RetentionBudget::for_test_capacity(1_000_000));
        let unit = analyzer
            .with_selected_route_demands(None, |inventory| {
                match host.demand::<RustFileUnits>(analyzer, inventory, &"src/lib.rs".to_owned()) {
                    Demanded::Available { value, .. } => Ok(value[0].clone()),
                    Demanded::Unavailable(cause) => Err(cause),
                }
            })
            .expect("selected library unit");
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .drop_rust_modules_table_for_test();
        let memo = PoolSafeMemo::new();
        let scope = AnalyzerQueryScope::new(analyzer);
        let demanded = std::cell::Cell::new(false);
        let result = analyzer.memoized_index(&memo, &|| true, || {
            analyzer.with_selected_route_demands(None, |inventory| {
                match host.demand::<RustUnitRoutes>(analyzer, inventory, &unit) {
                    Demanded::Unavailable(cause @ UnavailableCause::Failed(_)) => {
                        demanded.set(true);
                        Err::<(), _>(cause)
                    }
                    _ => panic!("expected failed route demand"),
                }
            })
        });
        assert!(demanded.get(), "the route demand must execute");
        assert!(matches!(result, Err(RustCargoRouteError::Unavailable)));
        assert!(scope.store_error().is_some());
        // The memo entry owns the captured read receipt. A failed request
        // must publish neither an answer nor that receipt for later reuse.
        assert!(memo.get().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11479: a retained resolver session lost its operation read frame and reported generic validation failure"
    )]
    fn missing_operation_frame_refuses_route_memo_and_records_provider_failure() {
        use brokk_bifrost_analysis::analyzer::ReadLedger;
        use brokk_bifrost_analysis::analyzer::derivation_host::{
            read_frame, rust_route_question_identity, selected_rust_snapshot,
        };
        use brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo;
        use brokk_bifrost_core::analyzer::reuse_verdict::{
            CapBinding, ExecutionCause, ReuseVerdict, SelectionEvidence, admit,
        };
        use brokk_bifrost_semantic::analyzer::semantic::derivation::UnavailableCause;

        let fixture = readiness_fixture();
        let workspace = fixture.certified_workspace_analyzer(
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
        );
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer = brokk_bifrost_analysis::analyzer::resolve_analyzer::<RustAnalyzer>(
            workspace.analyzer(),
        )
        .expect("Rust analyzer");
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let operation = match analyzer
            .open_selected_rust_operation_for_test(&cancellation)
            .outcome
            .expect("selected operation")
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
            other => panic!("selected operation: {other:?}"),
        };
        assert!(brokk_bifrost_store::analyzer::store::resolution_operation::rust_selected_operation_active());
        assert_eq!(read_frame::read_frame_depth_for_test(), 0);
        let identity = rust_route_question_identity(
            analyzer,
            analyzer.analyzer_store().as_ref(),
            selected_rust_snapshot(&*operation.ready.inventory).expect("Rust snapshot"),
        );
        assert_eq!(
            read_frame::with_read_frame(
                &identity,
                || panic!("missing frame must not open another selection"),
                |_| (),
            ),
            Err(UnavailableCause::MissingOperationReadFrame),
        );

        let ledger = std::sync::Arc::new(ReadLedger::new());
        let memo = PoolSafeMemo::new();
        {
            let _reads = AnalyzerQueryScope::with_read_ledger(analyzer, ledger.clone());
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
            // Exercise the production refusal at the active-operation guard.
            let result = analyzer.memoized_index(&memo, &|| true, || {
                analyzer.with_selected_route_demands(None, |_| Ok(()))
            });
            assert!(matches!(result, Err(RustCargoRouteError::Unavailable)));
            assert!(scope.store_error().is_none());
            let reasons = scope.captured_read_incompleteness();
            assert!(
                reasons.iter().any(|reason| matches!(
                    reason,
                    QueryReadIncomplete::ProofStopped {
                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::RustRouteUnavailable),
                        ..
                    }
                )),
                "{reasons:?}"
            );
            assert!(
                memo.get().is_none(),
                "failure must not retain an answer or receipt"
            );
            assert!(ledger.publishable_keys().is_none());
            assert_eq!(
                ledger.ambient_verdict(),
                ReuseVerdict::ExecutionDependent(ExecutionCause::Other)
            );
            // #11518 uses this exact shared admission boundary for aggregate
            // evaluations. Pair with its real SQL recovery/replay regression:
            // aggregate_evaluation_recomputes_after_transient_locator_source_failure.
            assert!(
                admit(
                    CapBinding::RecordedGrant,
                    (),
                    ledger.explicit_verdict(),
                    ledger.ambient_verdict(),
                    SelectionEvidence::Complete,
                )
                .is_none()
            );
        }
        // The guard remains strict, while a frame bound to THIS operation lets
        // the same production route reader publish a normal request memo.
        {
            let _scope = AnalyzerQueryScope::new(analyzer);
            let _frame = analyzer
                .operation_read_frame(&operation)
                .expect("operation frame");
            assert!(
                analyzer
                    .memoized_index(&memo, &|| true, || {
                        analyzer.with_selected_route_demands(None, |_| Ok(()))
                    })
                    .is_ok()
            );
            assert!(memo.get().is_some());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13196: an operation Main route bridge refusal also recorded a bare ValidationFailed store error"
    )]
    fn main_route_bridge_refusal_records_only_the_real_cause() {
        let fixture = readiness_fixture();
        let workspace = fixture.certified_workspace_analyzer(
            brokk_bifrost_core::analyzer::config::AnalyzerConfig::default(),
        );
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&workspace);
        let analyzer = brokk_bifrost_analysis::analyzer::resolve_analyzer::<RustAnalyzer>(
            workspace.analyzer(),
        )
        .expect("Rust analyzer");
        let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
        let operation = match analyzer
            .open_selected_rust_operation_for_test(&cancellation)
            .outcome
            .expect("selected operation")
        {
            SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
            other => panic!("selected operation: {other:?}"),
        };
        let file = ProjectFile::new(fixture.root().to_path_buf(), "src/part.rs");
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(analyzer);
        let _frame = analyzer
            .operation_read_frame(&operation)
            .expect("operation frame");
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .drop_rust_modules_table_for_test();
        let result = analyzer.file_routes(&file, None);
        assert!(matches!(result, Err(RustCargoRouteError::Unavailable)));
        let failures: Vec<String> = scope
            .captured_read_incompleteness()
            .iter()
            .filter_map(|reason| match reason {
                QueryReadIncomplete::StoreFailure(error) => Some(error.to_string()),
                _ => None,
            })
            .collect();
        assert!(
            failures
                .iter()
                .all(|message| message != "Rust file routes unavailable: ValidationFailed"),
            "{failures:?}"
        );
        let first = scope
            .store_error()
            .expect("recorded store error")
            .to_string();
        assert!(first.contains("no such table"), "{first}");
    }

    fn readiness_fixture() -> BuiltInlineTestProject {
        InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"routes\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub mod part;\n")
            .file("src/part.rs", "pub fn target() {}\n")
            .build()
    }

    /// A module declared under `#[cfg(any())]` is compiled by no configuration.
    /// Its file is neither production nor test code, so no route, package or
    /// classification question may answer definitely for it, while its active
    /// sibling keeps the definite answers.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11639: a cfg-inactive module was routed and classified as production"
    )]
    fn a_cfg_inactive_module_is_neither_routed_nor_classified_as_production() {
        use brokk_bifrost_analysis::analyzer::{IAnalyzer, QueryScope};

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"inactive\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "mod active;\n#[cfg(any())]\nmod caller;\n#[cfg(test)]\nmod tests;\n",
            )
            .file("src/active.rs", "pub fn f() {}\n")
            .file("src/caller.rs", "mod nested;\npub fn f() {}\n")
            .file("src/caller/nested.rs", "pub fn g() {}\n")
            .file("src/tests.rs", "pub fn t() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let token = scope.token();
        for path in ["src/caller.rs", "src/caller/nested.rs"] {
            let file = fixture.file(path);
            let routes = analyzer.file_routes(&file, None).expect("routes");
            assert!(
                !routes.is_complete() && !routes.file_has_production_witness(&file),
                "{path}: an inactive module is not a complete production route"
            );
            assert!(
                matches!(
                    analyzer.file_is_test_only(&file),
                    Err(QueryReadIncomplete::SemanticEvidenceGap(_)
                        | QueryReadIncomplete::RouteEvidenceGap(_))
                ),
                "{path}: {:?}",
                analyzer.file_is_test_only(&file)
            );
            let contains =
                <RustAnalyzer as RustSource>::package_contains(&analyzer, token, &file, None)
                    .expect("package answer");
            assert!(
                !contains.complete,
                "{path}: membership of an inactive file is not a complete answer: {contains:?}"
            );
        }
        for (path, test_only) in [
            ("src/lib.rs", false),
            ("src/active.rs", false),
            ("src/tests.rs", true),
        ] {
            let file = fixture.file(path);
            let routes = analyzer.file_routes(&file, None).expect("routes");
            assert!(routes.is_complete(), "{path}");
            assert_eq!(
                analyzer.file_is_test_only(&file).expect("classified"),
                test_only,
                "{path}"
            );
        }
    }

    /// A file that an inactive module and an active `#[cfg(test)]` module both
    /// declare is compiled as test code. The inactive declaration must not hide
    /// the active placement, while the inactive module itself stays inactive.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11639: an inactive parent hid a file's active cfg(test) placement"
    )]
    fn a_file_shared_by_an_inactive_and_a_test_module_stays_test_code() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;

        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"shared\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "#[cfg(test)]\n#[path = \"shared.rs\"]\nmod tests;\n#[cfg(any())]\nmod dead;\n",
            )
            .file("src/dead.rs", "#[path = \"shared.rs\"]\nmod shared;\n")
            .file("src/shared.rs", "pub fn t() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let shared = fixture.file("src/shared.rs");
        assert!(
            analyzer.file_is_test_only(&shared).expect("classified"),
            "shared.rs has an active cfg(test) placement"
        );
        let routes = analyzer.file_routes(&shared, None).expect("routes");
        assert!(
            routes.is_complete(),
            "the inactive declaration must not make the active route incomplete"
        );
        let dead = fixture.file("src/dead.rs");
        assert!(
            matches!(
                analyzer.file_is_test_only(&dead),
                Err(QueryReadIncomplete::SemanticEvidenceGap(_)
                    | QueryReadIncomplete::RouteEvidenceGap(_))
            ),
            "dead.rs: {:?}",
            analyzer.file_is_test_only(&dead)
        );
    }

    /// `lib.rs` declares `shared.rs` twice: as `tests` under `#[cfg(test)]`, and
    /// as `dead` under `dead_cfg`.
    fn shared_declared_twice(dead_cfg: Option<&str>) -> BuiltInlineTestProject {
        let gate = dead_cfg.map_or(String::new(), |cfg| format!("#[cfg({cfg})]\n"));
        InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"twice\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                format!(
                    "#[cfg(test)]\n#[path = \"shared.rs\"]\nmod tests;\n{gate}#[path = \"shared.rs\"]\nmod dead;\n"
                ),
            )
            .file("src/shared.rs", "pub fn t() {}\n")
            .build()
    }

    /// The edge a declaration adds counts by the placement that declaration
    /// creates. `dead` is compiled by no configuration, so the file it names is
    /// still reached only by the test declaration, whatever the file's own
    /// activity (it has an active placement as `tests`).
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11639: a cfg-false declaration of an actively test-placed file witnessed production"
    )]
    fn a_cfg_false_declaration_of_a_test_placed_file_is_no_production_route() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;

        let fixture = shared_declared_twice(Some("any()"));
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let shared = fixture.file("src/shared.rs");
        assert!(
            analyzer.file_is_test_only(&shared).expect("classified"),
            "shared.rs is reached by cfg(test) only"
        );
    }

    /// The control: with `dead` active it is a production route to the file.
    #[test]
    fn an_active_declaration_of_a_test_placed_file_is_a_production_route() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;

        let fixture = shared_declared_twice(None);
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert!(
            !analyzer
                .file_is_test_only(&fixture.file("src/shared.rs"))
                .expect("classified")
        );
    }

    /// `lib.rs` declares `shared.rs` under `#[cfg(test)]` and also declares
    /// `maybe.rs` under `maybe_cfg`; `maybe.rs` declares the same `shared.rs`.
    fn shared_through_a_maybe_module(maybe_cfg: &str) -> BuiltInlineTestProject {
        InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"maybe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                format!(
                    "#[cfg(test)]\n#[path = \"shared.rs\"]\nmod tests;\n#[cfg({maybe_cfg})]\nmod maybe;\n"
                ),
            )
            .file("src/maybe.rs", "#[path = \"shared.rs\"]\nmod shared;\n")
            .file("src/shared.rs", "pub fn t() {}\n")
            .build()
    }

    /// An undecided `cfg` (a name only a build script could set) decides
    /// nothing: enabling it would compile `shared.rs` in production, so the
    /// file is not definitely test code.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11639: an undecided cfg route was dropped and made a file definitely test-only"
    )]
    fn an_undecided_cfg_route_leaves_a_shared_file_unclassified() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;

        let fixture = shared_through_a_maybe_module("undecided_build_script_cfg");
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let shared = fixture.file("src/shared.rs");
        assert!(
            matches!(
                analyzer.file_is_test_only(&shared),
                Err(QueryReadIncomplete::SemanticEvidenceGap(_)
                    | QueryReadIncomplete::RouteEvidenceGap(_))
            ),
            "shared.rs: {:?}",
            analyzer.file_is_test_only(&shared)
        );
    }

    /// The same shape with a proven-inactive route: nothing can compile
    /// `maybe.rs`, so its declaration of `shared.rs` is no route at all.
    #[test]
    fn a_proven_inactive_route_still_leaves_a_shared_file_test_only() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;

        let fixture = shared_through_a_maybe_module("any()");
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert!(
            analyzer
                .file_is_test_only(&fixture.file("src/shared.rs"))
                .expect("classified")
        );
    }

    /// One unit places the file under `#[cfg(test)]`; another places it under
    /// an undecided `cfg`. The second unit is not a unit that never compiles
    /// the file, so it cannot be filtered out of the test-only answer.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11639: an undecided cfg route was dropped and made a file definitely test-only"
    )]
    fn an_undecided_placement_in_another_unit_leaves_a_shared_file_unclassified() {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;

        let package = |name: &str| {
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
        };
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[workspace]\nmembers = [\"a\", \"b\"]\n")
            .file("a/Cargo.toml", package("a"))
            .file("b/Cargo.toml", package("b"))
            .file(
                "a/src/lib.rs",
                "#[cfg(test)]\n#[path = \"../../common/shared.rs\"]\nmod shared;\n",
            )
            .file(
                "b/src/lib.rs",
                "#[cfg(undecided_build_script_cfg)]\n#[path = \"../../common/shared.rs\"]\nmod shared;\n",
            )
            .file("common/shared.rs", "pub fn t() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let shared = fixture.file("common/shared.rs");
        assert!(
            matches!(
                analyzer.file_is_test_only(&shared),
                Err(QueryReadIncomplete::SemanticEvidenceGap(_)
                    | QueryReadIncomplete::RouteEvidenceGap(_))
            ),
            "shared.rs: {:?}",
            analyzer.file_is_test_only(&shared)
        );
    }

    fn module_route_fixture(temp: &tempfile::TempDir) -> PathBuf {
        let root = temp.path().canonicalize().expect("canonical root");
        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"routes\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write(&root, "src/lib.rs", "pub mod plain;\n");
        write(&root, "src/plain.rs", "pub struct Marker;\n");
        root
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12928: incomplete route readiness is a scoped provider stop, not a store failure"
    )]
    fn incomplete_live_blob_is_not_filtered_out_of_route_readiness() {
        let fixture = readiness_fixture();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let file = fixture.file("src/part.rs");
        let oid = analyzer
            .live_path_snapshot()
            .oid_for_path(&file)
            .expect("live file identity");
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .mark_parsed_blob_incomplete_for_test(
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "rust"),
        );
        {
            let scope = AnalyzerQueryScope::new(&analyzer);
            assert!(matches!(
                analyzer.file_routes(&fixture.file("src/lib.rs"), Some(&|| true)),
                Err(RustCargoRouteError::Unavailable)
            ));
            assert!(scope.store_error().is_none());
            assert!(scope.read_completion().is_err());
        }
        analyzer.warm_usage_facts();
        assert!(analyzer.rust_usage_facts_ready());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let routes = analyzer
            .file_routes(&fixture.file("src/lib.rs"), Some(&|| true))
            .expect("repaired live publication");
        assert_eq!(routes.target_roots(&file), vec![fixture.file("src/lib.rs")]);
    }

    #[test]
    fn cancelled_route_read_can_be_retried() {
        let fixture = readiness_fixture();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert!(matches!(
            analyzer.file_routes(&fixture.file("src/lib.rs"), Some(&|| false)),
            Err(RustCargoRouteError::Cancelled)
        ));
        assert!(
            analyzer
                .file_routes(&fixture.file("src/lib.rs"), Some(&|| true))
                .is_ok()
        );
    }
    #[test]
    fn unparseable_live_rust_files_do_not_break_canonical_routes() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"routes\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub mod part;\n")
            .file("src/part.rs", "pub fn target() {}\n")
            .file("tests/ui/rust-macro.rs", "fn main() {\0}\n")
            .build();
        let file = fixture.file("tests/ui/rust-macro.rs");
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let scope = AnalyzerQueryScope::new(&analyzer);

        let routes = analyzer
            .file_routes(&fixture.file("src/lib.rs"), None)
            .expect("unparseable source does not withhold published routes");

        assert_eq!(
            routes.target_roots(&fixture.file("src/part.rs")),
            vec![fixture.file("src/lib.rs")]
        );
        assert!(
            analyzer
                .rust_files_without_facts()
                .expect("unparseable source is outside the catch-up set")
                .is_empty()
        );
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let overlays = analyzer
            .inner
            .selected_rust_resolution_overlay_inputs(
                snapshots.as_ref(),
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
            )
            .expect("selected overlays are available");
        let SelectedResolutionOverlayInputsOutcome::Ready {
            masks,
            content_mounts,
        } = overlays
        else {
            panic!("unparseable source does not withhold selected overlays");
        };
        assert!(
            content_mounts
                .iter()
                .all(|mount| mount.persisted_relative_path() != "tests/ui/rust-macro.rs")
        );
        let languages = [SelectedResolutionLanguage::new("rust", Language::Rust)];
        let input = SelectedResolutionOperationInput::new(
            analyzer.inner.project(),
            analyzer.inner.workspace_id(),
            snapshots.as_ref(),
            &languages,
            &masks,
        )
        .with_content_mounts(content_mounts);
        let selected_operation = brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.inner.analyzer_store().as_ref(),
        )
        .open_selected_resolution_operation(
            input,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
        .expect("selected operation is available");
        assert!(
            matches!(
                &selected_operation,
                SelectedResolutionOperationOpenOutcome::Ready(_)
            ),
            "selected operation outcome: {selected_operation:?}"
        );
        drop(selected_operation);
        assert!(scope.read_completion().is_err());
        let refused = analyzer
            .file_routes(&file, None)
            .expect("refused source yields partial routes");
        assert!(!refused.is_complete());
        assert!(scope.store_error().is_none());
        analyzer.warm_usage_facts();
        assert!(analyzer.rust_usage_facts_ready());
    }

    // Pins the replay rule: a stable reason recorded while the memoized route
    // index was built is reported by every later retained fill in the request.
    // Whether a real unparseable member reaches that recorder is open (#8655).
    #[test]
    fn route_memo_replays_structure_gap_in_later_retained_fill() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"routes\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub mod part;\n")
            .file("src/part.rs", "pub fn target() {\0}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let malformed = fixture.file("src/part.rs");
        let oid = analyzer
            .live_path_snapshot()
            .oid_for_path(&malformed)
            .expect("live malformed member");
        let cold = std::sync::atomic::AtomicBool::new(true);
        let keep_going = || {
            // Refused files are absent from selected summary rows. Exercise the
            // same recorder at the route builder's read boundary.
            if cold.load(std::sync::atomic::Ordering::Relaxed) {
                assert!(
                    analyzer
                        .inner
                        .record_structure_unavailable_if_unparseable(&malformed, oid)
                );
            }
            true
        };
        let _request = AnalyzerQueryScope::new(&analyzer);
        for pass in 0..2 {
            let fill = AnalyzerQueryScope::for_retained_fill(&analyzer);
            let _routes = analyzer
                .file_routes(&fixture.file("src/lib.rs"), Some(&keep_going))
                .expect("published Cargo routes");
            cold.store(false, std::sync::atomic::Ordering::Relaxed);
            let completion = fill.read_completion();
            // The build records the unparseable member (StructureUnavailable,
            // not replayable) and the route evidence gap it causes (a stable
            // reason). Completion presents the canonical order, which puts the
            // gap first; only the gap survives the memo hit, so it must be the
            // representative of every pass.
            assert!(
                matches!(
                    completion,
                    Err(QueryReadIncomplete::SemanticEvidenceGap(_)
                        | QueryReadIncomplete::RouteEvidenceGap(_))
                ),
                "pass {pass}: {completion:?}"
            );
        }
    }

    // Two policy units run in one outer request scope: the first fills the route
    // and package memos, the second hits them. The hit must leave the second
    // unit's ledger holding every read the fill recorded, or an edit that
    // changes the fill's input fails the first unit's reuse and not the second's.
    // As in the test above, the recorder is called at the build's read boundary
    // because a real refused member does not reach it (#8655).
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7262: a Rust route memo hit dropped the fill's file read"
    )]
    fn route_memo_hit_records_the_fills_file_read_in_the_second_units_ledger() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"routes\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub mod part;\n")
            .file("src/part.rs", "pub fn target() {\0}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let malformed = fixture.file("src/part.rs");
        let oid = analyzer
            .live_path_snapshot()
            .oid_for_path(&malformed)
            .expect("live malformed member");
        let cold = std::sync::atomic::AtomicBool::new(true);
        let keep_going = || {
            if cold.load(std::sync::atomic::Ordering::Relaxed) {
                assert!(
                    analyzer
                        .inner
                        .record_structure_unavailable_if_unparseable(&malformed, oid)
                );
            }
            true
        };
        let _request = AnalyzerQueryScope::new(&analyzer);
        let mut unit_keys = Vec::new();
        for unit in 0..2 {
            let ledger = std::sync::Arc::new(brokk_bifrost_analysis::analyzer::ReadLedger::new());
            let scope = AnalyzerQueryScope::with_read_ledger(&analyzer, ledger.clone());
            let token = brokk_bifrost_analysis::analyzer::QueryScope::token(&scope);
            analyzer
                .file_routes(&fixture.file("src/lib.rs"), Some(&keep_going))
                .expect("published Cargo routes");
            <RustAnalyzer as RustSource>::package_contains(
                &analyzer,
                token,
                &fixture.file("src/lib.rs"),
                Some(&keep_going),
            )
            .expect("published package membership");
            cold.store(false, std::sync::atomic::Ordering::Relaxed);
            let mut keys = ledger.keys();
            keys.sort_by_cached_key(|key| format!("{key:?}"));
            assert!(!keys.is_empty(), "unit {unit} recorded no read");
            unit_keys.push(keys);
        }
        assert_eq!(
            unit_keys[0], unit_keys[1],
            "the memo hit recorded fewer reads than the fill"
        );
    }

    #[test]
    fn malformed_empty_inner_attribute_keeps_canonical_route_publication() {
        let malformed = "#![]\n#![p = ]\n#![p::]\n#![p:: =]\n#![unsafe]\n#![unsafe =]\n";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"routes\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub mod part;\n")
            .file("src/part.rs", "pub fn target() {}\n")
            .file("tests/ui/rust-macro.rs", malformed)
            .build();
        let file = fixture.file("tests/ui/rust-macro.rs");
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let scope = AnalyzerQueryScope::new(&analyzer);

        let routes = analyzer
            .file_routes(&fixture.file("src/lib.rs"), None)
            .expect("recovered syntax still publishes the file-root route facts");

        assert_eq!(
            routes.target_roots(&fixture.file("src/part.rs")),
            vec![fixture.file("src/lib.rs")]
        );
        assert!(
            scope.store_error().is_none(),
            "store error for {file:?}: {:?}",
            scope.store_error()
        );
    }

    #[test]
    fn duplicate_rust_declarations_keep_visibility_specific_metadata_rows() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"routes\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", "pub struct Duplicate;\nstruct Duplicate;\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let scope = AnalyzerQueryScope::new(&analyzer);

        analyzer
            .file_routes(&fixture.file("src/lib.rs"), None)
            .expect("source declarations with distinct visibility publish independently");

        assert!(
            scope.store_error().is_none(),
            "store error: {:?}",
            scope.store_error()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "36d2ca4645e4: passthrough item macros must preserve their Cargo route and lexical visibility"
    )]
    fn passthrough_macro_routes_require_faithful_item_replay_and_lexical_visibility() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        write(
            &root,
            "Cargo.toml",
            "[package]\nname = \"macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        let source = r#"
macro_rules! replay {
    ($($item:item)*) => { $( #[cfg(any())] $item )* };
}
replay! { mod replayed; }

late! { mod defined_too_late; }
macro_rules! late {
    ($($item:item)*) => { $($item)* };
}

macro_rules! feature_items {
    (#![$meta:meta] $($item:item)*) => { $( #[$meta] $item )* };
}
feature_items! { #![cfg(any())] mod feature_replayed; }

macro_rules! delegated_items {
    ($($item:item)*) => { $( #[cfg(any())] $item )* };
}
macro_rules! nested_delegated_items {
    ($($item:item)*) => {
        #[cfg(unix)]
        delegated_items! { $($item)* }
    };
}
nested_delegated_items! { mod transitively_replayed; }

macro_rules! dropped {
    ($($left:item)* $($right:item)*) => { $($left)* };
}
dropped! { mod dropped_left; mod dropped_right; }

macro_rules! stringified {
    ($($item:item)*) => { stringify!($($item)*) };
}
stringified! { mod stringified_item; }

macro_rules! nested {
    ($($item:item)*) => { wrapper! { $($item)* } };
}
nested! { mod nested_item; }

macro_rules! mixed {
    ($name:ident, $item:item) => { $item };
}
mixed! { marker, mod mixed_item; }

macro_rules! shadowed {
    ($($item:item)*) => { $($item)* };
}
shadowed! { mod before_shadow; }
macro_rules! shadowed {
    (mod $name:ident;) => {};
}
shadowed! { mod after_shadow; }

macro_rules! scoped {
    ($($item:item)*) => { $($item)* };
}
mod inline_scope {
    macro_rules! scoped {
        (mod $name:ident;) => {};
    }
    scoped! { mod inner_shadowed; }

    macro_rules! inline_only {
        ($($item:item)*) => { $($item)* };
    }
    inline_only! { mod inline_replayed; }
}
scoped! { mod outer_replayed; }
inline_only! { mod escaped_inline; }
"#;
        write(&root, "src/lib.rs", source);
        for module in [
            "replayed",
            "feature_replayed",
            "transitively_replayed",
            "defined_too_late",
            "dropped_left",
            "dropped_right",
            "stringified_item",
            "nested_item",
            "mixed_item",
            "before_shadow",
            "after_shadow",
            "inner_shadowed",
            "inline_scope/inline_replayed",
            "outer_replayed",
            "escaped_inline",
        ] {
            write(&root, &format!("src/{module}.rs"), "pub struct Marker;\n");
        }

        let library = ProjectFile::new(root.clone(), "src/lib.rs");
        let analyzer = crate::analyzer::RustAnalyzer::from_project(
            brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Rust,
            ),
        );
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        // `feature_items` decorates each item with `#[$meta]`, which can be
        // any attribute: the crate does not decide its invocations
        // (`source_rust_item_macros.decoration_cfg` is NULL), so the route
        // index does not claim the module either. A `cfg` decoration, even
        // one no profile activates (`cfg(any())`), is decided; the index
        // evaluates no profile and leaves that to the crate's module walk.
        for module in [
            "replayed",
            "transitively_replayed",
            "before_shadow",
            "inline_scope/inline_replayed",
            "outer_replayed",
        ] {
            let file = ProjectFile::new(root.clone(), format!("src/{module}.rs"));
            let routes = analyzer.file_routes(&file, None).expect("module routes");
            assert_eq!(
                routes.target_roots(&file),
                std::slice::from_ref(&library),
                "{module} should be emitted by the latest visible passthrough macro"
            );
        }
        for module in [
            "feature_replayed",
            "dropped_left",
            "dropped_right",
            "stringified_item",
            "nested_item",
            "mixed_item",
            "after_shadow",
            "inner_shadowed",
            "escaped_inline",
            "defined_too_late",
        ] {
            let file = ProjectFile::new(root.clone(), format!("src/{module}.rs"));
            let routes = analyzer.file_routes(&file, None).expect("module routes");
            assert!(
                routes.target_roots(&file).is_empty(),
                "{module} must not be claimed through an unproven passthrough macro"
            );
        }
    }
    /// A file inside a dependency package belongs to that package's root even
    /// when another workspace member depends on it; test-only reach also
    /// crosses an external module declaration in the app's test target.
    #[test]
    fn cargo_routes_compose_from_rows_across_a_multi_crate_workspace() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        write(
            &root,
            "Cargo.toml",
            "[workspace]\nmembers = [\"app\", \"engine\", \"devonly\"]\nresolver = \"2\"\n",
        );
        write(
            &root,
            "engine/Cargo.toml",
            "[package]\nname = \"engine\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write(&root, "engine/src/lib.rs", "pub mod part;\n");
        write(&root, "engine/src/part.rs", "pub struct Part;\n");
        write(
            &root,
            "devonly/Cargo.toml",
            "[package]\nname = \"devonly\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write(&root, "devonly/src/lib.rs", "pub struct DevOnly;\n");
        write(
            &root,
            "app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\ntest = false\n\n[dependencies]\nengine = { path = \"../engine\" }\n\n[dev-dependencies]\ndevonly = { path = \"../devonly\" }\n",
        );
        write(
            &root,
            "app/src/lib.rs",
            "pub mod feature;\n#[cfg(test)]\nmod tests;\n",
        );
        write(&root, "app/src/feature.rs", "pub struct Feature;\n");
        write(&root, "app/src/tests.rs", "mod helpers;\n");
        write(&root, "app/src/tests/helpers.rs", "pub fn helper() {}\n");

        let (_workspace, analyzer) = crate::analyzer::rust::test_support::certified_analyzer(&root);
        let routes = analyzer
            .file_routes(&ProjectFile::new(root.clone(), "app/src/feature.rs"), None)
            .expect("published Cargo routes");
        let engine_routes = analyzer
            .file_routes(&ProjectFile::new(root.clone(), "engine/src/lib.rs"), None)
            .expect("engine routes");

        // A graph consumer inside a selected operation must borrow that
        // operation instead of opening an unframed route selection.
        {
            use brokk_bifrost_analysis::analyzer::derivation_host::{
                read_frame, rust_route_question_identity, selected_rust_snapshot,
            };
            use brokk_bifrost_rust::graph_support::RustSource;
            let cancellation = brokk_bifrost_core::cancellation::CancellationToken::default();
            let operation = match analyzer
                .open_selected_rust_operation_for_test(&cancellation)
                .outcome
                .expect("selected operation")
            {
                SelectedResolutionOperationOpenOutcome::Ready(operation) => *operation,
                other => panic!("selected operation: {other:?}"),
            };
            let snapshot =
                selected_rust_snapshot(&*operation.ready.inventory).expect("Rust snapshot");
            let mut identity = rust_route_question_identity(
                &analyzer,
                analyzer.analyzer_store().as_ref(),
                snapshot,
            );
            identity.selection = Some(operation.ready.inventory.fingerprint());
            identity.operation = Some(&operation as *const _ as usize);
            let before = read_frame::unframed_route_questions_for_test();
            read_frame::with_operation_read_frame(identity, &operation, || {
                use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
                use brokk_bifrost_core::analyzer::query_token::QueryScope;
                use std::sync::atomic::{AtomicUsize, Ordering};
                let feature = ProjectFile::new(root.clone(), "app/src/feature.rs");
                let actual = <RustAnalyzer as RustSource>::file_routes(&analyzer, &feature, None)
                    .expect("file routes");
                assert_eq!(
                    actual.target_roots(&feature),
                    vec![ProjectFile::new(root.clone(), "app/src/lib.rs")]
                );
                let scope = AnalyzerQueryScope::new(&analyzer);
                let calls = AtomicUsize::new(0);
                let keep_going = || {
                    if read_frame::read_frame_depth_for_test() > 0
                        && calls.fetch_add(1, Ordering::Relaxed) == 0
                    {
                        assert_eq!(read_frame::read_frame_depth_for_test(), 1);
                        <RustAnalyzer as RustSource>::file_routes(&analyzer, &feature, None)
                            .expect("nested usage route question");
                    }
                    true
                };
                brokk_bifrost_rust::usage::usage_binding_seeds_while(
                    &analyzer,
                    scope.token(),
                    &std::collections::BTreeSet::new(),
                    &keep_going,
                )
                .expect("usage entry inside selected operation");
                assert!(calls.load(Ordering::Relaxed) > 0);
            })
            .expect("operation frame");
            assert_eq!(read_frame::unframed_route_questions_for_test(), before);
        }

        let app_library = ProjectFile::new(root.clone(), "app/src/lib.rs");
        let engine_library = ProjectFile::new(root.clone(), "engine/src/lib.rs");
        let feature = ProjectFile::new(root.clone(), "app/src/feature.rs");
        let tests = ProjectFile::new(root.clone(), "app/src/tests.rs");
        let helpers = ProjectFile::new(root.clone(), "app/src/tests/helpers.rs");
        let part = ProjectFile::new(root.clone(), "engine/src/part.rs");

        assert_eq!(
            routes.target_roots(&feature),
            std::slice::from_ref(&app_library)
        );
        assert_eq!(
            engine_routes.target_roots(&part),
            std::slice::from_ref(&engine_library)
        );
        assert_eq!(
            routes.resolve_crate_root_file_or_unscoped(&feature, "engine", &|name| {
                <RustAnalyzer as RustSource>::unscoped_libraries(&analyzer, name, None)
                    .expect("library routes")
            }),
            Some(engine_library.clone()),
            "a path dependency still resolves across crates"
        );
        assert_eq!(
            routes.resolve_crate_root_file(&feature, "devonly"),
            None,
            "a library with test routing disabled cannot resolve a dev dependency"
        );
        assert_eq!(
            routes.target_relation(&feature, &engine_routes, &part),
            RustCargoTargetRelation::Disjoint
        );
        assert!(
            routes.file_is_test_only(&tests) && routes.file_is_test_only(&helpers),
            "test-only reachability still propagates through the module graph"
        );
        assert!(
            !routes.file_is_test_only(&feature),
            "a production module must stay production"
        );
        let declared: Vec<_> = routes
            .module_declarations_targeting(&tests)
            .declarations
            .into_iter()
            .chain(routes.module_declarations_targeting(&helpers).declarations)
            .map(|declaration| {
                (
                    declaration.declaring_file.rel_path().to_path_buf(),
                    declaration.declaring_module.clone(),
                    declaration.target_file.rel_path().to_path_buf(),
                    declaration.test_gated,
                )
            })
            .collect();
        assert!(
            declared.contains(&(
                PathBuf::from("app/src/lib.rs"),
                "app".to_string(),
                PathBuf::from("app/src/tests.rs"),
                true,
            )),
            "declarations: {declared:?}"
        );
        assert!(
            declared.contains(&(
                PathBuf::from("app/src/tests.rs"),
                "app.tests".to_string(),
                PathBuf::from("app/src/tests/helpers.rs"),
                false,
            )),
            "declarations: {declared:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12928: incomplete route readiness is a scoped provider stop, not a store failure"
    )]
    fn missing_canonical_routes_are_unavailable_and_retry_after_preparation() {
        let fixture = readiness_fixture();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert_eq!(analyzer.get_analyzed_files().len(), 2);
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .delete_rust_facts_for_test("rust");
        {
            let scope = AnalyzerQueryScope::new(&analyzer);
            assert!(matches!(
                analyzer.file_routes(&fixture.file("src/lib.rs"), Some(&|| true)),
                Err(RustCargoRouteError::Unavailable)
            ));
            assert!(matches!(
                analyzer.file_routes(&fixture.file("src/lib.rs"), None),
                Err(RustCargoRouteError::Unavailable)
            ));
            assert!(scope.store_error().is_none());
            assert!(scope.read_completion().is_err());
        }
        assert_eq!(analyzer.module_route_fact_fallback_count_for_test(), 0);
        assert!(!analyzer.rust_usage_facts_ready());
        analyzer.warm_usage_facts();
        assert!(analyzer.rust_usage_facts_ready());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let routes = analyzer
            .file_routes(&fixture.file("src/lib.rs"), Some(&|| true))
            .expect("retry after canonical preparation");
        assert_eq!(
            routes.target_roots(&fixture.file("src/part.rs")),
            vec![fixture.file("src/lib.rs")]
        );
    }

    #[test]
    fn failed_canonical_route_read_never_publishes_a_partial_index() {
        let fixture = readiness_fixture();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        assert_eq!(analyzer.get_analyzed_files().len(), 2);
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .drop_rust_modules_table_for_test();
        let scope = AnalyzerQueryScope::new(&analyzer);
        assert!(matches!(
            analyzer.file_routes(&fixture.file("src/lib.rs"), Some(&|| true)),
            Err(RustCargoRouteError::Unavailable)
        ));
        let error = scope
            .store_error()
            .expect("route SQL error must reach the query boundary");
        assert!(
            error.to_string().contains("rust_published_fact_blobs"),
            "{error}"
        );
        assert_eq!(analyzer.module_route_fact_fallback_count_for_test(), 0);
    }

    #[test]
    fn published_files_without_cargo_have_valid_empty_routes() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "pub fn target() {}\n")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let routes = analyzer
            .file_routes(&fixture.file("src/lib.rs"), Some(&|| true))
            .expect("no manifest is not missing publication");
        assert!(routes.target_roots(&fixture.file("src/lib.rs")).is_empty());
    }

    #[test]
    fn composing_the_cargo_route_index_parses_no_workspace_file() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = module_route_fixture(&temp);
        let analyzer = crate::analyzer::RustAnalyzer::from_project(
            brokk_bifrost_core::analyzer::project::TestProject::new(
                root.clone(),
                brokk_bifrost_core::analyzer::model::Language::Rust,
            ),
        );
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        // Analysis is what writes the fact rows. A freshly analyzed workspace
        // does not need the catch-up that repairs a live blob analysis did not
        // reach.
        analyzer.reset_module_route_fact_fallback_count_for_test();

        let routes = analyzer
            .file_routes(&ProjectFile::new(root.clone(), "src/lib.rs"), None)
            .expect("published Cargo routes");

        let library = ProjectFile::new(root.clone(), "src/lib.rs");
        assert_eq!(
            routes.target_roots(&ProjectFile::new(root.clone(), "src/plain.rs")),
            std::slice::from_ref(&library),
            "the index still answers from rows"
        );
        assert_eq!(
            analyzer.module_route_fact_fallback_count_for_test(),
            0,
            "composing the Cargo routes must not parse a single workspace file"
        );
    }
}
