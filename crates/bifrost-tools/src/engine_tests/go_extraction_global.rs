#[cfg(test)]
mod go_extraction_tests_global {
    mod go_move_0 {

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::fixture_names::reference_node;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::fixture_names::root_export_token;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::fixture_names::root_import_anchor_semantic;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::fixture_names::root_import_token;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::fixture_names::root_reference_token;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::fixture_names::scope_choice;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::fixture_names::scope_head_node;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::fixture_names::site_type_frontier_semantic;

        use brokk_bifrost_analysis::analyzer::resolution::test_support::binder;
        use brokk_bifrost_core::analyzer::resolution_facts::{
            PositionedIdentifierFact, ResolutionBinderKind, ResolutionCallFact, ResolutionGapFact,
            ResolutionIdentifierRole, ResolutionNameFact, ResolutionSiteKind,
            ResolutionTypeSlotFact, ResolutionTypeSlotRole,
        };

        use brokk_bifrost_core::cancellation::CancellationToken;

        use brokk_bifrost_analysis::analyzer::resolution::batch::BatchResolutionEngine;

        use brokk_bifrost_analysis::analyzer::resolution::local_identity::MountRebaser;

        use brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionSemanticIdentitySpace;

        use brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedResolutionMountOrdinal;

        use brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedSemanticProvenance;

        use brokk_bifrost_analysis::analyzer::resolution::positioned_identifier_for_test as identifier;

        use brokk_bifrost_analysis::analyzer::resolution::model::BindingFragmentId;

        use brokk_bifrost_analysis::analyzer::resolution::model::BindingNodeId;

        use brokk_bifrost_analysis::analyzer::resolution::model::BindingNodeKind;

        use brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts;

        use brokk_bifrost_core::analyzer::structural::resolution::HoistingClass;

        use brokk_bifrost_core::analyzer::Language;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::LoweredCandidateDirection;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::LoweredSemanticRole;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::LoweringCoverageFrontier;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::LoweringGapOrigin;

        use brokk_bifrost_analysis::analyzer::resolution::model::PrecedenceStep;

        use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionEngineRuleKind;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionGapKind;

        use brokk_bifrost_core::analyzer::structural::resolution::ResolutionGapOriginKind;

        use brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionLookupSemanticRecipe;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNameId;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootReferenceSegmentFact;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeSlotId;

        use brokk_bifrost_analysis::analyzer::resolution::model::WitnessStep;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::go_spelling_choice_identity;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lookup_semantic;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::root_import_token_identity;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::root_reference_path_identity;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::go_global_support_0::fragment;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::go_global_support_0::resolve_with_coverage;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::go_global_support_0::root_route_facts;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::go_global_support_0::scope;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::go_global_support_0::semantic;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::go_global_support_0::site;

        #[test]
        fn root_routes_are_source_owned_anchored_and_remount_provisional_to_final() {
            let facts = root_route_facts();
            let provisional = BindingFragmentId::for_test(b"root-route-provisional");
            let final_fragment = BindingFragmentId::for_test(b"root-route-final");
            let provisional_artifact =
                brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_for_test(
                    provisional,
                    Language::Go,
                    &facts,
                );
            let final_artifact =
                brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_for_test(
                    final_fragment,
                    Language::Go,
                    &facts,
                );
            let provisional_again =
                brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_for_test(
                    provisional,
                    Language::Go,
                    &facts,
                );
            let final_again =
                brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_for_test(
                    final_fragment,
                    Language::Go,
                    &facts,
                );
            let assert_same_artifact =
            |left: &brokk_bifrost_analysis::analyzer::resolution::LoweredResolutionFactsWithIdentityCatalog,
             right: &brokk_bifrost_analysis::analyzer::resolution::LoweredResolutionFactsWithIdentityCatalog| {
                assert_eq!(left.lexical(), right.lexical());
                assert_eq!(left.typed(), right.typed());
                assert_eq!(left.identities(), right.identities());
            };
            assert_same_artifact(&provisional_artifact, &provisional_again);
            assert_same_artifact(&final_artifact, &final_again);

            let import_site = ResolutionSiteId::new(0);
            let root_scope = ResolutionScopeId::new(1);
            let reference = ResolutionSiteId::new(2);
            let namespace = ResolutionNamespace::Type;
            let expected_shared_route = ["example.com", "repo", "dep"].map(|spelling| {
                lookup_semantic(
                    brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(
                    ),
                    Language::Go,
                    namespace,
                    spelling,
                )
            });
            let expected_lookup = lookup_semantic(
                brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(),
                Language::Go,
                namespace,
                "Item",
            );

            let inspect = |artifact: &brokk_bifrost_analysis::analyzer::resolution::LoweredResolutionFactsWithIdentityCatalog,
                       mounted_fragment| {
            let import_token = root_import_token(mounted_fragment, import_site, namespace);
            let export_token = root_export_token(mounted_fragment, root_scope, namespace);
            let (import_id, import_path) = artifact
                .lexical()
                .paths()
                .iter()
                .find_map(|(id, path)| {
                    path.end()
                        .symbols()
                        .fixed()
                        .iter()
                        .any(|symbol| symbol.symbol() == import_token)
                        .then_some((*id, path))
                })
                .expect("source-owned root import path");
            let (export_id, export_path) = artifact
                .lexical()
                .paths()
                .iter()
                .find_map(|(id, path)| {
                    path.start()
                        .symbols()
                        .fixed()
                        .iter()
                        .any(|symbol| symbol.symbol() == export_token)
                        .then_some((*id, path))
                })
                .expect("source-owned root export path");

            assert_eq!(
                import_path.start().node(),
                scope_head_node(mounted_fragment, root_scope)
            );
            assert_eq!(
                import_path
                    .start()
                    .symbols()
                    .fixed()
                    .iter()
                    .map(|symbol| symbol.symbol())
                    .collect::<Vec<_>>(),
                [expected_lookup]
            );
            assert_eq!(import_path.end().node(), BindingNodeId::universal_root());
            let mut expected_import_root = vec![root_import_anchor_semantic(
                mounted_fragment,
                ResolutionRootImportAnchor::Lexical,
            )];
            expected_import_root.extend(expected_shared_route);
            expected_import_root.extend([import_token, expected_lookup]);
            assert_eq!(
                import_path
                    .end()
                    .symbols()
                    .fixed()
                    .iter()
                    .map(|symbol| symbol.symbol())
                    .collect::<Vec<_>>(),
                expected_import_root
            );
            assert_eq!(
                import_path.start().symbols().tail(),
                import_path.end().symbols().tail()
            );
            assert_eq!(import_path.precedence().len(), 1);
            assert_eq!(
                import_path.precedence()[0],
                PrecedenceStep {
                    tier: PrecedenceTier::LexicalBinding,
                    ordinal: 0,
                    semantic: artifact
                        .identities()
                        .semantic_for_identity(go_spelling_choice_identity(root_scope, None))
                        .expect("Go dot import uses its lexical spelling choice"),
                }
            );
            assert_eq!(
                import_path.witness(),
                [WitnessStep::Node(BindingNodeId::universal_root())]
            );
            assert_eq!(import_path.completion(), &ResolutionCompletion::Complete);

            assert_eq!(export_path.start().node(), BindingNodeId::universal_root());
            assert_eq!(
                export_path
                    .start()
                    .symbols()
                    .fixed()
                    .iter()
                    .map(|symbol| symbol.symbol())
                    .collect::<Vec<_>>(),
                [expected_lookup, export_token]
            );
            assert!(export_path.end().symbols().fixed().is_empty());
            assert_eq!(
                export_path.start().symbols().tail(),
                export_path.end().symbols().tail()
            );
            assert_eq!(export_path.precedence().len(), 1);
            assert_eq!(
                export_path.precedence()[0].tier,
                PrecedenceTier::PackageOrModule
            );
            assert_eq!(export_path.precedence()[0].semantic, export_token);
            assert_eq!(
                export_path.witness(),
                [WitnessStep::Node(export_path.end().node())]
            );
            assert_eq!(export_path.completion(), &ResolutionCompletion::Complete);

            let reference_token = root_reference_token(mounted_fragment, reference, namespace);
            let mut reference_paths = artifact.lexical().paths().iter().filter_map(|(_, path)| {
                (path.start().node() == reference_node(mounted_fragment, reference)).then_some(path)
            });
            let reference_path = reference_paths
                .next()
                .expect("source-owned direct root reference path");
            assert!(
                reference_paths.next().is_none(),
                "a direct root reference must not retain a lexical decoy route"
            );
            assert_eq!(
                reference_path.start().node(),
                reference_node(mounted_fragment, reference)
            );
            assert!(reference_path.start().symbols().fixed().is_empty());
            assert!(reference_path.start().symbols().tail().is_none());
            let mut expected_reference_root = vec![root_import_anchor_semantic(
                mounted_fragment,
                ResolutionRootImportAnchor::Absolute,
            )];
            expected_reference_root.extend(expected_shared_route);
            expected_reference_root.extend([reference_token, expected_lookup]);
            assert_eq!(
                reference_path
                    .end()
                    .symbols()
                    .fixed()
                    .iter()
                    .map(|symbol| symbol.symbol())
                    .collect::<Vec<_>>(),
                expected_reference_root
            );
            assert!(reference_path.end().symbols().tail().is_none());
            assert_eq!(
                reference_path.precedence(),
                [PrecedenceStep {
                    tier: PrecedenceTier::PackageOrModule,
                    ordinal: 0,
                    semantic: scope_choice(mounted_fragment, root_scope, namespace),
                }]
            );
            assert_eq!(
                reference_path.witness(),
                [
                    WitnessStep::Node(scope_head_node(mounted_fragment, root_scope)),
                    WitnessStep::Node(BindingNodeId::universal_root()),
                ]
            );
            assert_eq!(reference_path.completion(), &ResolutionCompletion::Complete);
            assert_eq!(
                artifact
                    .lexical()
                    .semantics()
                    .iter()
                    .find(|semantic| semantic.site() == reference)
                    .and_then(|semantic| semantic.site_metadata())
                    .map(|metadata| metadata.unqualified()),
                Some(false)
            );

            let catalog = artifact.identities();
            assert_eq!(
                catalog
                    .semantic_identity(import_token)
                    .expect("root-import token identity")
                    .space(),
                ResolutionSemanticIdentitySpace::FragmentLocal
            );
            assert_eq!(
                catalog
                    .semantic_identity(export_token)
                    .expect("root-export token identity")
                    .space(),
                ResolutionSemanticIdentitySpace::FragmentLocal
            );
            assert_eq!(
                catalog
                    .semantic_identity(reference_token)
                    .expect("root-reference token identity")
                    .space(),
                ResolutionSemanticIdentitySpace::FragmentLocal
            );
            assert_eq!(
                catalog
                    .semantic_identity(import_path.end().symbols().fixed()[0].symbol())
                    .expect("root-import anchor identity")
                    .space(),
                ResolutionSemanticIdentitySpace::FragmentLocal,
            );
            for root_first in [
                import_path.end().symbols().fixed()[1].symbol(),
                export_path.start().symbols().fixed()[0].symbol(),
            ] {
                assert_eq!(
                    catalog
                        .semantic_identity(root_first)
                        .expect("root-leading lookup identity")
                        .space(),
                    ResolutionSemanticIdentitySpace::Shared,
                    "indexed root endpoints must lead with a Shared lookup semantic"
                );
            }
            let import_identity = catalog
                .path_identity(import_id)
                .expect("dense root-import path identity");
            let export_identity = catalog
                .path_identity(export_id)
                .expect("dense root-export path identity");
            assert_ne!(import_identity, export_identity);
            assert!(artifact.lexical().nodes().iter().all(|(node, kind)| {
                *node != BindingNodeId::universal_root() && *kind != BindingNodeKind::Root
            }));
            (import_token, export_token, import_id, export_id)
        };

            let provisional_rows = inspect(&provisional_artifact, provisional);
            let final_rows = inspect(&final_artifact, final_fragment);
            assert_ne!(provisional_rows, final_rows);
            assert_eq!(
                root_import_token_identity(import_site, namespace),
                provisional_artifact
                    .identities()
                    .semantic_identity(provisional_rows.0)
                    .expect("provisional root-import token identity")
            );
            assert_eq!(
                root_import_token_identity(import_site, namespace),
                final_artifact
                    .identities()
                    .semantic_identity(final_rows.0)
                    .expect("final root-import token identity")
            );

            let mut rebaser = MountRebaser::new();
            let ordinal = SelectedResolutionMountOrdinal::new(final_fragment.ordinal());
            let mount = rebaser.register_mount(ordinal);
            assert!(rebaser.register_identity_catalog(
                ordinal,
                final_artifact.identities(),
                &CancellationToken::new(),
            ));
            let SelectedSemanticProvenance::FragmentLocal(provenance) = rebaser
                .registered_semantic_provenance(final_rows.0)
                .expect("mounted root-import token provenance")
            else {
                panic!("root-import token lost fragment-local provenance")
            };
            assert_eq!(provenance.mount(), mount);
            assert_eq!(
                provenance.identity(),
                root_import_token_identity(import_site, namespace)
            );
            assert_eq!(
            rebaser.registered_semantic_provenance(expected_shared_route[0]),
            Some(SelectedSemanticProvenance::Shared(
                ResolutionLookupSemanticRecipe::new(Language::Go, namespace, "example.com")
                    .identity(brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names()),
            ))
        );

            let provisional_import_token = provisional_rows.0;
            let final_import_path = final_artifact
                .lexical()
                .paths()
                .iter()
                .find_map(|(id, path)| (id == &final_rows.2).then_some(path))
                .expect("final root-import path");
            assert!(
                final_import_path
                    .end()
                    .symbols()
                    .fixed()
                    .iter()
                    .all(|symbol| symbol.symbol() != provisional_import_token),
                "final lowering must not retain a provisional mounted token"
            );

            let mut permuted = facts.clone();
            permuted.root_import_segments.reverse();
            permuted.root_import_demands.reverse();
            permuted.root_exports.reverse();
            let permuted =
                brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_for_test(
                    final_fragment,
                    Language::Go,
                    &permuted,
                );
            assert_same_artifact(&final_artifact, &permuted);
        }
        #[test]
        fn root_route_fact_index_rejects_sparse_ambiguous_or_unowned_rows() {
            let rejected = |mutate: fn(&mut FileResolutionFacts)| {
                let mut facts = root_route_facts();
                mutate(&mut facts);
                std::panic::catch_unwind(|| {
                let _ = brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_lexical_for_test(
                    fragment(),
                    Language::Go,
                    &facts,
                )
                .0;
            })
            .is_err()
            };

            assert!(rejected(|facts| {
                facts.root_import_segments[1].position = 3;
            }));
            assert!(rejected(|facts| {
                facts.root_import_demands[0].namespace = ResolutionNamespace::TypeOrValue;
            }));
            assert!(rejected(|facts| {
                facts.root_import_segments[0].import_site = ResolutionSiteId::new(99);
            }));
            assert!(rejected(|facts| {
                facts.root_reference_segments[1].position = 3;
            }));
            assert!(rejected(|facts| {
                facts.root_references[0].root_scope = ResolutionScopeId::new(99);
            }));
            assert!(rejected(|facts| {
                facts.root_reference_segments[0].reference = ResolutionSiteId::new(99);
            }));
            assert!(rejected(|facts| {
                facts
                    .identifiers
                    .iter_mut()
                    .find(|identifier| identifier.site == ResolutionSiteId::new(2))
                    .expect("root reference fixture identifier")
                    .role = ResolutionIdentifierRole::Declaration;
            }));
            assert!(rejected(|facts| {
                facts.binders[0].hoisting = HoistingClass::SourceOrder;
            }));
        }
        #[test]
        fn go_root_reference_lowers_both_type_or_value_routes() {
            let facts = root_route_facts();
            let mut ambiguous_facts = facts.clone();
            ambiguous_facts.names.push(ResolutionNameFact {
                id: ResolutionNameId::new(4),
                spelling: "model".to_owned(),
            });
            ambiguous_facts
                .sites
                .push(site(3, 1, ResolutionSiteKind::ValueReference, 30));
            ambiguous_facts.identifiers.push(PositionedIdentifierFact {
                site: ResolutionSiteId::new(3),
                name: ResolutionNameId::new(4),
                role: ResolutionIdentifierRole::Reference,
                namespace: ResolutionNamespace::TypeOrValue,
                qualifier: None,
            });
            ambiguous_facts.root_references[0].anchor = ResolutionRootImportAnchor::Lexical;
            ambiguous_facts.root_references[0].prefix_reference = Some(ResolutionSiteId::new(3));
            ambiguous_facts.root_reference_segments = vec![ResolutionRootReferenceSegmentFact {
                reference: ResolutionSiteId::new(2),
                position: 0,
                name: ResolutionNameId::new(4),
            }];
            ambiguous_facts
                .identifiers
                .iter_mut()
                .find(|identifier| identifier.site == ResolutionSiteId::new(2))
                .expect("root reference fixture identifier")
                .namespace = ResolutionNamespace::TypeOrValue;
            let (ambiguous, identities) =
                brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_lexical_for_test(
                    fragment(),
                    Language::Go,
                    &ambiguous_facts,
                );
            for namespace in [ResolutionNamespace::Value, ResolutionNamespace::Type] {
                let identity = root_reference_path_identity(ResolutionSiteId::new(2), namespace);
                assert!(
                    ambiguous
                        .paths()
                        .iter()
                        .any(|(path, _)| { identities.path_identity(*path) == Some(identity) }),
                    "Go root terminal keeps its {namespace:?} route"
                );
            }
            let mut qualified_ambiguous_facts = ambiguous_facts.clone();
            qualified_ambiguous_facts
                .identifiers
                .iter_mut()
                .find(|identifier| identifier.site == ResolutionSiteId::new(2))
                .expect("Go root terminal")
                .qualifier = Some(ResolutionTypeSlotId::new(0));
            qualified_ambiguous_facts
                .type_slots
                .push(ResolutionTypeSlotFact {
                    id: ResolutionTypeSlotId::new(0),
                    site: ResolutionSiteId::new(2),
                    role: ResolutionTypeSlotRole::Receiver,
                });
            let (qualified_ambiguous, _) =
                brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_lexical_for_test(
                    fragment(),
                    Language::Go,
                    &qualified_ambiguous_facts,
                );
            assert!(
                !qualified_ambiguous.gaps().iter().any(|gap| {
                    gap.site() == ResolutionSiteId::new(2)
                        && gap.origin() == LoweringGapOrigin::QualifiedReference
                }),
                "a Go type-or-value root terminal is resolved by the selected root route"
            );
            let anchors = brokk_bifrost_analysis::analyzer::resolution::selected_context::CatalogRootImportAnchors::new(&identities);
            let reference_halves = ambiguous
            .paths()
            .iter()
            .filter_map(|(path, partial)| {
                brokk_bifrost_analysis::analyzer::resolution::selected_context::classify_selected_root_path_half(
                    &anchors,
                    brokk_bifrost_analysis::analyzer::resolution::batch::CandidatePathIdentity::new(fragment(), *path),
                    partial,
                    &brokk_bifrost_core::cancellation::CancellationToken::default(),
                )
                .expect("catalog answers its own root import anchors")
            })
            .filter_map(|half| match half {
                brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedRootPathHalf::Reference {
                    prefix_reference: Some(_),
                    route,
                    ..
                } => Some(route),
                _ => None,
            })
            .collect::<Vec<_>>();
            assert_eq!(reference_halves.len(), 2);
            assert!(reference_halves.iter().all(|route| route.is_empty()));
            // Rust's root prefix rule names a type and publishes no
            // type-or-value terminal, so the Go-shaped fact is rejected there.
            assert!(
            std::panic::catch_unwind(|| {
                let _ = brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_lexical_for_test(
                    fragment(),
                    Language::Rust,
                    &ambiguous_facts,
                );
            })
            .is_err()
        );
        }
        #[test]
        fn root_import_accepts_an_owned_package_attachment_scope() {
            let mut facts = root_route_facts();
            facts.scopes[1].owner = Some(ResolutionSiteId::new(1));

            let lowered =
            brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_lexical_for_test(fragment(), Language::Go, &facts).0;
            assert!(!lowered.paths().is_empty());
        }
        #[test]
        fn unsupported_expression_type_is_a_type_frontier_not_an_inventory_gap() {
            let facts = FileResolutionFacts {
                scopes: vec![scope(0, None, 0, 100)],
                sites: vec![site(0, 0, ResolutionSiteKind::UnsupportedExpression, 20)],
                gaps: vec![ResolutionGapFact::new(
                    ResolutionSiteId::new(0),
                    ResolutionGapKind::UnsupportedExpressionType,
                )],
                ..FileResolutionFacts::default()
            };
            let lowered =
            brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_lexical_for_test(fragment(), Language::Go, &facts).0;
            assert!(!lowered.gaps().iter().any(|gap| {
                matches!(
                    gap.frontier(),
                    LoweringCoverageFrontier::Enumeration
                        | LoweringCoverageFrontier::CandidateInventory {
                            direction: LoweredCandidateDirection::Reverse,
                        }
                )
            }));
            assert!(lowered.gaps().iter().any(|gap| {
                gap.origin()
                    == LoweringGapOrigin::Extracted(ResolutionGapKind::UnsupportedExpressionType)
                    && gap.frontier()
                        == LoweringCoverageFrontier::Type {
                            frontier: site_type_frontier_semantic(
                                fragment(),
                                ResolutionSiteId::new(0),
                            ),
                        }
            }));
            assert_eq!(
                LoweringGapOrigin::from_kind(ResolutionGapOriginKind::UnsupportedExpressionType)
                    .kind(),
                ResolutionGapOriginKind::UnsupportedExpressionType
            );
        }
        #[test]
        fn pending_call_applicability_is_local_across_point_reverse_and_broad_reads() {
            let facts = FileResolutionFacts {
                names: vec![ResolutionNameFact {
                    id: ResolutionNameId::new(0),
                    spelling: "call".into(),
                }],
                scopes: vec![scope(0, None, 0, 100)],
                sites: vec![
                    site(0, 0, ResolutionSiteKind::CallableDeclaration, 1),
                    site(1, 0, ResolutionSiteKind::CallableReference, 20),
                    site(2, 0, ResolutionSiteKind::Call, 20),
                ],
                identifiers: vec![
                    identifier(
                        0,
                        0,
                        ResolutionIdentifierRole::Declaration,
                        ResolutionNamespace::Callable,
                    ),
                    identifier(
                        1,
                        0,
                        ResolutionIdentifierRole::Reference,
                        ResolutionNamespace::Callable,
                    ),
                ],
                binders: vec![binder(
                    0,
                    0,
                    ResolutionBinderKind::Callable,
                    HoistingClass::ScopeWide,
                    0,
                    100,
                )],
                type_slots: vec![ResolutionTypeSlotFact {
                    id: ResolutionTypeSlotId::new(0),
                    site: ResolutionSiteId::new(2),
                    role: ResolutionTypeSlotRole::CallResult,
                }],
                calls: vec![ResolutionCallFact {
                    call: ResolutionSiteId::new(2),
                    callee: ResolutionSiteId::new(1),
                    receiver: None,
                    result: ResolutionTypeSlotId::new(0),
                    extra_result_slots: Vec::new(),
                    explicit_type_argument_count: 0,
                }],
                gaps: vec![ResolutionGapFact::new(
                    ResolutionSiteId::new(1),
                    ResolutionGapKind::UnsupportedCallApplicability,
                )],
                ..FileResolutionFacts::default()
            };
            let lowered =
            brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_lexical_for_test(fragment(), Language::Java, &facts)
                .0;
            assert!(!lowered.gaps().iter().any(|gap| {
                matches!(
                    gap.frontier(),
                    LoweringCoverageFrontier::Fragment
                        | LoweringCoverageFrontier::Enumeration
                        | LoweringCoverageFrontier::CandidateInventory { .. }
                )
            }));
            let definition = semantic(&lowered, 0, LoweredSemanticRole::Definition);
            let point = resolve_with_coverage(lowered.clone(), 1);
            assert_eq!(point.targets(), &[definition]);
            assert!(matches!(
                point.completion(),
                ResolutionCompletion::Incomplete(_)
            ));

            let source =
            brokk_bifrost_analysis::analyzer::resolution::engine::PreloadedFragmentSource::from_lowered_fragments([lowered]);
            let reverse = BatchResolutionEngine::new(&source)
                .references_to(definition, &CancellationToken::new())
                .expect("reverse callable lookup");
            assert_eq!(reverse.references().len(), 1);
            assert!(matches!(
                reverse.completion(),
                ResolutionCompletion::Incomplete(_)
            ));
            let broad = BatchResolutionEngine::new(&source)
                .stream_all_reference_batches(8, &CancellationToken::new(), &mut |_| Ok(()))
                .expect("broad callable lookup");
            assert!(matches!(
                broad.completion(),
                ResolutionCompletion::Incomplete(_)
            ));

            let mut go_facts = facts.clone();
            go_facts.engine_rule_eligibilities.push(
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionEngineRuleEligibilityFact {
                site: ResolutionSiteId::new(2),
                rule: ResolutionEngineRuleKind::ArgumentIndependentBinding,
            },
        );
            let go_lowered = brokk_bifrost_analysis::analyzer::resolution::fact_lowering::lower_lexical_for_test(
            fragment(),
            Language::Go,
            &go_facts,
        )
        .0;
            assert!(!go_lowered.gaps().iter().any(|gap| {
                gap.origin()
                    == LoweringGapOrigin::Extracted(ResolutionGapKind::UnsupportedCallApplicability)
                    && matches!(gap.frontier(), LoweringCoverageFrontier::Reference { .. })
            }));
            let go_definition = semantic(&go_lowered, 0, LoweredSemanticRole::Definition);
            let go_point = resolve_with_coverage(go_lowered.clone(), 1);
            assert_eq!(go_point.targets(), &[go_definition]);
            assert_eq!(go_point.completion(), &ResolutionCompletion::Complete);
            let go_source =
            brokk_bifrost_analysis::analyzer::resolution::engine::PreloadedFragmentSource::from_lowered_fragments([go_lowered]);
            let go_reverse = BatchResolutionEngine::new(&go_source)
                .references_to(go_definition, &CancellationToken::new())
                .expect("Go reverse callable lookup");
            assert_eq!(go_reverse.references().len(), 1);
            assert_eq!(go_reverse.completion(), &ResolutionCompletion::Complete);
        }
    }
    mod go_move_1 {

        use brokk_bifrost_core::analyzer::Language;
        use brokk_bifrost_core::analyzer::resolution_facts::{
            ResolutionNamespace, ResolutionRootImportAnchor, ResolutionScopeId, ResolutionSiteId,
        };

        use brokk_bifrost_analysis::analyzer::resolution::model::BindingFragmentId;

        use brokk_bifrost_analysis::analyzer::resolution::model::BindingNodeId;

        use brokk_bifrost_core::cancellation::CancellationToken;

        use brokk_bifrost_analysis::analyzer::resolution::batch::CandidatePathIdentity;

        use brokk_bifrost_analysis::analyzer::resolution::model::PartialPath;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionIncompleteReason;

        use brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionLookupSemanticRecipe;

        use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

        use brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextIdentities;

        use brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedContextOverlayCompilation;

        use brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedResolutionMountOrdinal;

        use brokk_bifrost_analysis::analyzer::resolution::selected_context::SelectedRootBridgeDescriptor;

        use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;

        use brokk_bifrost_analysis::analyzer::resolution::selected_context::compile_bridge;

        use brokk_bifrost_analysis::analyzer::resolution::selected_context::compile_selected_context_overlay;

        use brokk_bifrost_analysis::analyzer::resolution::selected_context::compile_selected_context_overlay_in_session;

        use brokk_bifrost_analysis::analyzer::resolution::selected_context::compile_selected_root_bridge;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::root_import_anchor_semantic_identity;

        use brokk_bifrost_analysis::analyzer::resolution::selected_context::go_global_support_1::GoMountTable;

        use brokk_bifrost_analysis::analyzer::resolution::selected_context::go_global_support_1::go_mount_context;

        #[test]
        fn root_bridge_extension_preserves_inventory_and_relation_evidence_and_counts_one_step_per_bridge()
         {
            use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
            for count in [0_u32, 1, 128] {
                // One scope step per added bridge. Steps are work and never refuse.
                {
                    let mut source = go_mount_context(0);
                    let target = go_mount_context(1);
                    let reason = ResolutionIncompleteReason::UnsupportedSemantic(
                        SemanticId::for_test(b"inventory-gap"),
                    );
                    source.root_reverse_inventory_completion = if count == 1 {
                        ResolutionCompletion::incomplete([reason, reason])
                    } else {
                        ResolutionCompletion::Complete
                    };
                    let demand = ResolutionLookupSemanticRecipe::new(
                        Language::Go,
                        ResolutionNamespace::Value,
                        "Item",
                    );
                    let bridges = (0..count)
                        .map(|ordinal| {
                            SelectedRootBridgeDescriptor::for_test(
                                source.fragment(),
                                Language::Go,
                                ResolutionSiteId::new(ordinal),
                                ResolutionRootImportAnchor::Lexical,
                                target.fragment(),
                                Language::Go,
                                ResolutionScopeId::new(0),
                                vec![demand.clone()],
                                demand.clone(),
                                demand.clone(),
                                ResolutionCompletion::incomplete([
                                    ResolutionIncompleteReason::UnsupportedSemantic(
                                        SemanticId::for_test(ordinal.to_be_bytes()),
                                    ),
                                ]),
                            )
                        })
                        .collect::<Vec<_>>();
                    let oracle = source.root_reverse_inventory_completion.clone();
                    let source_fragment = source.fragment();
                    let table = GoMountTable::from(vec![source.clone(), target]);
                    let lookup = table.lookup();
                    let session =
                        ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                    let result = table
                        .context(vec![source])
                        .unwrap()
                        .extend_root_bridges(
                            bridges.clone(),
                            &CancellationToken::default(),
                            Some(&session),
                            &lookup,
                        )
                        .unwrap();
                    let context = result.expect("bridge extension never refuses");
                    // The target mount carries neither a relation nor evidence of
                    // its own, so the sparse set keeps only the source.
                    assert_eq!(context.mounts.len(), 1);
                    assert_eq!(context.mounts[0].fragment(), source_fragment);
                    assert_eq!(context.mounts[0].root_reverse_inventory_completion, oracle);
                    assert_eq!(context.mounts[0].root_bridges.as_ref(), bridges.as_slice());
                    assert_eq!(session.finish(()).work().scope_nodes, count as usize);
                }
            }
        }
        /// A context whose mount count differs from the operation's is the one
        /// mistake a caller can still make, and it is rejected before any work.
        #[test]
        fn exact_mount_validation_rejects_a_context_built_for_another_operation() {
            let mount_count = 300_u32;
            // Every mount is complete and carries no bridge, so the context set is
            // empty over three hundred selected mounts.
            let table =
                GoMountTable::from((0..mount_count).map(go_mount_context).collect::<Vec<_>>());
            let context = table
                .context(table.carried())
                .expect("ordered Go mounts form one exact selected context");
            let cancellation = CancellationToken::new();
            let expected = (0..mount_count - 1).map(|ordinal| {
                (
                    SelectedResolutionMountOrdinal::new(ordinal),
                    BindingFragmentId::for_test(ordinal.to_be_bytes()),
                    Language::Go,
                )
            });

            let Err(error) =
                context.validate_exact_mounts(expected.len(), &table.lookup(), &cancellation)
            else {
                panic!("a context wider than the operation is a structural error")
            };
            assert!(
                error
                    .to_string()
                    .contains("more entries than the operation"),
                "{error}"
            );
        }

        #[test]
        fn bridge_compilation_preserves_exact_shared_route_and_mounted_tokens() {
            let source = BindingFragmentId::for_test(b"selected-root-source");
            let target = BindingFragmentId::for_test(b"selected-root-target");
            let route = ResolutionLookupSemanticRecipe::new(
                Language::Go,
                ResolutionNamespace::Value,
                "example.com/dep",
            );
            let source_demand = ResolutionLookupSemanticRecipe::new(
                Language::Go,
                ResolutionNamespace::Value,
                "LocalItem",
            );
            let target_demand = ResolutionLookupSemanticRecipe::new(
                Language::Go,
                ResolutionNamespace::Value,
                "Item",
            );
            let bridge = SelectedRootBridgeDescriptor::for_test(
                source,
                Language::Go,
                ResolutionSiteId::new(7),
                ResolutionRootImportAnchor::Lexical,
                target,
                Language::Go,
                ResolutionScopeId::new(0),
                vec![route.clone()],
                source_demand.clone(),
                target_demand.clone(),
                ResolutionCompletion::Complete,
            );
            let identities = SelectedContextIdentities::new();
            let compiled = compile_selected_context_overlay(
            &brokk_bifrost_analysis::analyzer::resolution::engine::PreloadedFragmentSource::from_lowered_fragments([]),
            &identities,
            std::slice::from_ref(&bridge),
            brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(),
            &ResolutionCompletion::Complete,
            &CancellationToken::default(),
        )
        .expect("bridge compilation");
            let SelectedContextOverlayCompilation::Ready(compiled) = compiled else {
                panic!("live bridge compilation cannot cancel");
            };
            assert_eq!(compiled.added_candidate_paths.len(), 1);
            let path = &compiled.added_candidate_paths[0].1;
            assert_eq!(
            path.start()
                .symbols()
                .fixed()
                .iter()
                .map(|symbol| symbol.symbol())
                .collect::<Vec<_>>(),
            vec![
                bridge.source_import_anchor,
                route.semantic(brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names()),
                bridge.source_import_token,
                source_demand.semantic(brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names()),
            ]
        );
            assert_eq!(
            path.end()
                .symbols()
                .fixed()
                .iter()
                .map(|symbol| symbol.symbol())
                .collect::<Vec<_>>(),
            vec![
                target_demand.semantic(brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names()),
                bridge.target_export_token,
            ]
        );
            assert!(path.start().scopes().fixed().is_empty());
            assert!(path.end().scopes().fixed().is_empty());
            let mut expected_shared = vec![
                route.identity(
                    brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(
                    ),
                ),
                source_demand.identity(
                    brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(
                    ),
                ),
                target_demand.identity(
                    brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(
                    ),
                ),
            ];
            expected_shared.sort_unstable();
            expected_shared.dedup();
            assert_eq!(compiled.shared_semantic_identities(), expected_shared);
            assert_eq!(
                compiled.fragment_local_semantic_identities(),
                &[(
                    source,
                    root_import_anchor_semantic_identity(ResolutionRootImportAnchor::Lexical),
                )]
            );

            let projection_session = ResolutionSession::bounded(Default::default(), None);
            let projection = compile_selected_root_bridge(
            &brokk_bifrost_analysis::analyzer::resolution::engine::PreloadedFragmentSource::from_lowered_fragments([]),
            &identities,
            &bridge,
            brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(),
            &CancellationToken::default(),
            &projection_session,
        )
        .expect("one descriptor compiles for stage publication")
        .expect("live descriptor cannot cancel");
            assert_eq!(projection.lexical.fragment(), source);
            assert_eq!(projection.typed.fragment(), source);
            assert_eq!(
                projection.lexical.paths(),
                &[(compiled.added_candidate_paths[0].0.path(), path.clone())],
                "per-producer publication preserves the existing executable relation"
            );
            assert_eq!(
                projection.local_anchor,
                compiled.fragment_local_semantic_identities()[0]
            );
            assert_eq!(
            projection.recipes,
            [route, source_demand, target_demand]
                .into_iter()
                .map(|recipe| (
                    recipe.semantic(brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names()),
                    recipe
                ))
                .collect::<Vec<_>>()
        );
            let repeated_session = ResolutionSession::bounded(Default::default(), None);
            for _ in 0..2 {
                let repeated = compile_selected_root_bridge(
                &brokk_bifrost_analysis::analyzer::resolution::engine::PreloadedFragmentSource::from_lowered_fragments([]),
                &identities,
                &bridge,
                brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(),
                &CancellationToken::default(),
                &repeated_session,
            )
            .unwrap()
            .unwrap();
                assert_eq!(repeated.identity, projection.identity);
                assert_eq!(repeated.lexical.paths(), projection.lexical.paths());
            }
            assert_eq!(
                repeated_session.finish(()).work().scope_nodes,
                2 * projection_session.finish(()).work().scope_nodes,
                "every derivation is charged before stage admission deduplicates it"
            );
            let cancelled = CancellationToken::default();
            cancelled.cancel();
            assert!(
            compile_selected_root_bridge(
                &brokk_bifrost_analysis::analyzer::resolution::PreloadedFragmentSource::from_lowered_fragments([]),
                &identities,
                &bridge,
                brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(),
                &cancelled,
                &ResolutionSession::bounded(Default::default(), None),
            )
            .unwrap()
            .is_none()
        );

            let mut other_target = bridge.clone();
            other_target.target_definition =
                Some(BindingNodeId::for_test(b"other-target-definition"));
            let compile_set = |bridges: &[SelectedRootBridgeDescriptor]| {
                let SelectedContextOverlayCompilation::Ready(overlay) =
                compile_selected_context_overlay(
                    &brokk_bifrost_analysis::analyzer::resolution::engine::PreloadedFragmentSource::from_lowered_fragments([]),
                    &SelectedContextIdentities::new(),
                    bridges,
                    brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(),
                    &ResolutionCompletion::Complete,
                    &CancellationToken::default(),
                )
                .expect("equal derivations form a canonical relation set")
            else {
                panic!("uncancelled relation projection must finish");
            };
                overlay.added_candidate_paths
            };
            // Two compilations are two operations. A path id and a stack variable
            // id are `Operation` identities: the number is the minting
            // operation's own and orders by the order the bridges arrived in, so
            // it says nothing about the relation set. The set therefore compares
            // blind to those numbers, and as a set: sorted, with every other
            // identity -- the fragment-local tokens and the shared route --
            // compared exactly.
            let as_a_set = |paths: &[(CandidatePathIdentity, PartialPath)]| {
                use brokk_bifrost_analysis::analyzer::resolution::mounted::OperationBlind;

                use brokk_bifrost_analysis::analyzer::resolution::mounted::SpliceMount;
                let mut blinded = paths
                    .iter()
                    .map(|(identity, path)| {
                        format!(
                            "{:?}",
                            (
                                identity.splice(&OperationBlind),
                                path.splice(&OperationBlind)
                            )
                        )
                    })
                    .collect::<Vec<_>>();
                blinded.sort();
                blinded
            };
            let expected = compile_set(&[bridge.clone(), other_target.clone()]);
            assert_eq!(expected.len(), 2, "different targets must remain distinct");
            assert_eq!(
                as_a_set(&compile_set(&[
                    other_target.clone(),
                    bridge.clone(),
                    other_target,
                    bridge.clone(),
                ])),
                as_a_set(&expected),
                "set union must be idempotent and independent of derivation order"
            );
            let single_session = ResolutionSession::bounded(Default::default(), None);
            let duplicate_session = ResolutionSession::bounded(Default::default(), None);
            for (derivations, session) in [
                (vec![bridge.clone()], &single_session),
                (vec![bridge.clone(), bridge.clone()], &duplicate_session),
            ] {
                assert!(matches!(
                compile_selected_context_overlay_in_session(
                    &brokk_bifrost_analysis::analyzer::resolution::PreloadedFragmentSource::from_lowered_fragments([]),
                    &SelectedContextIdentities::new(),
                    &derivations,
                    brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(),
                    &ResolutionCompletion::Complete,
                    &CancellationToken::default(),
                    session,
                )
                .expect("charge every input derivation"),
                SelectedContextOverlayCompilation::Ready(_)
            ));
            }
            assert!(
                duplicate_session.finish(()).work().scope_nodes
                    > single_session.finish(()).work().scope_nodes
            );

            let mut incomplete = bridge.clone();
            incomplete.completion = ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                    b"different-bridge-evidence",
                )),
            ]);
            assert_eq!(
            compile_bridge(
                &brokk_bifrost_analysis::analyzer::resolution::PreloadedFragmentSource::from_lowered_fragments([]),
                &SelectedContextIdentities::new(),
                &bridge,
                brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(),
                &CancellationToken::default()
            )
            .unwrap()
            .0,
            compile_bridge(
                &brokk_bifrost_analysis::analyzer::resolution::PreloadedFragmentSource::from_lowered_fragments([]),
                &SelectedContextIdentities::new(),
                &incomplete,
                brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(),
                &CancellationToken::default()
            )
            .unwrap()
            .0
        );
            for derivations in [[bridge.clone(), incomplete.clone()], [incomplete, bridge]] {
                let error = compile_selected_context_overlay(
                &brokk_bifrost_analysis::analyzer::resolution::engine::PreloadedFragmentSource::from_lowered_fragments([]),
                &SelectedContextIdentities::new(),
                &derivations,
                brokk_bifrost_analysis::analyzer::resolution::local_identity::test_shared_names(),
                &ResolutionCompletion::Complete,
                &CancellationToken::default(),
            )
            .err()
            .expect("different completion cannot collapse under one path identity");
                assert!(error.to_string().contains("conflicting derivations"));
            }
        }
    }
    mod go_move_2 {

        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchBoundaryKind;

        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLookup;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupStatus;

        use brokk_bifrost_core::analyzer::model::Range;

        use brokk_bifrost_analysis::analyzer::usages::call_relations::apply_dispatch_outcome;

        use brokk_bifrost_core::analyzer::model::Language;

        use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome;

        use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

        #[test]
        fn go_no_definition_does_not_fabricate_an_external_package_identity() {
            let reference = ResolvedReferenceSite {
                path: "main.go".to_owned(),
                text: "missing.Open".to_owned(),
                range: Range {
                    start_byte: 0,
                    end_byte: 12,
                    start_line: 1,
                    end_line: 1,
                },
                focus_start_byte: 8,
                focus_end_byte: 12,
            };
            let outcome = |status| DefinitionLookupOutcome {
                selection_reason: None,
                selected_sites: Vec::new(),
                inventory_evidence: None,
                incomplete_evidence: None,
                modeled_definitions: Vec::new(),
                status,
                reference: Some(reference.clone()),
                definitions: Vec::new(),
                lexical_definition: None,
                diagnostics: Vec::new(),
            };

            let mut unresolved = CallDispatchLookup::default();
            apply_dispatch_outcome(
                &mut unresolved,
                outcome(DefinitionLookupStatus::NoDefinition),
                1,
                Language::Go,
            );
            assert_eq!(
                unresolved.boundaries,
                vec![CallDispatchBoundaryKind::Unresolved(
                    DefinitionLookupStatus::NoDefinition
                )],
                "dotted spelling without an import-binding proof stays unresolved"
            );

            let mut imported = CallDispatchLookup::default();
            apply_dispatch_outcome(
                &mut imported,
                outcome(DefinitionLookupStatus::UnresolvableImportBoundary),
                1,
                Language::Go,
            );
            assert!(
                matches!(
                    imported.boundaries.as_slice(),
                    [CallDispatchBoundaryKind::External { .. }]
                ),
                "the resolver's proven imported-package boundary remains external: {imported:#?}"
            );
        }
    }
    mod go_move_3 {
        use crate::engine_tests::go_extraction::go_extraction_tests::go_move_11::*;

        use brokk_bifrost_core::cancellation::CancellationToken;

        use brokk_bifrost_analysis::analyzer::resolution::fact_lowering::LoweredSemanticRole;

        use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionIdentifierRole;

        use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionContextMetrics;

        use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionLocated;

        use brokk_bifrost_store::analyzer::store::resolution_operation::SelectedResolutionOperationOutcome;

        use brokk_bifrost_analysis::analyzer::resolution::local_identity::SelectedSemanticLocator;

        #[test]
        fn go_universe_lookup_survives_the_selected_context_overlay() {
            let consumer = "package consumer\nfunc caller(values []int) { _ = len(values) }\n";
            let fixture = GoRootResolutionOperationFixture::with_consumer(consumer);
            let cancellation = CancellationToken::default();
            let reference = fixture
                .consumer_facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Reference
                        && fixture.consumer_facts.names[identifier.name.index()].spelling == "len"
                        && fixture.consumer_facts.sites[identifier.site.index()].start_byte
                            == consumer.find("len(values)").unwrap()
                })
                .expect("the Go builtin call has a structured callee reference");
            let operation = fixture.open_ready(&cancellation);
            let contexts = operation
                .empty_contexts(&ResolutionCompletion::Complete)
                .expect("empty Go context is available");
            let locator = SelectedSemanticLocator::new(
                "go",
                GO_ROOT_CONSUMER_PATH,
                reference.site,
                LoweredSemanticRole::Reference,
            );
            let SelectedResolutionOperationOutcome::Native(SelectedResolutionLocated::Found(
                answer,
            )) = operation
                .resolve_reference(
                    contexts,
                    &locator,
                    &cancellation,
                    &mut SelectedResolutionContextMetrics,
                )
                .expect("selected Go builtin lookup succeeds")
            else {
                panic!("Go builtin answer must be native")
            };
            assert_eq!(answer.binding().targets().len(), 1, "{answer:#?}");
            assert_eq!(
                answer.binding().completion(),
                &ResolutionCompletion::Complete,
                "{answer:#?}"
            );
        }
    }
    mod go_move_4 {
        use crate::engine_tests::go_extraction::go_extraction_tests::go_move_11::*;
        use brokk_bifrost_analysis::native_resolution_test_support::SelectedTypedFactSource;

        use brokk_bifrost_core::cancellation::CancellationToken;

        use brokk_bifrost_test_macros::hardwon;

        use brokk_bifrost_store::analyzer::store:: resolution_operation :: tests :: native_query_plan_tests :: shared_support :: registry ;

        #[test]
        fn go_target_key_acquisition_access_cost() {
            use brokk_bifrost_analysis::analyzer::store::{
                ConcreteAnalyzerStore, PersistBatchTargets,
            };
            use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;
            use brokk_bifrost_core::analyzer::Language;
            use brokk_bifrost_go_analysis::analyzer::go::adapter::GoAdapter;
            use git2::{ObjectType, Oid};
            use rusqlite::{StatementStatus, params};

            const IDENTIFIER_QUERY: &str = "SELECT unit_key FROM code_units WHERE lang = ?1 AND identifier = ?2 AND (in_declarations = 1 OR in_definition_lookup = 1) AND in_declarations = 1 AND blob_id = ?3";
            const BLOB_QUERY: &str = "SELECT unit_key FROM code_units WHERE blob_id = ?1 AND identifier = ?2 AND in_declarations = 1";

            let root = tempfile::tempdir().expect("Go access cost project root");
            let store = ConcreteAnalyzerStore::open_ephemeral().expect("Go access cost store");
            let generation = store
                .ensure_language_epoch_value("go", "go-access-cost-v1")
                .expect("Go access cost language epoch");
            store
                .ensure_resolution_producer_epoch("go", Language::Go)
                .expect("Go access cost producer epoch");
            let adapter = GoAdapter::default();

            for size in [20, 100, 300] {
                let mut prepared = Vec::new();
                for ordinal in (if size == 20 {
                    0
                } else if size == 100 {
                    20
                } else {
                    100
                })..size
                {
                    let package = ordinal / 20;
                    let source = format!(
                        "package p{package}\ntype Widget{ordinal} struct{{}}\nfunc (Widget{ordinal}) String() string {{ return \"{ordinal}\" }}\nfunc (Widget{ordinal}) Close() error {{ return nil }}\nfunc Helper{ordinal}() {{}}\n"
                    );
                    let path = format!("p{package}/file{ordinal}.go");
                    let (state, _) = parsed_go_state(root.path(), &path, &source);
                    let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes())
                        .expect("hash Go access cost source");
                    prepared.push(
                        ConcreteAnalyzerStore::prepare_parsed_blob(
                            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "go"),
                            generation,
                            &adapter,
                            state,
                        )
                        .expect("prepare Go access cost blob"),
                    );
                }
                let (outcomes, _) = store
                    .persist_prepared_blobs(prepared, PersistBatchTargets::PRODUCTION)
                    .unwrap();
                assert!(
                    outcomes.iter().all(|outcome| outcome.error.is_none()),
                    "{outcomes:#?}"
                );

                store.conn.execute(move |conn| {
                    // Production refreshes planner statistics after building a workspace.
                    conn.execute_batch("PRAGMA analysis_limit = 1000; ANALYZE")
                        .expect("refresh Go access cost statistics");
                    let blob_id: i64 = conn.query_row(
                        "SELECT blob_id FROM code_units WHERE lang = 'go' AND identifier = 'String' AND in_declarations = 1 LIMIT 1",
                        [],
                        |row| row.get(0),
                    ).expect("find a Go String declaration");
                    let mut baseline = None;
                    for (name, sql) in [("identifier", IDENTIFIER_QUERY), ("blob", BLOB_QUERY)] {
                        let explain = format!("EXPLAIN QUERY PLAN {sql}");
                        let mut plan_statement = conn.prepare(&explain).unwrap();
                        let plan: Vec<String> = if name == "identifier" {
                            plan_statement.query_map(params!["go", "String", blob_id], |row| row.get::<_, String>(3)).unwrap()
                                .map(|row| row.unwrap()).collect()
                        } else {
                            plan_statement.query_map(params![blob_id, "String"], |row| row.get::<_, String>(3)).unwrap()
                                .map(|row| row.unwrap()).collect()
                        };
                        let mut statement = conn.prepare(sql).unwrap();
                        let mut rows: Vec<i64> = if name == "identifier" {
                            statement.query_map(params!["go", "String", blob_id], |row| row.get(0)).unwrap()
                                .map(|row| row.unwrap()).collect()
                        } else {
                            statement.query_map(params![blob_id, "String"], |row| row.get(0)).unwrap()
                                .map(|row| row.unwrap()).collect()
                        };
                        rows.sort();
                        assert!(!rows.is_empty(), "{size} files: no target units");
                        if let Some(expected) = &baseline {
                            assert_eq!(&rows, expected, "{size} files: candidate queries disagree");
                        } else {
                            baseline = Some(rows.clone());
                        }
                        eprintln!("go_target_key_access size={size} query={name} plan={plan:?} vm_steps={} fullscan_steps={} rows={}", statement.get_status(StatementStatus::VmStep), statement.get_status(StatementStatus::FullscanStep), rows.len());
                        if name == "identifier" {
                            let steps = statement.get_status(StatementStatus::VmStep);
                            // The full (lang, identifier, blob_id) index from cache
                            // migration 0292 reads the row to check in_declarations,
                            // which the dropped partial index carried: a constant
                            // per candidate row, not growth with the workspace.
                            assert!(steps <= 27, "Query A VM steps grew at {size}: {steps}");
                        }
                    }
                });
            }
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_target_key_selected_query_cost_across_blobs() {
            use brokk_bifrost_analysis::analyzer::store::{
                ConcreteAnalyzerStore, PersistBatchTargets,
            };
            use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;
            use brokk_bifrost_go_analysis::analyzer::go::adapter::GoAdapter;
            use git2::{ObjectType, Oid};
            use rusqlite::StatementStatus;

            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; type Widget struct{}; func (Widget) String() string { return \"x\" }",
                "package provider; func Other() {}",
                "package provider",
            ]);
            publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
            anchor_consumer(&fixture);
            let generation = fixture
                .store
                .ensure_language_epoch_value("go", "resolution-operation-go-root-test-v1")
                .unwrap();
            let adapter = GoAdapter::default();
            let mut smallest: Option<[i32; 3]> = None;
            for (prior, size) in [(3, 20), (20, 100), (100, 300)] {
                let mut prepared = Vec::new();
                for ordinal in prior..size {
                    let source = format!(
                        "package p; type Widget{ordinal} struct{{}}; func (Widget{ordinal}) String() string {{ return \"x\" }}"
                    );
                    let path = format!("extra/file{ordinal}.go");
                    let (state, _) = parsed_go_state(fixture._project_root.path(), &path, &source);
                    let oid = Oid::hash_object(ObjectType::Blob, source.as_bytes()).unwrap();
                    prepared.push(
                        ConcreteAnalyzerStore::prepare_parsed_blob(
                            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "go"),
                            generation,
                            &adapter,
                            state,
                        )
                        .unwrap(),
                    );
                }
                let (outcomes, _) = fixture
                    .store
                    .persist_prepared_blobs(prepared, PersistBatchTargets::PRODUCTION)
                    .unwrap();
                assert!(
                    outcomes.iter().all(|outcome| outcome.error.is_none()),
                    "{outcomes:#?}"
                );
                fixture.store.conn.execute(|conn| {
                    conn.execute_batch("PRAGMA analysis_limit = 1000; ANALYZE")
                        .unwrap()
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let (ordinal, blob_id): (i64, i64) = conn.query_row(
                    "SELECT mount_ordinal,blob_id FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1",
                    [GO_ROOT_CONSUMER_PATH], |row| Ok((row.get(0)?, row.get(1)?)),
                ).unwrap();
                let keys: Vec<i64> = conn.prepare("SELECT unit_key FROM main.code_units WHERE blob_id=?1 AND identifier='String' AND in_declarations=1")
                    .unwrap().query_map([blob_id], |row| row.get(0)).unwrap().map(Result::unwrap).collect();
                assert!(!keys.is_empty());
                let keys_json = serde_json::to_string(&keys).unwrap();
                let mut steps = Vec::new();
                for (name, sql, binds) in [
                    ("acquisition", brokk_bifrost_store::analyzer::store::resolution_operation::native_units::go_target_key_acquisition_sql_for_test(), vec![rusqlite::types::Value::Integer(ordinal), rusqlite::types::Value::Text("go".to_owned()), rusqlite::types::Value::Text("String".to_owned())]),
                    ("unresolved", brokk_bifrost_store::analyzer::store::resolution_operation::native_units::go_unresolved_route_sql_for_test(), vec![rusqlite::types::Value::Integer(ordinal)]),
                    ("nomination", brokk_bifrost_store::analyzer::store::resolution_operation::native_units::go_target_nominated_semantics_sql_for_test(), vec![rusqlite::types::Value::Integer(ordinal), rusqlite::types::Value::Text(keys_json.clone())]),
                ] {
                    let plan: Vec<String> = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                        .unwrap().query_map(rusqlite::params_from_iter(binds.iter()), |row| row.get(3))
                        .unwrap().map(Result::unwrap).collect();
                    let mut statement = conn.prepare(sql).unwrap();
                    let rows: Vec<rusqlite::types::Value> = statement.query_map(rusqlite::params_from_iter(binds.iter()), |row| row.get(0))
                        .unwrap().map(Result::unwrap).collect();
                    let vm = statement.get_status(StatementStatus::VmStep);
                    let fullscan = statement.get_status(StatementStatus::FullscanStep);
                    eprintln!("go_selected_cost size={size} query={name} plan={plan:?} vm_steps={vm} fullscan_steps={fullscan} rows={}", rows.len());
                    assert_eq!(fullscan, 0, "{name} size={size}: {plan:?}");
                    if name == "acquisition" {
                        assert!(plan.iter().any(|line| line.contains("SEARCH units") && line.contains("blob_id=?")), "{name}: {plan:?}");
                    } else {
                        assert!(plan.iter().any(|line| line.contains("SEARCH semantic") && line.contains("blob_id=?")), "{name}: {plan:?}");
                        for alias in ["semantic", "direct", "direct_unit", "bridge", "link", "linked_unit"] {
                            assert!(plan.iter().filter(|line| line.contains(&format!("SEARCH {alias} "))).all(|line| line.contains("blob_id=?")), "{name} {alias}: {plan:?}");
                            assert!(!plan.iter().any(|line| line.contains(&format!("SCAN {alias} "))), "{name} {alias}: {plan:?}");
                        }
                    }
                    steps.push(vm);
                }
                if let Some(first) = smallest {
                    assert!(
                        steps[0] <= first[0],
                        "acquisition grew from {} to {} at {size}",
                        first[0],
                        steps[0]
                    );
                    assert!(
                        steps[1] <= first[1],
                        "unresolved grew from {} to {} at {size}",
                        first[1],
                        steps[1]
                    );
                    assert!(
                        steps[2] <= first[2],
                        "nomination grew from {} to {} at {size}",
                        first[2],
                        steps[2]
                    );
                } else {
                    smallest = Some([steps[0], steps[1], steps[2]]);
                }
            }
        }

        fn anchor_consumer(fixture: &GoRootResolutionOperationFixture) {
            fixture.store.conn.execute(|connection| {
                let version: i64 = connection.query_row(
                    "SELECT file_version_id FROM workspace_file_versions WHERE lang='go' AND rel_path=?1",
                    [GO_ROOT_CONSUMER_PATH],
                    |row| row.get(0),
                ).unwrap();
                connection.execute(
                    "INSERT INTO workspace_file_anchor_rows(file_version_id,anchor_kind,anchor_pop,package_name) VALUES(?1,'own_module',0,'example.test/root/consumer')",
                    [version],
                ).unwrap();
            });
        }

        fn selected_consumer_unit(
            unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
        ) -> brokk_bifrost_core::analyzer::model::CodeUnit {
            let mut fq =
                brokk_bifrost_go::declarations::go_package_fq("example.test/root/consumer");
            for segment in unit.fq().segments().iter().skip(1) {
                fq.push(*segment);
            }
            brokk_bifrost_core::analyzer::model::CodeUnit::from_fq(
                unit.source().clone(),
                unit.kind(),
                fq,
                3,
                unit.signature().map(str::to_owned),
                unit.is_synthetic(),
            )
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_target_keys_match_full_units_and_selected_anchor() {
            use brokk_bifrost_analysis::analyzer::resolution::SelectedResolutionMountOrdinal;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::GoTargetKeys;

            let source = "package consumer\ntype Left struct{}\ntype Right struct{}\nfunc (Left) Run() {}\nfunc (Right) Run() {}\nfunc Helper() {}\n";
            let fixture = GoRootResolutionOperationFixture::with_sources([
                source,
                "package provider; func Missing() {}",
                "package provider",
            ]);
            publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
            anchor_consumer(&fixture);
            let (state, _) =
                parsed_go_state(fixture._project_root.path(), GO_ROOT_CONSUMER_PATH, source);
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let ordinal: u32 = conn.query_row(
                "SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1",
                [GO_ROOT_CONSUMER_PATH], |row| row.get(0),
            ).unwrap();
            let ordinal = SelectedResolutionMountOrdinal::new(ordinal);
            let sql = brokk_bifrost_store::analyzer::store::resolution_operation::native_units::go_target_key_acquisition_sql_for_test();
            let plan: Vec<String> = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map(
                    rusqlite::params![i64::from(ordinal.get()), "go", "Run"],
                    |row| row.get(3),
                )
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(
                plan.iter()
                    .any(|line| line.contains("idx_code_units_lang_identifier (")
                        && line.contains("blob_id=?")),
                "{plan:?}"
            );
            let session = ResolutionSession::unbounded();
            let run_units: Vec<_> = state
                .declarations
                .iter()
                .filter(|unit| unit.identifier() == "Run")
                .collect();
            assert_eq!(run_units.len(), 2);
            for unit in run_units {
                let target = selected_consumer_unit(unit);
                assert_eq!(target.identifier(), "Run");
                let GoTargetKeys::Keys(keys) = operation
                    .ready
                    .go_target_keys_for_test(ordinal, &target, &cancellation, &session)
                    .unwrap()
                else {
                    panic!("Run key unavailable")
                };
                assert_eq!(keys.len(), 1, "receiver identity must disambiguate Run");
            }
            let helper = state
                .declarations
                .iter()
                .find(|unit| unit.identifier() == "Helper")
                .unwrap();
            let target = selected_consumer_unit(helper);
            assert_eq!(target.identifier(), "Helper");
            assert!(
                matches!(operation.ready.go_target_keys_for_test(ordinal, &target, &cancellation, &session).unwrap(), GoTargetKeys::Keys(keys) if keys.len() == 1)
            );
            let (other, _) = parsed_go_state(
                fixture._project_root.path(),
                "other.go",
                "package consumer; func Missing() {}",
            );
            let target = selected_consumer_unit(
                other
                    .declarations
                    .iter()
                    .find(|unit| unit.identifier() == "Missing")
                    .unwrap(),
            );
            assert!(
                matches!(operation.ready.go_target_keys_for_test(ordinal, &target, &cancellation, &session).unwrap(), GoTargetKeys::Keys(keys) if keys.is_empty())
            );
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_target_keys_keep_equal_rows_and_refuse_broken_hydration() {
            use brokk_bifrost_analysis::analyzer::resolution::SelectedResolutionMountOrdinal;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::GoTargetKeys;
            use rusqlite::params;

            // "equal" copies the target row under a second key; "corrupt"
            // deletes its structured identity; "unanchored" leaves the module
            // anchor unpublished, so the unit cannot be rebuilt.
            for mode in ["equal", "corrupt", "unanchored"] {
                let corrupt = mode == "corrupt";
                let source = "package consumer; func Helper() {}";
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    source,
                    "package provider",
                    "package provider",
                ]);
                publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
                if mode != "unanchored" {
                    anchor_consumer(&fixture);
                }
                let (state, _) =
                    parsed_go_state(fixture._project_root.path(), GO_ROOT_CONSUMER_PATH, source);
                let target = selected_consumer_unit(
                    state
                        .declarations
                        .iter()
                        .find(|unit| unit.identifier() == "Helper")
                        .unwrap(),
                );
                // Fixture rows: code_units belongs to the sealed blob-row family.
                fixture.store.conn.execute_fixture(move |conn| {
                    conn.execute_batch("PRAGMA foreign_keys = ON").unwrap();
                    let (blob, key): (i64, i64) = conn.query_row(
                        "SELECT blob_id,unit_key FROM code_units WHERE identifier='Helper' AND in_declarations=1 LIMIT 1",
                        [], |row| Ok((row.get(0)?,row.get(1)?)),
                    ).unwrap();
                    if corrupt {
                        conn.execute("DELETE FROM code_unit_fq_segments WHERE blob_id=?1 AND unit_key=?2", params![blob,key]).unwrap();
                    } else if mode == "equal" {
                        let columns: Vec<String> = conn.prepare("PRAGMA table_info(code_units)").unwrap()
                            .query_map([], |row| row.get(1)).unwrap().map(Result::unwrap).collect();
                        let new_key: i64 = conn.query_row("SELECT MAX(unit_key)+1 FROM code_units WHERE blob_id=?1", [blob], |row| row.get(0)).unwrap();
                        let select = columns.iter().map(|column| if column == "unit_key" { "?3".to_string() } else { format!("\"{column}\"") }).collect::<Vec<_>>().join(",");
                        let names = columns.iter().map(|column| format!("\"{column}\"")).collect::<Vec<_>>().join(",");
                        conn.execute(&format!("INSERT INTO code_units ({names}) SELECT {select} FROM code_units WHERE blob_id=?1 AND unit_key=?2"), params![blob,key,new_key]).unwrap();
                        conn.execute("INSERT INTO code_unit_fq_segments(blob_id,lang,unit_key,seg_ordinal,seg_kind,segment) SELECT blob_id,lang,?3,seg_ordinal,seg_kind,segment FROM code_unit_fq_segments WHERE blob_id=?1 AND unit_key=?2", params![blob,key,new_key]).unwrap();
                    }
                    let violations: Vec<String> = conn.prepare("PRAGMA foreign_key_check").unwrap().query_map([], |row| row.get(0)).unwrap().map(Result::unwrap).collect();
                    assert!(violations.is_empty(), "{violations:?}");
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let ordinal: u32 = operation.ready.inventory.connection().query_row(
                    "SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1",
                    [GO_ROOT_CONSUMER_PATH], |row| row.get(0),
                ).unwrap();
                let result = operation.ready.go_target_keys_for_test(
                    SelectedResolutionMountOrdinal::new(ordinal),
                    &target,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                );
                match mode {
                    "equal" => assert!(
                        matches!(&result, Ok(GoTargetKeys::Keys(keys)) if keys.len() == 2),
                        "{result:?}"
                    ),
                    "corrupt" => {
                        let error = result.expect_err("a corrupt identity row is a store error");
                        assert!(error.to_string().contains("FqName expected"), "{error:?}");
                    }
                    _ => assert!(
                        matches!(&result, Ok(GoTargetKeys::Unavailable)),
                        "{result:?}"
                    ),
                }
            }
        }

        #[test]
        #[brokk_bifrost_test_macros::hardwon(
            "#20478: Go local aliases and anonymous interface methods blocked all routes in their file"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_unresolved_route_real_local_declarations() {
            use brokk_bifrost_analysis::analyzer::resolution::SelectedResolutionMountOrdinal;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::GoUnresolvedRoute;

            for source in [
                "package consumer; type Original struct{}; func Helper() { type Local = Original }",
                "package consumer; func Helper(x any) { _ = x.(interface{ Method() }) }",
            ] {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    source,
                    "package provider; func Other() {}",
                    "package provider",
                ]);
                publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
                anchor_consumer(&fixture);
                let (state, _) =
                    parsed_go_state(fixture._project_root.path(), GO_ROOT_CONSUMER_PATH, source);
                let target = selected_consumer_unit(
                    state
                        .declarations
                        .iter()
                        .find(|unit| unit.identifier() == "Helper")
                        .unwrap(),
                );
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let ordinal: u32 = operation.ready.inventory.connection().query_row(
                    "SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1",
                    [GO_ROOT_CONSUMER_PATH], |row| row.get(0),
                ).unwrap();
                assert_eq!(
                    operation
                        .ready
                        .go_unresolved_route_check_for_test(
                            SelectedResolutionMountOrdinal::new(ordinal),
                            &target,
                            &cancellation,
                            &ResolutionSession::unbounded(),
                        )
                        .unwrap(),
                    GoUnresolvedRoute::Clear,
                    "{source}"
                );
            }
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_unresolved_route_boundary_shapes() {
            use brokk_bifrost_analysis::analyzer::resolution::SelectedResolutionMountOrdinal;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::GoUnresolvedRoute;
            use rusqlite::params;

            for mode in [
                "clean",
                "missing_direct",
                "inactive_direct",
                "no_route",
                "root_import",
                "no_links",
                "lexical_no_links",
                "lexical_direct_no_links",
                "without_unit_no_links",
                "anonymous_no_links",
                "inactive_link",
                "direct_no_links",
                "other_file",
                "missing_link_fk",
            ] {
                let source = "package consumer; func Helper() {}";
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    source,
                    "package provider; func Other() {}",
                    "package provider",
                ]);
                publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
                anchor_consumer(&fixture);
                let (state, _) =
                    parsed_go_state(fixture._project_root.path(), GO_ROOT_CONSUMER_PATH, source);
                let target = selected_consumer_unit(
                    state
                        .declarations
                        .iter()
                        .find(|unit| unit.identifier() == "Helper")
                        .unwrap(),
                );
                fixture.store.conn.execute_fixture(move |conn| {
                    conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
                    let identifier = if mode == "other_file" { "Other" } else { "Helper" };
                    let (blob, key): (i64, i64) = conn.query_row("SELECT blob_id,unit_key FROM code_units WHERE identifier=?1 AND in_declarations=1 LIMIT 1", [identifier], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
                    let missing_key: i64 = conn.query_row("SELECT MAX(unit_key)+100 FROM code_units WHERE blob_id=?1", [blob], |row| row.get(0)).unwrap();
                    if matches!(mode, "missing_direct" | "inactive_direct" | "direct_no_links" | "lexical_direct_no_links") {
                        let semantic_key: i64 = conn.query_row("SELECT semantic.semantic_key FROM resolution_semantic_sites AS semantic JOIN source_native_declaration_bridges AS bridge ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site JOIN source_declaration_units AS link ON link.blob_id=bridge.blob_id AND link.declaration_id=bridge.declaration_id WHERE semantic.blob_id=?1 AND semantic.semantic_role='definition' AND link.unit_key=?2", params![blob,key], |row| row.get(0)).unwrap();
                        conn.execute("INSERT INTO resolution_definition_unit_crosswalks(blob_id,definition_semantic_key,unit_key,identity_digest) VALUES(?1,?2,?3,zeroblob(32)) ON CONFLICT(blob_id,definition_semantic_key) DO UPDATE SET unit_key=excluded.unit_key", params![blob,semantic_key,key]).unwrap();
                    }
                    match mode {
                        "missing_direct" => {
                            conn.execute("UPDATE resolution_definition_unit_crosswalks SET unit_key=?3 WHERE blob_id=?1 AND unit_key=?2", params![blob,key,missing_key]).unwrap();
                        }
                        "inactive_direct" => { conn.execute("UPDATE code_units SET in_declarations=0 WHERE blob_id=?1 AND unit_key=?2", params![blob,key]).unwrap(); }
                        "no_route" | "root_import" => {
                            if mode == "root_import" {
                                let site: i64 = conn.query_row("SELECT bridge.source_site FROM source_native_declaration_bridges AS bridge JOIN source_declaration_units AS link ON link.blob_id=bridge.blob_id AND link.declaration_id=bridge.declaration_id WHERE link.blob_id=?1 AND link.unit_key=?2", params![blob,key], |row| row.get(0)).unwrap();
                                conn.execute("INSERT INTO resolution_root_imports(blob_id,import_site,root_scope,anchor,position,kind,bound_name) VALUES(?1,?2,0,'lexical',NULL,'named','Helper')", params![blob,site]).unwrap();
                            }
                            conn.execute("DELETE FROM resolution_definition_unit_crosswalks WHERE blob_id=?1 AND unit_key=?2", params![blob,key]).unwrap();
                            conn.execute("DELETE FROM source_native_declaration_bridges WHERE blob_id=?1 AND declaration_id IN (SELECT declaration_id FROM source_declaration_units WHERE blob_id=?1 AND unit_key=?2)", params![blob,key]).unwrap();
                        }
                        "no_links" | "anonymous_no_links" | "direct_no_links" | "lexical_no_links" | "lexical_direct_no_links" | "without_unit_no_links" => {
                            if !matches!(mode, "direct_no_links" | "lexical_direct_no_links") { conn.execute("DELETE FROM resolution_definition_unit_crosswalks WHERE blob_id=?1 AND unit_key=?2", params![blob,key]).unwrap(); }
                            if matches!(mode, "lexical_no_links" | "lexical_direct_no_links" | "without_unit_no_links") {
                                let declaration_id: i64 = conn.query_row("SELECT declaration_id FROM source_declaration_units WHERE blob_id=?1 AND unit_key=?2", params![blob,key], |row| row.get(0)).unwrap();
                                if mode == "without_unit_no_links" {
                                    conn.execute("UPDATE source_declarations SET lexical_kind=NULL, lexical_identifier=NULL WHERE blob_id=?1 AND declaration_id=?2", params![blob,declaration_id]).unwrap();
                                } else {
                                    conn.execute("UPDATE source_declarations SET lexical_kind='parameter', lexical_identifier='Helper' WHERE blob_id=?1 AND declaration_id=?2", params![blob,declaration_id]).unwrap();
                                }
                            }
                            if mode == "anonymous_no_links" {
                                let (declaration_id, occurrence_id): (i64,i64) = conn.query_row("SELECT declaration.declaration_id,declaration.occurrence_id FROM source_declarations AS declaration JOIN source_declaration_units AS link ON link.blob_id=declaration.blob_id AND link.declaration_id=declaration.declaration_id WHERE link.blob_id=?1 AND link.unit_key=?2", params![blob,key], |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
                                conn.execute("UPDATE source_declarations SET name_occurrence_id=NULL,name_start_byte=NULL,name_end_byte=NULL,name_start_line=NULL,name_end_line=NULL WHERE blob_id=?1 AND declaration_id=?2", params![blob,declaration_id]).unwrap();
                                conn.execute("INSERT INTO source_go_types(blob_id,type_id,occurrence_id,kind) VALUES(?1,(SELECT COALESCE(MAX(type_id),-1)+1 FROM source_go_types WHERE blob_id=?1),?2,12)", params![blob,occurrence_id]).unwrap();
                            }
                            conn.execute("DELETE FROM source_declaration_units WHERE blob_id=?1 AND unit_key=?2", params![blob,key]).unwrap();
                        }
                        "inactive_link" => {
                            conn.execute("DELETE FROM resolution_definition_unit_crosswalks WHERE blob_id=?1 AND unit_key=?2", params![blob,key]).unwrap();
                            conn.execute("UPDATE code_units SET in_declarations=0 WHERE blob_id=?1 AND unit_key=?2", params![blob,key]).unwrap();
                        }
                        "missing_link_fk" => {
                            let result = conn.execute("UPDATE source_declaration_units SET unit_key=?3 WHERE blob_id=?1 AND unit_key=?2", params![blob,key,missing_key]);
                            assert!(matches!(result, Err(rusqlite::Error::SqliteFailure(error, _)) if error.extended_code == 787), "SQLite must reject a link to a missing unit through its foreign key");
                        }
                        _ => {}
                    }
                    let violations: Vec<String> = conn.prepare("PRAGMA foreign_key_check").unwrap().query_map([], |row| row.get(0)).unwrap().map(Result::unwrap).collect();
                    assert!(violations.is_empty(), "{mode}: {violations:?}");
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let ordinal: u32 = operation.ready.inventory.connection().query_row("SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1", [GO_ROOT_CONSUMER_PATH], |row| row.get(0)).unwrap();
                let result = operation
                    .ready
                    .go_unresolved_route_check_for_test(
                        SelectedResolutionMountOrdinal::new(ordinal),
                        &target,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                let expected = if matches!(
                    mode,
                    "clean"
                        | "other_file"
                        | "missing_link_fk"
                        | "root_import"
                        | "anonymous_no_links"
                        | "lexical_no_links"
                ) {
                    GoUnresolvedRoute::Clear
                } else {
                    GoUnresolvedRoute::Unavailable
                };
                assert_eq!(result, expected, "{mode}");
            }
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_unresolved_route_selected_blob_plan() {
            use rusqlite::StatementStatus;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; func Helper() {}",
                "package provider; func Other() {}",
                "package provider",
            ]);
            publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
            anchor_consumer(&fixture);
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let ordinal: i64 = conn.query_row("SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1", [GO_ROOT_CONSUMER_PATH], |row| row.get(0)).unwrap();
            let sql = brokk_bifrost_store::analyzer::store::resolution_operation::native_units::go_unresolved_route_sql_for_test();
            let plan: Vec<String> = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([ordinal], |row| row.get(3))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(
                plan.iter()
                    .any(|line| line.contains("SEARCH semantic") && line.contains("blob_id=?")),
                "{plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.contains("SCAN semantic")
                    || line.contains("SCAN direct_unit")
                    || line.contains("SCAN linked_unit")),
                "{plan:?}"
            );
            let mut statement = conn.prepare(sql).unwrap();
            let rows: Vec<i64> = statement
                .query_map([ordinal], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            eprintln!(
                "go_unresolved_route_plan plan={plan:?} vm_steps={} fullscan_steps={} rows={}",
                statement.get_status(StatementStatus::VmStep),
                statement.get_status(StatementStatus::FullscanStep),
                rows.len()
            );
            assert_eq!(statement.get_status(StatementStatus::FullscanStep), 0);
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_target_nomination_uses_keyed_semantic_site_search() {
            use rusqlite::StatementStatus;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; func Helper() {}",
                "package provider; func Other() {}",
                "package provider",
            ]);
            publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
            anchor_consumer(&fixture);
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let (ordinal, blob_id): (i64, i64) = conn.query_row(
                "SELECT mount_ordinal,blob_id FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1",
                [GO_ROOT_CONSUMER_PATH],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            let unit_key: i64 = conn.query_row(
                "SELECT unit_key FROM main.code_units WHERE blob_id=?1 AND identifier='Helper' LIMIT 1",
                [blob_id], |row| row.get(0),
            ).unwrap();
            let keys = serde_json::to_string(&[unit_key]).unwrap();
            let sql = brokk_bifrost_store::analyzer::store::resolution_operation::native_units::go_target_nominated_semantics_sql_for_test();
            let plan: Vec<String> = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map(rusqlite::params![ordinal, keys], |row| row.get(3))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert!(
                plan.iter().any(|line| line.contains("SEARCH semantic")
                    && (line.contains("semantic_key") || line.contains("source_site"))),
                "{plan:?}"
            );
            assert!(
                plan.iter()
                    .filter(|line| line.contains("SEARCH semantic"))
                    .all(|line| line.contains("semantic_key") || line.contains("source_site")),
                "{plan:?}"
            );
            assert!(
                !plan.iter().any(|line| line.contains("SCAN semantic")),
                "{plan:?}"
            );
            let mut statement = conn.prepare(sql).unwrap();
            let rows: Vec<i64> = statement
                .query_map(rusqlite::params![ordinal, keys], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            eprintln!(
                "go_target_nomination plan={plan:?} vm_steps={} rows={rows:?}",
                statement.get_status(StatementStatus::VmStep)
            );
            assert!(!rows.is_empty());
            assert!(statement.get_status(StatementStatus::VmStep) < 2000);
        }

        #[test]
        fn go_reverse_target_ignores_unrelated_multi_unit_struct_method() {
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::GoReverseCandidateOutcome;
            let source = "package consumer\ntype Outer struct { A, B struct { X int } }\ntype Worker struct{}\nfunc (Worker) Run() error { return nil }\n";
            let fixture = GoRootResolutionOperationFixture::with_sources([
                source,
                "package provider",
                "package provider",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
            anchor_consumer(&fixture);
            let (state, _) =
                parsed_go_state(fixture._project_root.path(), GO_ROOT_CONSUMER_PATH, source);
            let unit = |name: &str| {
                state
                    .declarations
                    .iter()
                    .find(|unit| unit.short_name() == name)
                    .unwrap_or_else(|| panic!("missing {name}"))
                    .clone()
            };
            let cancellation = CancellationToken::new();
            let operation = fixture.open_go_ready(context, &cancellation);
            let worker = selected_consumer_unit(&unit("Worker.Run"));
            let match_result = operation.go_hierarchy_definition_match(&worker, &cancellation, &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::unbounded()).unwrap();
            assert!(matches!(match_result, brokk_bifrost_store::analyzer::store::resolution_operation::native_units::GoHierarchyDefinitionMatch::Found(_)), "{match_result:?}");
            let result = operation
                .go_reverse_candidate_sites(&worker, context, true, &[0; 32], &cancellation)
                .unwrap();
            assert!(
                matches!(result, GoReverseCandidateOutcome::Ready(_)),
                "Worker reverse target must be covered"
            );
            let field = selected_consumer_unit(&unit("Outer.A.X"));
            let result = operation
                .go_reverse_candidate_sites(&field, context, true, &[0; 32], &cancellation)
                .unwrap();
            assert!(
                matches!(result, GoReverseCandidateOutcome::Unavailable(_)),
                "multi-unit target stays refused"
            );
        }

        #[test]
        #[hardwon(
            "#21396: selected-read cancellation at both reverse method-family boundaries remains cancelled"
        )]
        fn go_reverse_method_family_selected_read_cancellation_is_cancelled() {
            use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork;
            use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::{
                GoReverseCandidateOutcome, GoReverseConfirmationMemo, GoReverseMemberConfirmation,
            };
            use brokk_bifrost_store::analyzer::store::resolution_operation::{
                SelectedResolutionContextMetrics, SelectedResolutionOperationOutcome,
            };
            let source = "package consumer\ntype I interface { Run() }\ntype Worker struct{}\nfunc (Worker) Run() {}\nfunc Use(w Worker) { w.Run() }\n";
            for boundary in [1, 2] {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    source,
                    "package provider",
                    "package provider",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                anchor_consumer(&fixture);
                let (state, _) =
                    parsed_go_state(fixture._project_root.path(), GO_ROOT_CONSUMER_PATH, source);
                let unit = state
                    .declarations
                    .iter()
                    .find(|unit| unit.short_name() == "I.Run")
                    .expect("interface method");
                let target = selected_consumer_unit(unit);
                let opening = CancellationToken::new();
                let caller = CancellationToken::new();
                let mut operation = fixture.open_go_ready(context, &opening);
                if boundary == 1 {
                    operation.arm_go_method_family_cancel_for_test(1);
                    assert!(matches!(
                        operation
                            .go_reverse_candidate_sites(&target, context, true, &[0; 32], &caller)
                            .unwrap(),
                        GoReverseCandidateOutcome::Cancelled
                    ));
                } else {
                    let GoReverseCandidateOutcome::Ready(candidates) = operation
                        .go_reverse_candidate_sites(&target, context, true, &[0; 32], &caller)
                        .unwrap()
                    else {
                        panic!("reverse candidates available");
                    };
                    assert!(
                        candidates.family.contains(candidates.target),
                        "family: {:?}",
                        candidates.family
                    );
                    assert!(
                        !candidates.candidates.is_empty(),
                        "the confirmation must have real candidate sites"
                    );
                    operation.arm_go_method_family_cancel_for_test(2);
                    let mut memo = GoReverseConfirmationMemo::default();
                    let result = operation
                        .confirm_go_reverse_candidates_with_memo(
                            context,
                            candidates,
                            &caller,
                            &mut SelectedResolutionContextMetrics,
                            &mut memo,
                            |_, _, _| {
                                Ok(BoundedResolution::Complete {
                                    value: GoReverseMemberConfirmation::Unknown,
                                    work: ReceiverAnalysisWork::default(),
                                })
                            },
                        )
                        .unwrap();
                    assert!(matches!(
                        result,
                        SelectedResolutionOperationOutcome::Cancelled(_)
                    ));
                }
                assert_eq!(
                    operation.go_method_family_cancel_hits_for_test(),
                    1,
                    "the method-family boundary ran"
                );
                assert!(!caller.is_cancelled());
            }
        }

        #[test]
        #[hardwon(
            "#21396: selected cancellation must stop empty reverse confirmation and target-name reads"
        )]
        fn go_reverse_confirmation_selected_token_stops_empty_and_target_name() {
            use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisWork;
            use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::{
                GoReverseCandidateOutcome, GoReverseConfirmationMemo, GoReverseMemberConfirmation,
            };
            use brokk_bifrost_store::analyzer::store::resolution_operation::{
                SelectedResolutionContextMetrics, SelectedResolutionOperationOutcome,
            };
            let source = "package consumer\ntype I interface { Run() }\ntype Worker struct{}\nfunc (Worker) Run() {}\nfunc Use(w Worker) { w.Run() }\nfunc Plain() {}\n";
            for empty in [true, false] {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    source,
                    "package provider",
                    "package provider",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                anchor_consumer(&fixture);
                let (state, _) =
                    parsed_go_state(fixture._project_root.path(), GO_ROOT_CONSUMER_PATH, source);
                let target = selected_consumer_unit(
                    state
                        .declarations
                        .iter()
                        .find(|unit| unit.short_name() == if empty { "Plain" } else { "I.Run" })
                        .unwrap(),
                );
                let opening = CancellationToken::new();
                let caller = CancellationToken::new();
                let mut operation = fixture.open_go_ready(context, &opening);
                let GoReverseCandidateOutcome::Ready(mut candidates) = operation
                    .go_reverse_candidate_sites(&target, context, true, &[0; 32], &caller)
                    .unwrap()
                else {
                    panic!("candidate inventory unavailable")
                };
                assert_eq!(candidates.family.contains(candidates.target), !empty);
                let mut memo = GoReverseConfirmationMemo::default();
                if empty {
                    candidates.candidates.clear();
                    candidates.family.interfaces.clear();
                    operation.go_selected_read_cancellation_for_test().cancel();
                } else {
                    operation.arm_go_target_name_cancel_for_test();
                }
                let result = operation
                    .confirm_go_reverse_candidates_with_memo(
                        context,
                        candidates,
                        &caller,
                        &mut SelectedResolutionContextMetrics,
                        &mut memo,
                        |_, _, _| {
                            Ok(BoundedResolution::Complete {
                                value: GoReverseMemberConfirmation::Unknown,
                                work: ReceiverAnalysisWork::default(),
                            })
                        },
                    )
                    .unwrap();
                assert!(matches!(
                    result,
                    SelectedResolutionOperationOutcome::Cancelled(_)
                ));
                if empty {
                    assert_eq!(operation.go_reverse_memo_scopes_for_test(&memo), 0);
                }
                assert!(!caller.is_cancelled());
            }
        }

        #[test]
        #[hardwon(
            "#9224: an unrelated malformed definition made every target match in its file Unavailable"
        )]
        fn go_target_match_keeps_unrelated_conflicts_out_of_scope() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::GoReverseCandidateOutcome;
            use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::GoHierarchyDefinitionMatch;
            use rusqlite::params;

            const SOURCE: &str =
                "package consumer\nfunc Target() {}\nfunc Other() {}\nfunc Third() {}\n";
            for mode in [
                "clean",
                "target_conflict",
                "missing_route",
                "unrelated_conflict",
            ] {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    SOURCE,
                    "package provider; func Missing() {}",
                    "package provider",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
                anchor_consumer(&fixture);
                let (state, _) =
                    parsed_go_state(fixture._project_root.path(), GO_ROOT_CONSUMER_PATH, SOURCE);
                let target = selected_consumer_unit(
                    state
                        .declarations
                        .iter()
                        .find(|unit| unit.identifier() == "Target")
                        .unwrap(),
                );
                let (absent_state, _) = parsed_go_state(
                    fixture._project_root.path(),
                    GO_ROOT_CONSUMER_PATH,
                    "package consumer; func Absent() {}",
                );
                let missing = selected_consumer_unit(
                    absent_state
                        .declarations
                        .iter()
                        .find(|unit| unit.identifier() == "Absent")
                        .unwrap(),
                );
                fixture.store.conn.execute_fixture(move |conn| {
                    conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
                    if mode == "clean" {
                        let (direct, link_only, multi_link): (i64, i64, i64) = conn.query_row(
                            "SELECT SUM(has_direct), SUM(NOT has_direct AND link_count > 0), SUM(link_count > 1) FROM (SELECT semantic.semantic_key, EXISTS(SELECT 1 FROM resolution_definition_unit_crosswalks direct WHERE direct.blob_id=semantic.blob_id AND direct.definition_semantic_key=semantic.semantic_key) AS has_direct, (SELECT COUNT(*) FROM source_native_declaration_bridges bridge JOIN source_declaration_units link ON link.blob_id=bridge.blob_id AND link.declaration_id=bridge.declaration_id WHERE bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site) AS link_count FROM resolution_semantic_sites semantic WHERE semantic.semantic_role='definition' AND semantic.blob_id=(SELECT blob_id FROM code_units WHERE identifier='Target' AND in_declarations=1 LIMIT 1))",
                            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                        ).unwrap();
                        eprintln!("go_target_published_shapes direct={direct} link_only={link_only} multi_link={multi_link}");
                    }
                    if mode != "clean" {
                        let (blob, target_key): (i64, i64) = conn.query_row("SELECT blob_id,unit_key FROM code_units WHERE identifier='Target' AND in_declarations=1 LIMIT 1", [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
                        let other_key: i64 = conn.query_row("SELECT unit_key FROM code_units WHERE blob_id=?1 AND identifier='Other' AND in_declarations=1", [blob], |row| row.get(0)).unwrap();
                        let third_key: i64 = conn.query_row("SELECT unit_key FROM code_units WHERE blob_id=?1 AND identifier='Third' AND in_declarations=1", [blob], |row| row.get(0)).unwrap();
                        let (link_key, direct_key) = match mode {
                            "target_conflict" => (target_key, other_key),
                            "missing_route" => (other_key, third_key + 1000),
                            "unrelated_conflict" => (other_key, third_key),
                            _ => unreachable!(),
                        };
                        let semantic_key: i64 = conn.query_row("SELECT semantic.semantic_key FROM resolution_semantic_sites AS semantic JOIN source_native_declaration_bridges AS bridge ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site JOIN source_declaration_units AS link ON link.blob_id=bridge.blob_id AND link.declaration_id=bridge.declaration_id WHERE semantic.blob_id=?1 AND semantic.semantic_role='definition' AND link.unit_key=?2", params![blob, link_key], |row| row.get(0)).unwrap();
                        conn.execute("INSERT INTO resolution_definition_unit_crosswalks(blob_id,definition_semantic_key,unit_key,identity_digest) VALUES(?1,?2,?3,zeroblob(32)) ON CONFLICT(blob_id,definition_semantic_key) DO UPDATE SET unit_key=excluded.unit_key", params![blob,semantic_key,direct_key]).unwrap();
                    }
                    let violations: Vec<String> = conn.prepare("PRAGMA foreign_key_check").unwrap().query_map([], |row| row.get(0)).unwrap().map(Result::unwrap).collect();
                    assert!(violations.is_empty(), "{mode}: {violations:?}");
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_go_ready(context, &cancellation);
                let answer = operation
                    .go_hierarchy_definition_match(
                        &target,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                match mode {
                    "clean" | "unrelated_conflict" => assert!(
                        matches!(answer, GoHierarchyDefinitionMatch::Found(_)),
                        "{mode}: {answer:?}"
                    ),
                    _ => assert_eq!(answer, GoHierarchyDefinitionMatch::Unavailable, "{mode}"),
                }
                if mode == "unrelated_conflict" {
                    // The old full-file projection returned Unavailable for both targets.
                    let answer = operation
                        .go_hierarchy_definition_match(
                            &missing,
                            &cancellation,
                            &ResolutionSession::unbounded(),
                        )
                        .unwrap();
                    assert_eq!(answer, GoHierarchyDefinitionMatch::Missing);
                    let reverse = operation
                        .go_reverse_candidate_sites(&target, context, true, &[0; 32], &cancellation)
                        .unwrap();
                    assert!(
                        matches!(reverse, GoReverseCandidateOutcome::Ready(_)),
                        "target sites must survive the unrelated malformed definition"
                    );
                    let reverse_absent = operation
                        .go_reverse_candidate_sites(
                            &missing,
                            context,
                            true,
                            &[0; 32],
                            &cancellation,
                        )
                        .unwrap();
                    assert!(
                        matches!(
                            reverse_absent,
                            GoReverseCandidateOutcome::TargetUncovered(_)
                        ),
                        "absent target has no selected definition sites"
                    );
                }
                cancellation.cancel();
                let stopped = operation
                    .go_hierarchy_definition_match(
                        &target,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(
                    matches!(stopped, GoHierarchyDefinitionMatch::Stopped { .. }),
                    "{stopped:?}"
                );
            }

            // The same path selects a new published blob: a target from the first
            // view must be absent when that definition is removed from the file.
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; func Other() {}",
                "package provider; func Missing() {}",
                "package provider",
            ]);
            publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
            anchor_consumer(&fixture);
            let (old_state, _) =
                parsed_go_state(fixture._project_root.path(), GO_ROOT_CONSUMER_PATH, SOURCE);
            let old_target = selected_consumer_unit(
                old_state
                    .declarations
                    .iter()
                    .find(|unit| unit.identifier() == "Target")
                    .unwrap(),
            );
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let answer = operation
                .go_hierarchy_definition_match(
                    &old_target,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert_eq!(answer, GoHierarchyDefinitionMatch::Missing);
        }

        #[test]
        fn go_import_spec_does_not_refuse_hierarchy_or_reverse_targets() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::GoReverseCandidateOutcome;
            use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::GoHierarchyDefinitionMatch;

            let mut observed = Vec::new();
            for import in ["", "import \"example.test/root/provider\"\n"] {
                let source = format!(
                    "package consumer\n{import}type Runner interface {{ Run() error }}\ntype Worker struct{{}}\nfunc (Worker) Run() error {{ return nil }}\n"
                );
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    source.as_str(),
                    "package provider",
                    "package provider",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
                anchor_consumer(&fixture);
                let (state, _) =
                    parsed_go_state(fixture._project_root.path(), GO_ROOT_CONSUMER_PATH, &source);
                let cancellation = CancellationToken::new();
                let operation = fixture.open_go_ready(context, &cancellation);
                let mut shape = Vec::new();
                for name in ["Runner", "Worker.Run"] {
                    let unit = selected_consumer_unit(
                        state
                            .declarations
                            .iter()
                            .find(|unit| unit.short_name() == name)
                            .expect(name),
                    );
                    let hierarchy = operation
                        .go_hierarchy_definition_match(
                            &unit,
                            &cancellation,
                            &ResolutionSession::unbounded(),
                        )
                        .unwrap();
                    let reverse = operation
                        .go_reverse_candidate_sites(&unit, context, true, &[0; 32], &cancellation)
                        .unwrap();
                    shape.push((
                        matches!(hierarchy, GoHierarchyDefinitionMatch::Found(_)),
                        matches!(reverse, GoReverseCandidateOutcome::Ready(_)),
                    ));
                }
                observed.push(shape);
            }
            assert_eq!(observed[0], observed[1]);
            assert_eq!(observed[1], vec![(true, true), (true, true)]);
        }

        #[test]
        fn go_inline_interface_neighbor_reverse_target_must_cover_worker() {
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_reverse_rows::GoReverseCandidateOutcome;
            let source = "package consumer\ntype Outer struct { A, B interface { Run() error } }\ntype Worker struct{}\nfunc (Worker) Run() error { return nil }\n";
            let fixture = GoRootResolutionOperationFixture::with_sources([
                source,
                "package provider",
                "package provider",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/consumer");
            anchor_consumer(&fixture);
            let (state, _) =
                parsed_go_state(fixture._project_root.path(), GO_ROOT_CONSUMER_PATH, source);
            let worker = selected_consumer_unit(
                state
                    .declarations
                    .iter()
                    .find(|unit| unit.short_name() == "Worker.Run")
                    .expect("Worker.Run"),
            );
            let cancellation = CancellationToken::new();
            let operation = fixture.open_go_ready(context, &cancellation);
            let match_result = operation.go_hierarchy_definition_match(&worker, &cancellation, &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::unbounded()).unwrap();
            assert!(matches!(match_result, brokk_bifrost_store::analyzer::store::resolution_operation::native_units::GoHierarchyDefinitionMatch::Found(_)), "{match_result:?}");
            let result = operation
                .go_reverse_candidate_sites(&worker, context, true, &[0; 32], &cancellation)
                .unwrap();
            assert!(
                matches!(result, GoReverseCandidateOutcome::Ready(_)),
                "Worker reverse target must be covered"
            );
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_hierarchy_lookup_blobs_and_selection_coverage() {
            use brokk_bifrost_analysis::analyzer::resolution::fact_source::TypedFactPageVisitor;
            use brokk_bifrost_analysis::analyzer::resolution::model::{SemanticId, SharedNameId};
            use brokk_bifrost_store::analyzer::store::resolution::TypedFactRelation;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_context::GoHierarchySelectionCoverage;
            use rusqlite::params;

            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; type Target struct{}; type Wrap struct{ Target }; type Derived Target",
                "package provider; type Target struct{}; type I interface{ M() }",
                "package provider; type Other struct{ Target }; type J interface{ M() }",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            assert_eq!(
                operation
                    .go_hierarchy_selection_coverage(context, "go", &cancellation)
                    .unwrap(),
                GoHierarchySelectionCoverage::Workspace
            );
            let source = operation.ready.typed_source();
            for (relation, spelling, expected_paths) in [
                (
                    TypedFactRelation::UnderlyingTypeNameLookup,
                    "Target",
                    vec![GO_ROOT_CONSUMER_PATH],
                ),
                (
                    TypedFactRelation::EmbeddedTypeLookup,
                    "Target",
                    vec![GO_ROOT_CONSUMER_PATH, GO_ROOT_DECOY_PATH],
                ),
                (
                    TypedFactRelation::InterfaceMethodLookup,
                    "M",
                    vec![GO_ROOT_PROVIDER_PATH, GO_ROOT_DECOY_PATH],
                ),
            ] {
                let id: i64 = conn.query_row(
                    "SELECT lookup.identity_id FROM resolution_typed_fact_lookups lookup JOIN resolution_identities name ON name.id=lookup.identity_id WHERE lookup.relation=?1 AND name.spelling=?2 LIMIT 1",
                    params![relation.code(), spelling],
                    |row| row.get(0),
                ).unwrap();
                let name = SemanticId::shared_name(SharedNameId::interned(id));
                let mut found = Vec::new();
                let mut callback = |page: &[brokk_bifrost_store::analyzer::store::resolution_typed::GoLookupCandidate]| {
                    found.extend_from_slice(page);
                    Ok(true)
                };
                let mut visitor = TypedFactPageVisitor::new(&mut callback);
                let outcome = match relation {
                    TypedFactRelation::EmbeddedTypeLookup => source
                        .visit_go_embedded_type_candidate_pages(
                            &[name],
                            &cancellation,
                            &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::unbounded(),
                            &mut visitor,
                        ),
                    TypedFactRelation::UnderlyingTypeNameLookup => source
                        .visit_go_underlying_type_name_candidate_pages(
                            &[name],
                            &cancellation,
                            &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::unbounded(),
                            &mut visitor,
                        ),
                    TypedFactRelation::InterfaceMethodLookup => source
                        .visit_go_interface_method_candidate_pages(
                            &[name],
                            &cancellation,
                            &mut visitor,
                        ),
                    _ => unreachable!(),
                }
                .unwrap();
                assert!(outcome.is_exhausted());
                let mut expected = expected_paths
                    .into_iter()
                    .map(|path| {
                        conn.query_row(
                            "SELECT blob_id FROM temp.selected_resolution_mounts WHERE storage_language='go' AND persisted_relative_path=?1",
                            [path],
                            |row| row.get::<_, i64>(0),
                        ).unwrap()
                    })
                    .collect::<Vec<_>>();
                expected.sort_unstable();
                let mut actual = found.iter().map(|row| row.blob_id).collect::<Vec<_>>();
                actual.sort_unstable();
                assert_eq!(actual, expected, "{relation:?}");
                let keys = source
                    .go_lookup_read_keys(&[name], relation, &cancellation)
                    .unwrap()
                    .unwrap();
                assert_eq!(keys.len(), 1);
                assert_eq!(keys[0].relation, relation);
                assert_eq!(keys[0].name, name);
                assert_eq!(keys[0].identity_id, Some(id));
                assert_eq!(
                    keys[0].selection_fingerprint,
                    operation.ready.inventory.fingerprint()
                );
            }
            let missing = SemanticId::shared_name(SharedNameId::per_request(999));
            let missing_keys = source
                .go_lookup_read_keys(
                    &[missing],
                    TypedFactRelation::UnderlyingTypeNameLookup,
                    &cancellation,
                )
                .unwrap()
                .unwrap();
            assert_eq!(missing_keys.len(), 1);
            assert_eq!(missing_keys[0].identity_id, None);
            assert_eq!(
                missing_keys[0].selection_fingerprint,
                operation.ready.inventory.fingerprint()
            );
            let changed = GoRootResolutionOperationFixture::with_sources([
                "package consumer; type Target struct{}; type Wrap struct{ Target }; type Derived Target; type Added Target",
                "package provider; type Target struct{}; type I interface{ M() }",
                "package provider; type Other struct{ Target }; type J interface{ M() }",
            ]);
            let _changed_context =
                publish_go_root_fixture_context(&changed, "example.test/root/provider");
            let changed_operation = changed.open_ready(&cancellation);
            let changed_missing = changed_operation
                .ready
                .typed_source()
                .go_lookup_read_keys(
                    &[missing],
                    TypedFactRelation::UnderlyingTypeNameLookup,
                    &cancellation,
                )
                .unwrap()
                .unwrap();
            assert_ne!(
                missing_keys[0].selection_fingerprint, changed_missing[0].selection_fingerprint,
                "a changed selected blob must invalidate even a negative underlying-name read"
            );
            // Both relations use this same indexed membership statement; only
            // the relation literal differs.
            let pin =
                brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned(
                    "selected_typed_shared_membership",
                );
            let plan =
                brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::plan_rows(
                    conn, &pin,
                )
                .unwrap();
            assert!(
                plan.iter()
                    .any(|line| line.contains("resolution_typed_fact_lookups_identity")),
                "{plan:?}"
            );
            assert!(
                plan.iter()
                    .all(|line| !line.contains("SCAN resolution_typed_fact_lookups")),
                "{plan:?}"
            );
            let excluded = operation
                .mount_table()
                .mount_for_path("go", GO_ROOT_DECOY_PATH)
                .unwrap()
                .unwrap()
                .ordinal();
            conn.execute(
                "DELETE FROM temp.selected_resolution_scope_mounts WHERE mount_ordinal=?1",
                [excluded.get()],
            )
            .unwrap();
            assert_eq!(
                operation
                    .go_hierarchy_selection_coverage(context, "go", &cancellation)
                    .unwrap(),
                GoHierarchySelectionCoverage::Partial
            );
            let (ordinal, key): (u32, u32) = conn.query_row(
                "SELECT mount.mount_ordinal,semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_type_declarations declaration ON declaration.blob_id=mount.blob_id JOIN source_native_declaration_bridges bridge ON bridge.blob_id=declaration.blob_id AND bridge.declaration_id=declaration.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND declaration.name='Target'",
                [GO_ROOT_CONSUMER_PATH],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            let answer = operation.go_direct_subtypes(
                context,
                "go",
                SemanticId::local(ordinal, key),
                &cancellation,
                &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::unbounded(),
            ).unwrap();
            assert!(
                answer
                    .open_reasons
                    .contains(&"selection does not cover workspace"),
                "{answer:?}"
            );
            assert!(!answer.is_complete());
            assert_eq!(answer.read_keys.coverage.unwrap().context_id, context);
            assert!(
                answer
                    .read_keys
                    .names
                    .iter()
                    .any(|key| key.relation == TypedFactRelation::EmbeddedTypeLookup)
            );
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_selected_type_support_is_local_and_role_filtered() {
            use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoTypeSupport;
            use rusqlite::params;

            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; type Target struct{}; type Alias = Target",
                "package provider; type Other struct{}",
                "package provider; type Third struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let ordinal: u32 = conn.query_row(
                "SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1",
                [GO_ROOT_CONSUMER_PATH],
                |row| row.get(0),
            ).unwrap();
            {
                let name = "Target";
                let expected = GoTypeSupport::Supported;
                let key: u32 = conn.query_row(
                    "SELECT semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_native_declaration_bridges bridge ON bridge.blob_id=mount.blob_id LEFT JOIN source_go_type_declarations declaration ON declaration.blob_id=bridge.blob_id AND declaration.declaration_id=bridge.declaration_id LEFT JOIN source_go_aliases alias ON alias.blob_id=bridge.blob_id AND alias.declaration_id=bridge.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.mount_ordinal=?1 AND COALESCE(declaration.name,alias.name)=?2",
                    params![ordinal, name],
                    |row| row.get(0),
                ).unwrap();
                let definition = SemanticId::local(ordinal, key);
                assert_eq!(
                    operation
                        .go_type_supports(context, "go", definition, &cancellation)
                        .unwrap(),
                    expected
                );
                assert_eq!(
                    operation
                        .go_type_supports(context, "test", definition, &cancellation)
                        .unwrap(),
                    expected
                );
            }
        }

        #[test]
        #[brokk_bifrost_test_macros::hardwon(
            "#7509: a bridged Go interface alias (a grouped spec on master) skipped the typed interface proof and stayed Open"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_alias_type_support_uses_typed_interface_evidence_with_or_without_bridge() {
            use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoTypeSupport;
            use rusqlite::params;

            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; type Item struct{}; type Solo = interface { M() }; type ( Group = interface { M() } ); type Concrete = Item; type Empty = interface{}",
                "package provider; type Other struct{}",
                "package provider; type Third struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let mut definitions = std::collections::HashMap::new();
            for name in ["Solo", "Group", "Concrete", "Empty"] {
                let (ordinal, key): (u32, u32) = conn
                    .query_row(
                        "SELECT mount.mount_ordinal, semantic.semantic_key
                         FROM temp.selected_resolution_mounts mount
                         JOIN source_go_aliases alias ON alias.blob_id=mount.blob_id
                         JOIN source_native_declaration_bridges bridge
                           ON bridge.blob_id=alias.blob_id
                          AND bridge.declaration_id=alias.declaration_id
                         JOIN resolution_semantic_sites semantic
                           ON semantic.blob_id=bridge.blob_id
                          AND semantic.source_site=bridge.source_site
                          AND semantic.semantic_role='definition'
                         WHERE mount.persisted_relative_path=?1 AND alias.name=?2",
                        params![GO_ROOT_CONSUMER_PATH, name],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap();
                definitions.insert(name, SemanticId::local(ordinal, key));
            }
            for (name, expected) in [
                ("Solo", GoTypeSupport::Supported),
                ("Group", GoTypeSupport::Supported),
                ("Concrete", GoTypeSupport::Open),
                ("Empty", GoTypeSupport::Open),
            ] {
                assert_eq!(
                    operation
                        .go_type_supports(context, "go", definitions[name], &cancellation)
                        .unwrap(),
                    expected,
                    "{name}"
                );
            }
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            assert_eq!(
                operation
                    .go_type_supports(context, "go", definitions["Solo"], &cancelled)
                    .unwrap(),
                GoTypeSupport::Open
            );
            drop(operation);

            fixture.store.conn.execute_fixture(|conn| {
                // Model an already-published blob from the old producer, which
                // emitted this alias without a bridge. This store is isolated.
                conn.execute(
                    "DELETE FROM source_native_declaration_bridges
                     WHERE (blob_id, declaration_id) IN
                       (SELECT blob_id, declaration_id FROM source_go_aliases WHERE name='Group')",
                    [],
                )
                .unwrap();
            });
            let operation = fixture.open_ready(&cancellation);
            assert_eq!(
                operation
                    .go_type_supports(context, "go", definitions["Group"], &cancellation)
                    .unwrap(),
                GoTypeSupport::Supported,
                "old unbridged alias shape must keep its typed interface proof"
            );
        }

        #[test]
        #[brokk_bifrost_test_macros::hardwon(
            "#7509: sole-spec Go alias bridge missed its parser Field declaration"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_alias_bridge_reaches_its_selected_field_unit() {
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer\ntype Target struct{}\ntype Alias = Target\ntype (\n Grouped = Target\n Other = Target\n)\n",
                "package provider; type Other struct{}",
                "package provider; type Third struct{}",
            ]);
            let _context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let mut statement = conn
                .prepare(
                    "SELECT alias.name, declaration.declaration_id,
                        declaration.occurrence_id, declaration.name_occurrence_id,
                        (SELECT count(*) FROM source_declaration_units link
                          WHERE link.blob_id=declaration.blob_id
                            AND link.declaration_id=declaration.declaration_id),
                        (SELECT count(*) FROM source_native_declaration_bridges bridge
                          WHERE bridge.blob_id=declaration.blob_id
                            AND bridge.declaration_id=declaration.declaration_id)
                   FROM temp.selected_resolution_mounts mount
                   JOIN source_go_aliases alias ON alias.blob_id=mount.blob_id
                   JOIN source_declarations parser ON parser.blob_id=alias.blob_id
                    AND parser.declaration_id=alias.declaration_id
                   JOIN source_declarations declaration ON declaration.blob_id=parser.blob_id
                    AND declaration.name_occurrence_id=parser.name_occurrence_id
                  WHERE mount.persisted_relative_path=?1
                    AND alias.name IN ('Alias','Grouped','Other')
                  ORDER BY alias.name,declaration.declaration_id",
                )
                .unwrap();
            let rows = statement
                .query_map([GO_ROOT_CONSUMER_PATH], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            eprintln!("GO_ALIAS_OWNER_ROWS {rows:?}");

            let selected: Vec<(i64, String)> = conn
                .prepare(
                    "SELECT semantic.semantic_key,units.short_name
                   FROM temp.selected_resolution_mounts mount
                   JOIN resolution_fragment_interiors interior ON interior.blob_id=mount.blob_id
                    AND interior.producer_epoch=mount.producer_epoch
                    AND interior.interior_digest=mount.interior_digest
                    AND interior.publication_state='complete'
                   JOIN source_fact_manifests source ON source.blob_id=interior.blob_id
                    AND source.publication_state='complete'
                   JOIN source_go_aliases alias ON alias.blob_id=mount.blob_id
                   JOIN source_native_declaration_bridges bridge ON bridge.blob_id=alias.blob_id
                    AND bridge.declaration_id=alias.declaration_id
                   JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id
                    AND semantic.source_site=bridge.source_site
                    AND semantic.semantic_role='definition'
                   JOIN source_declaration_units link ON link.blob_id=bridge.blob_id
                    AND link.declaration_id=bridge.declaration_id
                   JOIN code_units units ON units.blob_id=link.blob_id
                    AND units.unit_key=link.unit_key
                  WHERE mount.persisted_relative_path=?1 AND alias.name='Alias'
                    AND units.in_declarations=1",
                )
                .unwrap()
                .query_map([GO_ROOT_CONSUMER_PATH], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            eprintln!("GO_ALIAS_SELECTED_UNITS {selected:?}");
            assert_eq!(
                selected.len(),
                1,
                "selected alias definition must reach its Field unit: {selected:?}"
            );
            assert_eq!(selected[0].1, "_module_.Alias");

            for name in ["Alias", "Grouped", "Other"] {
                let owned = rows.iter().filter(|row| row.0 == name).collect::<Vec<_>>();
                assert_eq!(owned.len(), 1, "{name}: {rows:?}");
                assert_eq!((owned[0].4, owned[0].5), (1, 1), "{name}: {rows:?}");
            }
        }

        fn go_hierarchy_store() -> (GoRootResolutionOperationFixture, i64) {
            use rusqlite::params;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import p \"example.test/root/provider\"; type Wrap struct{p.Base}; type Mix struct{p.Base;p.Other}; type Mid struct{p.Base}; type Leaf struct{Mid}; type J interface{p.I}; type J2 interface{M()}; type SJ struct{J2}; type Alias = interface{M()}; type OtherAlias = interface{X()}; type SA struct{}; func (SA) M(){}",
                "package provider; type Base struct{}; func (Base) M(){}; type Other struct{}; func (Other) N(){}; type I interface{M()}; type I2 interface{M();N()}; type Any interface{}",
                "package provider; type Other struct{}; type Jtest interface{M()}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                conn.execute(
                    "UPDATE go_context_publications SET complete=1 WHERE context_id=?1",
                    [context],
                )
                .unwrap();
                conn.execute(
                    "UPDATE go_package_instances SET complete=1 WHERE context_id=?1",
                    [context],
                )
                .unwrap();
                conn.execute(
                    "UPDATE go_package_imports SET complete=1 WHERE context_id=?1",
                    [context],
                )
                .unwrap();
                conn.execute(
                    "UPDATE go_package_files SET source_role='test' WHERE package_id=(SELECT package_id FROM go_package_instances WHERE context_id=?1 AND tool_import_path='example.test/root/other/provider') AND rel_path=?2",
                    params![context, GO_ROOT_DECOY_PATH],
                ).unwrap();
                conn.execute(
                    "UPDATE go_package_instances SET for_test='example.test/root/other/provider' WHERE context_id=?1 AND tool_import_path='example.test/root/other/provider'",
                    [context],
                ).unwrap();
            });
            (fixture, context)
        }

        fn go_hierarchy_declaration(
            conn: &rusqlite::Connection,
            path: &str,
            name: &str,
        ) -> brokk_bifrost_analysis::analyzer::resolution::model::SemanticId {
            use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
            use rusqlite::params;
            let (ordinal, key): (u32, u32) = conn.query_row(
                "SELECT mount.mount_ordinal,semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_type_declarations declaration ON declaration.blob_id=mount.blob_id JOIN source_native_declaration_bridges bridge ON bridge.blob_id=declaration.blob_id AND bridge.declaration_id=declaration.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND declaration.name=?2",
                params![path, name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            SemanticId::local(ordinal, key)
        }

        #[test]
        #[hardwon(
            "#22564: a package alias or literal owner masked a function-local alias, so hierarchy for I was complete without D"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test-only context publication"
        )]
        fn go_local_alias_opens_hierarchy_even_with_matching_package_alias() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            for (declarations, local) in [
                (
                    "type B = W; func f() { type A = W; type D struct{ A }; var _ I = D{} }",
                    true,
                ),
                (
                    "type B = W; func f() { type A = W; type D A; var _ I = D{} }",
                    true,
                ),
                (
                    "type E struct{ W }; func f(){ type A = struct{ W }; type D A; var _ I = D{} }",
                    true,
                ),
                (
                    "type J interface{ I }; func f(){ type A = interface{ I }; type D struct{ A }; var _ I = D{} }",
                    true,
                ),
                ("type A = W; type D struct{ A }; var _ I = D{}", false),
                ("type B = W; type D struct{ B }; var _ I = D{}", false),
            ] {
                let source = format!(
                    "package provider; type I interface{{ Run() }}; type T struct{{}}; func (T) Run() {{}}; type W struct{{ T }}; {declarations}"
                );
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer",
                    &source,
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancel = CancellationToken::new();
                let operation = fixture.open_ready(&cancel);
                let conn = operation.ready.inventory.connection();
                let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
                let answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancel,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                let wrapper = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W");
                assert!(
                    answer.edges.contains(&wrapper),
                    "{declarations}: {answer:?}"
                );
                if local {
                    assert!(!answer.is_complete(), "{declarations}: {answer:?}");
                    assert!(
                        answer
                            .open_reasons
                            .contains(&"local type alias coverage is incomplete"),
                        "{declarations}: {answer:?}"
                    );
                } else {
                    let derived = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D");
                    assert!(
                        answer.is_complete() && answer.edges.contains(&derived),
                        "{answer:?}"
                    );
                }
            }
        }

        #[test]
        #[hardwon("#21422: defined copies of embedded wrappers retain promoted method candidates")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_defined_wrapper_is_a_hierarchy_candidate() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type I interface { Run() }; type T struct{}; func (T) Run() {}; type W struct { T }; type D W; type D2 D; type S struct { D }; type N T",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancel = CancellationToken::new();
            let operation = fixture.open_ready(&cancel);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let derived = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D");
            let wrapper = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W");
            let probe = brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe::arm();
            let (descendants, kind_count) = operation
                .go_discover_embedding_subtypes_for_test(
                    context,
                    "go",
                    &[wrapper],
                    &cancel,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            let (coverage, visited) = probe.snapshot();
            assert_eq!(coverage, 1, "{visited:?}");
            assert!(probe.batches() >= 1, "{visited:?}");
            assert_eq!(
                probe.literal_reads(),
                0,
                "named types must not scan literal owners"
            );
            assert_eq!(kind_count, descendants.len(), "{descendants:?}");
            assert_eq!(
                visited
                    .iter()
                    .copied()
                    .collect::<std::collections::HashSet<_>>()
                    .len(),
                visited.len()
            );
            drop(probe);
            let direct = operation
                .go_embedding_subtypes_for_test(
                    context,
                    "go",
                    wrapper,
                    &cancel,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                !direct.edges.contains(&derived),
                "defined copies are candidates, not embedding edges: {direct:?}"
            );
            let subtype = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancel,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            let derived2 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D2");
            let nonpromoting = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "N");
            let embedding = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "S");
            assert!(subtype.edges.contains(&embedding), "{subtype:?}");
            assert!(subtype.edges.contains(&derived), "{subtype:?}");
            assert!(subtype.edges.contains(&derived2), "{subtype:?}");
            assert!(!subtype.edges.contains(&nonpromoting), "{subtype:?}");
        }

        #[test]
        #[hardwon("#21422: indexed underlying lookup scales with a single-file defined-type chain")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test-only query work measurement"
        )]
        fn go_underlying_chain_index_work_is_linear() {
            use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;
            use rusqlite::{StatementStatus, params};
            let mut totals = Vec::new();
            for count in [40usize, 80] {
                let mut source = String::from("package provider; type T0 struct{};");
                for i in 1..=count {
                    source.push_str(&format!(" type T{i} T{};", i - 1));
                }
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer",
                    &source,
                    "package provider; type Other struct{}",
                ]);
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let mount: u32 = conn.query_row("SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1", [GO_ROOT_PROVIDER_PATH], |row| row.get(0)).unwrap();
                let references_sql = pinned("go_underlying_reference_keys").sql;
                let owners_sql = pinned("go_underlying_owners_for_reference").sql;
                let mut steps = 0i64;
                for i in 0..count {
                    let spelling = format!("T{i}");
                    let identity: i64 = conn.query_row("SELECT DISTINCT r.identity_id FROM temp.selected_resolution_mounts m JOIN resolution_reference_lookup_identities r ON r.blob_id=m.blob_id JOIN resolution_identities id ON id.id=r.identity_id WHERE m.mount_ordinal=?1 AND id.spelling=?2", params![mount,spelling], |row| row.get(0)).unwrap();
                    let mut references = conn.prepare(&references_sql).unwrap();
                    let keys = references
                        .query_map(params![mount, identity, -1, 64], |row| row.get::<_, u32>(0))
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    assert_eq!(references.get_status(StatementStatus::Sort), 0);
                    assert_eq!(references.get_status(StatementStatus::FullscanStep), 0);
                    steps += i64::from(references.get_status(StatementStatus::VmStep));
                    let mut owners = 0;
                    for reference in keys {
                        let mut statement = conn.prepare(&owners_sql).unwrap();
                        let rows = statement
                            .query_map(params![mount, reference, -1, -1, 64], |row| {
                                row.get::<_, u32>(1)
                            })
                            .unwrap()
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .unwrap();
                        owners += rows.len();
                        assert_eq!(statement.get_status(StatementStatus::Sort), 0);
                        assert_eq!(statement.get_status(StatementStatus::FullscanStep), 0);
                        steps += i64::from(statement.get_status(StatementStatus::VmStep));
                    }
                    assert_eq!(owners, 1, "{spelling}");
                }
                eprintln!("underlying chain count={count} vm_steps={steps}");
                totals.push(steps);
            }
            assert!(totals[1] <= totals[0] * 23 / 10, "{totals:?}");
        }

        #[test]
        #[hardwon(
            "#21422: mid-wave budget exhaustion retains positive edges and marks the suffix open"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_later_budget_stop_preserves_early_hierarchy_edges() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoStrictPositiveStopProbe;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type I interface { Run() }; type T struct{}; func (T) Run() {}; type W1 struct { T }; type W2 struct { T }; type W3 struct { T }",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let interface = go_hierarchy_declaration(
                operation.ready.inventory.connection(),
                GO_ROOT_PROVIDER_PATH,
                "I",
            );
            let baseline = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(baseline.edges.len() >= 3, "{baseline:?}");
            let probe = GoStrictPositiveStopProbe::arm_after(2);
            let stopped = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(probe.fired_limit().is_some());
            assert!(!stopped.is_complete(), "{stopped:?}");
            assert!(stopped.edges.len() >= 2, "{stopped:?}");
            for edge in &baseline.edges {
                assert!(
                    stopped.edges.contains(edge) || stopped.open.contains(edge),
                    "wave suffix lost {edge:?}: {stopped:?}"
                );
            }
            assert!(
                stopped
                    .edges
                    .iter()
                    .all(|edge| baseline.edges.contains(edge)),
                "{stopped:?}"
            );
        }

        #[test]
        #[hardwon("#21422: wide embedding frontiers batch declaration reads")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_wide_embedding_frontier_batches_declarations() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let mut source = String::from("package provider; type T struct{};");
            for index in 0..20 {
                source.push_str(&format!(" type W{index} struct{{ T }};"));
            }
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                &source,
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancel = CancellationToken::new();
            let operation = fixture.open_ready(&cancel);
            let target = go_hierarchy_declaration(
                operation.ready.inventory.connection(),
                GO_ROOT_PROVIDER_PATH,
                "T",
            );
            let probe = brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe::arm();
            let (descendants, _) = operation
                .go_discover_embedding_subtypes_for_test(
                    context,
                    "go",
                    &[target],
                    &cancel,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert_eq!(descendants.len(), 20, "{descendants:?}");
            assert_eq!(
                probe.batches(),
                2,
                "one batch for seed, one for all siblings"
            );
            assert_eq!(probe.snapshot().0, 1);
        }

        #[test]
        #[hardwon(
            "#21422: cancelled selected reads retain already confirmed Go underlying candidates"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_underlying_selected_read_cancellation_keeps_confirmed_candidates() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type W struct{}; type D1 W; type D2 W",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancel = CancellationToken::new();
            let operation = fixture.open_ready(&cancel);
            let wrapper = go_hierarchy_declaration(
                operation.ready.inventory.connection(),
                GO_ROOT_PROVIDER_PATH,
                "W",
            );
            let probe = brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe::arm();
            probe.cancel_on_reference(2, &cancel);
            let (copies, reasons) = operation
                .go_defined_type_copies_for_test(
                    context,
                    wrapper,
                    "W",
                    &cancel,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(cancel.is_cancelled());
            assert!(!copies.is_empty(), "{copies:?}, {reasons:?}");
            assert!(
                reasons.contains(&"underlying type reference was cancelled"),
                "{reasons:?}"
            );
            drop(probe);
            drop(operation);
            let cancel = CancellationToken::new();
            let operation = fixture.open_ready(&cancel);
            let probe = brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe::arm();
            probe.cancel_on_reference(2, &cancel);
            let (descendants, _) = operation
                .go_discover_embedding_subtypes_for_test(
                    context,
                    "go",
                    &[wrapper],
                    &cancel,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(cancel.is_cancelled());
            assert!(
                !descendants.is_empty(),
                "confirmed candidates must survive cancellation"
            );
        }

        #[test]
        #[hardwon("#21422: source-role cancellation preserves confirmed hierarchy edges")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_underlying_source_role_cancellation_preserves_confirmed_edges() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::{
                GoEmbeddingDiscoveryProbe, go_hierarchy_reasons_have_terminal_stop,
            };
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import p \"example.test/root/provider\"; type D2 p.T",
                "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type Early struct{ T }; type D1 T",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let early = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Early");
            let baseline = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(baseline.edges.contains(&early), "{early:?} {baseline:?}");
            let selected = operation.go_selected_read_cancellation_for_test();
            let probe = GoEmbeddingDiscoveryProbe::arm();
            probe.cancel_on_source_role(2, &selected);
            let result = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(selected.is_cancelled());
            assert!(!result.edges.is_empty(), "{early:?} {result:?}");
            assert!(
                result
                    .edges
                    .iter()
                    .all(|edge| baseline.edges.contains(edge)),
                "{result:?}"
            );
            assert!(!result.is_complete(), "{result:?}");
            assert!(go_hierarchy_reasons_have_terminal_stop(
                &result.open_reasons
            ));
        }

        #[test]
        #[hardwon("#21422: forward-role cancellation preserves confirmed hierarchy edges")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_forward_source_role_cancellation_preserves_confirmed_edges() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::{
                GoEmbeddingDiscoveryProbe, go_hierarchy_reasons_have_terminal_stop,
            };
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type T struct{}; type Early struct{ T }; type Later struct{ T }",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let target = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "T");
            let early = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Early");
            let selected = operation.go_selected_read_cancellation_for_test();
            let probe = GoEmbeddingDiscoveryProbe::arm();
            probe.cancel_on_forward_role(2, &selected);
            let result = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    target,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(selected.is_cancelled());
            assert!(result.edges.contains(&early), "{result:?}");
            assert!(!result.is_complete(), "{result:?}");
            assert!(go_hierarchy_reasons_have_terminal_stop(
                &result.open_reasons
            ));
        }

        #[test]
        #[hardwon("#21422: same-file underlying row discovery obeys the session lookahead")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_same_file_underlying_rows_respect_session_limit() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::{
                GoEmbeddingDiscoveryProbe, go_hierarchy_reasons_have_terminal_stop,
            };
            let mut provider = String::from(
                "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type W struct{ T };",
            );
            for index in 1..=32 {
                provider.push_str(&format!(" type D{index:02} W;"));
            }
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                &provider,
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let target = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W");
            let expected = (1..=32)
                .map(|index| {
                    go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, &format!("D{index:02}"))
                })
                .collect::<Vec<_>>();
            let probe = GoEmbeddingDiscoveryProbe::arm();
            let (descendants, reasons) = operation
                .go_embedding_discovery_with_reasons_for_test(
                    context,
                    "go",
                    &[target],
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(reasons.is_empty(), "{reasons:?}");
            for declaration in &expected {
                assert!(descendants.contains(declaration), "{descendants:?}");
            }
            assert_eq!(probe.underlying_rows(), 32);
            drop(probe);

            let probe = GoEmbeddingDiscoveryProbe::arm();
            let session = ResolutionSession::bounded_with_total_work(
                brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget {
                    max_targets: 128,
                    max_summary_expansions: 128,
                    ..Default::default()
                },
                16,
                Some(&cancellation),
            );
            let (_, reasons) = operation
                .go_embedding_discovery_with_reasons_for_test(
                    context,
                    "go",
                    &[target],
                    &cancellation,
                    &session,
                )
                .unwrap();
            assert!(go_hierarchy_reasons_have_terminal_stop(&reasons));
            assert!(
                probe.underlying_limit() < 32,
                "{}",
                probe.underlying_limit()
            );
            assert!(
                probe.underlying_max_rows() > 0,
                "steps={} limit={} stop={:?}",
                session.scope_step_calls(),
                probe.underlying_limit(),
                session.current_stop()
            );
            assert!(probe.underlying_max_rows() <= probe.underlying_limit());
        }

        #[test]
        #[hardwon("#21422: dense and sparse underlying references are keyset bounded")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test-only query work measurement"
        )]
        fn go_underlying_dense_and_sparse_scaling_is_bounded() {
            use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::{
                GoEmbeddingDiscoveryProbe, go_hierarchy_reasons_have_terminal_stop,
            };
            use rusqlite::{StatementStatus, params};

            fn observe(
                source: &str,
                expected: &[String],
                sparse_references: usize,
            ) -> (i64, i64, usize, usize) {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer",
                    source,
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                if sparse_references > 0 {
                    fixture.store.conn.execute_fixture(move |conn| {
                        let (blob, identity): (i64, i64) = conn.query_row("SELECT reference.blob_id,reference.identity_id FROM resolution_reference_lookup_identities reference JOIN resolution_identities identity ON identity.id=reference.identity_id JOIN blobs ON blobs.id=reference.blob_id JOIN workspace_file_versions versions ON versions.blob_oid=blobs.blob_oid AND versions.valid_until IS NULL WHERE versions.rel_path=?1 AND identity.spelling='W' LIMIT 1", [GO_ROOT_PROVIDER_PATH], |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
                        let first: i64 = conn.query_row("SELECT COALESCE(max(semantic_key),-1)+1 FROM resolution_reference_lookup_identities WHERE blob_id=?1", [blob], |row| row.get(0)).unwrap();
                        for index in 0..sparse_references {
                            conn.execute("INSERT INTO resolution_reference_lookup_identities(blob_id,semantic_key,identity_id) VALUES(?1,?2,?3)", params![blob, first + index as i64, identity]).unwrap();
                        }
                    });
                }
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let target = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W");
                let (descendants, reasons) = operation
                    .go_embedding_discovery_with_reasons_for_test(
                        context,
                        "go",
                        &[target],
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(
                    reasons
                        .iter()
                        .all(|reason| *reason == "alias inverse closure exceeded its budget"),
                    "{reasons:?}"
                );
                for name in expected {
                    let declaration = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, name);
                    assert!(
                        descendants.contains(&declaration),
                        "{name}: {descendants:?}"
                    );
                }
                let mount: u32 = conn.query_row("SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1", [GO_ROOT_PROVIDER_PATH], |row| row.get(0)).unwrap();
                let identity: i64 = conn.query_row("SELECT reference.identity_id FROM temp.selected_resolution_mounts mount JOIN resolution_reference_lookup_identities reference ON reference.blob_id=mount.blob_id JOIN resolution_identities identity ON identity.id=reference.identity_id WHERE mount.mount_ordinal=?1 AND identity.spelling='W' GROUP BY reference.identity_id ORDER BY count(*) DESC LIMIT 1", [mount], |row| row.get(0)).unwrap();
                let references_sql = pinned("go_underlying_reference_keys").sql;
                let owners_sql = pinned("go_underlying_owners_for_reference").sql;
                let mut references = conn.prepare(&references_sql).unwrap();
                let keys = references
                    .query_map(params![mount, identity, -1, 8], |row| row.get::<_, u32>(0))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(keys.len(), 8);
                assert_eq!(references.get_status(StatementStatus::Sort), 0);
                let reference_vm = i64::from(references.get_status(StatementStatus::VmStep));
                let mut owners = conn.prepare(&owners_sql).unwrap();
                let _ = owners
                    .query_map(params![mount, keys[0], -1, -1, 8], |row| {
                        row.get::<_, u32>(1)
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(owners.get_status(StatementStatus::Sort), 0);
                let owner_vm = i64::from(owners.get_status(StatementStatus::VmStep));
                drop(owners);
                drop(references);

                let probe = GoEmbeddingDiscoveryProbe::arm();
                let session = ResolutionSession::bounded_with_total_work(
                    ReceiverAnalysisBudget {
                        max_targets: 128,
                        max_summary_expansions: 128,
                        ..Default::default()
                    },
                    24,
                    Some(&cancellation),
                );
                let (_, reasons) = operation
                    .go_embedding_discovery_with_reasons_for_test(
                        context,
                        "go",
                        &[target],
                        &cancellation,
                        &session,
                    )
                    .unwrap();
                assert!(go_hierarchy_reasons_have_terminal_stop(&reasons));
                assert!(session.scope_step_calls() <= 25);
                assert!(probe.underlying_limit() <= 64);
                assert!(probe.underlying_max_rows() <= probe.underlying_limit().max(1));
                (
                    reference_vm,
                    owner_vm,
                    session.scope_step_calls(),
                    probe.underlying_limit(),
                )
            }

            for sparse in [false, true] {
                let mut measurements = Vec::new();
                for count in [20usize, 200] {
                    let mut source = String::from(
                        "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type W struct{ T };",
                    );
                    let mut expected = Vec::new();
                    if sparse {
                        for index in 0..count {
                            source.push_str(&format!(" var v{index:03} W;"));
                        }
                        source.push_str(" type Late W;");
                        expected.push("Late".to_owned());
                    } else {
                        for index in 0..count {
                            let name = format!("D{index:03}");
                            source.push_str(&format!(" type {name} W;"));
                            expected.push(name);
                        }
                    }
                    let measured = observe(&source, &expected, if sparse { count } else { 0 });
                    eprintln!(
                        "underlying scaling sparse={sparse} count={count} reference_vm={} owner_vm={} bounded_steps={} page_limit={}",
                        measured.0, measured.1, measured.2, measured.3
                    );
                    measurements.push(measured);
                }
                assert!(
                    measurements[1].0 <= measurements[0].0 + 8,
                    "{sparse}: {measurements:?}"
                );
                assert!(
                    measurements[1].1 <= measurements[0].1 + 8,
                    "{sparse}: {measurements:?}"
                );
                assert!(
                    measurements[1].2 <= measurements[0].2 + 1,
                    "{sparse}: {measurements:?}"
                );
            }
        }

        #[test]
        #[hardwon("#21422: parenthesized literal-owner work scales with reached edges")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test-only query work measurement"
        )]
        fn go_parenthesized_literal_owner_scaling_is_linear() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe;
            use rusqlite::{StatementStatus, params};

            fn observe(count: usize) -> (usize, i64) {
                let mut source = String::from(
                    "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {};",
                );
                for index in 0..200 {
                    source.push_str(&format!(
                        " type Noise{index:03} struct{{}}; type NoiseAlias{index:03} = Noise{index:03};"
                    ));
                }
                for index in 1..=count {
                    source.push_str(&format!(" type D{index:02} (struct {{ T }});"));
                }
                let decoy = "package provider; type Decoy00 struct{}; type Decoy01 struct{}; type DecoyAlias = Decoy00";
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer",
                    &source,
                    decoy,
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
                let probe = GoEmbeddingDiscoveryProbe::arm();
                let answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(answer.is_complete(), "count={count}: {answer:?}");
                for index in 1..=count {
                    let name = format!("D{index:02}");
                    let derived = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, &name);
                    assert!(answer.edges.contains(&derived), "{name}: {answer:?}");
                }
                let mount: u32 = conn.query_row("SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1", [GO_ROOT_PROVIDER_PATH], |row| row.get(0)).unwrap();
                let (parent_type, child_type): (i64, i64) = conn.query_row("SELECT declaration.type_id,child.child_id FROM temp.selected_resolution_mounts mount JOIN source_go_type_declarations declaration ON declaration.blob_id=mount.blob_id AND declaration.name='D01' JOIN source_go_type_children child ON child.blob_id=declaration.blob_id AND child.type_id=declaration.type_id AND child.ordinal=0 WHERE mount.mount_ordinal=?1", [mount], |row| Ok((row.get(0)?,row.get(1)?))).unwrap();
                let parents_sql = pinned("go_parenthesized_parent_types").sql;
                let owners_sql = pinned("go_type_declaration_owners_for_type_id").sql;
                let mut parents = conn.prepare(&parents_sql).unwrap();
                let parent_rows = parents
                    .query_map(params![mount, child_type, -1, -1, 64], |row| {
                        row.get::<_, i64>(0)
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert_eq!(parent_rows, vec![parent_type]);
                assert_eq!(parents.get_status(StatementStatus::Sort), 0);
                let parent_vm = i64::from(parents.get_status(StatementStatus::VmStep));
                let mut owners = conn.prepare(&owners_sql).unwrap();
                let owner_rows = owners
                    .query_map(params![mount, parent_type, -1, 64], |row| {
                        row.get::<_, i64>(0)
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                assert!(!owner_rows.is_empty());
                assert_eq!(owners.get_status(StatementStatus::Sort), 0);
                let owner_vm = i64::from(owners.get_status(StatementStatus::VmStep));
                (probe.literal_work(), parent_vm + owner_vm)
            }

            let small = observe(8);
            let large = observe(16);
            eprintln!("literal scaling small={small:?} large={large:?}");
            assert!(large.0 > small.0, "{small:?} {large:?}");
            assert!(large.0 <= small.0 * 3, "{small:?} {large:?}");
        }

        #[test]
        #[hardwon(
            "#21422: completed mount alias head scans are reused across targets in one hierarchy walk"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_alias_head_cache_reuses_mount_scan_across_chain_targets() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe;

            fn observe(count: usize) -> usize {
                let mut source = String::from(
                    "package provider; type I interface { Run() }; type T struct{}; func (T) Run() {}; type W struct { T }",
                );
                let mut prev = String::from("W");
                for i in 0..count {
                    source.push_str(&format!("; type A{i} = {prev}; type D{i} A{i}"));
                    prev = format!("D{i}");
                }
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer",
                    &source,
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
                let probe = GoEmbeddingDiscoveryProbe::arm();
                let answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(answer.is_complete(), "{answer:?}");
                for i in 0..count {
                    let derived =
                        go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, &format!("D{i}"));
                    assert!(answer.edges.contains(&derived), "missing D{i}: {answer:?}");
                }
                probe.alias_head_reads()
            }

            let small = observe(20);
            let large = observe(40);
            eprintln!("alias chain head reads small={small} large={large}");
            assert_eq!(small, 20, "each alias in the mount should be scanned once");
            assert_eq!(large, 40, "each alias in the mount should be scanned once");
        }

        #[test]
        #[hardwon("#21422: deep unrelated aliases reuse one mount scan without opening results")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_deep_unrelated_alias_cache_scales_with_mount_aliases() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe;

            fn observe(chain_len: usize, deep_aliases: usize) -> usize {
                let mut source = String::from(
                    "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type Base struct{ T }; type A0 = Base; type D0 A0; type Other struct{};",
                );
                let mut previous = String::from("D0");
                for index in 1..=chain_len {
                    source.push_str(&format!(" type D{index} {previous};"));
                    previous = format!("D{index}");
                }
                for index in 0..deep_aliases {
                    source.push_str(&format!(
                        " type U{index} = {}Other{};",
                        "(".repeat(36),
                        ")".repeat(36)
                    ));
                }
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer",
                    &source,
                    "package provider; type Decoy struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
                let probe = GoEmbeddingDiscoveryProbe::arm();
                let answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(answer.is_complete(), "{answer:?}");
                for index in 1..=chain_len {
                    let derived =
                        go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, &format!("D{index}"));
                    assert!(
                        answer.edges.contains(&derived),
                        "missing D{index}: {answer:?}"
                    );
                }
                probe.alias_head_reads()
            }

            let short = observe(3, 20);
            let long = observe(6, 40);
            let long_same_aliases = observe(6, 20);
            eprintln!(
                "deep alias cache short={short} long={long} long_same_aliases={long_same_aliases}"
            );
            assert_eq!(short, 20 * 37 + 1);
            assert_eq!(long, 40 * 37 + 1);
            assert_eq!(long_same_aliases, short);
        }

        #[test]
        #[hardwon("#21422: alias depth 32 is named and depth 33 is deep and incomplete")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_alias_depth_32_and_33_boundary_is_exact() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe;
            for depth in [32usize, 33] {
                let consumer = format!(
                    "package consumer; import p \"example.test/root/provider\"; type A = {}p.Base{}; type D struct{{ A }}",
                    "(".repeat(depth),
                    ")".repeat(depth)
                );
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    &consumer,
                    "package provider; type Base struct{}; type Other struct{}",
                    "package provider; type Decoy struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let base = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Base");
                let derived = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "D");
                let probe = GoEmbeddingDiscoveryProbe::arm();
                let answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        base,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert_eq!(probe.alias_head_reads(), depth + 1);
                if depth == 32 {
                    assert!(answer.edges.contains(&derived), "{answer:?}");
                    assert!(answer.is_complete(), "{answer:?}");
                } else {
                    assert!(!answer.edges.contains(&derived), "{answer:?}");
                    assert!(!answer.is_complete(), "{answer:?}");
                    assert!(
                        answer
                            .open_reasons
                            .contains(&"alias target head exceeded its depth limit")
                    );
                }
            }
        }

        #[test]
        #[hardwon("#21422: deep alias stops never cache partial mount heads")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_deep_alias_stops_do_not_cache_partial_mounts() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::{
                GoEmbeddingDiscoveryProbe, go_hierarchy_reasons_have_terminal_stop,
            };
            let consumer = format!(
                "package consumer; import p \"example.test/root/provider\"; type A = p.Base; type D struct{{ A }}; type Deep = {}p.Other{}",
                "(".repeat(36),
                ")".repeat(36)
            );
            let fixture = GoRootResolutionOperationFixture::with_sources([
                &consumer,
                "package provider; type Base struct{}; type Other struct{}",
                "package provider; type Decoy struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let store_cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&store_cancellation);
            let cancellation = CancellationToken::new();
            let conn = operation.ready.inventory.connection();
            let base = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Base");
            let selected = operation.go_selected_read_cancellation_for_test();
            let probe = GoEmbeddingDiscoveryProbe::arm();
            probe.cancel_on_alias_head(10, &selected);
            let stopped = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    base,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(selected.is_cancelled());
            assert!(!cancellation.is_cancelled());
            assert!(!stopped.is_complete(), "{stopped:?}");
            assert!(go_hierarchy_reasons_have_terminal_stop(
                &stopped.open_reasons
            ));
            assert_eq!(probe.alias_head_reads(), 10);
            drop(probe);
            drop(operation);

            let operation = fixture.open_ready(&CancellationToken::new());
            let conn = operation.ready.inventory.connection();
            let base = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Base");
            let derived = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "D");
            let probe = GoEmbeddingDiscoveryProbe::arm();
            let healthy = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    base,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(healthy.edges.contains(&derived), "{healthy:?}");
            assert!(healthy.is_complete(), "{healthy:?}");
            assert_eq!(probe.alias_head_reads(), 38);
            drop(probe);

            let session = ResolutionSession::bounded_with_total_work(
                Default::default(),
                10,
                Some(&cancellation),
            );
            let stopped = operation
                .go_direct_subtypes(context, "go", base, &cancellation, &session)
                .unwrap();
            assert!(session.is_stopped());
            assert!(!stopped.is_complete(), "{stopped:?}");
            assert!(go_hierarchy_reasons_have_terminal_stop(
                &stopped.open_reasons
            ));
            let probe = GoEmbeddingDiscoveryProbe::arm();
            let healthy = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    base,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(healthy.edges.contains(&derived), "{healthy:?}");
            assert!(healthy.is_complete(), "{healthy:?}");
            assert_eq!(probe.alias_head_reads(), 38);
        }

        #[test]
        #[hardwon("#21422: complete function aliases are nonnamed while opaque aliases open")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_function_and_opaque_alias_classification_is_exact() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            for (declaration, expected_complete, expected_edge, expected_reason) in [
                (
                    "type Fn = func(int) int; type A = p.Base; type D struct{ A }",
                    true,
                    true,
                    None,
                ),
                (
                    "type A = p.Base; type D struct{ A }",
                    false,
                    true,
                    Some("alias target has opaque or unsupported shape"),
                ),
            ] {
                let consumer = format!(
                    "package consumer; import p \"example.test/root/provider\"; {declaration}"
                );
                let opaque_peer = if expected_complete {
                    "package provider; type Decoy struct{}"
                } else {
                    "package consumer; type B = p.Base; type X struct{ B }; type W = Other; type Y struct{ W }"
                };
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    &consumer,
                    "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type Base struct{}; type Other struct{}",
                    opaque_peer,
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                if !expected_complete {
                    fixture.store.conn.execute_fixture(|conn| {
                        conn.execute("UPDATE source_go_types SET kind=14,child1=NULL,child2=NULL WHERE (blob_id,type_id) IN (SELECT alias.blob_id,alias.target_type_id FROM source_go_aliases alias JOIN blobs ON blobs.id=alias.blob_id JOIN workspace_file_versions versions ON versions.blob_oid=blobs.blob_oid AND versions.valid_until IS NULL WHERE versions.rel_path='other/provider/item.go' AND alias.name='W')", []).unwrap();
                    });
                }
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let base = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Base");
                let derived = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "D");
                let answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        base,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                if !expected_complete {
                    let rows = conn
                        .prepare("SELECT mount.persisted_relative_path,alias.name,alias.target_type_id,ty.kind,semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_aliases alias ON alias.blob_id=mount.blob_id LEFT JOIN source_go_types ty ON ty.blob_id=alias.blob_id AND ty.type_id=alias.target_type_id LEFT JOIN source_native_declaration_bridges bridge ON bridge.blob_id=alias.blob_id AND bridge.declaration_id=alias.declaration_id LEFT JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' ORDER BY 1,2")
                        .unwrap()
                        .query_map([], |row| {
                            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, Option<i64>>(2)?, row.get::<_, Option<i64>>(3)?, row.get::<_, Option<u32>>(4)?))
                        })
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    eprintln!("opaque mount rows: {rows:?}");
                }
                assert_eq!(answer.is_complete(), expected_complete, "{answer:?}");
                assert_eq!(answer.edges.contains(&derived), expected_edge, "{answer:?}");
                if let Some(reason) = expected_reason {
                    assert!(answer.open_reasons.contains(&reason), "{answer:?}");
                }
            }
        }

        #[test]
        #[hardwon("#21422: alias cache caps each terminal independently and deduplicates at 64")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_alias_cache_caps_off_target_bucket_and_preserves_small_terminal() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe;

            fn observe(alias_count: usize) {
                let small =
                    "package p1; type W struct{}; type A1 = W; type A2 = A1; type D struct{ A2 }";
                let mut large = String::from("package p2; type W struct{};");
                for index in 1..=alias_count {
                    large.push_str(&format!(" type B{index:02} = W;"));
                }
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    small,
                    &large,
                    "package provider; type Decoy struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                if alias_count == 63 {
                    fixture.store.conn.execute_fixture(|conn| {
                        conn.execute("INSERT INTO source_declarations(blob_id,declaration_id,occurrence_id,name_occurrence_id,lexical_kind,lexical_identifier,start_byte,end_byte,start_line,end_line,name_start_byte,name_end_byte,name_start_line,name_end_line,provenance,visibility) SELECT blob_id,declaration_id+1000,occurrence_id,name_occurrence_id,lexical_kind,lexical_identifier,start_byte,end_byte,start_line,end_line,name_start_byte,name_end_byte,name_start_line,name_end_line,provenance,visibility FROM source_declarations WHERE (blob_id,declaration_id) IN (SELECT blob_id,declaration_id FROM source_go_aliases WHERE name='B01')", []).unwrap();
                        conn.execute("INSERT INTO source_go_aliases(blob_id,declaration_id,name,target_type_id) SELECT blob_id,declaration_id+1000,name,target_type_id FROM source_go_aliases WHERE name='B01'", []).unwrap();
                    });
                }
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let declarations = conn
                    .prepare("SELECT mount.persisted_relative_path,declaration.name FROM temp.selected_resolution_mounts mount JOIN source_go_type_declarations declaration ON declaration.blob_id=mount.blob_id ORDER BY 1,2")
                    .unwrap()
                    .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap();
                eprintln!("alias cap declarations: {declarations:?}");
                let small_target = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "W");
                let small_derived = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "D");
                let small_answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        small_target,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(small_answer.is_complete(), "{small_answer:?}");
                assert!(small_answer.edges.contains(&small_derived));
                assert!(small_answer.open_reasons.is_empty(), "{small_answer:?}");

                let large_target = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W");
                let probe = GoEmbeddingDiscoveryProbe::arm();
                let large_answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        large_target,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert_eq!(probe.alias_names(), 64, "{large_answer:?}");
                if alias_count == 63 {
                    assert!(large_answer.is_complete(), "{large_answer:?}");
                    assert!(
                        !large_answer
                            .open_reasons
                            .contains(&"alias inverse closure exceeded its budget")
                    );
                } else {
                    assert!(!large_answer.is_complete(), "{large_answer:?}");
                    assert!(
                        large_answer
                            .open_reasons
                            .contains(&"alias inverse closure exceeded its budget")
                    );
                }
            }

            observe(70);
            observe(63);
        }

        #[test]
        #[hardwon(
            "#21422: underlying cache delivers open owners once per answer with bounded replay"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_underlying_cache_delivers_unresolved_owners_once_per_answer_and_bounds_hit_replay() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::{
                GoEmbeddingDiscoveryProbe, go_hierarchy_reasons_have_terminal_stop,
            };

            fn package_path(index: usize) -> String {
                match index {
                    0 => "consumer/use.go".into(),
                    1 => "provider/item.go".into(),
                    2 => "other/provider/item.go".into(),
                    _ => format!("p{index}/item.go"),
                }
            }
            fn import_path(index: usize) -> String {
                match index {
                    0 => "example.test/root/consumer".into(),
                    1 => "example.test/root/provider".into(),
                    2 => "example.test/root/other/provider".into(),
                    _ => format!("example.test/root/p{index}"),
                }
            }
            let count = 4usize;
            let unresolved = 4usize;
            let mut sources = Vec::new();
            sources.push(
                "package p0; type I interface{ Run() }; type Marker struct{}; func (Marker) Run() {}; type T struct{ Marker }".to_owned(),
            );
            for index in 1..count {
                sources.push(format!(
                    "package p{index}; import prev \"{}\"; type T prev.T; type A = prev.T; type D struct{{ T }}",
                    import_path(index - 1)
                ));
            }
            for index in 0..unresolved {
                sources[count - 1].push_str(&format!(" type Bad{index} missing.T;"));
            }
            let mut fixture = GoRootResolutionOperationFixture::with_sources([
                &sources[0],
                &sources[1],
                &sources[2],
            ]);
            fixture.workspace_id =
                brokk_bifrost_store::analyzer::store::WorkspaceId(format!("{:064x}", 8));
            let generation = fixture
                .store
                .ensure_language_epoch_value("go", "resolution-operation-go-root-test-v1")
                .unwrap();
            let adapter = brokk_bifrost_go_analysis::analyzer::go::adapter::GoAdapter::default();
            let path = package_path(3);
            let source = &sources[3];
            let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
            let (state, _) = parsed_go_state(fixture._project_root.path(), &path, source);
            use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;
            let (outcomes, _) = fixture
                .store
                .persist_prepared_blobs(
                    vec![
                        brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::prepare_parsed_blob(
                            &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "go"),
                            generation,
                            &adapter,
                            std::sync::Arc::clone(&state),
                        )
                        .unwrap(),
                    ],
                    brokk_bifrost_store::analyzer::store::PersistBatchTargets::PRODUCTION,
                )
                .unwrap();
            assert!(outcomes.iter().all(|outcome| outcome.error.is_none()));
            let versions = sources
                .iter()
                .enumerate()
                .map(|(ordinal, source)| {
                    let oid =
                        git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes()).unwrap();
                    (
                        package_path(ordinal),
                        oid.to_string(),
                        format!("{:064x}", 720 + ordinal),
                    )
                })
                .collect::<Vec<_>>();
            fixture.snapshots = brokk_bifrost_analysis::analyzer::store::resolution_operation::resolution_operation_tests_go_support::operation_fixture_support::persist_test_workspace_snapshot(
                &fixture.store,
                &fixture.workspace_id,
                "go",
                generation,
                versions,
            );
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            let snapshot = fixture.snapshots["go"].clone();
            fixture.store.conn.execute(move |conn| {
                let tx = conn.transaction().unwrap();
                let path = import_path(3);
                let unit_key = brokk_bifrost_store::analyzer::store::go_unit_summaries::go_unit_key(&path, "", "go");
                tx.execute(
                    "INSERT INTO go_package_instances(context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key) VALUES(?1,?2,'p3','','',zeroblob(32),0,jsonb('[]'),?3)",
                    rusqlite::params![context, path, unit_key.as_slice()],
                ).unwrap();
                let package = tx.last_insert_rowid();
                tx.execute(
                    "INSERT INTO go_package_files(package_id,rel_path,source_role) SELECT ?1,rel_path,'go' FROM workspace_file_versions WHERE workspace_id=?2 AND lang='go' AND generation=?3 AND rel_path=?4 AND valid_from<=?5 AND (valid_until IS NULL OR ?5<valid_until)",
                    rusqlite::params![package,snapshot.workspace_id.as_str(),snapshot.generation.get(),package_path(3),snapshot.revision],
                ).unwrap();
                for index in 1..count {
                    tx.execute(
                        "INSERT INTO go_package_imports(context_id,importer_package_id,source_spelling,import_role,target_package_id,complete,gaps) SELECT ?1,importer.package_id,?3,'go',target.package_id,0,jsonb('[]') FROM go_package_instances importer JOIN go_package_instances target ON target.context_id=?1 AND target.tool_import_path=?4 WHERE importer.context_id=?1 AND importer.tool_import_path=?2",
                        rusqlite::params![context, import_path(index), import_path(index - 1), import_path(index - 1)],
                    ).unwrap();
                }
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    tx.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
                tx.commit().unwrap();
            });

            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let target = go_hierarchy_declaration(conn, &package_path(0), "T");
            let probe = GoEmbeddingDiscoveryProbe::arm();
            let answers = operation
                .go_two_underlying_answers_for_test(
                    context,
                    target,
                    "T",
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            eprintln!("underlying two answers: {answers:?}");
            assert!(
                answers[0]
                    .open_reasons
                    .contains(&"alias target is unresolved")
            );
            assert!(
                answers[1]
                    .open_reasons
                    .contains(&"alias target is unresolved")
            );
            assert!(!answers[0].read_keys.names.is_empty());
            assert!(!answers[1].read_keys.names.is_empty());
            let first = go_hierarchy_declaration(conn, &package_path(1), "T");
            assert!(answers[1].edges.contains(&first), "{answers:?}");
            eprintln!(
                "underlying_open_emits={} reference_reads={}",
                probe.underlying_open_emits(),
                probe.reference_reads()
            );
            assert_eq!(probe.underlying_open_emits(), 2 * unresolved, "{answers:?}");
            assert_eq!(probe.reference_reads(), 7, "{answers:?}");
            drop(probe);

            let probe = GoEmbeddingDiscoveryProbe::arm();
            let session = ResolutionSession::bounded_with_total_work(
                Default::default(),
                4,
                Some(&cancellation),
            );
            let stopped = operation
                .go_two_underlying_answers_for_test(context, target, "T", &cancellation, &session)
                .unwrap();
            assert!(session.is_stopped());
            assert!(go_hierarchy_reasons_have_terminal_stop(
                &stopped[0].open_reasons
            ));
            assert_eq!(
                probe.reference_reads(),
                0,
                "cached stop performed new confirmations"
            );
            assert!(stopped[0].edges.len() <= 3, "{stopped:?}");

            let session = ResolutionSession::bounded_with_total_work(
                Default::default(),
                512,
                Some(&cancellation),
            );
            let interface = go_hierarchy_declaration(conn, &package_path(0), "I");
            let pending = operation
                .go_direct_subtypes(context, "go", interface, &cancellation, &session)
                .unwrap();
            assert!(session.is_stopped());
            assert!(go_hierarchy_reasons_have_terminal_stop(
                &pending.open_reasons
            ));
            assert!(!pending.open.is_empty(), "{pending:?}");
        }

        #[test]
        #[hardwon("#21422: many defined types share one alias declaration step lookup")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_many_defined_types_sharing_alias_step_lookup_once() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe;

            fn observe(count: usize) {
                let mut consumer = String::from(
                    "package consumer; import provider \"example.test/root/provider\";",
                );
                for index in 1..=count {
                    consumer.push_str(&format!(
                        " type D{index} provider.Alias; type E{index} struct{{ D{index} }};"
                    ));
                }
                let mut aliases = String::from(
                    "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type Base struct{ T }; type Other struct{}; type Alias = Base;",
                );
                for index in 0..100 {
                    aliases.push_str(&format!(" type Noise{index} struct{{}};"));
                }
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    &consumer,
                    &aliases,
                    "package provider; type Decoy struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let target = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
                let probe = GoEmbeddingDiscoveryProbe::arm();
                let answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        target,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(answer.is_complete(), "{answer:?}");
                for index in 1..=count {
                    let derived =
                        go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, &format!("E{index}"));
                    assert!(
                        answer.edges.contains(&derived),
                        "missing E{index}: {answer:?}"
                    );
                }
                assert_eq!(probe.alias_decl_step_reads(), 1, "{answer:?}");
                assert_eq!(probe.alias_decl_step_sql_reads(), 1, "{answer:?}");
                eprintln!(
                    "shared alias declaration steps K={count}: {}",
                    probe.alias_decl_step_reads()
                );
                drop(probe);

                let probe = GoEmbeddingDiscoveryProbe::arm();
                probe.cancel_on_alias_decl_step(1, &cancellation);
                let stopped = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        target,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(cancellation.is_cancelled());
                assert!(!stopped.is_complete(), "{stopped:?}");
                assert_eq!(probe.alias_decl_step_reads(), 1, "{stopped:?}");
                assert_eq!(probe.alias_decl_step_sql_reads(), 0, "{stopped:?}");
                drop(probe);
                drop(operation);

                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let target = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
                let probe = GoEmbeddingDiscoveryProbe::arm();
                let healthy = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        target,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(healthy.is_complete(), "{healthy:?}");
                assert_eq!(probe.alias_decl_step_reads(), 1, "{healthy:?}");
                assert_eq!(probe.alias_decl_step_sql_reads(), 1, "{healthy:?}");
                for index in 1..=count {
                    let derived =
                        go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, &format!("E{index}"));
                    assert!(
                        healthy.edges.contains(&derived),
                        "healthy follow-up missing E{index}: {healthy:?}"
                    );
                }
            }

            observe(4);
            observe(24);

            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type Base struct{}",
                "package provider; type Decoy struct{}",
            ]);
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let sql = pinned("go_embedded_reference").sql;
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map(rusqlite::params![1, 1], |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                !plan.iter().any(|row| row.contains("json_each")),
                "{plan:?}"
            );
            eprintln!("embedded reference plan: {plan:?}");
        }

        #[test]
        #[hardwon("#21422: compact alias binding failures replay without target vectors")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_alias_binding_cache_replays_compact_open_reasons() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe;

            fn observe(consumer: &str, name: &str, reason: &'static str) {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    consumer,
                    "package provider; type Base struct{}; type Other struct{}; type Alias = Base; type Alias = Other",
                    "package provider; type Decoy struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let target = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Base");
                let probe = GoEmbeddingDiscoveryProbe::arm();
                let answers = operation
                    .go_two_underlying_answers_for_test(
                        context,
                        target,
                        name,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                for answer in &answers {
                    assert!(!answer.is_complete(), "{answer:?}");
                    assert_eq!(answer.open_reasons, vec![reason; 2], "{answer:?}");
                    assert_eq!(answer.open.len(), 2, "{answer:?}");
                    assert!(answer.edges.is_empty(), "{answer:?}");
                }
                assert_eq!(probe.reference_reads(), 2, "{answers:?}");
                assert_eq!(probe.underlying_open_emits(), 4, "{answers:?}");
                assert_eq!(probe.alias_decl_step_reads(), 0, "{answers:?}");
                assert_eq!(probe.alias_decl_step_sql_reads(), 0, "{answers:?}");
            }

            observe(
                "package consumer; import p \"example.test/root/provider\"; type D1 p.Alias; type D2 p.Alias",
                "Alias",
                "alias target binding is ambiguous",
            );
            observe(
                "package consumer; import p \"example.test/root/provider\"; type D1 p.Missing; type D2 p.Missing",
                "Missing",
                "alias target is unresolved",
            );
        }

        #[test]
        #[hardwon("#21422: same-spelled chains confirm each reference once per walk")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_same_spelled_defined_type_chain_confirms_each_reference_once() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe;

            fn package_path(index: usize) -> String {
                match index {
                    0 => "consumer/use.go".into(),
                    1 => "provider/item.go".into(),
                    2 => "other/provider/item.go".into(),
                    _ => format!("p{index}/item.go"),
                }
            }
            fn import_path(index: usize) -> String {
                match index {
                    0 => "example.test/root/consumer".into(),
                    1 => "example.test/root/provider".into(),
                    2 => "example.test/root/other/provider".into(),
                    _ => format!("example.test/root/p{index}"),
                }
            }
            fn chain_fixture(count: usize) -> (GoRootResolutionOperationFixture, i64) {
                use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;
                let mut sources = Vec::new();
                sources.push(
                    "package p0; type I interface{ Run() }; type Marker struct{}; func (Marker) Run() {}; type T struct{ Marker }".to_owned(),
                );
                for index in 1..count {
                    sources.push(format!(
                        "package p{index}; import prev \"{}\"; type T prev.T; type A = prev.T; type D struct{{ T }}",
                        import_path(index - 1)
                    ));
                }
                let mut fixture = GoRootResolutionOperationFixture::with_sources([
                    &sources[0],
                    &sources[1],
                    &sources[2],
                ]);
                if count > 3 {
                    fixture.workspace_id =
                        brokk_bifrost_store::analyzer::store::WorkspaceId(format!("{count:064x}"));
                    let generation = fixture
                        .store
                        .ensure_language_epoch_value("go", "resolution-operation-go-root-test-v1")
                        .unwrap();
                    let adapter =
                        brokk_bifrost_go_analysis::analyzer::go::adapter::GoAdapter::default();
                    let mut prepared = Vec::new();
                    for (ordinal, (path, source)) in
                        paths_and_sources(&sources).into_iter().skip(3).enumerate()
                    {
                        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                            .unwrap();
                        let (state, _) =
                            parsed_go_state(fixture._project_root.path(), &path, &source);
                        prepared.push(
                            brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::prepare_parsed_blob(
                                &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "go"),
                                generation,
                                &adapter,
                                std::sync::Arc::clone(&state),
                            )
                            .unwrap(),
                        );
                        let _ = ordinal;
                    }
                    let (outcomes, _) = fixture
                        .store
                        .persist_prepared_blobs(
                            prepared,
                            brokk_bifrost_store::analyzer::store::PersistBatchTargets::PRODUCTION,
                        )
                        .unwrap();
                    assert!(outcomes.iter().all(|outcome| outcome.error.is_none()));
                    let versions = paths_and_sources(&sources)
                        .into_iter()
                        .enumerate()
                        .map(|(ordinal, (path, source))| {
                            let oid =
                                git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                                    .unwrap();
                            (path, oid.to_string(), format!("{:064x}", 720 + ordinal))
                        })
                        .collect::<Vec<_>>();
                    fixture.snapshots = brokk_bifrost_analysis::analyzer::store::resolution_operation::resolution_operation_tests_go_support::operation_fixture_support::persist_test_workspace_snapshot(
                        &fixture.store,
                        &fixture.workspace_id,
                        "go",
                        generation,
                        versions,
                    );
                }
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                let snapshot = fixture.snapshots["go"].clone();
                fixture.store.conn.execute(move |conn| {
                    let tx = conn.transaction().unwrap();
                    for index in 3..count {
                        let path = import_path(index);
                        let unit_key = brokk_bifrost_store::analyzer::store::go_unit_summaries::go_unit_key(&path, "", "go");
                        tx.execute(
                            "INSERT INTO go_package_instances(context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,unit_key) VALUES(?1,?2,?3,'','',zeroblob(32),0,jsonb('[]'),?4)",
                            rusqlite::params![context, path, format!("p{index}"), unit_key.as_slice()],
                        ).unwrap();
                        let package = tx.last_insert_rowid();
                        tx.execute(
                            "INSERT INTO go_package_files(package_id,rel_path,source_role) SELECT ?1,rel_path,'go' FROM workspace_file_versions WHERE workspace_id=?2 AND lang='go' AND generation=?3 AND rel_path=?4 AND valid_from<=?5 AND (valid_until IS NULL OR ?5<valid_until)",
                            rusqlite::params![package,snapshot.workspace_id.as_str(),snapshot.generation.get(),package_path(index),snapshot.revision],
                        ).unwrap();
                    }
                    for index in 1..count {
                        tx.execute(
                            "INSERT INTO go_package_imports(context_id,importer_package_id,source_spelling,import_role,target_package_id,complete,gaps) SELECT ?1,importer.package_id,?3,'go',target.package_id,0,jsonb('[]') FROM go_package_instances importer JOIN go_package_instances target ON target.context_id=?1 AND target.tool_import_path=?4 WHERE importer.context_id=?1 AND importer.tool_import_path=?2",
                            rusqlite::params![context, import_path(index), import_path(index - 1), import_path(index - 1)],
                        ).unwrap();
                    }
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        tx.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                    tx.commit().unwrap();
                });
                (fixture, context)
            }
            fn paths_and_sources(sources: &[String]) -> Vec<(String, String)> {
                sources
                    .iter()
                    .enumerate()
                    .map(|(index, source)| (package_path(index), source.clone()))
                    .collect()
            }
            fn observe(count: usize) -> (usize, usize) {
                let (fixture, context) = chain_fixture(count);
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let interface = go_hierarchy_declaration(conn, &package_path(0), "I");
                let probe = GoEmbeddingDiscoveryProbe::arm();
                let answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(answer.is_complete(), "{answer:?}");
                for index in 1..count {
                    let derived = go_hierarchy_declaration(conn, &package_path(index), "D");
                    assert!(
                        answer.edges.contains(&derived),
                        "missing D{index}: {answer:?}"
                    );
                }
                assert_eq!(probe.reference_reads(), count - 1, "{answer:?}");
                assert_eq!(probe.underlying_rows(), count - 1, "{answer:?}");
                drop(probe);
                drop(operation);

                let store_cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&store_cancellation);
                let selected = operation.go_selected_read_cancellation_for_test();
                let probe = GoEmbeddingDiscoveryProbe::arm();
                probe.cancel_on_reference(2, &selected);
                let stopped = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(selected.is_cancelled());
                assert!(!stopped.is_complete(), "{stopped:?}");
                drop(probe);
                drop(operation);

                let operation = fixture.open_ready(&CancellationToken::new());
                let conn = operation.ready.inventory.connection();
                let interface = go_hierarchy_declaration(conn, &package_path(0), "I");
                let probe = GoEmbeddingDiscoveryProbe::arm();
                let healthy = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(healthy.is_complete(), "{healthy:?}");
                for index in 1..count {
                    let derived = go_hierarchy_declaration(conn, &package_path(index), "D");
                    assert!(
                        healthy.edges.contains(&derived),
                        "missing D{index}: {healthy:?}"
                    );
                }
                (probe.reference_reads(), probe.underlying_rows())
            }

            let small = observe(4);
            let large = observe(8);
            eprintln!("same-spelled chain small={small:?} large={large:?}");
            assert_eq!(small, (3, 3));
            assert_eq!(large, (7, 7));
        }

        #[test]
        #[hardwon("#21422: deep parenthesized complete functions are proven nonnamed")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_deep_parenthesized_function_alias_stays_complete() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            for (deep_declaration, expected_complete) in [
                (
                    format!(
                        "type DeepFn = {}func(int) int{}",
                        "(".repeat(33),
                        ")".repeat(33)
                    ),
                    true,
                ),
                (
                    format!(
                        "type DeepOpaque = {}Other{}",
                        "(".repeat(33),
                        ")".repeat(33)
                    ),
                    false,
                ),
            ] {
                let consumer = format!(
                    "package consumer; import p \"example.test/root/provider\"; type A = p.Base; type Early struct{{ A }}; {deep_declaration}"
                );
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    &consumer,
                    "package provider; type Base struct{}; type Other struct{}",
                    "package provider; type Decoy struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                if !expected_complete {
                    fixture.store.conn.execute_fixture(|conn| {
                        conn.execute("UPDATE source_go_types SET kind=14,child1=NULL,child2=NULL WHERE kind=0 AND blob_id=(SELECT alias.blob_id FROM source_go_aliases alias JOIN blobs ON blobs.id=alias.blob_id JOIN workspace_file_versions versions ON versions.blob_oid=blobs.blob_oid AND versions.valid_until IS NULL WHERE versions.rel_path='consumer/use.go' AND alias.name='DeepOpaque') AND type_id IN (SELECT type_id FROM source_go_type_names WHERE blob_id=(SELECT alias.blob_id FROM source_go_aliases alias JOIN blobs ON blobs.id=alias.blob_id JOIN workspace_file_versions versions ON versions.blob_oid=blobs.blob_oid AND versions.valid_until IS NULL WHERE versions.rel_path='consumer/use.go' AND alias.name='DeepOpaque') AND name='Other')", []).unwrap();
                    });
                }
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let base = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Base");
                let early = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "Early");
                let answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        base,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(answer.edges.contains(&early), "{answer:?}");
                eprintln!("deep function expected_complete={expected_complete}: {answer:?}");
                assert_eq!(answer.is_complete(), expected_complete, "{answer:?}");
                if expected_complete {
                    assert!(answer.open_reasons.is_empty(), "{answer:?}");
                } else {
                    assert!(
                        answer
                            .open_reasons
                            .contains(&"alias target head exceeded its depth limit")
                    );
                }
            }
        }

        #[test]
        #[hardwon("#21422: opaque alias shapes remain open instead of proving nonmatch")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_opaque_alias_targets_stay_open() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let deep = format!(
                "package consumer; type W = {}[]{}; type D W",
                "(".repeat(33),
                ")".repeat(33)
            );
            for consumer in ["package consumer; type W = []; type D W".to_owned(), deep] {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    &consumer,
                    "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type W struct{ T }",
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let opaque: bool = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM source_go_types ty JOIN temp.selected_resolution_mounts mount ON mount.blob_id=ty.blob_id WHERE mount.persisted_relative_path=?1 AND ty.kind=14)",
                        [GO_ROOT_CONSUMER_PATH],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(opaque, "opaque fixture must lower to kind 14");
                let derived = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "D");
                let result = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I"),
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(result.open.contains(&derived), "{consumer}: {result:?}");
                assert!(!result.is_complete(), "{consumer}: {result:?}");
            }
        }

        #[test]
        #[hardwon("#21422: queued descendants survive a later parent alias stop")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_queued_descendants_survive_later_parent_alias_stop() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::{
                GO_HIERARCHY_TERMINAL_STOP_REASON, GoEmbeddingDiscoveryProbe,
                go_hierarchy_reasons_have_terminal_stop,
            };
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type W1 struct{ T }; type W2 struct{ T }; type D1 W1; type A2 = W2; type D2 A2",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let w1 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W1");
            let w2 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W2");
            let d1 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D1");
            let selected = operation.go_selected_read_cancellation_for_test();
            let probe = GoEmbeddingDiscoveryProbe::arm();
            probe.cancel_on_reference(2, &selected);
            let (descendants, reasons) = operation
                .go_embedding_discovery_with_reasons_for_test(
                    context,
                    "go",
                    &[w1, w2],
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(selected.is_cancelled());
            assert!(descendants.contains(&d1), "{descendants:?}");
            assert!(go_hierarchy_reasons_have_terminal_stop(&reasons));
            assert_eq!(
                reasons
                    .iter()
                    .filter(|reason| **reason == GO_HIERARCHY_TERMINAL_STOP_REASON)
                    .count(),
                1
            );
            drop(probe);

            drop(operation);
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type W1 struct{ T }; type W2 struct{ T }; type D1 W1; type A2 = W2; type D2 A2",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let w1 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W1");
            let w2 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W2");
            let d1 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D1");
            let session = ResolutionSession::bounded_with_total_work(
                Default::default(),
                512,
                Some(&cancellation),
            );
            let (descendants, reasons) = operation
                .go_embedding_discovery_with_reasons_for_test(
                    context,
                    "go",
                    &[w1, w2],
                    &cancellation,
                    &session,
                )
                .unwrap();
            assert!(
                descendants.contains(&d1),
                "{descendants:?} {reasons:?} steps={}",
                session.scope_step_calls()
            );
            assert!(session.is_stopped());
            assert!(go_hierarchy_reasons_have_terminal_stop(&reasons));
            assert_eq!(
                reasons
                    .iter()
                    .filter(|reason| **reason == GO_HIERARCHY_TERMINAL_STOP_REASON)
                    .count(),
                1
            );
            let selected = operation.go_selected_read_cancellation_for_test();
            let probe = GoEmbeddingDiscoveryProbe::arm();
            probe.cancel_on_reference(2, &selected);
            let result = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                result.edges.contains(&d1) || result.open.contains(&d1),
                "{result:?}"
            );
            assert_eq!(
                result
                    .open_reasons
                    .iter()
                    .filter(|reason| **reason == GO_HIERARCHY_TERMINAL_STOP_REASON)
                    .count(),
                1
            );
            assert!(!result.open.contains(&interface));
        }

        #[test]
        #[hardwon("#21422: alias insertion caps and mid-page stops preserve confirmed prefixes")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_alias_cap_and_mid_page_stops_preserve_prefix() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::{
                GO_HIERARCHY_TERMINAL_STOP_REASON, GoEmbeddingDiscoveryProbe,
                go_hierarchy_reasons_have_terminal_stop,
            };

            let mut consumer = String::from(
                "package consumer; import p \"example.test/root/provider\"; type A01 = p.Base;",
            );
            for index in 2..=70 {
                consumer.push_str(&format!(" type A{index:02} = p.Base;"));
            }
            consumer.push_str(" type Early struct{ A01 }; type Late struct{ A70 };");
            let fixture = GoRootResolutionOperationFixture::with_sources([
                &consumer,
                "package provider; type Base struct{}; type Other struct{}",
                "package provider; type Decoy struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let base = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Base");
            let early = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "Early");
            let probe = GoEmbeddingDiscoveryProbe::arm();
            let answer = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    base,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            eprintln!("alias cap names={} answer={answer:?}", probe.alias_names());
            assert!(answer.edges.contains(&early), "{answer:?}");
            assert!(!answer.is_complete(), "{answer:?}");
            assert!(
                answer
                    .open_reasons
                    .contains(&"alias inverse closure exceeded its budget")
            );
            assert!(
                !answer
                    .open_reasons
                    .contains(&"alias target head exceeded its depth limit")
            );
            assert_eq!(probe.alias_names(), 64, "{answer:?}");
            drop(probe);
            drop(operation);

            let unrelated = format!(
                "package consumer; import p \"example.test/root/provider\"; type Unrelated = {}p.Other{}; type Early struct{{ Unrelated }};",
                "(".repeat(33),
                ")".repeat(33)
            );
            let fixture = GoRootResolutionOperationFixture::with_sources([
                &unrelated,
                "package provider; type Base struct{}; type Other struct{}",
                "package provider; type Decoy struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let base = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Base");
            let early = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "Early");
            let answer = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    base,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(answer.is_complete(), "{answer:?}");
            assert!(!answer.edges.contains(&early), "{answer:?}");
            assert!(
                !answer
                    .open_reasons
                    .contains(&"alias target head exceeded its depth limit")
            );
            drop(operation);

            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type W1 struct{ T }; type W2 struct{ T }; type D1 W1; type A2 = W2; type B2 = W2; type C2 = W2; type E2 = W2; type F2 = W2; type G2 = W2; type H2 = W2; type J2 = W2; type D2 A2",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let store_cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&store_cancellation);
            let cancellation = CancellationToken::new();
            let conn = operation.ready.inventory.connection();
            let w1 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W1");
            let w2 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W2");
            let d1 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D1");
            let selected = operation.go_selected_read_cancellation_for_test();
            let probe = GoEmbeddingDiscoveryProbe::arm();
            probe.cancel_on_alias_head(1, &selected);
            let (descendants, reasons) = operation
                .go_embedding_discovery_with_reasons_for_test(
                    context,
                    "go",
                    &[w1, w2],
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(selected.is_cancelled());
            assert!(!cancellation.is_cancelled());
            assert!(descendants.contains(&d1), "{descendants:?} {reasons:?}");
            assert!(go_hierarchy_reasons_have_terminal_stop(&reasons));
            assert_eq!(probe.alias_head_reads(), 1);
            let _ = operation
                .go_embedding_discovery_with_reasons_for_test(
                    context,
                    "go",
                    &[w1, w2],
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert_eq!(
                probe.alias_head_reads(),
                1,
                "post-stop alias reads occurred"
            );
            drop(probe);
            drop(operation);

            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type W1 struct{ T }; type W2 struct{ T }; type D1 W1; type A2 = W2; type B2 = W2; type C2 = W2; type E2 = W2; type F2 = W2; type G2 = W2; type H2 = W2; type J2 = W2; type D2 A2",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let w1 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W1");
            let w2 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W2");
            let d1 = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D1");
            let session = ResolutionSession::bounded_with_total_work(
                Default::default(),
                512,
                Some(&cancellation),
            );
            let (descendants, reasons) = operation
                .go_embedding_discovery_with_reasons_for_test(
                    context,
                    "go",
                    &[w1, w2],
                    &cancellation,
                    &session,
                )
                .unwrap();
            assert!(session.is_stopped());
            assert!(descendants.contains(&d1), "{descendants:?} {reasons:?}");
            assert!(go_hierarchy_reasons_have_terminal_stop(&reasons));
            assert_eq!(
                reasons
                    .iter()
                    .filter(|reason| **reason == GO_HIERARCHY_TERMINAL_STOP_REASON)
                    .count(),
                1
            );
        }

        #[test]
        #[hardwon("#21422: pre-stopped lookup sessions perform no SQL or scope work")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_lookup_pages_refuse_pre_stopped_session_without_work() {
            use brokk_bifrost_analysis::analyzer::resolution::fact_source::TypedFactPageVisitor;
            use brokk_bifrost_analysis::analyzer::resolution::model::{SemanticId, SharedNameId};
            use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type W struct{}; type D W",
                "package provider; type Other struct{}",
            ]);
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let identity: i64 = operation
                .ready
                .inventory
                .connection()
                .query_row(
                    "SELECT lookup.identity_id FROM resolution_typed_fact_lookups lookup JOIN resolution_identities name ON name.id=lookup.identity_id WHERE lookup.relation=46 AND name.spelling='W' LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let source = operation.ready.typed_source();
            for lookup in [
                SemanticId::shared_name(SharedNameId::interned(identity)),
                SemanticId::shared_name(SharedNameId::per_request(999)),
            ] {
                let session = ResolutionSession::bounded_with_total_work(
                    Default::default(),
                    8,
                    Some(&cancellation),
                );
                session.mark_exceeded(ReceiverBudgetLimit::TotalWork);
                let mut rows = 0;
                let mut collect = |page: &[brokk_bifrost_store::analyzer::store::resolution_typed::GoLookupCandidate]| {
                    rows += page.len();
                    Ok(true)
                };
                let outcome = source
                    .visit_go_underlying_type_name_candidate_pages(
                        &[lookup],
                        &cancellation,
                        &session,
                        &mut TypedFactPageVisitor::new(&mut collect),
                    )
                    .unwrap();
                assert!(!outcome.is_exhausted());
                assert_eq!(rows, 0);
                assert_eq!(session.scope_step_calls(), 0);
            }
        }

        #[test]
        #[hardwon(
            "#21422: a later underlying lookup page budget stop preserves earlier candidates"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_underlying_page_budget_stop_preserves_early_candidates() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import p \"example.test/root/provider\"; type D1 p.W",
                "package provider; type W struct{}; type D0 W",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancel = CancellationToken::new();
            let operation = fixture.open_ready(&cancel);
            let wrapper = go_hierarchy_declaration(
                operation.ready.inventory.connection(),
                GO_ROOT_PROVIDER_PATH,
                "W",
            );
            let probe = brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoEmbeddingDiscoveryProbe::arm();
            probe.stop_on_underlying_page(2);
            let session = ResolutionSession::unbounded();
            let (copies, reasons) = operation
                .go_defined_type_copies_for_test(context, wrapper, "W", &cancel, &session)
                .unwrap();
            assert_eq!(probe.underlying_pages(), 2);
            assert!(session.is_stopped());
            assert!(
                !copies.is_empty(),
                "first page must survive: {copies:?}, {reasons:?}"
            );
            assert!(
                reasons.contains(&"underlying type seek cancelled or exhausted its budget"),
                "{reasons:?}"
            );
        }

        #[test]
        #[hardwon(
            "#21422: Go universe aliases require exact identity and source declarations shadow them"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_language_builtin_aliases_use_exact_universe_identity() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; type E = error; type DE E; type A = any; type DA A; type C = comparable; type DC C; type S = string; type DS S",
                "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type string struct{ T }; type DString string; type error struct{ T }; type DError error",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let result = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            for name in ["string", "DString", "error", "DError"] {
                let selected = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, name);
                assert!(result.edges.contains(&selected), "{name}: {result:?}");
            }
            for name in ["DE", "DA", "DC", "DS"] {
                let unrelated = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, name);
                assert!(!result.edges.contains(&unrelated), "{name}: {result:?}");
                assert!(!result.open.contains(&unrelated), "{name}: {result:?}");
            }
            assert!(result.is_complete(), "{result:?}");
        }

        #[test]
        #[hardwon("#21422: predeclared error retains its interface method set")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_predeclared_error_keeps_interface_satisfaction() {
            use brokk_bifrost_analysis::analyzer::resolution::ResolutionTypeRef;
            use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type E = error; type I interface{ Run() E }; type Good struct{}; func (Good) Run() error { return nil }; type Bad struct{}; func (Bad) Run() int { return 0 }; type EmbedErr struct{ E }",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let error =
                brokk_bifrost_analysis::analyzer::resolution::ResolutionLookupSemanticRecipe::new(
                    brokk_bifrost_core::analyzer::Language::Go,
                    brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Type,
                    "error",
                )
                .semantic(&operation.ready.shared_names());
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            for (name, expected) in [
                ("Good", GoMethodSatisfaction::Satisfies),
                ("Bad", GoMethodSatisfaction::DoesNotSatisfy),
            ] {
                let receiver = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, name);
                let proof = operation
                    .go_selected_type_satisfaction_for_test(
                        context,
                        "go",
                        ResolutionTypeRef::new(receiver, 0),
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert_eq!(proof, Some(expected), "{name}: {proof:?}");
            }
            let direct = operation
                .go_selected_type_satisfaction_for_test(
                    context,
                    "go",
                    ResolutionTypeRef::new(
                        go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Good"),
                        0,
                    ),
                    error,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                matches!(direct, Some(GoMethodSatisfaction::Inconclusive(_))),
                "{direct:?}"
            );
            let embedding = operation
                .go_direct_supertypes(
                    context,
                    "go",
                    go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "EmbedErr"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(!embedding.embeddings_complete(), "{embedding:?}");
            assert!(
                embedding.parents.iter().any(|parent| {
                    parent.open_reason == Some("alias target is outside the mounted workspace")
                }),
                "{embedding:?}"
            );
        }

        #[test]
        #[hardwon("#21422: unknown external and ambiguous alias terminals remain open")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_unknown_external_and_ambiguous_alias_targets_stay_open() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            for (consumer, target_name) in [
                (
                    "package consumer; import q \"example.test/root/other/provider\"; type D struct{ q.Missing }",
                    "Missing",
                ),
                (
                    "package consumer; import p \"example.test/root/provider\"; import p \"example.test/root/other/provider\"; type D struct{ p.W }",
                    "W",
                ),
            ] {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    consumer,
                    "package provider; type T struct{}; type W struct{ T }; type Missing struct{ T }",
                    "package provider; type W struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let derived = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "D");
                let result = operation
                    .go_embedding_subtypes_for_test(
                        context,
                        "go",
                        go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, target_name),
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(result.open.contains(&derived), "{consumer}: {result:?}");
                assert!(!result.is_complete(), "{consumer}: {result:?}");
            }
        }

        #[test]
        #[hardwon("#21422: underlying membership lookahead obeys the resolution session")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_underlying_membership_lookahead_is_session_bounded() {
            use brokk_bifrost_analysis::analyzer::resolution::fact_source::{
                MAX_TYPED_FACT_ROWS_PER_PAGE, TypedFactPageVisitor,
            };
            use brokk_bifrost_analysis::analyzer::resolution::model::{SemanticId, SharedNameId};
            use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use rusqlite::params;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type W struct{}; type D W",
                "package provider; type Other struct{}",
            ]);
            let version_columns = fixture.store.conn.execute(|conn| {
                conn.prepare("PRAGMA table_info(workspace_file_versions)")
                    .unwrap()
                    .query_map([], |row| row.get::<_, String>(1))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            });
            let version_values = version_columns
                .iter()
                .map(|column| match column.as_str() {
                    "file_version_id" => {
                        "(SELECT max(file_version_id) FROM workspace_file_versions)+?1".to_owned()
                    }
                    "rel_path" => "rel_path||?2".to_owned(),
                    _ => column.clone(),
                })
                .collect::<Vec<_>>()
                .join(",");
            let version_column_list = version_columns.join(",");
            let duplicate_version = format!(
                "INSERT INTO workspace_file_versions({version_column_list}) SELECT {version_values} FROM workspace_file_versions WHERE rel_path=?3"
            );
            fixture.store.conn.execute(move |conn| {
                for index in 1..=MAX_TYPED_FACT_ROWS_PER_PAGE {
                    let suffix = format!(".copy{index}");
                    conn.execute(
                        &duplicate_version,
                        params![index, suffix, GO_ROOT_PROVIDER_PATH],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let identity: i64 = conn
                .query_row(
                    "SELECT lookup.identity_id FROM resolution_typed_fact_lookups lookup JOIN resolution_identities name ON name.id=lookup.identity_id WHERE lookup.relation=46 AND name.spelling='W' LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let lookup = SemanticId::shared_name(SharedNameId::interned(identity));
            let source = operation.ready.typed_source();
            let mut unbounded_rows = 0;
            let mut collect = |page: &[brokk_bifrost_store::analyzer::store::resolution_typed::GoLookupCandidate]| {
                unbounded_rows += page.len();
                Ok(true)
            };
            let unbounded_outcome = source
                .visit_go_underlying_type_name_candidate_pages(
                    &[lookup],
                    &cancellation,
                    &ResolutionSession::unbounded(),
                    &mut TypedFactPageVisitor::new(&mut collect),
                )
                .unwrap();
            assert!(unbounded_outcome.is_exhausted());
            assert_eq!(unbounded_rows, MAX_TYPED_FACT_ROWS_PER_PAGE + 1);

            let bounded = ResolutionSession::bounded_with_total_work(
                ReceiverAnalysisBudget::default(),
                8,
                Some(&cancellation),
            );
            let mut bounded_rows = 0;
            let mut collect_bounded = |page: &[brokk_bifrost_store::analyzer::store::resolution_typed::GoLookupCandidate]| {
                bounded_rows += page.len();
                Ok(true)
            };
            let bounded_outcome = source
                .visit_go_underlying_type_name_candidate_pages(
                    &[lookup],
                    &cancellation,
                    &bounded,
                    &mut TypedFactPageVisitor::new(&mut collect_bounded),
                )
                .unwrap();
            assert!(!bounded_outcome.is_exhausted());
            assert!(bounded.is_stopped());
            assert!(bounded_rows < unbounded_rows);
            let steps_at_stop = bounded.scope_step_calls();
            assert!(steps_at_stop <= 9, "{steps_at_stop}");
            let mut post_stop_rows = 0;
            let mut collect_post_stop = |page: &[brokk_bifrost_store::analyzer::store::resolution_typed::GoLookupCandidate]| {
                post_stop_rows += page.len();
                Ok(true)
            };
            let post_stop = source
                .visit_go_underlying_type_name_candidate_pages(
                    &[lookup],
                    &cancellation,
                    &bounded,
                    &mut TypedFactPageVisitor::new(&mut collect_post_stop),
                )
                .unwrap();
            assert!(!post_stop.is_exhausted());
            assert_eq!(post_stop_rows, 0);
        }

        #[test]
        #[hardwon(
            "#21422: stopped alias membership preserves its confirmed prefix and opens the suffix"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_alias_membership_cancellation_preserves_confirmed_prefix_and_open_suffix() {
            use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::{
                GoHierarchyWalkStopProbe, go_hierarchy_reasons_have_terminal_stop,
            };
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type T struct{}; type Early struct{ T }; type A = T; type B = A; type D struct{ B }",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let target = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "T");
            let early = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Early");
            let derived = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D");
            let baseline = operation
                .go_embedding_subtypes_for_test(
                    context,
                    "go",
                    target,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(baseline.edges.contains(&early), "{baseline:?}");
            assert!(baseline.edges.contains(&derived), "{baseline:?}");
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let probe = GoHierarchyWalkStopProbe::arm_after_reference(5);
            let stopped = operation
                .go_embedding_subtypes_for_test(context, "go", target, &cancellation, &session)
                .unwrap();
            let (steps, _, _, _, _, _) = probe.evidence();
            assert_eq!(steps, Some(session.scope_step_calls()));
            assert_eq!(probe.support_sql_after_stop(), 0);
            assert!(!cancellation.is_cancelled());
            assert!(go_hierarchy_reasons_have_terminal_stop(
                &stopped.open_reasons
            ));
            assert!(stopped.edges.contains(&early), "{stopped:?}");
            assert!(stopped.open.contains(&derived), "{stopped:?}");
        }

        #[test]
        #[hardwon("#21422: unrelated generic underlying types do not make hierarchy incomplete")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_unrelated_generic_underlying_type_does_not_open_hierarchy() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import other \"example.test/root/other/provider\"; type D other.W[int]",
                "package provider; type I interface { Run() }; type T struct{}; func (T) Run() {}; type W struct { T }",
                "package provider; type W[X any] struct{}",
            ]);
            let context =
                publish_go_root_fixture_context(&fixture, "example.test/root/other/provider");
            fixture.store.conn.execute(move |conn| {
                for table in ["go_context_publications", "go_package_instances", "go_package_imports"] {
                    conn.execute(&format!("UPDATE {table} SET complete=1 WHERE context_id=?1"), [context]).unwrap();
                }
                conn.execute("UPDATE go_package_imports SET target_package_id=(SELECT package_id FROM go_package_instances WHERE context_id=?1 AND tool_import_path='example.test/root/other/provider') WHERE context_id=?1 AND source_spelling='example.test/root/other/provider'", [context]).unwrap();
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let wrapper = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W");
            let answer = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(answer.edges.contains(&wrapper), "{answer:?}");
            assert!(answer.is_complete(), "{answer:?}");
        }

        #[test]
        #[hardwon(
            "#21422: anonymous struct owners and generic wrappers must not certify false absence"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_defined_literal_and_generic_wrapper_are_complete_or_open() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            for declaration in [
                "type D (struct { T })",
                "type A = struct { T }; type D A",
                "type W[X any] struct { T }; type D[X any] W[X]",
            ] {
                let source = format!(
                    "package provider; type I interface {{ Run() }}; type T struct{{}}; func (T) Run() {{}}; {declaration}"
                );
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer",
                    &source,
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let root_kind: i64 = conn.query_row("SELECT ty.kind FROM temp.selected_resolution_mounts mount JOIN source_go_type_declarations declaration ON declaration.blob_id=mount.blob_id AND declaration.name='D' JOIN source_go_types ty ON ty.blob_id=declaration.blob_id AND ty.type_id=declaration.type_id WHERE mount.persisted_relative_path=?1", [GO_ROOT_PROVIDER_PATH], |row| row.get(0)).unwrap();
                let expected_kind = if declaration.starts_with("type D (") {
                    8
                } else if declaration.starts_with("type A") {
                    0
                } else {
                    7
                };
                assert_eq!(root_kind, expected_kind, "{declaration}");
                let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
                let derived = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D");
                let answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                if declaration == "type D (struct { T })" {
                    assert!(answer.edges.contains(&derived), "{declaration}: {answer:?}");
                    assert!(answer.is_complete(), "{declaration}: {answer:?}");
                } else {
                    assert!(
                        answer.edges.contains(&derived) || !answer.is_complete(),
                        "{declaration}: {answer:?}"
                    );
                }
            }
        }

        #[test]
        #[hardwon(
            "#21422: deeply parenthesized underlying types must remain in complete hierarchies"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_deep_defined_wrapper_is_complete_and_positive() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let deep = format!("{}W{}", "(".repeat(33), ")".repeat(33));
            let source = format!(
                "package provider; type I interface {{ Run() }}; type T struct{{}}; func (T) Run() {{}}; type W struct {{ T }}; type D W; type Deep {deep}"
            );
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                &source,
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let derived = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D");
            let answer = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(answer.edges.contains(&derived), "{answer:?}");
            let deep = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Deep");
            assert!(answer.edges.contains(&deep), "{answer:?}");
            assert!(answer.is_complete(), "{answer:?}");
        }

        #[test]
        #[hardwon("#21422: unrelated composite aliases must not poison hierarchy completeness")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_unrelated_composite_alias_is_a_complete_nonmatch() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            for rhs in [
                "[]int",
                "map[int]int",
                "struct{}",
                "func()",
                "(func())",
                "chan int",
                "interface{}",
            ] {
                let consumer = format!("package consumer; type W = {rhs}; type D W");
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    &consumer,
                    "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type W struct{ T }",
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
                let wrapper = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W");
                let unrelated = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "D");
                let result = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(result.edges.contains(&wrapper), "{rhs}: {result:?}");
                assert!(!result.open.contains(&unrelated), "{rhs}: {result:?}");
                assert!(result.is_complete(), "{rhs}: {result:?}");
            }
        }

        #[test]
        #[hardwon("#21422: deep unrelated aliases do not poison shallow target aliases")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_deep_unrelated_alias_keeps_hierarchy_complete() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let deep = format!("{}int{}", "(".repeat(33), ")".repeat(33));
            let source = format!(
                "package provider; type I interface{{ Run() }}; type T struct{{}}; func (T) Run() {{}}; type W struct{{ T }}; type A = W; type D A; type Deep = {deep}"
            );
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                &source,
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let derived = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D");
            let result = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(result.edges.contains(&derived), "{result:?}");
            assert!(result.is_complete(), "{result:?}");
        }

        #[test]
        #[hardwon("#21422: primitive aliases are not unresolved shadowed named types")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_hierarchy_primitive_aliases_do_not_open_shadowed_name() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; type Label string; type LabelAlias = string",
                "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type string struct{ T }",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let wrapper = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "string");
            let result = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(result.edges.contains(&wrapper), "{result:?}");
            assert!(result.is_complete(), "{result:?}");
        }

        #[test]
        #[hardwon("#21422: test-role aliases resolve through ordinary source files")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_hierarchy_test_role_alias_reaches_ordinary_wrapper() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            for role in ["test", "xtest"] {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer; import p \"example.test/root/provider\"; type A = p.W; type D A; type S struct{ D }",
                    "package provider; type I interface{ Run() }; type T struct{}; func (T) Run() {}; type W struct{ T }",
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                for table in ["go_context_publications", "go_package_instances", "go_package_imports"] {
                    conn.execute(&format!("UPDATE {table} SET complete=1 WHERE context_id=?1"), [context]).unwrap();
                }
                conn.execute("UPDATE go_package_files SET source_role=?2 WHERE package_id=(SELECT package_id FROM go_package_instances WHERE context_id=?1 AND tool_import_path='example.test/root/consumer')", rusqlite::params![context, role]).unwrap();
                conn.execute("UPDATE go_package_instances SET for_test='example.test/root/provider' WHERE context_id=?1 AND tool_import_path='example.test/root/consumer'", [context]).unwrap();
                conn.execute("UPDATE go_package_imports SET import_role=?2 WHERE context_id=?1 AND importer_package_id=(SELECT package_id FROM go_package_instances WHERE context_id=?1 AND tool_import_path='example.test/root/consumer')", rusqlite::params![context, role]).unwrap();
            });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
                let derived = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "D");
                let embedded = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "S");
                let result = operation
                    .go_direct_subtypes(
                        context,
                        role,
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(
                    result.edges.contains(&derived) && result.edges.contains(&embedded),
                    "{result:?}"
                );
                assert!(result.is_complete(), "{result:?}");
                let production = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(
                    !production.edges.contains(&derived) && !production.edges.contains(&embedded),
                    "{production:?}"
                );
            }
        }

        #[test]
        #[hardwon("#21422: a generic alias hop must not certify a complete hierarchy")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_generic_alias_hop_remains_open() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type I interface { Run() }; type T struct{}; func (T) Run() {}; type G[X any] struct { T }; type A = G[int]; type D A; type W struct { T }",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let wrapper = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W");
            let answer = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(answer.edges.contains(&wrapper), "{answer:?}");
            assert!(
                !answer.is_complete(),
                "generic alias must remain open: {answer:?}"
            );
            let generic = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "G");
            let derived = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D");
            let (copies, reasons) = operation
                .go_defined_type_copies_for_test(
                    context,
                    generic,
                    "A",
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(!copies.contains(&derived), "{copies:?}");
            assert!(
                reasons.contains(&"underlying generic type application is unsupported"),
                "{reasons:?}"
            );
        }

        #[test]
        #[hardwon(
            "#21422: qualified aliases and pointer aliases keep their actual underlying type"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_qualified_same_spelling_and_pointer_alias_discovery() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import W \"example.test/root/provider\"; type D W.W; type A = W.W; type AliasD A; type S struct { W.W }; type P = *W.W; type N P",
                "package provider; type T struct{}; func (T) Run() {}; type W struct { T }",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let wrapper = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "W");
            let defined = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "D");
            let pointed = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "N");
            let alias_copy = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "AliasD");
            let embedded = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "S");
            let (candidates, _) = operation
                .go_discover_embedding_subtypes_for_test(
                    context,
                    "go",
                    &[wrapper],
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                candidates.contains(&defined),
                "qualified defined type: {candidates:?}"
            );
            assert!(
                candidates.contains(&alias_copy),
                "qualified alias: {candidates:?}"
            );
            assert!(
                candidates.contains(&embedded),
                "qualified embedding: {candidates:?}"
            );
            assert!(
                !candidates.contains(&pointed),
                "pointer alias must not be a copy: {candidates:?}"
            );
        }

        #[test]
        #[hardwon("#21422: deep alias truncation preserves shallow wrapper witnesses")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_deep_alias_keeps_positive_and_marks_incomplete() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let deep = format!("{}W{}", "(".repeat(33), ")".repeat(33));
            let source = format!(
                "package provider; type I interface {{ Run() }}; type T struct{{}}; func (T) Run() {{}}; type W struct {{ T }}; type A = {deep}; type B = W; type Positive B; type D A"
            );
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                &source,
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let positive = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Positive");
            let answer = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(answer.edges.contains(&positive), "{answer:?}");
            assert!(!answer.is_complete(), "{answer:?}");
            assert!(
                answer
                    .open_reasons
                    .iter()
                    .any(|reason| reason.contains("depth")),
                "{answer:?}"
            );
        }

        #[test]
        #[hardwon("#21422: a defined wrapper drops its own methods but keeps promoted methods")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_defined_wrapper_reveals_shadowed_promoted_method() {
            use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use rusqlite::params;
            for shadow in [false, true] {
                let source = format!(
                    "package provider; type I interface {{ Run(); Seal() }}; type T struct{{}}; func (T) Run() {{}}; type W struct {{ T }}; func (W) Run() {{}}; type D W; func (D) Seal() {{}} {}",
                    if shadow { "func (D) Run() {}" } else { "" }
                );
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer",
                    &source,
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let method = |owner: &str, name: &str| {
                    let (ordinal, key): (u32, u32) = conn.query_row(
                    "SELECT mount.mount_ordinal, semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_callables callable ON callable.blob_id=mount.blob_id LEFT JOIN source_go_type_declarations owner ON owner.blob_id=callable.blob_id AND owner.type_id=callable.owner_type_id LEFT JOIN source_go_types receiver ON receiver.blob_id=callable.blob_id AND receiver.type_id=callable.receiver_type_id LEFT JOIN source_go_types base ON base.blob_id=receiver.blob_id AND base.type_id=CASE WHEN receiver.kind=1 THEN receiver.child1 ELSE receiver.type_id END LEFT JOIN source_go_type_names receiver_name ON receiver_name.blob_id=base.blob_id AND receiver_name.type_id=base.type_id AND receiver_name.ordinal=0 JOIN source_native_declaration_bridges bridge ON bridge.blob_id=callable.blob_id AND bridge.declaration_id=callable.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND (owner.name=?2 OR receiver_name.name=?2) AND callable.name=?3",
                    params![GO_ROOT_PROVIDER_PATH, owner, name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                ).unwrap_or_else(|error| panic!("method {owner}.{name}: {error}"));
                    SemanticId::local(ordinal, key)
                };
                let interface = method("I", "Run");
                let target = method("T", "Run");
                let family = operation
                    .go_native_method_family(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert_eq!(
                    family.implemented_by.methods.contains(&target),
                    !shadow,
                    "shadow={shadow}: {family:?}"
                );
            }
        }

        #[test]
        #[hardwon("#21422: a defined wrapper across packages must preserve promoted methods")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_defined_wrapper_cross_package_alias() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import renamed \"example.test/root/provider\"; type A = renamed.W; type D A; func (D) Seal() {}",
                "package provider; type I interface { Run(); Seal() }; type T struct{}; func (T) Run() {}; type W struct { T }",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancel = CancellationToken::new();
            let operation = fixture.open_ready(&cancel);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let derived = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "D");
            let answer = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancel,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(answer.edges.contains(&derived), "{answer:?}");
        }

        #[test]
        #[hardwon("#21422: equal underlying spellings in distinct packages are not the same type")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_defined_wrapper_same_name_in_another_package_is_not_selected() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import other \"example.test/root/other/provider\"; type D other.W; func (D) Seal() {}",
                "package provider; type I interface { Run(); Seal() }; type T struct{}; func (T) Run() {}; type W struct { T }",
                "package provider; type W struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancel = CancellationToken::new();
            let operation = fixture.open_ready(&cancel);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let derived = go_hierarchy_declaration(conn, GO_ROOT_CONSUMER_PATH, "D");
            let answer = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancel,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(!answer.edges.contains(&derived), "{answer:?}");
        }

        #[test]
        #[hardwon("#21422: defined wrappers preserve pointer embedding method sets")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: test fixture identity inspection"
        )]
        fn go_defined_wrapper_pointer_method_sets() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type I interface { Run() }; type T struct{}; func (*T) Run() {}; type W struct { T }; type D W; type P struct { *T }; type Q P",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let value_copy = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "D");
            let pointer_copy = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "Q");
            let answer = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(answer.edges.contains(&pointer_copy), "{answer:?}");
            assert!(answer.edges.contains(&value_copy), "{answer:?}");
        }

        #[test]
        #[hardwon("#16491: selected Go aliases repeatedly scanned unrelated workspace facts")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: compare selected SQL plans on a fixture, not a production answer"
        )]
        fn go_alias_member_projection_matches_original_for_selected_types() {
            use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;

            // Include distinct literal aliases, a named chain, a cycle, and an
            // ambiguous duplicate name. Source facts retain open cases.
            let mut provider = String::from(
                "package provider; type Literal = interface { M(); N() }; type Wrapped = (interface { Q() }); type Chain = Literal; type CycleA = CycleB; type CycleB = CycleA; type Ambiguous = interface { X() }; type Ambiguous = interface { Y() }; type Other struct{}; ",
            );
            for index in 0..64 {
                provider.push_str(&format!(
                    "type Many{index} = interface {{ Method{index}() }}; "
                ));
            }
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                &provider,
                "package provider; type OtherFile = interface { Z() }",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let coordinates = conn.prepare(
                "SELECT DISTINCT mount.mount_ordinal,member.definition_key FROM temp.selected_resolution_mounts mount JOIN resolution_package_members member ON member.blob_id=mount.blob_id AND member.namespace='type' WHERE mount.semantic_language='go' ORDER BY 1,2"
            ).unwrap().query_map([], |row| Ok((row.get::<_, u32>(0)?, row.get::<_, u32>(1)?)))
                .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            assert!(!coordinates.is_empty());

            let current = pinned("go_alias_member_declarations").sql;
            let start = current
                .find("SELECT alias.blob_id,alias.target_type_id,0,alias.declaration_id")
                .unwrap();
            let end = current
                .find("),\nhead(blob_id,type_id,depth,pointer_hops")
                .unwrap();
            let old_seed = "SELECT alias.blob_id,alias.target_type_id,0,alias.declaration_id FROM json_each(?1) request JOIN temp.selected_resolution_mounts seed_mount ON seed_mount.mount_ordinal=json_extract(request.value,'$[0]') JOIN main.source_go_aliases alias ON alias.blob_id=seed_mount.blob_id WHERE alias.target_type_id IS NOT NULL";
            // Recreate the c538 projection and the original pre-c538 SQL;
            // neither carries a requested key through the recursive walk.
            let previous = current
                .replace(
                    ",\n                        json_extract(request.value,'$[1]')",
                    "",
                )
                .replace(",requested_definition_key", "")
                .replace(",input.requested_definition_key", "")
                .replace(",head.requested_definition_key", "")
                .replace(
                    " alias_member INDEXED BY resolution_package_members_definition",
                    " alias_member",
                )
                .replace(
                    " AND alias_member.definition_key=head.requested_definition_key",
                    "",
                );
            let previous_start = previous
                .find("SELECT alias.blob_id,alias.target_type_id,0,alias.declaration_id")
                .unwrap();
            let previous_end = previous
                .find("),\nhead(blob_id,type_id,depth,pointer_hops")
                .unwrap();
            let original = format!(
                "{}{}{}",
                &previous[..previous_start],
                old_seed,
                &previous[previous_end..]
            )
            .replace("\n          CROSS JOIN main.", "\n          JOIN main.");
            assert!(end > start);
            let read = |sql: &str, requests: &[(u32, u32)]| {
                let input = serde_json::to_string(requests).unwrap();
                conn.prepare(sql)
                    .unwrap()
                    .query_map([input], |row| {
                        Ok((
                            row.get::<_, u32>(0)?,
                            row.get::<_, u32>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, u32>(3)?,
                        ))
                    })
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            let original_all = read(&original, &coordinates);
            assert!(
                !original_all.is_empty(),
                "fixture must project at least one literal alias"
            );
            assert!(
                original_all.len() >= 64,
                "same-file alias batch must project each method"
            );
            assert_eq!(read(&previous, &coordinates), original_all);
            assert_eq!(read(&current, &coordinates), original_all);
            for coordinate in &coordinates {
                assert_eq!(
                    read(&current, &[*coordinate]),
                    read(&original, &[*coordinate])
                );
            }
            let mut repeated = coordinates.clone();
            repeated.extend_from_slice(&coordinates);
            assert_eq!(read(&current, &repeated), read(&original, &repeated));
            assert_eq!(read(&current, &repeated), read(&previous, &repeated));

            // The shared helper also feeds these four hierarchy readers. Replay
            // their original join order with real alias/method coordinates.
            use rusqlite::types::Value;
            let provider_mount: u32 = conn.query_row(
                "SELECT mount_ordinal FROM temp.selected_resolution_mounts WHERE persisted_relative_path=?1",
                [GO_ROOT_PROVIDER_PATH], |row| row.get(0),
            ).unwrap();
            let (mount, _, name, method) = original_all
                .iter()
                .find(|(mount, _, name, _)| *mount == provider_mount && name == "Method0")
                .expect("the large provider's first literal-alias method is projected");
            let blob: i64 = conn
                .query_row(
                    "SELECT blob_id FROM temp.selected_resolution_mounts WHERE mount_ordinal=?1",
                    [mount],
                    |row| row.get(0),
                )
                .unwrap();
            let m = Value::Integer(i64::from(*mount));
            let method = Value::Integer(i64::from(*method));
            let name = Value::Text(name.clone());
            let context = Value::Integer(context);
            let role = Value::Text("go".to_string());
            let cases = [
                (
                    "go_unprojected_interface_method",
                    vec![Value::Integer(blob), name.clone(), Value::Null],
                ),
                (
                    "go_method_interface_owners",
                    vec![
                        m.clone(),
                        Value::Integer(blob),
                        name,
                        context.clone(),
                        role.clone(),
                    ],
                ),
                (
                    "go_interface_owner_for_method",
                    vec![m.clone(), method.clone(), context.clone(), role.clone()],
                ),
                (
                    "go_hierarchy_method_identity",
                    vec![m, method, context, role],
                ),
            ];
            let spelling_joins = r#"
          CROSS JOIN main.resolution_identities alias_identity INDEXED BY resolution_identities_spelling
           ON alias_identity.spelling=alias.name
          CROSS JOIN main.resolution_semantic_catalog alias_lookup INDEXED BY resolution_semantic_catalog_shared_identity
           ON alias_lookup.shared_identity=alias_identity.id AND alias_lookup.blob_id=alias.blob_id
          CROSS JOIN main.resolution_package_members alias_member INDEXED BY resolution_package_members_lookup
           ON alias_member.blob_id=alias.blob_id AND alias_member.lookup_key=alias_lookup.local_key
           AND alias_member.namespace='type'"#;
            let old_joins = r#"
          CROSS JOIN main.resolution_package_members alias_member
           ON alias_member.blob_id=alias.blob_id AND alias_member.namespace='type'
          CROSS JOIN main.resolution_semantic_catalog alias_lookup
           ON alias_lookup.blob_id=alias_member.blob_id
           AND alias_lookup.local_key=alias_member.lookup_key
          CROSS JOIN main.resolution_identities alias_identity
           ON alias_identity.id=alias_lookup.shared_identity
           AND alias_identity.spelling=alias.name"#;
            for (name, params) in cases {
                let current = pinned(name).sql;
                assert!(
                    current.contains(spelling_joins),
                    "{name}: spelling joins are present"
                );
                let previous = current.replace(spelling_joins, old_joins);
                let master =
                    previous.replace("\n          CROSS JOIN main.", "\n          JOIN main.");
                let read = |label: &str, sql: &str| {
                    let mut plan_statement =
                        conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                    let plan = plan_statement
                        .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                            row.get::<_, String>(3)
                        })
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    let mut statement = conn.prepare(sql).unwrap();
                    let columns = statement.column_count();
                    let rows = statement
                        .query_map(rusqlite::params_from_iter(params.iter()), |row| {
                            (0..columns)
                                .map(|i| row.get::<_, Value>(i))
                                .collect::<rusqlite::Result<Vec<_>>>()
                        })
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    let steps = statement.get_status(rusqlite::StatementStatus::VmStep);
                    eprintln!("#16491 {name} {label} steps={steps} rows={rows:?} plan={plan:?}");
                    rows
                };
                let actual = read("new", &current);
                assert_eq!(actual, read("a615", &previous), "{name}: previous");
                assert_eq!(actual, read("master", &master), "{name}: master");
            }
        }

        #[test]
        #[hardwon(
            "#8751: review found a parenthesized interface-literal alias target made direct subtypes falsely Complete"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_alias_interface_literal_wrappers_are_definite() {
            use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use rusqlite::params;
            for source in [
                "package provider; type I interface{ M() }; type Alias = interface{ M() }; type S struct{}; func (S) M() {}",
                "package provider; type I interface{ M() }; type Alias = (interface{ M() }); type S struct{}; func (S) M() {}",
            ] {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer",
                    source,
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
                let implementer = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "S");
                let subtype = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(subtype.is_complete(), "{source}: {subtype:?}");
                assert!(
                    subtype.edges.contains(&implementer),
                    "{source}: {subtype:?}"
                );
                let (alias_mount, alias_key): (u32, u32) = conn.query_row(
                    "SELECT mount.mount_ordinal,member.definition_key FROM temp.selected_resolution_mounts mount JOIN resolution_package_members member ON member.blob_id=mount.blob_id AND member.namespace='type' JOIN resolution_semantic_catalog catalog ON catalog.blob_id=member.blob_id AND catalog.local_key=member.lookup_key JOIN resolution_identities identity ON identity.id=catalog.shared_identity JOIN source_go_aliases alias ON alias.blob_id=member.blob_id AND alias.name=identity.spelling WHERE mount.persisted_relative_path=?1 AND alias.name='Alias'",
                    [GO_ROOT_PROVIDER_PATH], |row| Ok((row.get(0)?,row.get(1)?)),
                ).unwrap();
                let alias_subtypes = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        SemanticId::local(alias_mount, alias_key),
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(
                    alias_subtypes.is_complete() && alias_subtypes.edges.contains(&implementer),
                    "{source}: {alias_subtypes:?}"
                );
                let (mount, key): (u32, u32) = conn
                    .query_row(
                        "SELECT mount.mount_ordinal,semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_type_declarations owner ON owner.blob_id=mount.blob_id JOIN source_go_callables method ON method.blob_id=owner.blob_id AND method.owner_type_id=owner.type_id JOIN source_native_declaration_bridges bridge ON bridge.blob_id=method.blob_id AND bridge.declaration_id=method.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND owner.name='I' AND method.name='M'",
                        params![GO_ROOT_PROVIDER_PATH],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap();
                let family = operation
                    .go_native_method_family(
                        context,
                        "go",
                        SemanticId::local(mount, key),
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(family.implemented_by.is_complete(), "{source}: {family:?}");
                let (s_mount, s_key): (u32, u32) = conn.query_row(
                    "SELECT mount.mount_ordinal,semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_callables method ON method.blob_id=mount.blob_id AND method.name='M' AND method.receiver_type_id IS NOT NULL JOIN source_native_declaration_bridges bridge ON bridge.blob_id=method.blob_id AND bridge.declaration_id=method.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1",
                    [GO_ROOT_PROVIDER_PATH], |row| Ok((row.get(0)?,row.get(1)?)),
                ).unwrap();
                assert!(
                    family
                        .implemented_by
                        .methods
                        .contains(&SemanticId::local(s_mount, s_key)),
                    "{source}: {family:?}"
                );
            }
        }

        #[test]
        #[hardwon(
            "#8852: review found a pointer-to-interface alias was classified as the interface"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_pointer_and_partial_interface_aliases_stay_open() {
            use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let deep = format!("{}interface{{M()}}{}", "(".repeat(33), ")".repeat(33));
            let source = format!(
                "package provider; type I interface{{N()}}; type P = *interface{{M()}}; type Mixed = interface{{I; M()}}; type Constraint = interface{{~int; M()}}; type Deep = {deep}; type S struct{{}}; func (S) M() {{}}"
            );
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                &source,
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            for name in ["P", "Mixed", "Constraint", "Deep"] {
                let (mount,key): (u32,u32) = conn.query_row(
                    "SELECT mount.mount_ordinal,member.definition_key FROM temp.selected_resolution_mounts mount JOIN resolution_package_members member ON member.blob_id=mount.blob_id AND member.namespace='type' JOIN resolution_semantic_catalog catalog ON catalog.blob_id=member.blob_id AND catalog.local_key=member.lookup_key JOIN resolution_identities identity ON identity.id=catalog.shared_identity JOIN source_go_aliases alias ON alias.blob_id=member.blob_id AND alias.name=identity.spelling WHERE mount.persisted_relative_path=?1 AND alias.name=?2",
                    rusqlite::params![GO_ROOT_PROVIDER_PATH,name], |row| Ok((row.get(0)?,row.get(1)?)),
                ).unwrap();
                let alias = SemanticId::local(mount, key);
                assert_eq!(
                    format!(
                        "{:?}",
                        operation
                            .go_type_supports(context, "go", alias, &cancellation)
                            .unwrap()
                    ),
                    "Open",
                    "{name}"
                );
                let inventory = operation
                    .ready
                    .typed_source()
                    .go_member_declarations(&[alias], &cancellation)
                    .unwrap()
                    .unwrap();
                assert!(!inventory.iter().any(|entry| entry.definition == alias && matches!(entry.kind, brokk_bifrost_analysis::analyzer::resolution::GoMemberDeclarationKind::Interface { .. })), "{name}: {inventory:?}");
                let answer = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        alias,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(
                    !answer.is_complete() && answer.edges.is_empty(),
                    "{name}: {answer:?}"
                );
            }
        }

        #[test]
        #[hardwon(
            "#8852: review found an unprojected deep alias literal let a named interface's subtypes close without its embedder"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_unprojected_alias_literals_keep_inverse_open() {
            use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let deep = format!("{}interface{{M()}}{}", "(".repeat(33), ")".repeat(33));
            for (case, alias, extra) in [
                ("Deep", deep, ""),
                (
                    "Mixed",
                    "interface{ J; M() }".to_string(),
                    "type J interface{ N() }; func (S) N() {}",
                ),
                ("P", "*interface{ M() }".to_string(), ""),
            ] {
                let source = format!(
                    "package provider; type I interface{{ M() }}; type {case} = {alias}; type S struct{{ {case} }}; {extra}"
                );
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer",
                    &source,
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let interface = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
                let subtype = operation
                    .go_direct_subtypes(
                        context,
                        "go",
                        interface,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                let (mount,key): (u32,u32) = conn.query_row(
                    "SELECT mount.mount_ordinal,semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_type_declarations owner ON owner.blob_id=mount.blob_id AND owner.name='I' JOIN source_go_callables method ON method.blob_id=owner.blob_id AND method.owner_type_id=owner.type_id AND method.name='M' JOIN source_native_declaration_bridges bridge ON bridge.blob_id=method.blob_id AND bridge.declaration_id=method.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1",
                    [GO_ROOT_PROVIDER_PATH], |row| Ok((row.get(0)?,row.get(1)?)),
                ).unwrap();
                let family = operation
                    .go_native_method_family(
                        context,
                        "go",
                        SemanticId::local(mount, key),
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(!subtype.is_complete(), "{case}: {subtype:?}");
                assert!(
                    subtype
                        .open_reasons
                        .contains(&"interface method has no declaring interface identity"),
                    "{case}: {subtype:?}"
                );
                assert!(!family.implemented_by.is_complete(), "{case}: {family:?}");
                assert!(
                    family
                        .implemented_by
                        .open_reasons
                        .contains(&"interface method has no declaring interface identity"),
                    "{case}: {family:?}"
                );
            }
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_embedded_interface_literal_stays_open() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                "package provider; type I interface{M()}; type J interface{interface{M()}}; type S struct{}; func (S) M(){}",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let interface = go_hierarchy_declaration(
                operation.ready.inventory.connection(),
                GO_ROOT_PROVIDER_PATH,
                "J",
            );
            let answer = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                answer
                    .open_reasons
                    .contains(&"interface method set is incomplete"),
                "{answer:?}"
            );
            assert!(!answer.is_complete(), "{answer:?}");
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_direct_supertypes_confirm_selected_struct_and_interface_embeddings() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let (fixture, context) = go_hierarchy_store();
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let declaration = |path: &str, name: &str| go_hierarchy_declaration(conn, path, name);
            for (child, parent) in [("Wrap", "Base"), ("J", "I")] {
                let answer = operation
                    .go_direct_supertypes(
                        context,
                        "go",
                        declaration(GO_ROOT_CONSUMER_PATH, child),
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(
                    answer.embeddings_complete() && !answer.forward_satisfaction_enumerated,
                    "{answer:?}"
                );
                assert!(
                    answer.parents.iter().any(
                        |edge| edge.targets == vec![declaration(GO_ROOT_PROVIDER_PATH, parent)]
                    ),
                    "{answer:?}"
                );
            }
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_forward_supertypes_confirm_structural_targets_and_inherited_interfaces() {
            use brokk_bifrost_analysis::analyzer::resolution::ResolutionTypeRef;
            use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import p \"example.test/root/provider\"; type Use struct{p.T}",
                "package provider; type T struct{}; func (T) Foo(){}; func (T) F() Missing { panic(0) }; type J interface{Foo()}; type I interface{J}; type K interface{I}; type Cut interface{J; Missing}; type E interface{}; type EU interface{Missing}; type Io interface{F() Missing}; type J2 interface{Foo(); Bar()}; type P struct{}; func (*P) Ptr(){}; type IP interface{Ptr()}; type W struct{E}; func (W) Foo(){}; type S struct{}; func (*S) Promoted(){}; type EmbeddedPointer struct{*S}; type IM interface{Promoted()}",
                "package provider; type Decoy struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let declaration =
                |name: &str| go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, name);
            let census = operation
                .go_forward_package_census(
                    context,
                    "go",
                    None,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert_eq!(census, None, "selected source census: {census:?}");
            let stopped_session = ResolutionSession::bounded_with_total_work(
                Default::default(),
                1,
                Some(&cancellation),
            );
            let stopped = operation
                .go_forward_package_census(context, "go", None, &cancellation, &stopped_session)
                .unwrap();
            assert_eq!(stopped, Some("forward census was stopped"));
            let parents = |name: &str| {
                operation
                    .go_direct_supertypes(
                        context,
                        "go",
                        declaration(name),
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap()
            };
            let t = parents("T");
            for name in ["J", "I", "K"] {
                assert!(
                    t.parents
                        .iter()
                        .any(|parent| parent.targets == vec![declaration(name)]),
                    "{name}: {t:?}"
                );
            }
            // `interface{}` is satisfied by every type but is nobody's ancestor (#7509).
            for name in ["Cut", "EU", "Io", "E"] {
                assert!(
                    !t.parents
                        .iter()
                        .any(|parent| parent.targets == vec![declaration(name)]),
                    "{name}: {t:?}"
                );
            }
            assert!(!t.forward_open_reasons.is_empty(), "{t:?}");
            assert!(
                t.forward_open_reasons
                    .iter()
                    .any(|reason| reason.contains("target closure")),
                "target closure gap must coexist with J, I and K: {t:?}"
            );
            let j2 = parents("J2");
            assert!(
                j2.parents
                    .iter()
                    .any(|parent| parent.targets == vec![declaration("I")]),
                "{j2:?}"
            );
            let p = parents("P");
            assert!(
                p.parents
                    .iter()
                    .any(|parent| parent.targets == vec![declaration("IP")]),
                "{p:?}"
            );
            assert!(!p.forward_satisfaction_enumerated, "{p:?}");
            let p_id = declaration("P");
            let ip_id = declaration("IP");
            let value_proof = operation
                .go_selected_type_satisfaction_for_test(
                    context,
                    "go",
                    ResolutionTypeRef::new(p_id, 0),
                    ip_id,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap()
                .unwrap();
            let pointer_proof = operation
                .go_selected_type_satisfaction_for_test(
                    context,
                    "go",
                    ResolutionTypeRef::new(p_id, 1),
                    ip_id,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap()
                .unwrap();
            assert_ne!(value_proof, GoMethodSatisfaction::Satisfies);
            assert_eq!(pointer_proof, GoMethodSatisfaction::Satisfies);
            let inverse = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    ip_id,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(inverse.is_complete(), "{inverse:?}");
            assert!(inverse.edges.contains(&p_id), "{inverse:?}");
            let embedded_pointer = declaration("EmbeddedPointer");
            let im = declaration("IM");
            assert_eq!(
                operation
                    .go_selected_type_satisfaction_for_test(
                        context,
                        "go",
                        ResolutionTypeRef::new(embedded_pointer, 0),
                        im,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap(),
                Some(GoMethodSatisfaction::Satisfies)
            );
            let promoted_parents = parents("EmbeddedPointer");
            assert!(
                promoted_parents
                    .parents
                    .iter()
                    .any(|parent| parent.targets == vec![im]),
                "{promoted_parents:?}"
            );
            let promoted_inverse = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    im,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                promoted_inverse.edges.contains(&embedded_pointer),
                "{promoted_inverse:?}"
            );
            let value_inverse = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    declaration("J"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                value_inverse.edges.contains(&declaration("T")),
                "{value_inverse:?}"
            );
            let (ordinal, key): (u32, u32) = conn.query_row(
                "SELECT mount.mount_ordinal, semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_type_declarations owner ON owner.blob_id=mount.blob_id JOIN source_go_callables method ON method.blob_id=owner.blob_id AND method.owner_type_id=owner.type_id JOIN source_native_declaration_bridges bridge ON bridge.blob_id=method.blob_id AND bridge.declaration_id=method.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND owner.name='IP' AND method.name='Ptr'",
                [GO_ROOT_PROVIDER_PATH],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            let family = operation
                .go_native_method_family(
                    context,
                    "go",
                    brokk_bifrost_analysis::analyzer::resolution::model::SemanticId::local(
                        ordinal, key,
                    ),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            let (pointer_ordinal, pointer_key): (u32, u32) = conn.query_row(
                "SELECT mount.mount_ordinal, semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_callables method ON method.blob_id=mount.blob_id AND method.receiver_type_id IS NOT NULL JOIN source_native_declaration_bridges bridge ON bridge.blob_id=method.blob_id AND bridge.declaration_id=method.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND method.name='Ptr'",
                [GO_ROOT_PROVIDER_PATH],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            assert!(
                family.implemented_by.methods.contains(
                    &brokk_bifrost_analysis::analyzer::resolution::model::SemanticId::local(
                        pointer_ordinal,
                        pointer_key
                    )
                ),
                "{family:?}"
            );
            let mut cut = None;
            for total_work_limit in [32, 64, 128, 256, 512, 1024, 2048, 4096] {
                let session = ResolutionSession::bounded_with_total_work(
                    Default::default(),
                    total_work_limit,
                    Some(&cancellation),
                );
                let answer = operation
                    .go_direct_supertypes(context, "go", declaration("W"), &cancellation, &session)
                    .unwrap();
                if answer
                    .parents
                    .iter()
                    .any(|parent| parent.targets == vec![declaration("E")])
                    && answer
                        .forward_open_reasons
                        .contains(&"forward interface target closure was stopped")
                {
                    cut = Some((total_work_limit, answer));
                    break;
                }
            }
            let (total_work_limit, cut) =
                cut.expect("a bounded target closure cut after E was proven");
            assert!(
                !cut.forward_satisfaction_enumerated,
                "{total_work_limit}: {cut:?}"
            );
            assert!(
                cut.parents
                    .iter()
                    .any(|parent| parent.targets == vec![declaration("E")]),
                "{total_work_limit}: {cut:?}"
            );
            assert!(
                !cut.parents
                    .iter()
                    .any(|parent| parent.targets == vec![declaration("Cut")]),
                "{total_work_limit}: {cut:?}"
            );
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_forward_census_refuses_recovered_and_sourceless_peers() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            for variant in ["recovered", "sourceless"] {
                let provider = if variant == "recovered" {
                    "package provider; type T struct{}; func (T) M(){}; type I interface{M()}; func broken("
                } else {
                    "package provider; type T struct{}; func (T) M(){}; type I interface{M()}"
                };
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer; import p \"example.test/root/provider\"; type Use struct{p.T}",
                    provider,
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    conn.execute("UPDATE go_context_publications SET complete=1 WHERE context_id=?1", [context]).unwrap();
                    conn.execute("UPDATE go_package_instances SET complete=1 WHERE context_id=?1", [context]).unwrap();
                    match variant {
                        "recovered" => {
                            let recovered: i64 = conn.query_row("SELECT count(*) FROM source_structural_recovered_regions", [], |row| row.get(0)).unwrap();
                            assert!(recovered > 0, "fixture must publish a recovered peer");
                        }
                        "sourceless" => { conn.execute("INSERT INTO go_package_instances(context_id,tool_import_path,package_name,for_test,provider_directory,provider_digest,complete,gaps,provider_kind,unit_key) VALUES(?1,'example.test/root/empty','empty','','',zeroblob(32),1,jsonb('[]'),'workspace',randomblob(32))", [context]).unwrap(); }
                        _ => unreachable!(),
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let census = operation
                    .go_forward_package_census(
                        context,
                        "go",
                        None,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(census.is_some(), "{variant}: {census:?}");
                let scan = operation
                    .go_forward_empty_interface_scan(
                        context,
                        "go",
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                let declaration = go_hierarchy_declaration(
                    operation.ready.inventory.connection(),
                    GO_ROOT_PROVIDER_PATH,
                    "T",
                );
                let answer = operation
                    .go_direct_supertypes_with_scan(
                        context,
                        "go",
                        declaration,
                        &scan,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(
                    !answer.forward_satisfaction_enumerated
                        && !answer.forward_open_reasons.is_empty(),
                    "{variant}: {answer:?}"
                );
            }
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_forward_satisfaction_closes_clean_named_inventory_but_not_inline_alias() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            for alias in [0, 1, 2, 3, 4] {
                let provider = match alias {
                    0 => {
                        "package provider; type T struct{}; func (T) M(){}; type I interface{M()}; type E interface{}".to_string()
                    }
                    1 => {
                        "package provider; type T struct{}; func (T) M(){}; type I interface{M()}; type E = interface{}".to_string()
                    }
                    2 => {
                        "package provider; type T struct{}; func (T) M(){}; type I interface{M()}; type E = (interface{})"
                            .to_string()
                    }
                    3 => format!(
                        "package provider; type T struct{{}}; func (T) M(){{}}; type I interface{{M()}}; type E = {}interface{{}}{}",
                        "(".repeat(40), ")".repeat(40)
                    ),
                    _ => "package provider; type T struct{}; func (T) M(){}; type I interface{M()}; type N = (((int)))".to_string(),
                };
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer; import p \"example.test/root/provider\"; type Use struct{p.T}",
                    &provider,
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                if alias == 3 {
                    let wrappers: i64 = operation
                        .ready
                        .inventory
                        .connection()
                        .query_row(
                            "SELECT count(*) FROM temp.selected_resolution_mounts mount \
                         JOIN main.source_go_aliases alias ON alias.blob_id=mount.blob_id \
                         JOIN main.source_go_types ty ON ty.blob_id=alias.blob_id \
                         WHERE mount.persisted_relative_path=?1 AND alias.name='E' AND ty.kind=8",
                            [GO_ROOT_PROVIDER_PATH],
                            |row| row.get(0),
                        )
                        .unwrap();
                    assert!(wrappers > 32, "deep alias was not published: {wrappers}");
                }
                let root = go_hierarchy_declaration(
                    operation.ready.inventory.connection(),
                    GO_ROOT_PROVIDER_PATH,
                    "T",
                );
                let interface = go_hierarchy_declaration(
                    operation.ready.inventory.connection(),
                    GO_ROOT_PROVIDER_PATH,
                    "I",
                );
                let answer = operation
                    .go_direct_supertypes(
                        context,
                        "go",
                        root,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(
                    answer
                        .parents
                        .iter()
                        .any(|parent| parent.targets == vec![interface]),
                    "{alias}: {answer:?}"
                );
                if (1..=3).contains(&alias) {
                    assert!(!answer.forward_satisfaction_enumerated, "{answer:?}");
                    assert!(
                        answer
                            .forward_open_reasons
                            .iter()
                            .any(|reason| reason.contains("inline interface alias")),
                        "{answer:?}"
                    );
                } else {
                    assert!(answer.forward_satisfaction_enumerated, "{answer:?}");
                }
            }
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_forward_empty_scan_selected_interface_shapes() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let provider = "package provider; type T struct{}; func (T) M(){}; type E interface{}; type EC interface{/* comment */}; type F interface{E}; type P interface{(E)}; type Q interface{missing.X}; type A = E; type FA interface{A}; type C interface{~int | ~string}; type Comparable interface{comparable}; type U interface{M(); missing.X}; type I interface{M()}";
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import p \"example.test/root/provider\"; type Use struct{p.T}",
                provider,
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            for (name, expected) in [
                ("E", 0),
                ("EC", 0),
                ("F", 1),
                ("P", 1),
                ("Q", 1),
                ("FA", 1),
                ("C", 1),
                ("Comparable", 1),
                ("U", 1),
                ("I", 1),
            ] {
                let flag: i64 = conn.query_row(
                    "SELECT ty.has_named_children FROM temp.selected_resolution_mounts mount JOIN source_go_type_declarations declaration ON declaration.blob_id=mount.blob_id JOIN source_go_types ty ON ty.blob_id=declaration.blob_id AND ty.type_id=declaration.type_id AND ty.kind=13 WHERE mount.persisted_relative_path=?1 AND declaration.name=?2",
                    rusqlite::params![GO_ROOT_PROVIDER_PATH, name], |row| row.get(0)
                ).unwrap();
                assert_eq!(flag, expected, "{name}");
            }
            let scan = operation
                .go_forward_empty_interface_scan(
                    context,
                    "go",
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            let declaration = |name| go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, name);
            let answer = operation
                .go_direct_supertypes_with_scan(
                    context,
                    "go",
                    declaration("T"),
                    &scan,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            // Empty interfaces, however spelled, are never ancestors (#7509).
            for name in ["E", "EC", "F"] {
                assert!(
                    !answer
                        .parents
                        .iter()
                        .any(|parent| parent.targets == vec![declaration(name)]),
                    "{name}: {answer:?}"
                );
            }
            assert!(
                answer
                    .parents
                    .iter()
                    .any(|parent| parent.targets == vec![declaration("I")]),
                "{answer:?}"
            );
            assert!(
                !answer
                    .parents
                    .iter()
                    .any(|parent| parent.targets == vec![declaration("C")]),
                "{answer:?}"
            );
            assert!(
                !scan.is_complete(),
                "unresolved or constraint inventories keep the scan open: {scan:?}"
            );
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_forward_empty_scan_excludes_own_method_with_unresolved_embedding() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import p \"example.test/root/provider\"; type Use struct{p.T}",
                "package provider; type R struct{}; type T struct{}; func (T) M(){}; type E interface{}; type U interface{M(); missing.X}",
                "package provider; type Other struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let declaration = |name| go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, name);
            let scan = operation
                .go_forward_empty_interface_scan(
                    context,
                    "go",
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(scan.is_complete(), "{scan:?}");
            let r = operation
                .go_direct_supertypes_with_scan(
                    context,
                    "go",
                    declaration("R"),
                    &scan,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(r.forward_satisfaction_enumerated, "{r:?}");
            assert!(
                !r.parents
                    .iter()
                    .any(|parent| parent.targets == vec![declaration("E")]),
                "{r:?}"
            );
            let t = operation
                .go_direct_supertypes_with_scan(
                    context,
                    "go",
                    declaration("T"),
                    &scan,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(!t.forward_satisfaction_enumerated, "{t:?}");
            assert!(
                t.forward_open_reasons
                    .iter()
                    .any(|reason| reason.contains("inventory")),
                "{t:?}"
            );
            assert!(
                !t.parents
                    .iter()
                    .any(|parent| parent.targets == vec![declaration("U")]),
                "{t:?}"
            );
        }

        #[test]
        #[hardwon(
            "#7509: go_direct_subtypes listed the queried interface as its own direct subtype"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_direct_subtypes_confirm_embedded_and_combined_method_receivers() {
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            let (fixture, context) = go_hierarchy_store();
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let declaration = |path: &str, name: &str| go_hierarchy_declaration(conn, path, name);
            let reverse = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    declaration(GO_ROOT_PROVIDER_PATH, "Base"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(reverse.is_complete(), "{reverse:?}");
            assert_eq!(
                reverse.edges,
                vec![
                    declaration(GO_ROOT_CONSUMER_PATH, "Wrap"),
                    declaration(GO_ROOT_CONSUMER_PATH, "Mix"),
                    declaration(GO_ROOT_CONSUMER_PATH, "Mid"),
                ]
            );
            let interface_reverse = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    declaration(GO_ROOT_PROVIDER_PATH, "I"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            let interface = declaration(GO_ROOT_PROVIDER_PATH, "I");
            assert!(
                !interface_reverse.edges.contains(&interface),
                "{interface_reverse:?}"
            );
            assert!(
                !interface_reverse.ambiguous.contains(&interface),
                "{interface_reverse:?}"
            );
            assert!(
                !interface_reverse.open.contains(&interface),
                "{interface_reverse:?}"
            );
            assert!(
                interface_reverse
                    .edges
                    .contains(&declaration(GO_ROOT_CONSUMER_PATH, "J")),
                "{interface_reverse:?}"
            );
            assert!(
                interface_reverse
                    .edges
                    .contains(&declaration(GO_ROOT_PROVIDER_PATH, "Base")),
                "{interface_reverse:?}"
            );
            assert!(
                interface_reverse
                    .edges
                    .contains(&declaration(GO_ROOT_CONSUMER_PATH, "Wrap")),
                "{interface_reverse:?}"
            );
            for name in ["Mid", "Leaf"] {
                assert!(
                    interface_reverse
                        .edges
                        .contains(&declaration(GO_ROOT_CONSUMER_PATH, name)),
                    "{name}: {interface_reverse:?}"
                );
            }
            assert!(
                interface_reverse
                    .edges
                    .contains(&declaration(GO_ROOT_CONSUMER_PATH, "SJ")),
                "{interface_reverse:?}"
            );
            assert!(
                interface_reverse
                    .edges
                    .contains(&declaration(GO_ROOT_CONSUMER_PATH, "SA")),
                "{interface_reverse:?}"
            );
            assert!(interface_reverse.is_complete(), "{interface_reverse:?}");
            let (alias_mount, alias_key): (u32, u32) = conn
                .query_row(
                    "SELECT mount.mount_ordinal,member.definition_key FROM temp.selected_resolution_mounts mount JOIN resolution_package_members member ON member.blob_id=mount.blob_id AND member.namespace='type' JOIN resolution_semantic_catalog catalog ON catalog.blob_id=member.blob_id AND catalog.local_key=member.lookup_key JOIN resolution_identities identity ON identity.id=catalog.shared_identity JOIN source_go_aliases alias ON alias.blob_id=member.blob_id AND alias.name=identity.spelling WHERE mount.persisted_relative_path=?1 AND alias.name='Alias'",
                    [GO_ROOT_CONSUMER_PATH],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                operation
                    .go_point_type_name(
                        brokk_bifrost_analysis::analyzer::resolution::model::SemanticId::local(
                            alias_mount,
                            alias_key,
                        ),
                        &cancellation,
                    )
                    .unwrap(),
                Some("Alias".to_string())
            );
            let alias_reverse = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    brokk_bifrost_analysis::analyzer::resolution::model::SemanticId::local(
                        alias_mount,
                        alias_key,
                    ),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(alias_reverse.is_complete(), "{alias_reverse:?}");
            assert!(
                alias_reverse
                    .edges
                    .contains(&declaration(GO_ROOT_CONSUMER_PATH, "SA")),
                "{alias_reverse:?}"
            );
            assert!(
                alias_reverse
                    .edges
                    .contains(&declaration(GO_ROOT_PROVIDER_PATH, "Base")),
                "cross-blob implementer missing: {alias_reverse:?}"
            );
            let alias = brokk_bifrost_analysis::analyzer::resolution::model::SemanticId::local(
                alias_mount,
                alias_key,
            );
            let member_key: u32 = conn.query_row(
                "SELECT owner.definition_semantic_key FROM temp.selected_resolution_mounts mount JOIN resolution_package_members member ON member.blob_id=mount.blob_id AND member.namespace='type' JOIN resolution_semantic_catalog catalog ON catalog.blob_id=member.blob_id AND catalog.local_key=member.lookup_key JOIN resolution_identities identity ON identity.id=catalog.shared_identity AND identity.spelling='Alias' JOIN resolution_declaration_types alias_type ON alias_type.blob_id=member.blob_id AND alias_type.definition=member.definition_key AND alias_type.role=3 JOIN resolution_type_transfers transfer ON transfer.blob_id=alias_type.blob_id AND transfer.target_slot=alias_type.slot JOIN resolution_declaration_types literal_type ON literal_type.blob_id=transfer.blob_id AND literal_type.slot=transfer.source_slot AND literal_type.role=3 JOIN resolution_member_owner_properties owner ON owner.blob_id=literal_type.blob_id AND owner.owner_definition_semantic_key=literal_type.definition AND owner.member_name='M' WHERE mount.persisted_relative_path=?1",
                [GO_ROOT_CONSUMER_PATH], |row| row.get(0),
            ).unwrap();
            let inventory = operation
                .ready
                .typed_source()
                .go_member_declarations(&[alias], &cancellation)
                .unwrap()
                .unwrap();
            assert!(
                matches!(&inventory[..], [brokk_bifrost_analysis::analyzer::resolution::GoMemberDeclaration { kind: brokk_bifrost_analysis::analyzer::resolution::GoMemberDeclarationKind::Interface { methods }, .. }] if methods.len() == 1 && methods[0].definition == Some(brokk_bifrost_analysis::analyzer::resolution::model::SemanticId::local(alias_mount, member_key))),
                "{inventory:?}"
            );
            let (sa_mount, sa_key): (u32, u32) = conn.query_row(
                "SELECT mount.mount_ordinal,semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_callables method ON method.blob_id=mount.blob_id AND method.name='M' AND method.receiver_type_id IS NOT NULL JOIN source_native_declaration_bridges bridge ON bridge.blob_id=method.blob_id AND bridge.declaration_id=method.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1",
                [GO_ROOT_CONSUMER_PATH],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            let alias_family = operation
                .go_native_method_family(
                    context,
                    "go",
                    brokk_bifrost_analysis::analyzer::resolution::model::SemanticId::local(
                        alias_mount,
                        member_key,
                    ),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                alias_family.implemented_by.is_complete(),
                "{alias_family:?}"
            );
            assert!(
                alias_family.implemented_by.methods.contains(
                    &brokk_bifrost_analysis::analyzer::resolution::model::SemanticId::local(
                        sa_mount, sa_key
                    )
                ),
                "{alias_family:?}"
            );
            let combined = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    declaration(GO_ROOT_PROVIDER_PATH, "I2"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(combined.is_complete(), "{combined:?}");
            assert!(
                combined
                    .edges
                    .contains(&declaration(GO_ROOT_CONSUMER_PATH, "Mix")),
                "{combined:?}"
            );
            assert!(
                !combined
                    .edges
                    .contains(&declaration(GO_ROOT_PROVIDER_PATH, "Base")),
                "{combined:?}"
            );
            let unenumerable = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    declaration(GO_ROOT_PROVIDER_PATH, "Any"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            // Every type satisfies `interface{}`; it is supported but never expanded (#7509).
            assert!(unenumerable.is_complete(), "{unenumerable:?}");
            assert!(unenumerable.edges.is_empty(), "{unenumerable:?}");
            let tiny = ResolutionSession::bounded_with_total_work(
                brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget::default(),
                1,
                Some(&cancellation),
            );
            let exhausted = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    declaration(GO_ROOT_PROVIDER_PATH, "Base"),
                    &cancellation,
                    &tiny,
                )
                .unwrap();
            assert!(!exhausted.is_complete(), "{exhausted:?}");
            assert!(
                exhausted
                    .open_reasons
                    .iter()
                    .any(|reason| reason.contains("budget")),
                "{exhausted:?}"
            );
        }

        #[test]
        #[hardwon(
            "#7509: go_native_method_family listed the queried method in its own Implements and ImplementedBy"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_native_method_family_confirms_both_directions_and_source_roles() {
            use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use rusqlite::params;
            let (fixture, context) = go_hierarchy_store();
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let method = |owner: &str, name: &str| {
                let (ordinal, key): (u32, u32) = conn.query_row(
                    "SELECT mount.mount_ordinal,semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_type_declarations owner ON owner.blob_id=mount.blob_id JOIN source_go_callables callable ON callable.blob_id=owner.blob_id JOIN source_native_declaration_bridges bridge ON bridge.blob_id=callable.blob_id AND bridge.declaration_id=callable.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND owner.name=?2 AND callable.name=?3 AND (callable.owner_type_id=owner.type_id OR (owner.name='Base' AND callable.owner_type_id IS NULL))",
                    params![GO_ROOT_PROVIDER_PATH, owner, name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                ).unwrap();
                SemanticId::local(ordinal, key)
            };
            let family = operation
                .go_native_method_family(
                    context,
                    "go",
                    method("Base", "M"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(!family.implements.is_complete(), "{family:?}");
            assert!(
                family
                    .implements
                    .open_reasons
                    .contains(&"promoted method selection does not certify earlier formal IDs")
            );
            assert!(
                !family.implements.methods.contains(&method("Base", "M")),
                "{family:?}"
            );
            assert!(
                family.implements.methods.contains(&method("I", "M")),
                "{family:?}"
            );
            let inverse = operation
                .go_native_method_family(
                    context,
                    "go",
                    method("I", "M"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(inverse.implemented_by.is_complete(), "{inverse:?}");
            assert!(
                !inverse.implements.methods.contains(&method("I", "M")),
                "{inverse:?}"
            );
            assert!(
                !inverse.implemented_by.methods.contains(&method("I", "M")),
                "{inverse:?}"
            );
            assert!(
                inverse.implemented_by.methods.len() >= 3,
                "embedded interface promotions missing from ImplementedBy: {inverse:?}"
            );
            assert!(
                inverse
                    .implemented_by
                    .methods
                    .contains(&method("Base", "M")),
                "{inverse:?}"
            );
            assert!(family.implements.read_keys.coverage.is_some());
            assert!(family.implements.read_keys.names.iter().any(|key| {
                key.relation == brokk_bifrost_store::analyzer::store::resolution::TypedFactRelation::InterfaceMethodLookup
            }));
            let decoy_method: (u32, u32) = conn.query_row(
                "SELECT mount.mount_ordinal,semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_callables callable ON callable.blob_id=mount.blob_id JOIN source_native_declaration_bridges bridge ON bridge.blob_id=callable.blob_id AND bridge.declaration_id=callable.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND callable.name='M'",
                [GO_ROOT_DECOY_PATH],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).unwrap();
            let decoy_method = SemanticId::local(decoy_method.0, decoy_method.1);
            assert!(
                !family.implements.methods.contains(&decoy_method),
                "{family:?}"
            );
            let test_family = operation
                .go_native_method_family(
                    context,
                    "test",
                    method("Base", "M"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                test_family.implements.methods.contains(&decoy_method),
                "{test_family:?}"
            );
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let stopped = operation
                .go_native_method_family(
                    context,
                    "go",
                    method("Base", "M"),
                    &cancelled,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(!stopped.implements.is_complete(), "{stopped:?}");
            assert!(!stopped.implemented_by.is_complete(), "{stopped:?}");
            assert!(
                stopped
                    .implements
                    .open_reasons
                    .iter()
                    .any(|reason| reason.contains("cancelled")),
                "{stopped:?}"
            );
            assert!(
                stopped
                    .implemented_by
                    .open_reasons
                    .iter()
                    .any(|reason| reason.contains("cancelled")),
                "{stopped:?}"
            );
        }

        #[test]
        #[hardwon(
            "#7509: anonymous interface method family returned a closed empty implementor set"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_anonymous_interface_method_family_probe() {
            use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use rusqlite::{OptionalExtension, params};
            let cases = [
                (
                    "parameter",
                    "package provider; type T struct{}; func (T) M(){}; func f(x interface{ M() }) { x.M() }",
                    "M",
                ),
                (
                    "field",
                    "package provider; type T struct{}; func (T) Y(){}; type W struct{ f interface{ Y() } }",
                    "Y",
                ),
                (
                    "field_pair",
                    "package provider; type T struct{}; func (T) Y(){}; type W struct{ f interface{ Y() }; g interface{ Y() } }",
                    "Y",
                ),
                (
                    "deep_alias",
                    &format!(
                        "package provider; type T struct{{}}; func (T) M(){{}}; type E = {}interface{{ M() }}{}",
                        "(".repeat(40),
                        ")".repeat(40)
                    ),
                    "M",
                ),
                (
                    "named",
                    "package provider; type T struct{}; func (T) M(){}; type I interface{ M() }",
                    "M",
                ),
            ];
            let mut false_closed = Vec::new();
            for (case, source, name) in cases {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer",
                    source,
                    "package provider; type Other struct{}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute(move |conn| {
                    for table in [
                        "go_context_publications",
                        "go_package_instances",
                        "go_package_imports",
                    ] {
                        conn.execute(
                            &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                            [context],
                        )
                        .unwrap();
                    }
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                let method: Option<(u32, u32)> = conn.query_row(
                    "SELECT mount.mount_ordinal, semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_callables callable ON callable.blob_id=mount.blob_id JOIN source_go_types owner ON owner.blob_id=callable.blob_id AND owner.type_id=callable.owner_type_id AND owner.kind=13 JOIN source_native_declaration_bridges bridge ON bridge.blob_id=callable.blob_id AND bridge.declaration_id=callable.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND callable.name=?2 AND callable.is_method=1 LIMIT 1",
                    params![GO_ROOT_PROVIDER_PATH, name], |row| Ok((row.get(0)?, row.get(1)?)),
                ).optional().unwrap();
                eprintln!("{case}: selected interface method = {method:?}");
                if case == "field" || case == "field_pair" || case == "named" {
                    assert!(method.is_some(), "{case}: missing selected method");
                }
                if let Some((mount, key)) = method {
                    let family = operation
                        .go_native_method_family(
                            context,
                            "go",
                            SemanticId::local(mount, key),
                            &cancellation,
                            &ResolutionSession::unbounded(),
                        )
                        .unwrap();
                    eprintln!("{case}: native family = {family:?}");
                    if case == "field" {
                        assert!(
                            family
                                .implemented_by
                                .open_reasons
                                .contains(&"interface method has no declaring interface identity"),
                            "{family:?}"
                        );
                        // The queried literal method is never its own competitor.
                        assert!(family.implements.open_reasons.is_empty(), "{family:?}");
                    }
                    if case == "field_pair" {
                        // A distinct same-name literal method is a real
                        // competitor without a declaring identity.
                        assert!(
                            family
                                .implements
                                .open_reasons
                                .contains(&"interface method has no declaring interface identity"),
                            "{family:?}"
                        );
                    }
                    if case == "named" {
                        let (receiver_mount, receiver_key): (u32, u32) = conn.query_row(
                            "SELECT mount.mount_ordinal, semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_callables callable ON callable.blob_id=mount.blob_id AND callable.receiver_type_id IS NOT NULL JOIN source_native_declaration_bridges bridge ON bridge.blob_id=callable.blob_id AND bridge.declaration_id=callable.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND callable.name='M'",
                            [GO_ROOT_PROVIDER_PATH], |row| Ok((row.get(0)?, row.get(1)?)),
                        ).unwrap();
                        assert!(family.implemented_by.is_complete(), "{family:?}");
                        assert!(
                            family
                                .implemented_by
                                .methods
                                .contains(&SemanticId::local(receiver_mount, receiver_key)),
                            "{family:?}"
                        );
                    }
                    if family.implemented_by.is_complete()
                        && family.implemented_by.methods.is_empty()
                        && case != "named"
                    {
                        false_closed.push(case);
                    }
                }
            }
            assert!(false_closed.is_empty(), "false closed: {false_closed:?}");
        }

        #[test]
        #[hardwon("#21396: a live soft-deadline stop must be reported as truncated hierarchy")]
        fn go_hierarchy_soft_deadline_is_truncated() {
            use crate::inline_project::InlineTestProject;
            use brokk_bifrost_analysis::CodeUnitIndex;
            use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
            use brokk_bifrost_core::analyzer::capabilities::{
                HierarchyOpenReason, TypeHierarchyProvider,
            };
            use brokk_bifrost_core::analyzer::model::Language;
            use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
            use brokk_bifrost_go_analysis::analyzer::go::{
                GoAnalyzer, persist_live_go_sources_for_test,
            };

            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/deadline\n\ngo 1.22\n")
                .file(
                    "types.go",
                    "package p\ntype I interface { M() }\ntype J interface { I }\ntype Alias = J\n",
                )
                .build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            let root = go
                .declarations(&project.file("types.go"))
                .into_iter()
                .find(|unit| unit.identifier() == "J")
                .unwrap();
            let deadline = CancellationToken::new()
                .with_soft_deadline(std::time::Instant::now() - std::time::Duration::from_secs(1));
            assert!(!deadline.is_cancelled() && deadline.soft_deadline_passed());
            let _scope =
                AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(&go, &deadline);
            let mut result = None;
            go.with_hierarchy_query(&mut |query| result = Some(query.direct_ancestors(&root)));
            let answer = result.unwrap();
            assert!(
                answer.open.contains(&HierarchyOpenReason::MemberFamily(
                    MemberFamilyReason::HierarchyTruncated
                )),
                "{answer:?}"
            );
            assert!(
                !answer.open.iter().any(|reason| matches!(
                    reason,
                    HierarchyOpenReason::ForwardSatisfactionIncomplete
                        | HierarchyOpenReason::DescendantIndexUnavailable
                )),
                "{answer:?}"
            );
            drop(_scope);
            let live = CancellationToken::new();
            let _scope =
                AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(&go, &live);
            let probe = brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoHierarchyInventoryStopProbe::arm();
            go.with_hierarchy_query(&mut |query| {
                let first = query.direct_ancestors(&root);
                assert!(
                    first.open.contains(&HierarchyOpenReason::MemberFamily(
                        MemberFamilyReason::HierarchyTruncated
                    )),
                    "{first:?}"
                );
                assert!(
                    !first.open.iter().any(|reason| matches!(
                        reason,
                        HierarchyOpenReason::ForwardSatisfactionIncomplete
                            | HierarchyOpenReason::DescendantIndexUnavailable
                    )),
                    "{first:?}"
                );
                let second = query.direct_ancestors(&root);
                assert!(
                    second.edges.iter().any(|unit| unit.identifier() == "I"),
                    "{second:?}"
                );
            });
            assert!(probe.scope_steps_at_stop().is_some());
            assert!(!live.is_cancelled());
        }

        #[test]
        #[hardwon(
            "#7509+#21396: promoted receiver method families must stop both directions when the proof budget expires"
        )]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_method_family_closes_promoted_receiver_forms() {
            use brokk_bifrost_analysis::analyzer::resolution::ResolutionTypeRef;
            use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction;
            use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
            use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
                ReceiverAnalysisBudget, ReceiverBudgetLimit,
            };
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoStrictPositiveStopProbe;
            use rusqlite::params;

            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer",
                r#"package provider
type I interface { A(); B() }
type m struct{}
func (*m) A() {}
type s struct{}
func (*s) B() {}
type c struct { *m; s }
type p struct{}
func (*p) A() {}
func (*p) B() {}
type v struct{}
func (v) A() {}
func (v) B() {}
type w struct { v }
type upper struct { c }
type lower struct { upper; *s }
type shadow struct { *m; s }
func (*shadow) A() {}
type left struct{}
func (*left) A() {}
type right struct{}
func (*right) A() {}
type ambiguous struct { *left; *right; s }
type J interface { I }
type D int
func (D) A() {}
func (D) B() {}
type valueEmbed struct { v }
type pointerEmbed struct { *v }
type definedPointer *v
type Alias = v
type aliasEmbed struct { Alias }
type mixed struct{}
func (mixed) A() {}
func (*mixed) B() {}
type pointerMixed struct { *mixed }
type valueMixed struct { mixed }
type MixedAlias = mixed
type aliasPointerMixed struct { *MixedAlias }
"#,
                "package provider; type Decoy struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                for table in [
                    "go_context_publications",
                    "go_package_instances",
                    "go_package_imports",
                ] {
                    conn.execute(
                        &format!("UPDATE {table} SET complete=1 WHERE context_id=?1"),
                        [context],
                    )
                    .unwrap();
                }
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let method = |owner: &str, name: &str| {
                let (ordinal, key): (u32, u32) = conn.query_row(
                    "SELECT mount.mount_ordinal, semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_callables callable ON callable.blob_id=mount.blob_id LEFT JOIN source_go_type_declarations owner ON owner.blob_id=callable.blob_id AND owner.type_id=callable.owner_type_id LEFT JOIN source_go_types receiver ON receiver.blob_id=callable.blob_id AND receiver.type_id=callable.receiver_type_id LEFT JOIN source_go_types base ON base.blob_id=receiver.blob_id AND base.type_id=CASE WHEN receiver.kind=1 THEN receiver.child1 ELSE receiver.type_id END LEFT JOIN source_go_type_names receiver_name ON receiver_name.blob_id=base.blob_id AND receiver_name.type_id=base.type_id AND receiver_name.ordinal=0 JOIN source_native_declaration_bridges bridge ON bridge.blob_id=callable.blob_id AND bridge.declaration_id=callable.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND (owner.name=?2 OR receiver_name.name=?2) AND callable.name=?3",
                    params![GO_ROOT_PROVIDER_PATH, owner, name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                ).unwrap_or_else(|error| panic!("method {owner}.{name}: {error}"));
                SemanticId::local(ordinal, key)
            };
            let interface = method("I", "A");
            // A terminal result can arrive before either cancellation token is set.
            // No alias scan or method nomination may run after that result.
            let inventory_session =
                ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let inventory_probe = brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoHierarchyInventoryStopProbe::arm();
            let stopped_scan = operation
                .go_forward_empty_interface_scan(context, "go", &cancellation, &inventory_session)
                .unwrap();
            assert!(!stopped_scan.complete, "{stopped_scan:?}");
            assert!(
                stopped_scan
                    .open_reasons
                    .contains(&"forward empty interface scan was stopped")
            );
            assert_eq!(
                inventory_probe.scope_steps_at_stop(),
                Some(inventory_session.scope_step_calls())
            );
            assert!(inventory_probe.scope_steps_at_stop().unwrap() > 0);
            assert!(!cancellation.is_cancelled());
            assert!(!inventory_session.is_stopped());
            drop(inventory_probe);

            let stopped_scan_session =
                ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let stopped_scan_answer = operation
                .go_direct_supertypes_with_scan(
                    context,
                    "go",
                    go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "J"),
                    &stopped_scan,
                    &cancellation,
                    &stopped_scan_session,
                )
                .unwrap();
            assert!(!stopped_scan_answer.forward_satisfaction_enumerated);
            assert!(!stopped_scan_answer.embeddings_complete());
            assert!(brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::go_hierarchy_reasons_have_terminal_stop(&stopped_scan_answer.open_reasons));
            assert_eq!(stopped_scan_session.scope_step_calls(), 0);

            let scan = operation
                .go_forward_empty_interface_scan(
                    context,
                    "go",
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            let owner_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let owner_probe = brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoHierarchyInventoryStopProbe::arm();
            let stopped_owner = operation
                .go_direct_supertypes_with_scan(
                    context,
                    "go",
                    go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "J"),
                    &scan,
                    &cancellation,
                    &owner_session,
                )
                .unwrap();
            assert!(
                !stopped_owner.forward_satisfaction_enumerated,
                "{stopped_owner:?}"
            );
            assert_eq!(
                owner_probe.scope_steps_at_stop(),
                Some(owner_session.scope_step_calls())
            );
            assert!(owner_probe.scope_steps_at_stop().unwrap() > 0);
            assert!(!cancellation.is_cancelled());
            assert!(!owner_session.is_stopped());
            drop(owner_probe);

            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::{
                GoHierarchyWalkProbePoint, GoHierarchyWalkStopProbe,
                go_hierarchy_reasons_have_terminal_stop,
            };
            for (name, stop_after) in [("c", 2), ("aliasEmbed", 2)] {
                let target = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, name);
                let baseline_session =
                    ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                let baseline = operation
                    .go_direct_supertypes_with_scan(
                        context,
                        "go",
                        target,
                        &scan,
                        &cancellation,
                        &baseline_session,
                    )
                    .unwrap();
                assert!(baseline.embeddings_complete(), "{name}: {baseline:?}");
                if name == "c" {
                    for embedded in ["m", "s"] {
                        let expected =
                            go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, embedded);
                        assert!(
                            baseline
                                .parents
                                .iter()
                                .any(|parent| parent.targets.contains(&expected)),
                            "missing {embedded}: {baseline:?}"
                        );
                    }
                }
                let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                let probe = GoHierarchyWalkStopProbe::arm_after_reference(stop_after);
                let answer = operation
                    .go_direct_supertypes_with_scan(
                        context,
                        "go",
                        target,
                        &scan,
                        &cancellation,
                        &session,
                    )
                    .unwrap();
                assert_eq!(probe.support_sql_after_stop(), 0);
                assert!(matches!(session.finish(()), brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution::Exceeded { limit: ReceiverBudgetLimit::TotalWork, .. }));
                assert!(
                    go_hierarchy_reasons_have_terminal_stop(&answer.open_reasons)
                        || go_hierarchy_reasons_have_terminal_stop(&answer.forward_open_reasons),
                    "{answer:?}"
                );
                assert!(!answer.embeddings_complete() || !answer.forward_satisfaction_enumerated);
                assert!(!cancellation.is_cancelled());
                assert!(
                    !operation
                        .go_selected_read_cancellation_for_test()
                        .is_cancelled()
                );
                drop(probe);
                let retry = operation
                    .go_direct_supertypes_with_scan(
                        context,
                        "go",
                        target,
                        &scan,
                        &cancellation,
                        &ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None),
                    )
                    .unwrap();
                assert!(retry.embeddings_complete(), "{retry:?}");
            }
            let value_type = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "v");
            for point in [
                GoHierarchyWalkProbePoint::Spelling,
                GoHierarchyWalkProbePoint::Buffered,
            ] {
                let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
                let probe = GoHierarchyWalkStopProbe::arm(point);
                let stopped = operation
                    .go_direct_supertypes_with_scan(
                        context,
                        "go",
                        value_type,
                        &scan,
                        &cancellation,
                        &session,
                    )
                    .unwrap();
                let (steps, pages, nominations, _, buffered, _) = probe.evidence();
                assert!(steps.is_some_and(|n| n > 0));
                assert_eq!(steps, Some(session.scope_step_calls()));
                assert_eq!(nominations, 0);
                assert!(
                    go_hierarchy_reasons_have_terminal_stop(&stopped.forward_open_reasons),
                    "{stopped:?}"
                );
                match point {
                    GoHierarchyWalkProbePoint::Spelling => assert_eq!(pages, 0),
                    GoHierarchyWalkProbePoint::Buffered => {
                        assert_eq!(pages, 1);
                        assert!(buffered > 0);
                    }
                    GoHierarchyWalkProbePoint::Discovery | GoHierarchyWalkProbePoint::Reference => {
                        unreachable!()
                    }
                }
                assert!(!cancellation.is_cancelled());
                drop(probe);
            }
            let interface_type = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            let clean = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    interface_type,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(clean.edges.contains(&value_type), "{clean:?}");
            let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let probe = GoHierarchyWalkStopProbe::arm(GoHierarchyWalkProbePoint::Discovery);
            let stopped = operation
                .go_direct_subtypes(context, "go", interface_type, &cancellation, &session)
                .unwrap();
            let (steps, _, _, closures, buffered, clean_discovery) = probe.evidence();
            assert!(clean_discovery && buffered > 0);
            assert!(steps.is_some_and(|n| n > 0));
            assert_eq!(steps, Some(session.scope_step_calls()));
            assert_eq!(closures, 0);
            assert!(!stopped.is_complete());
            assert!(
                go_hierarchy_reasons_have_terminal_stop(&stopped.open_reasons),
                "{stopped:?}"
            );
            for values in [&stopped.edges, &stopped.ambiguous, &stopped.open] {
                assert!(!values.contains(&interface_type));
                assert!(values.windows(2).all(|pair| pair[0] < pair[1]));
            }
            assert!(!cancellation.is_cancelled());
            drop(probe);

            let deadline = CancellationToken::new()
                .with_soft_deadline(std::time::Instant::now() - std::time::Duration::from_secs(1));
            assert!(!deadline.is_cancelled() && deadline.soft_deadline_passed());
            let deadline_session = ResolutionSession::unbounded();
            let deadline_scan = operation
                .go_forward_empty_interface_scan(context, "go", &deadline, &deadline_session)
                .unwrap();
            assert!(!deadline_scan.complete, "{deadline_scan:?}");
            let deadline_answer = operation
                .go_direct_supertypes(
                    context,
                    "go",
                    go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "J"),
                    &deadline,
                    &deadline_session,
                )
                .unwrap();
            assert!(
                !deadline_answer.forward_satisfaction_enumerated,
                "{deadline_answer:?}"
            );
            assert_eq!(deadline_session.scope_step_calls(), 0);
            // Every returned method ID is checked, including the absence of a
            // promoted owner behind shadowing and equal-depth ambiguity.
            for owner in ["m", "p", "v", "D", "shadow", "left", "right", "mixed"] {
                let concrete = method(owner, "A");
                let forward = operation
                    .go_native_method_family(
                        context,
                        "go",
                        concrete,
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                let expected = if ["m", "left", "right"].contains(&owner) {
                    Vec::new()
                } else {
                    vec![interface]
                };
                assert_eq!(forward.implements.methods, expected, "{owner}: {forward:?}");
                if owner == "m" {
                    assert!(!forward.implements.is_complete(), "{owner}: {forward:?}");
                    assert!(forward.implements.open_reasons.contains(
                        &"promoted method selection does not certify earlier formal IDs"
                    ));
                } else if owner == "p" {
                    assert!(
                        !forward.implements.open_reasons.contains(
                            &"promoted method selection does not certify earlier formal IDs"
                        ),
                        "{forward:?}"
                    );
                }
            }
            // The matching promoted proof still withholds earlier formal IDs
            // when the next operation encounters the first budget stop.
            let bounded = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            {
                let probe = GoStrictPositiveStopProbe::arm_matching_selection(
                    operation.go_static_member_lookup("A"),
                    method("m", "A"),
                );
                let stopped = operation
                    .go_native_method_family(
                        context,
                        "go",
                        method("m", "A"),
                        &cancellation,
                        &bounded,
                    )
                    .unwrap();
                assert_eq!(probe.fired_limit(), Some(ReceiverBudgetLimit::TotalWork));
                assert!(stopped.implements.methods.is_empty(), "{stopped:?}");
                assert!(!stopped.implements.is_complete(), "{stopped:?}");
                assert!(
                    !stopped.implemented_by.is_complete(),
                    "unvisited inverse must stay open: {stopped:?}"
                );
                assert_eq!(
                    Some(bounded.scope_step_calls()),
                    probe.scope_steps_at_stop(),
                    "no scope charges after the terminal stop"
                );
                assert!(matches!(bounded.finish(()), brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution::Exceeded { .. }));
                assert!(!cancellation.is_cancelled());
                assert!(
                    stopped
                        .implements
                        .open_reasons
                        .contains(&"promoted method selection does not certify earlier formal IDs"),
                    "{stopped:?}"
                );
            }
            let inverse = operation
                .go_native_method_family(
                    context,
                    "go",
                    interface,
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            let mut expected = ["m", "p", "v", "D", "shadow", "mixed"]
                .into_iter()
                .map(|owner| method(owner, "A"))
                .collect::<Vec<_>>();
            expected.sort();
            let mut actual = inverse.implemented_by.methods.clone();
            actual.sort();
            assert_eq!(actual, expected, "{inverse:?}");
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let stopped = operation
                .go_native_method_family(
                    context,
                    "go",
                    method("m", "A"),
                    &cancelled,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(!stopped.implements.is_complete(), "{stopped:?}");
            assert!(!stopped.implemented_by.is_complete(), "{stopped:?}");
            let interface_type = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I");
            // A value embedding promotes pointer methods only into *S. An
            // embedded *T promotes both T and *T methods into S and *S.
            for (name, value_satisfies) in [
                ("mixed", false),
                ("pointerMixed", true),
                ("valueMixed", false),
                ("aliasPointerMixed", true),
            ] {
                let definition = go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, name);
                for indirection in [0, 1] {
                    let proof = operation
                        .go_selected_type_satisfaction_for_test(
                            context,
                            "go",
                            ResolutionTypeRef::new(definition, indirection),
                            interface_type,
                            &cancellation,
                            &ResolutionSession::unbounded(),
                        )
                        .unwrap();
                    let expected = if value_satisfies || indirection == 1 {
                        GoMethodSatisfaction::Satisfies
                    } else {
                        GoMethodSatisfaction::DoesNotSatisfy
                    };
                    assert_eq!(proof, Some(expected), "{name} indirection={indirection}");
                }
            }
            let interface_subtypes = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "I"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            let mut expected_subtypes = [
                "J",
                "c",
                "p",
                "v",
                "w",
                "upper",
                "D",
                "valueEmbed",
                "pointerEmbed",
                "aliasEmbed",
                "lower",
                "shadow",
                "mixed",
                "pointerMixed",
                "valueMixed",
                "aliasPointerMixed",
            ]
            .into_iter()
            .map(|name| go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, name))
            .collect::<Vec<_>>();
            expected_subtypes.sort();
            let mut actual_subtypes = interface_subtypes.edges.clone();
            actual_subtypes.sort();
            assert_eq!(actual_subtypes, expected_subtypes, "{interface_subtypes:?}");
            assert!(interface_subtypes.is_complete(), "{interface_subtypes:?}");
            let subtype = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "m"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                subtype
                    .edges
                    .contains(&go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "c")),
                "{subtype:?}"
            );
            let scan = operation
                .go_forward_empty_interface_scan(
                    context,
                    "go",
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            let proof_session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
            let proof_probe = brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoForwardSatisfactionStopProbe::arm();
            let stopped_forward = operation
                .go_direct_supertypes_with_scan(
                    context,
                    "go",
                    go_hierarchy_declaration(conn, GO_ROOT_PROVIDER_PATH, "v"),
                    &scan,
                    &cancellation,
                    &proof_session,
                )
                .unwrap();
            assert!(
                !stopped_forward.forward_satisfaction_enumerated,
                "{stopped_forward:?}"
            );
            assert_eq!(
                Some(proof_session.scope_step_calls()),
                proof_probe.scope_steps_at_stop()
            );
            assert!(matches!(proof_session.finish(()), brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution::Exceeded { .. }));
            drop(proof_probe);
            let selected_method = method("m", "A");
            let lookup = operation.go_static_member_lookup("A");
            drop(operation);
            let selected_token = CancellationToken::new();
            let caller_token = CancellationToken::new();
            let operation = fixture.open_ready(&selected_token);
            let unbounded = ResolutionSession::unbounded();
            let probe = GoStrictPositiveStopProbe::arm_matching_selection_cancellation(
                lookup,
                selected_method,
                selected_token.clone(),
            );
            let mut callbacks = 0;
            let stopped = operation
                .visit_go_native_method_family(
                    context,
                    "go",
                    selected_method,
                    &caller_token,
                    &unbounded,
                    |_, _| {
                        callbacks += 1;
                        Ok(())
                    },
                )
                .unwrap();
            assert!(selected_token.is_cancelled());
            assert!(!caller_token.is_cancelled());
            assert!(!stopped.implements.is_complete(), "{stopped:?}");
            assert!(!stopped.implemented_by.is_complete(), "{stopped:?}");
            assert_eq!(
                callbacks, 0,
                "inverse projection must not begin after cancellation"
            );
            assert_eq!(
                Some(unbounded.scope_step_calls()),
                probe.scope_steps_at_stop()
            );
        }

        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn go_alias_embeddings_follow_chains_and_fail_closed() {
            use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;
            use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
            use rusqlite::params;

            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import p \"example.test/root/provider\"; type Alias = p.Base; type Wrap struct{Alias}; type A1 = p.Base; type A2 = A1; type Deep struct{A2}; type P = *p.WrappedBase; type S struct{P}; type Q = (p.WrappedBase); type U struct{Q}; type C1 = C2; type C2 = C1; type CycleWrap struct{C1}; type Self = Self; type SelfWrap struct{Self}; type Missing = p.Nope; type MissingWrap struct{Missing}; type Direct struct{p.Base}",
                "package provider; type Base struct{}; type WrappedBase struct{}",
                "package provider; type Decoy struct{}",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            fixture.store.conn.execute(move |conn| {
                conn.execute(
                    "UPDATE go_context_publications SET complete=1 WHERE context_id=?1",
                    [context],
                )
                .unwrap();
                conn.execute(
                    "UPDATE go_package_instances SET complete=1 WHERE context_id=?1",
                    [context],
                )
                .unwrap();
                conn.execute(
                    "UPDATE go_package_imports SET complete=1 WHERE context_id=?1",
                    [context],
                )
                .unwrap();
            });
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            let declaration = |path: &str, name: &str| {
                let (ordinal, key): (u32, u32) = conn.query_row(
                    "SELECT mount.mount_ordinal,semantic.semantic_key FROM temp.selected_resolution_mounts mount JOIN source_go_type_declarations declaration ON declaration.blob_id=mount.blob_id JOIN source_native_declaration_bridges bridge ON bridge.blob_id=declaration.blob_id AND bridge.declaration_id=declaration.declaration_id JOIN resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition' WHERE mount.persisted_relative_path=?1 AND declaration.name=?2",
                    params![path, name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                ).unwrap();
                SemanticId::local(ordinal, key)
            };
            let mut statement = conn
                .prepare(
                    "SELECT identity.spelling FROM temp.selected_resolution_mounts mount \
                 JOIN resolution_typed_fact_lookups lookup ON lookup.blob_id=mount.blob_id \
                 JOIN resolution_identities identity ON identity.id=lookup.identity_id \
                 WHERE mount.persisted_relative_path=?1 AND lookup.relation=?2 \
                 ORDER BY identity.spelling",
                )
                .unwrap();
            let alias_target_names = statement.query_map(
                params![
                    GO_ROOT_CONSUMER_PATH,
                    brokk_bifrost_store::analyzer::store::resolution::TypedFactRelation::AliasTargetLookup.code(),
                ],
                |row| row.get::<_, String>(0),
            ).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            assert_eq!(
                alias_target_names,
                ["A1", "Base", "C1", "C2", "Nope", "Self", "WrappedBase"]
            );
            drop(statement);
            let direct = operation
                .go_direct_supertypes(
                    context,
                    "go",
                    declaration(GO_ROOT_CONSUMER_PATH, "Direct"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(direct.embeddings_complete(), "{direct:?}");
            assert!(
                !direct.forward_satisfaction_enumerated
                    && direct
                        .forward_open_reasons
                        .contains(&"alias target has no complete selected terminal"),
                "{direct:?}"
            );
            assert_eq!(
                direct.parents[0].targets,
                vec![declaration(GO_ROOT_PROVIDER_PATH, "Base")]
            );
            let alias = operation
                .go_direct_supertypes(
                    context,
                    "go",
                    declaration(GO_ROOT_CONSUMER_PATH, "Wrap"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                alias.embeddings_complete() && !alias.forward_satisfaction_enumerated,
                "{alias:?}"
            );
            assert_eq!(
                alias.parents[0].targets,
                vec![declaration(GO_ROOT_PROVIDER_PATH, "Base")]
            );
            let deep = operation
                .go_direct_supertypes(
                    context,
                    "go",
                    declaration(GO_ROOT_CONSUMER_PATH, "Deep"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(
                deep.embeddings_complete() && !deep.forward_satisfaction_enumerated,
                "{deep:?}"
            );
            assert_eq!(
                deep.parents[0].targets,
                vec![declaration(GO_ROOT_PROVIDER_PATH, "Base")]
            );
            for name in ["S", "U"] {
                let wrapped = operation
                    .go_direct_supertypes(
                        context,
                        "go",
                        declaration(GO_ROOT_CONSUMER_PATH, name),
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(
                    wrapped.embeddings_complete() && !wrapped.forward_satisfaction_enumerated,
                    "{name}: {wrapped:?}"
                );
                assert_eq!(
                    wrapped.parents[0].targets,
                    vec![declaration(GO_ROOT_PROVIDER_PATH, "WrappedBase")],
                    "{name}: {wrapped:?}"
                );
            }
            let inverse = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    declaration(GO_ROOT_PROVIDER_PATH, "Base"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(inverse.is_complete(), "{inverse:?}");
            for name in ["Direct", "Wrap", "Deep"] {
                assert!(
                    inverse
                        .edges
                        .contains(&declaration(GO_ROOT_CONSUMER_PATH, name)),
                    "{name}: {inverse:?}"
                );
            }
            let wrapped_inverse = operation
                .go_direct_subtypes(
                    context,
                    "go",
                    declaration(GO_ROOT_PROVIDER_PATH, "WrappedBase"),
                    &cancellation,
                    &ResolutionSession::unbounded(),
                )
                .unwrap();
            assert!(wrapped_inverse.is_complete(), "{wrapped_inverse:?}");
            for name in ["S", "U"] {
                assert!(
                    wrapped_inverse
                        .edges
                        .contains(&declaration(GO_ROOT_CONSUMER_PATH, name)),
                    "{name}: {wrapped_inverse:?}"
                );
            }
            for (name, reason) in [
                ("CycleWrap", "alias target cycle"),
                ("SelfWrap", "alias target cycle"),
                ("MissingWrap", "alias target is unresolved"),
            ] {
                let result = operation
                    .go_direct_supertypes(
                        context,
                        "go",
                        declaration(GO_ROOT_CONSUMER_PATH, name),
                        &cancellation,
                        &ResolutionSession::unbounded(),
                    )
                    .unwrap();
                assert!(!result.is_complete(), "{name}: {result:?}");
                assert!(
                    result
                        .parents
                        .iter()
                        .any(|parent| parent.open_reason == Some(reason)),
                    "{name}: {result:?}"
                );
            }
        }

        #[test]
        #[hardwon(
            "#19921+#20433: Go alias summaries scanned unrelated arenas and chose target namespaces by planner order"
        )]
        #[expect(clippy::disallowed_methods, reason = "#12820: diagnostic planner test")]
        fn go_alias_registered_plans_bound_arena_work() {
            use brokk_bifrost_analysis::analyzer::resolution::local_identity::ResolutionLookupSemanticRecipe;
            use brokk_bifrost_core::analyzer::Language;
            use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
            use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
            use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;
            use rusqlite::{StatementStatus, params};

            let captured_states = PlannerStatisticsState::BOTH.map(|planner_state| {
                let label = match planner_state {
                    PlannerStatisticsState::Absent => "captured absent",
                    PlannerStatisticsState::Representative => "captured representative",
                };
                (label, Some(planner_state))
            });
            for (state, planner_state) in [("absent", None), ("analyzed", None), ("large", None)]
                .into_iter()
                .chain(captured_states)
            {
                let fixture = GoRootResolutionOperationFixture::with_sources([
                    "package consumer; import provider \"example.test/root/provider\"; type Alias = provider.Item; type Local = Alias",
                    "package provider; type Item struct {}; type Alias = Item",
                    "package provider; type Decoy struct {}",
                ]);
                let context =
                    publish_go_root_fixture_context(&fixture, "example.test/root/provider");
                fixture.store.conn.execute_fixture(move |conn| {
                    conn.execute_batch("ANALYZE;").unwrap();
                    if state == "absent" {
                        conn.execute_batch("DELETE FROM sqlite_stat1; DELETE FROM sqlite_stat4;").unwrap();
                    } else if state == "large" {
                        let rows: Vec<(String, Option<String>, String)> = conn.prepare("SELECT tbl,idx,stat FROM sqlite_stat1 WHERE tbl IN ('blobs','source_occurrence_arenas','source_go_types','source_go_aliases','resolution_sites')").unwrap()
                            .query_map([], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
                        for (table, index, stat) in rows {
                            // Model 10,000 arenas, 200,000 types/sites spread across
                            // the blobs, and 30,000 aliases in only 100 blobs (300
                            // aliases per populated blob). Each later key narrows to 1.
                            let (total, per_first) = match table.as_str() {
                                "blobs" | "source_occurrence_arenas" => (10_000, 1),
                                "source_go_aliases" if index.as_deref() == Some("source_go_aliases_fk_target_type_id") => (30_000, 1),
                                "source_go_aliases" => (30_000, 300),
                                _ => (200_000, 20),
                            };
                            let count = stat.split_whitespace().count();
                            let mut values = vec![total.to_string()];
                            if count > 1 { values.push(per_first.to_string()); }
                            values.extend((2..count).map(|_| "1".to_owned()));
                            conn.execute("UPDATE sqlite_stat1 SET stat=?1 WHERE tbl=?2 AND idx IS ?3", params![values.join(" "),table,index]).unwrap();
                        }
                        conn.execute_batch("DELETE FROM sqlite_stat4;").unwrap();
                    }
                    if let Some(planner_state) = planner_state {
                        if planner_state == PlannerStatisticsState::Absent {
                            conn.execute_batch(
                                "DELETE FROM sqlite_stat1; DELETE FROM sqlite_stat4;",
                            )
                            .unwrap();
                        }
                        planner_state.install(conn);
                    }
                    conn.execute_batch("ANALYZE sqlite_schema;").unwrap();
                });
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let conn = operation.ready.inventory.connection();
                brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(conn);
                let snapshot = &fixture.snapshots["go"];
                conn.execute("DELETE FROM temp.go_summary_snapshot", [])
                    .unwrap();
                conn.execute(
                    "INSERT INTO temp.go_summary_snapshot VALUES(?1,'go',?2,?3)",
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        snapshot.revision
                    ],
                )
                .unwrap();
                let epoch: String = conn
                    .query_row(
                        "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='go'",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let populated: i64 = conn.query_row("SELECT blob_id FROM source_go_aliases WHERE target_type_id IS NOT NULL LIMIT 1", [], |r| r.get(0)).unwrap();
                let empty: i64 = conn.query_row("SELECT blob_id FROM source_occurrence_arenas a WHERE NOT EXISTS (SELECT 1 FROM source_go_aliases g WHERE g.blob_id=a.blob_id AND g.target_type_id IS NOT NULL) LIMIT 1", [], |r| r.get(0)).unwrap();
                let seed = pinned("go_alias_target_sites_seed").sql;
                let summary = pinned("go_interval_go_unit_summaries_unit_alias_exports_sql").sql;
                let package: i64 = conn
                    .query_row(
                        "SELECT package_id FROM go_package_instances WHERE context_id=?1 LIMIT 1",
                        [context],
                        |r| r.get(0),
                    )
                    .unwrap();
                let plan = |sql: &str, args: &[&dyn rusqlite::ToSql]| -> Vec<String> {
                    conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                        .unwrap()
                        .query_map(args, |r| r.get(3))
                        .unwrap()
                        .collect::<rusqlite::Result<_>>()
                        .unwrap()
                };
                let check = |plan: &[String], state_label: &str| {
                    let pos = |needle: &str| {
                        plan.iter()
                            .position(|line| line.contains(needle))
                            .unwrap_or_else(|| panic!("{state_label}: missing {needle}: {plan:#?}"))
                    };
                    for table in [
                        "arena",
                        "gate",
                        "aliases",
                        "target",
                        "sites",
                        "source_go_aliases",
                        "source_go_types",
                        "resolution_sites",
                    ] {
                        assert!(
                            !plan
                                .iter()
                                .any(|line| line.split_whitespace().take(2).eq(["SCAN", table])),
                            "{state_label}: {plan:#?}"
                        );
                    }
                    assert!(
                        !plan.iter().any(|line| {
                            line.split_whitespace()
                                .take(2)
                                .any(|word| word.starts_with("source_occurrence"))
                                && line.starts_with("SCAN ")
                        }),
                        "{state_label}: {plan:#?}"
                    );
                    pos("SEARCH arena USING INTEGER PRIMARY KEY (rowid=?)");
                    assert!(
                        pos("SEARCH gate USING PRIMARY KEY (blob_id=?)")
                            < pos("SCAN entry VIRTUAL TABLE"),
                        "{state_label}: {plan:#?}"
                    );
                    pos(
                        "SEARCH target USING INDEX sqlite_autoindex_source_go_types_2 (blob_id=? AND occurrence_id=?)",
                    );
                    pos(
                        "SEARCH sites USING COVERING INDEX resolution_sites_reference_range (blob_id=? AND start_byte>? AND start_byte<?)",
                    );
                };
                let seed_plan = plan(&seed, &[&populated]);
                check(&seed_plan, state);
                let summary_plan = plan(
                    &summary,
                    &[
                        &context,
                        &package,
                        &"go",
                        &snapshot.generation.get(),
                        &epoch,
                    ],
                );
                let start = summary_plan
                    .iter()
                    .position(|line| line.contains("MATERIALIZE surface_go_alias_target_sites"))
                    .unwrap();
                let end = summary_plan
                    .iter()
                    .enumerate()
                    .skip(start + 1)
                    .find(|(_, line)| line.starts_with("MATERIALIZE "))
                    .map_or(summary_plan.len(), |(i, _)| i);
                check(&summary_plan[start..end], state);
                // Shared selected_blobs_cte! file/blob scans predate #19921 and are out of scope.
                for line in &summary_plan {
                    let mut words = line.split_whitespace();
                    if words.next() == Some("SCAN") {
                        let table = words.next().unwrap_or("");
                        assert!(
                            ![
                                "arena",
                                "gate",
                                "aliases",
                                "target",
                                "sites",
                                "source_go_aliases",
                                "source_go_types",
                                "resolution_sites"
                            ]
                            .contains(&table)
                                && !table.starts_with("source_occurrence"),
                            "{state}: {summary_plan:#?}"
                        );
                    }
                }
                eprintln!("{state} seed: {seed_plan:#?}\n{state} full summary: {summary_plan:#?}");
                let first = summary.find("surface_go_types AS MATERIALIZED").unwrap();
                let first_end = summary
                    .find(",\n     surface_go_type_names AS MATERIALIZED")
                    .unwrap();
                let old_cte = summary[first..first_end]
                    .replace("surface_go_types", "surface_go_alias_target_sites");
                let bridge = summary
                    .find("surface_go_alias_target_sites AS MATERIALIZED")
                    .unwrap();
                let bridge_end = summary
                    .find(",\n     surface_go_paths AS MATERIALIZED")
                    .unwrap();
                let old_summary =
                    format!("{}{old_cte}{}", &summary[..bridge], &summary[bridge_end..]);
                let packages: Vec<i64> = conn
                    .prepare("SELECT package_id FROM go_package_instances WHERE context_id=?1")
                    .unwrap()
                    .query_map([context], |r| r.get(0))
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap();
                let mut targets = Vec::new();
                for package in packages {
                    let mut read = |sql: &str| {
                        let mut statement = conn.prepare(sql).unwrap();
                        let columns = statement.column_count();
                        let mut rows: Vec<String> = statement
                            .query_map(
                                params![context, package, "go", snapshot.generation.get(), epoch],
                                |row| {
                                    if sql == summary
                                        && let Some(digest) = row.get::<_, Option<[u8; 32]>>(5)?
                                    {
                                        targets.push((row.get::<_, String>(2)?, digest));
                                    }
                                    let values = (0..columns)
                                        .map(|i| row.get::<_, rusqlite::types::Value>(i))
                                        .collect::<rusqlite::Result<Vec<_>>>()?;
                                    Ok(format!("{values:?}"))
                                },
                            )
                            .unwrap()
                            .collect::<rusqlite::Result<_>>()
                            .unwrap();
                        rows.sort();
                        if sql == summary {
                            let fullscan = statement.get_status(StatementStatus::FullscanStep);
                            eprintln!(
                                "{state} summary package {package}: fullscan={fullscan} vm={}",
                                statement.get_status(StatementStatus::VmStep)
                            );
                        }
                        assert!(
                            statement.get_status(StatementStatus::VmStep) < 100_000,
                            "{state}: summary budget"
                        );
                        rows
                    };
                    assert_eq!(
                        read(&old_summary),
                        read(&summary),
                        "{state}: package {package}"
                    );
                }
                // The consumer aliases provider.Item and then Alias. The provider
                // also aliases its own Item. Only type lookup paths may survive.
                let target = |name| {
                    ResolutionLookupSemanticRecipe::new(
                        Language::Go,
                        ResolutionNamespace::Type,
                        name,
                    )
                    .name_digest()
                };
                targets.sort_unstable();
                assert_eq!(
                    targets,
                    [
                        ("Alias".to_owned(), target("Item")),
                        ("Alias".to_owned(), target("Item")),
                        ("Local".to_owned(), target("Alias")),
                    ],
                    "{state}"
                );
                for blob in [populated, empty] {
                    let mut stmt = conn.prepare(&seed).unwrap();
                    let rows = stmt
                        .query_map([blob], |_| Ok(()))
                        .unwrap()
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .unwrap();
                    let count = rows.len();
                    let steps = stmt.get_status(StatementStatus::VmStep);
                    assert_eq!(
                        stmt.get_status(StatementStatus::FullscanStep),
                        0,
                        "{state}: {blob}"
                    );
                    if blob == empty {
                        assert_eq!(count, 0);
                        assert!(steps <= 40, "{state}: {steps}");
                    } else {
                        assert!(count > 0);
                        assert!(steps < 10000, "{state}: {steps}");
                    }
                }
            }
        }

        #[test]
        #[hardwon("#5658: Go alias summaries materialized occurrence arenas for unrelated blobs")]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn native_query_plan_go_alias_rows_are_identical() {
            let fixture = GoRootResolutionOperationFixture::with_sources([
                "package consumer; import provider \"example.test/root/provider\"; type Alias = provider.Item; type Local = Alias; type Slice = []int; type Unknown = missing.Type",
                "package provider; type Item struct {}; type Alias = Item",
                "package provider; type Decoy struct {}; type Alias = Decoy",
            ]);
            let context = publish_go_root_fixture_context(&fixture, "example.test/root/provider");
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let conn = operation.ready.inventory.connection();
            brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::prepare_pin_context(conn);
            let snapshot = &fixture.snapshots["go"];
            conn.execute("DELETE FROM temp.go_summary_snapshot", [])
                .unwrap();
            conn.execute(
                "INSERT INTO temp.go_summary_snapshot VALUES(?1,'go',?2,?3)",
                rusqlite::params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    snapshot.revision
                ],
            )
            .unwrap();
            let registry = registry();
            let sql = &registry
                .statements
                .iter()
                .find(|(name, _)| name.ends_with("::UNIT_ALIAS_EXPORTS_SQL"))
                .unwrap()
                .1;
            let start = sql.find("surface_go_types AS MATERIALIZED").unwrap();
            let end = sql
                .find(",\n     surface_go_type_names AS MATERIALIZED")
                .unwrap();
            let occurrence_cte =
                sql[start..end].replace("surface_go_types", "surface_go_occurrences");
            let old = sql.replacen(
                "surface_go_type_names AS MATERIALIZED",
                &format!("{occurrence_cte},\n     surface_go_type_names AS MATERIALIZED"),
                1,
            ).replace(
                "LEFT JOIN surface_go_type_names AS qualifier",
                "LEFT JOIN surface_go_occurrences AS target_occurrence ON target_occurrence.blob_id = target_type.blob_id AND target_occurrence.occurrence_id = target_type.occurrence_id\n     LEFT JOIN surface_go_type_names AS qualifier",
            ).replace(
                "target_site.occurrence_id = target_type.occurrence_id",
                "target_site.occurrence_id = target_occurrence.occurrence_id",
            );
            let raw_occurrence = old.replace(
                "LEFT JOIN surface_go_occurrences AS target_occurrence",
                "LEFT JOIN main.source_occurrences AS target_occurrence",
            );
            let generation = fixture.snapshots["go"].generation.get();
            let epoch: String = conn
                .query_row(
                    "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='go'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let packages: Vec<i64> = conn
                .prepare("SELECT package_id FROM go_package_instances WHERE context_id=?1")
                .unwrap()
                .query_map([context], |row| row.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            let mut count = 0;
            for package in packages {
                let read = |sql: &str| {
                    let mut statement = conn.prepare(sql).unwrap();
                    let columns = statement.column_count();
                    let mut rows: Vec<String> = statement
                        .query_map(
                            rusqlite::params![context, package, "go", generation, epoch],
                            |row| {
                                let values = (0..columns)
                                    .map(|column| row.get::<_, rusqlite::types::Value>(column))
                                    .collect::<rusqlite::Result<Vec<_>>>()?;
                                Ok(format!("{values:?}"))
                            },
                        )
                        .unwrap()
                        .collect::<rusqlite::Result<_>>()
                        .unwrap();
                    rows.sort();
                    rows
                };
                let expected = read(&old);
                assert_eq!(expected, read(sql), "package {package}");
                assert_eq!(expected, read(&raw_occurrence), "package {package}");
                count += expected.len();
                eprintln!("package {package}: {expected:#?}");
            }
            assert!(
                count >= 6,
                "expected populated local, qualified and unnamed aliases, found {count}"
            );
        }
    }
    mod go_move_5 {
        use crate::engine_tests::go_extraction::go_extraction_tests::go_move_11::*;

        use std::collections::BTreeSet;

        use brokk_bifrost_core::cancellation::CancellationToken;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionIdentifierRole;

        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;

        use brokk_bifrost_analysis :: analyzer :: store :: resolution_operation :: resolution_operation_tests_go_support :: operation_fixture_support :: site_for_identifier ;

        use brokk_bifrost_store::analyzer::store::resolution_operation::package_context::SelectedPackageRows;

        #[test]
        fn selected_go_package_members_group_matches_per_lookup_with_staged_rename() {
            use brokk_bifrost_store::analyzer::store::resolution_stage::codec::encode_node;

            use brokk_bifrost_store::analyzer::store::resolution_stage::codec::encode_semantic;

            let provider = "package provider; type Item struct{}; type Replacement struct{}";
            let fixture = GoRootResolutionOperationFixture::with_sources([
                GO_ROOT_CONSUMER_SOURCE,
                provider,
                GO_ROOT_DECOY_SOURCE,
            ]);
            let cancellation = CancellationToken::new();
            let operation = fixture.open_ready(&cancellation);
            let mount = operation
                .mount_table()
                .mount_for_path("go", GO_ROOT_PROVIDER_PATH)
                .unwrap()
                .unwrap();
            let SelectedPackageRows::Ready(ordinary) = operation
                .ready
                .selected_package_members_by_lookup(mount.ordinal(), &cancellation)
                .unwrap()
            else {
                panic!("not cancelled");
            };
            let mut members = ordinary.values().flatten().copied().collect::<Vec<_>>();
            let item = members
                .iter()
                .find(|member| {
                    member.source_site
                        == site_for_identifier(
                            &fixture.provider_facts,
                            "Item",
                            ResolutionIdentifierRole::Declaration,
                            ResolutionNamespace::Type,
                        )
                })
                .copied()
                .expect("Item package member");
            let replacement_lookup = members
                .iter()
                .find(|member| member.lookup != item.lookup)
                .map(|member| member.lookup)
                .expect("Replacement package member lookup");
            members
                .iter_mut()
                .find(|member| {
                    member.definition == item.definition && member.namespace == item.namespace
                })
                .expect("Item package member identity")
                .lookup = replacement_lookup;
            let lookups = ordinary.keys().copied().collect::<BTreeSet<_>>();

            operation
        .ready
        .inventory
        .with_owned_temp_write(|connection| {
            connection.execute(
                "INSERT INTO temp.selected_resolution_stage_producers(host_ordinal,bridge_identity,content_digest) VALUES(?1,?2,?3)",
                rusqlite::params![mount.ordinal().get(), [41_u8; 32].as_slice(), [42_u8; 32].as_slice()],
            )?;
            let producer = connection.last_insert_rowid();
            for member in &members {
                connection.execute(
                    "INSERT INTO temp.selected_resolution_stage_package_members(host_ordinal,producer_id,token_key,domain_shared,definition_key,source_site,root_scope_key,namespace,lookup_shared) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    rusqlite::params![
                        mount.ordinal().get(),
                        producer,
                        encode_semantic(member.token),
                        member.domain.shared_name_id().unwrap().get(),
                        encode_semantic(member.definition),
                        member.source_site.get(),
                        encode_node(member.root_scope),
                        member.namespace.label(),
                        member.lookup.shared_name_id().unwrap().get(),
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();

            let SelectedPackageRows::Ready(grouped) = operation
                .ready
                .selected_package_members_by_lookup(mount.ordinal(), &cancellation)
                .unwrap()
            else {
                panic!("not cancelled");
            };
            let actual = grouped.values().flatten().copied().collect::<BTreeSet<_>>();
            let mut oracle = BTreeSet::new();
            for lookup in lookups {
                let SelectedPackageRows::Ready(members) = operation
                    .ready
                    .selected_package_members_for_lookup(mount.ordinal(), lookup, &cancellation)
                    .unwrap()
                else {
                    panic!("not cancelled");
                };
                oracle.extend(members);
            }
            assert_eq!(actual, oracle);
            assert!(
                !actual.contains(&item),
                "the staged rename withdraws the old key"
            );
            assert!(
                actual
                    .iter()
                    .any(|member| member.definition == item.definition
                        && member.lookup == replacement_lookup),
                "the staged rename retains Item under its replacement lookup"
            );
        }
        #[test]
        #[expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )]
        fn selected_go_package_member_mount_queries_seek_in_both_statistics_states() {
            use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::explain_pin;

            use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
            use brokk_bifrost_store::analyzer::store::planner_statistics::pinned_plans::pinned;

            for statistics in PlannerStatisticsState::BOTH {
                let fixture = GoRootResolutionOperationFixture::new();
                fixture
                    .store
                    .conn
                    .execute(move |connection| statistics.install(connection));
                let cancellation = CancellationToken::new();
                let operation = fixture.open_ready(&cancellation);
                let mount = operation
                    .mount_table()
                    .mount_for_path("go", GO_ROOT_PROVIDER_PATH)
                    .unwrap()
                    .unwrap();
                for (name, index) in [
                    ("native_package_members_by_mount", "PRIMARY KEY"),
                    (
                        "native_stage_package_members_by_mount",
                        "selected_resolution_stage_package_members_host",
                    ),
                ] {
                    let mut pin = pinned(name);
                    pin.params = vec![rusqlite::types::Value::Integer(i64::from(
                        mount.ordinal().get(),
                    ))];
                    let plan = explain_pin(operation.ready.inventory.connection(), &pin);
                    assert!(
                        plan.iter()
                            .any(|detail| detail.starts_with("SEARCH p USING")
                                && detail.contains(index)),
                        "{name} with {statistics}: {plan:?}"
                    );
                    assert!(
                        plan.iter().all(|detail| !detail.starts_with("SCAN p")
                            && !detail.contains("AUTOMATIC")
                            && !detail.contains("TEMP B-TREE")),
                        "{name} with {statistics}: {plan:?}"
                    );
                }
            }
        }
    }
    mod go_move_6 {

        use brokk_bifrost_core::analyzer::model::Language;

        use brokk_bifrost_core::analyzer::model::ProjectFile;

        use brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite;

        use brokk_bifrost_analysis::analyzer::usages::get_type::parse_tree_for_type_lookup;

        use brokk_bifrost_analysis::analyzer::usages::get_type::validate_caller_reference_site;

        #[test]
        #[brokk_bifrost_test_macros::hardwon(
            "#4811: the type validator rejected files whose parsed root starts after leading whitespace"
        )]
        fn caller_reference_root_accepts_trivia_and_rejects_uncovered_ranges() {
            for (language, path, source, reference) in [
                (
                    Language::Python,
                    "app.py",
                    "\nclass Widget:\n    pass\n\n",
                    "Widget",
                ),
                (
                    Language::Php,
                    "app.php",
                    "\n<?php class Widget {}\n\n",
                    "Widget",
                ),
                (
                    Language::Ruby,
                    "app.rb",
                    "\nclass Widget\nend\n\n",
                    "Widget",
                ),
                (
                    Language::Go,
                    "app.go",
                    "\npackage main\ntype Widget struct {}\n\n",
                    "Widget",
                ),
            ] {
                let root = std::env::current_dir().expect("absolute project root");
                let file = ProjectFile::new(root, path);
                let tree =
                    parse_tree_for_type_lookup(&file, language, source).expect("grammar parses");
                let start = source.find(reference).unwrap();
                let mut site = ResolvedReferenceSite {
                    path: path.to_string(),
                    text: reference.to_string(),
                    range: brokk_bifrost_core::analyzer::model::Range {
                        start_byte: start,
                        end_byte: start + reference.len(),
                        start_line: 0,
                        end_line: 0,
                    },
                    focus_start_byte: start,
                    focus_end_byte: start + reference.len(),
                };
                let syntax_root = tree.root_node();
                eprintln!(
                    "{language:?}: root {}..{}, source {}",
                    syntax_root.start_byte(),
                    syntax_root.end_byte(),
                    source.len()
                );
                if language == Language::Python {
                    assert!(syntax_root.start_byte() > 0);
                }
                assert!(validate_caller_reference_site(&file, source, Some(&tree), &site).is_ok());
                // The same parsed tree remains valid when the supplied source has
                // trailing trivia beyond its root, but not for a reference there.
                let padded = format!("{source}   ");
                assert!(validate_caller_reference_site(&file, &padded, Some(&tree), &site).is_ok());
                let extended = format!("{source}{reference}");
                site.range.start_byte = source.len();
                site.range.end_byte = extended.len();
                site.focus_start_byte = site.range.start_byte;
                site.focus_end_byte = site.range.end_byte;
                assert!(
                    validate_caller_reference_site(&file, &extended, Some(&tree), &site).is_err()
                );
                assert!(
                    validate_caller_reference_site(
                        &file,
                        reference,
                        Some(&tree),
                        &ResolvedReferenceSite {
                            range: brokk_bifrost_core::analyzer::model::Range {
                                start_byte: 0,
                                end_byte: reference.len(),
                                start_line: 0,
                                end_line: 0
                            },
                            focus_start_byte: 0,
                            focus_end_byte: reference.len(),
                            ..site
                        }
                    )
                    .is_err()
                );
            }
        }
    }
    mod go_move_7 {

        use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::call_applicability::ArgumentFormalBinding;

        use brokk_bifrost_core::analyzer::Language;

        use brokk_bifrost_analysis::analyzer::resolution::typed_fact_lowering::LoweredCallApplicabilityObligation;

        use brokk_bifrost_analysis::analyzer::resolution::typed_fact_lowering::LoweredCallableSignatureProperty;

        use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::call_applicability::MappingAssessment;

        use brokk_bifrost_analysis::analyzer::resolution::model::SemanticId;

        use brokk_bifrost_analysis::analyzer::resolution::fact_resolution::call_applicability::adapter;

        #[test]
        fn go_maps_every_extra_argument_to_the_trailing_variadic_formal() {
            use brokk_bifrost_analysis::analyzer::resolution::model::ResolutionCompletion;

            use brokk_bifrost_analysis::analyzer::resolution::typed_fact_lowering::LoweredCallArgumentProperty;

            use brokk_bifrost_analysis::analyzer::resolution::typed_fact_lowering::LoweredCallableParameterApplicability;

            use brokk_bifrost_analysis::analyzer::resolution::typed_fact_lowering::LoweredCallableParameterProperty;

            let id = |label: &'static [u8]| SemanticId::for_test(label);
            let call = LoweredCallApplicabilityObligation::new(
                id(b"call"),
                id(b"reference"),
                None,
                id(b"result"),
                vec![id(b"first"), id(b"second")],
                Vec::new(),
                0,
                id(b"reason"),
                ResolutionCompletion::Complete,
            )
            .with_argument_shape(
                Language::Go,
                vec![
                    LoweredCallArgumentProperty::new(0, 0, id(b"first"), None),
                    LoweredCallArgumentProperty::new(0, 1, id(b"second"), None),
                ],
                vec![0],
            );
            let signature = LoweredCallableSignatureProperty::new(
                id(b"callable"),
                0,
                vec![LoweredCallableParameterProperty::new(
                    0,
                    id(b"variadic"),
                    id(b"variadic-type"),
                    true,
                )],
                ResolutionCompletion::Complete,
            )
            .with_applicability_shape(
                vec![0],
                vec![LoweredCallableParameterApplicability::new(
                    0, 0, None, false, true,
                )],
                None,
            );

            assert_eq!(
                adapter(Language::Go).map_arguments(&call, &signature),
                MappingAssessment::Mapped {
                    bindings: vec![
                        ArgumentFormalBinding {
                            argument_index: 0,
                            parameter_index: 0,
                        },
                        ArgumentFormalBinding {
                            argument_index: 1,
                            parameter_index: 0,
                        },
                    ],
                    used_defaults: 0,
                    used_vararg: true,
                    result_application_lists: vec![],
                }
            );
        }
    }

    mod go_named_alias_terminal_controls {
        use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            MemberFamilyProvider, member_family_id,
        };
        use brokk_bifrost_core::analyzer::capabilities::{HierarchyAnswer, TypeHierarchyProvider};
        use brokk_bifrost_core::analyzer::model::{CodeUnit, Language};
        use brokk_bifrost_core::analyzer::structural::resolution::{
            MemberFamilyOutcome, MethodFamilyRelation,
        };
        use brokk_bifrost_go_analysis::analyzer::go::{
            GoAnalyzer, persist_live_go_sources_for_test,
        };
        use brokk_bifrost_test_macros::hardwon;

        fn fixture(alias: &str, package: Option<&str>) -> (BuiltInlineTestProject, GoAnalyzer) {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let source = format!(
                "package app\n{alias}\n\
                 type Runner interface {{ Run() error }}\n\
                 type Worker struct{{}}\nfunc (Worker) Run() error {{ return nil }}\n"
            );
            let mut builder = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/alias\n\ngo 1.22\n")
                .file("dep/types.go", "package dep\ntype Present struct{}\n")
                .file("app.go", &source);
            if let Some(package) = package {
                builder = builder.file("pkg/types.go", package);
            }
            let project = builder.build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            (project, go)
        }

        fn unit(
            project: &BuiltInlineTestProject,
            go: &GoAnalyzer,
            owner: &str,
            name: &str,
        ) -> CodeUnit {
            go.declarations(&project.file("app.go"))
                .into_iter()
                .find(|unit| unit.identifier() == name && unit.owner_identifier() == Some(owner))
                .unwrap_or_else(|| panic!("missing {owner}.{name}"))
        }

        fn runner(project: &BuiltInlineTestProject, go: &GoAnalyzer) -> CodeUnit {
            go.declarations(&project.file("app.go"))
                .into_iter()
                .find(|unit| unit.identifier() == "Runner")
                .expect("Runner")
        }

        fn direct(go: &GoAnalyzer, root: &CodeUnit) -> HierarchyAnswer {
            let mut answer = None;
            go.with_hierarchy_query(&mut |query| answer = Some(query.direct_ancestors(root)));
            answer.expect("hierarchy query ran")
        }

        #[test]
        fn go_missing_named_alias_opens_direct_forward() {
            let (project, go) = fixture(
                "import \"example.test/alias/dep\"\ntype Alias = dep.Missing",
                None,
            );
            let _scope = AnalyzerQueryScope::new(&go);
            let root = runner(&project, &go);
            let answer = direct(&go, &root);
            assert!(!answer.open.is_empty(), "{answer:?}");
        }

        #[test]
        #[hardwon(
            "#7509: trial differential found the landed family facade (6330e7644b) certified forward absence despite an unresolved selected alias"
        )]
        fn go_missing_named_alias_opens_only_family_forward() {
            let (project, go) = fixture(
                "import \"example.test/alias/dep\"\ntype Alias = dep.Missing",
                None,
            );
            let _scope = AnalyzerQueryScope::new(&go);
            let method = unit(&project, &go, "Runner", "Run");
            let answer = go.member_family(&method, None);
            assert_eq!(
                answer.ancestors.outcome,
                MemberFamilyOutcome::Incomplete,
                "{answer:?}"
            );
            assert_eq!(
                answer.descendants.outcome,
                MemberFamilyOutcome::Proven,
                "{answer:?}"
            );
            assert!(
                answer
                    .edges
                    .iter()
                    .any(|edge| edge.relation == MethodFamilyRelation::ImplementedBy
                        && edge.target.owner_identifier() == Some("Worker")),
                "{answer:?}"
            );
            assert!(member_family_id(&go, &answer).is_none(), "{answer:?}");
        }

        #[test]
        fn go_resolved_named_interface_alias_keeps_forward_closed() {
            let (project, go) = fixture(
                "import pkg \"example.test/alias/pkg\"\ntype A = pkg.Iface",
                Some("package pkg\ntype Iface interface { Run() error }"),
            );
            let _scope = AnalyzerQueryScope::new(&go);
            let direct = direct(&go, &runner(&project, &go));
            assert!(direct.open.is_empty(), "{direct:?}");
            let family = go.member_family(&unit(&project, &go, "Runner", "Run"), None);
            assert_eq!(
                family.ancestors.outcome,
                MemberFamilyOutcome::Proven,
                "{family:?}"
            );
            assert_eq!(
                family.descendants.outcome,
                MemberFamilyOutcome::Proven,
                "{family:?}"
            );
            drop(_scope);
            let (plain_project, plain_go) = fixture(
                "import pkg \"example.test/alias/pkg\"",
                Some("package pkg\ntype Iface interface { Run() error }"),
            );
            let _plain_scope = AnalyzerQueryScope::new(&plain_go);
            let plain =
                plain_go.member_family(&unit(&plain_project, &plain_go, "Runner", "Run"), None);
            let shape = |answer: &brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer| {
                let mut edges = answer.edges.iter().map(|edge| {
                    (edge.target.owner_identifier().unwrap_or("").to_owned(),
                     edge.target.identifier().to_owned(),
                     format!("{:?}", edge.relation))
                }).collect::<Vec<_>>();
                edges.sort();
                let mut roots = answer.roots.iter().map(|root| root.identifier().to_owned()).collect::<Vec<_>>();
                roots.sort();
                (answer.outcome, answer.reason, answer.ancestors.outcome,
                 answer.descendants.outcome, edges, roots)
            };
            assert_eq!(
                shape(&family),
                shape(&plain),
                "alias: {family:?}; plain: {plain:?}"
            );
        }

        #[test]
        fn go_named_alias_chain_requires_terminal() {
            for (tail, open) in [("dep.Missing", true), ("Runner", false)] {
                let import = if open {
                    "import \"example.test/alias/dep\"\n"
                } else {
                    ""
                };
                let alias = format!("{import}type A = B\ntype B = {tail}");
                let (project, go) = fixture(&alias, None);
                let _scope = AnalyzerQueryScope::new(&go);
                let answer = direct(&go, &runner(&project, &go));
                assert_eq!(!answer.open.is_empty(), open, "{tail}: {answer:?}");
            }
        }

        #[test]
        fn go_builtin_named_alias_terminal_is_proven_nonmatch() {
            let (project, go) = fixture("type E = error\ntype Any = any", None);
            let _scope = AnalyzerQueryScope::new(&go);
            let answer = direct(&go, &runner(&project, &go));
            assert!(answer.open.is_empty(), "{answer:?}");
        }
    }

    mod go_forward_scan_receipt_controls {
        use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, capture_query_reads};
        use brokk_bifrost_core::analyzer::capabilities::{
            HierarchyAnswer, HierarchyOpenReason, TypeHierarchyProvider,
        };
        use brokk_bifrost_core::analyzer::model::{CodeUnit, Language};
        use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
        use brokk_bifrost_go_analysis::analyzer::go::{
            GoAnalyzer, persist_live_go_sources_for_test, stop_next_go_forward_scan_for_test,
            take_go_forward_scan_probe_for_test,
        };

        fn fixture() -> (BuiltInlineTestProject, GoAnalyzer) {
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/receipt\n\ngo 1.22\n")
                .file(
                    "types.go",
                    "package receipt\ntype A struct{}\ntype B struct{}\ntype Empty interface{}\n",
                )
                .build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            (project, go)
        }

        fn roots(project: &BuiltInlineTestProject, go: &GoAnalyzer) -> [CodeUnit; 2] {
            let declarations = go.declarations(&project.file("types.go"));
            let find = |name: &str| {
                declarations
                    .iter()
                    .find(|unit| unit.identifier() == name)
                    .unwrap_or_else(|| panic!("missing {name} in {declarations:?}"))
                    .clone()
            };
            [find("A"), find("B")]
        }

        fn render(answer: &HierarchyAnswer) -> String {
            format!("{answer:?}")
        }

        #[test]
        fn go_forward_scan_replays_one_context_receipt_across_roots() {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let (project, go) = fixture();
            let [a, b] = roots(&project, &go);
            let _scope = AnalyzerQueryScope::new(&go);
            take_go_forward_scan_probe_for_test();
            let mut warm = Vec::new();
            go.with_hierarchy_query(&mut |query| {
                let (first, first_reads) = capture_query_reads(&go, || query.direct_ancestors(&a));
                let (second, second_reads) =
                    capture_query_reads(&go, || query.direct_ancestors(&b));
                assert!(
                    first_reads.unattributed_reads() > 0,
                    "first root must capture census dependencies"
                );
                assert!(
                    second_reads.unattributed_reads() > 0,
                    "second root must replay the census receipt"
                );
                warm.extend([render(&first), render(&second)]);
            });
            assert_eq!(
                take_go_forward_scan_probe_for_test(),
                (1, 1),
                "two roots in one walk must share a completed scan"
            );
            let mut cold = Vec::new();
            for root in [&a, &b] {
                go.with_hierarchy_query(&mut |query| {
                    cold.push(render(&query.direct_ancestors(root)))
                });
            }
            assert_eq!(
                take_go_forward_scan_probe_for_test(),
                (2, 2),
                "separate walks each need a cold scan"
            );
            assert_eq!(warm, cold);
        }

        #[test]
        fn go_forward_scan_stop_never_caches_a_complete_negative() {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let (project, go) = fixture();
            let [a, b] = roots(&project, &go);
            let _scope = AnalyzerQueryScope::new(&go);
            take_go_forward_scan_probe_for_test();
            stop_next_go_forward_scan_for_test();
            go.with_hierarchy_query(&mut |query| {
                for root in [&a, &b] {
                    let answer = query.direct_ancestors(root);
                    assert!(
                        answer.open.iter().any(|reason| matches!(
                            reason,
                            HierarchyOpenReason::MemberFamily(
                                MemberFamilyReason::HierarchyTruncated
                            )
                        )),
                        "stopped walk root {root:?} returned {answer:?}"
                    );
                }
            });
            let (scans, inserts) = take_go_forward_scan_probe_for_test();
            assert_eq!(
                scans, 1,
                "first root reaches the stopped scan; later root may stop earlier"
            );
            assert_eq!(
                inserts, 0,
                "stopped scan must not fill a complete negative cache"
            );
        }
    }

    mod go_forward_proof_stop_controls {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, capture_query_reads};
        use brokk_bifrost_core::analyzer::capabilities::{
            HierarchyOpenReason, TypeHierarchyProvider,
        };
        use brokk_bifrost_core::analyzer::model::Language;
        use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
        use brokk_bifrost_go_analysis::analyzer::go::{
            GoAnalyzer, persist_live_go_sources_for_test,
        };
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoForwardProofStopProbe;
        use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoHierarchyPreparationStopProbe;

        #[test]
        fn go_hierarchy_reused_preparation_observes_latched_stop() {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/prepstop\n\ngo 1.22\n")
                .file("types.go", "package prepstop\ntype A struct{}\nfunc (A) M(){}\ntype B struct{}\nfunc (B) M(){}\ntype I interface{M()}\n")
                .build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            let declarations = go.declarations(&project.file("types.go"));
            let root = |name: &str| {
                declarations
                    .iter()
                    .find(|unit| unit.identifier() == name)
                    .unwrap()
                    .clone()
            };
            let a = root("A");
            let b = root("B");
            let _scope = AnalyzerQueryScope::new(&go);
            let mut probe = None;
            let (answer, reads) = capture_query_reads(&go, || {
                let mut result = None;
                go.with_hierarchy_query(&mut |query| {
                    let first = query.direct_ancestors(&a);
                    assert!(first.open.is_empty(), "{first:?}");
                    probe = Some(GoHierarchyPreparationStopProbe::arm());
                    result = Some(query.direct_ancestors(&b));
                });
                result.unwrap()
            });
            let probe = probe.unwrap();
            assert_eq!(probe.fired_limit(), Some(ReceiverBudgetLimit::TotalWork));
            assert!(reads.execution_dependences() > 0, "stop must enter receipt");
            assert!(
                answer.open.iter().any(|reason| matches!(
                    reason,
                    HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated)
                )),
                "{answer:?}"
            );
        }

        #[test]
        fn go_forward_proof_budget_stop_is_execution_incomplete() {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/forwardproof\n\ngo 1.22\n")
                .file(
                    "types.go",
                    "package forwardproof\ntype A struct{}\ntype Empty interface{}\n",
                )
                .build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            let root = go
                .declarations(&project.file("types.go"))
                .into_iter()
                .find(|unit| unit.identifier() == "A")
                .expect("A declaration");
            let _scope = AnalyzerQueryScope::new(&go);
            let probe = GoForwardProofStopProbe::arm();
            let (answer, reads) = capture_query_reads(&go, || {
                let mut result = None;
                go.with_hierarchy_query(&mut |query| {
                    result = Some(query.direct_ancestors(&root));
                });
                result.expect("public hierarchy walk ran")
            });
            assert_eq!(probe.fired_limit(), Some(ReceiverBudgetLimit::TotalWork));
            assert!(
                reads.unattributed_reads() > 0,
                "the public walk must retain captured census reads"
            );
            assert!(
                answer.open.iter().any(|reason| matches!(
                    reason,
                    HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated)
                )),
                "forward proof stop must report truncation: {answer:?}"
            );
            assert!(
                !answer.open.iter().any(|reason| matches!(
                    reason,
                    HierarchyOpenReason::ForwardSatisfactionIncomplete
                )),
                "a stopped proof must not become content-only incompleteness: {answer:?}"
            );
            assert!(
                reads.execution_dependences() > 0,
                "typed read capture must retain the budget stop"
            );
        }

        #[test]
        #[brokk_bifrost_test_macros::hardwon(
            "#21396: a local hierarchy gap must not stop later interface proofs"
        )]
        fn go_unstopped_forward_gap_stays_content_incomplete() {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/forwardgap\n\ngo 1.22\n")
                .file("types.go", "package forwardgap\ntype T struct{}\nfunc (T) M(){}\ntype U interface{ M(); missing.X }\ntype V interface{ M() }\n")
                .build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            let root = go
                .declarations(&project.file("types.go"))
                .into_iter()
                .find(|unit| unit.identifier() == "T")
                .expect("T declaration");
            let _scope = AnalyzerQueryScope::new(&go);
            let (answer, reads) = capture_query_reads(&go, || {
                let mut result = None;
                go.with_hierarchy_query(&mut |query| result = Some(query.direct_ancestors(&root)));
                result.expect("public hierarchy walk ran")
            });
            assert!(
                answer.edges.iter().any(|unit| unit.identifier() == "V"),
                "a recoverable unresolved interface must not suppress later proven interfaces: {answer:?}"
            );
            assert!(
                answer.open.iter().any(|reason| matches!(
                    reason,
                    HierarchyOpenReason::ForwardSatisfactionIncomplete
                )),
                "unstopped unresolved interface coverage must stay Open: {answer:?}"
            );
            assert!(
                !answer.open.iter().any(|reason| matches!(
                    reason,
                    HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated)
                )),
                "unstopped content gap must not become truncation: {answer:?}"
            );
            assert!(
                reads.unattributed_reads() > 0,
                "public capture must retain census dependencies"
            );
        }
    }

    mod go_native_family_positive_controls {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::CodeUnitIndex;
        use brokk_bifrost_analysis::TypeHierarchyProvider;
        use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::{
            ImplementorTargets, virtual_dispatch_implementor_targets,
        };
        use brokk_bifrost_analysis::analyzer::usages::member_family::MemberFamilyAnswer;
        use brokk_bifrost_analysis::analyzer::usages::member_family::{
            MemberFamilyProvider, member_family_id,
        };
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, IAnalyzer, capture_query_reads,
        };
        use brokk_bifrost_analysis::analyzer::{DeclarationInfo, Project, ProjectFile, Range};
        use brokk_bifrost_core::analyzer::model::{CodeUnit, CodeUnitType, Language};
        use brokk_bifrost_core::analyzer::structural::resolution::{
            MemberFamilyCapability, MemberFamilyOutcome, MemberFamilyReason, MethodFamilyRelation,
        };
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use brokk_bifrost_go_analysis::analyzer::go::{
            GoAnalyzer, GoFamilyPositiveStopProbe, assemble_go_member_family_for_test,
            persist_live_go_sources_for_test,
        };
        use std::collections::BTreeSet;

        struct FamilyDispatchBoundary {
            go: GoAnalyzer,
            answer: MemberFamilyAnswer,
        }
        impl CodeUnitIndex for FamilyDispatchBoundary {
            fn project(&self) -> &dyn Project {
                self.go.project()
            }
            fn languages(&self) -> BTreeSet<Language> {
                BTreeSet::from([Language::Go])
            }
            fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
                Box::new(std::iter::empty())
            }
            fn ranges(&self, _: &CodeUnit) -> Vec<Range> {
                unimplemented!()
            }
            fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<CodeUnit> {
                unimplemented!()
            }
            fn enclosing_code_unit(&self, _: &ProjectFile, _: &Range) -> Option<CodeUnit> {
                unimplemented!()
            }
            fn enclosing_code_unit_for_lines(
                &self,
                _: &ProjectFile,
                _: usize,
                _: usize,
            ) -> Option<CodeUnit> {
                unimplemented!()
            }
            fn get_skeleton(&self, _: &CodeUnit) -> Option<String> {
                unimplemented!()
            }
            fn get_skeleton_header(&self, _: &CodeUnit) -> Option<String> {
                unimplemented!()
            }
            fn get_sources(&self, _: &CodeUnit, _: bool) -> BTreeSet<String> {
                unimplemented!()
            }
        }
        impl MemberFamilyProvider for FamilyDispatchBoundary {
            fn member_family_capability(&self, _: &CodeUnit) -> MemberFamilyCapability {
                MemberFamilyCapability::ParameterTypeSpellings
            }
            fn member_family(
                &self,
                _: &CodeUnit,
                _: Option<&CancellationToken>,
            ) -> MemberFamilyAnswer {
                self.answer.clone()
            }
        }
        impl IAnalyzer for FamilyDispatchBoundary {
            fn update(&self, _: &BTreeSet<ProjectFile>) -> Self {
                unimplemented!()
            }
            fn update_with_listing(
                &self,
                _: &BTreeSet<ProjectFile>,
                _listing: Option<
                    &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
                >,
            ) -> Self {
                unimplemented!()
            }
            fn update_all(&self) -> Self {
                unimplemented!()
            }
            fn is_access_expression(&self, _: &ProjectFile, _: usize, _: usize) -> bool {
                unimplemented!()
            }
            fn find_nearest_declaration(
                &self,
                _: &ProjectFile,
                _: usize,
                _: usize,
                _: &str,
            ) -> Option<DeclarationInfo> {
                unimplemented!()
            }
            fn member_family_provider(&self) -> Option<&dyn MemberFamilyProvider> {
                Some(self)
            }
        }

        fn fixture() -> (crate::inline_project::BuiltInlineTestProject, GoAnalyzer) {
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/familypositive\n\ngo 1.22\n")
                .file("types.go", "package familypositive\ntype I interface{ M() }\ntype Holder struct{ F interface{ M() } }\ntype A struct{}\nfunc (A) M(){}\ntype B struct{}\nfunc (B) M(){}\n")
                .build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            (project, go)
        }

        fn member(
            go: &GoAnalyzer,
            project: &crate::inline_project::BuiltInlineTestProject,
            owner: &str,
        ) -> CodeUnit {
            go.declarations(&project.file("types.go"))
                .into_iter()
                .find(|unit| {
                    unit.is_function()
                        && unit.identifier() == "M"
                        && unit.owner_identifier() == Some(owner)
                })
                .unwrap_or_else(|| panic!("missing {owner}.M"))
        }

        #[test]
        fn go_family_adapter_to_dispatch_boundary_keeps_inverse_positive() {
            let (project, go) = fixture();
            // This boundary control uses a language without Go's same-module
            // dispatch hook, which downcasts the analyzer to GoAnalyzer.
            let source = ProjectFile::new(project.file("types.go").root(), "types.java");
            let interface = CodeUnit::new(source.clone(), CodeUnitType::Function, "example", "I.M");
            let target = CodeUnit::new(source.clone(), CodeUnitType::Function, "example", "A.M");
            let owner = CodeUnit::new(source, CodeUnitType::Class, "example", "A");
            // Explicit certified hydration at the adapter assembly boundary.
            let answer = assemble_go_member_family_for_test(
                MemberFamilyCapability::ParameterTypeSpellings,
                &interface,
                Vec::new(),
                Some(MemberFamilyReason::CoverageIncomplete),
                vec![(target.clone(), owner)],
                None,
            );
            assert_eq!(answer.outcome, MemberFamilyOutcome::Incomplete);
            assert_eq!(answer.descendants.outcome, MemberFamilyOutcome::Proven);
            assert!(member_family_id(&go, &answer).is_none());
            let boundary = FamilyDispatchBoundary { go, answer };
            let dispatch = virtual_dispatch_implementor_targets(
                &boundary,
                &interface,
                &CancellationToken::new(),
            );
            assert!(
                matches!(dispatch, ImplementorTargets::Proven(ref targets) if targets == &vec![target]),
                "{dispatch:?}"
            );
        }

        #[test]
        fn go_family_inverse_open_keeps_public_dispatch_established_targets() {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let (project, go) = fixture();
            let interface = member(&go, &project, "I");
            let _scope = AnalyzerQueryScope::new(&go);
            let family = go.member_family(&interface, None);
            assert_eq!(
                family.descendants.outcome,
                MemberFamilyOutcome::Incomplete,
                "{family:?}"
            );
            assert!(
                family
                    .edges
                    .iter()
                    .any(|edge| edge.relation == MethodFamilyRelation::ImplementedBy)
            );
            assert!(member_family_id(&go, &family).is_none());
            let dispatch =
                virtual_dispatch_implementor_targets(&go, &interface, &CancellationToken::new());
            assert!(
                matches!(dispatch, ImplementorTargets::Unproven { ref established, .. } if !established.is_empty()),
                "{dispatch:?}"
            );
        }

        #[test]
        fn go_family_complete_empty_inverse_proves_absence() {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.test/familyempty\n\ngo 1.22\n")
                .file(
                    "types.go",
                    "package familyempty\ntype I interface { Z() }\n",
                )
                .build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            let interface = go
                .declarations(&project.file("types.go"))
                .into_iter()
                .find(|unit| unit.is_function() && unit.identifier() == "Z")
                .expect("I.Z");
            let _scope = AnalyzerQueryScope::new(&go);
            let family = go.member_family(&interface, None);
            assert_eq!(
                family.descendants.outcome,
                MemberFamilyOutcome::Proven,
                "{family:?}"
            );
            assert!(
                !family
                    .edges
                    .iter()
                    .any(|edge| edge.relation == MethodFamilyRelation::ImplementedBy)
            );
            let dispatch =
                virtual_dispatch_implementor_targets(&go, &interface, &CancellationToken::new());
            assert!(
                matches!(dispatch, ImplementorTargets::Proven(ref targets) if targets.is_empty()),
                "{dispatch:?}"
            );
        }

        #[test]
        fn go_family_stop_after_inverse_positive_retains_edge_and_first_cause() {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let (project, go) = fixture();
            let interface = member(&go, &project, "I");
            let _scope = AnalyzerQueryScope::new(&go);
            let probe = GoFamilyPositiveStopProbe::arm_inverse();
            let (family, reads) = capture_query_reads(&go, || go.member_family(&interface, None));
            assert_eq!(probe.fired_limit(), Some(ReceiverBudgetLimit::TotalWork));
            assert!(
                reads.execution_dependences() > 0,
                "stop must enter typed receipt"
            );
            assert_eq!(family.reason, Some(MemberFamilyReason::HierarchyTruncated));
            assert_eq!(family.descendants.outcome, MemberFamilyOutcome::Incomplete);
            assert!(
                family
                    .edges
                    .iter()
                    .any(|edge| edge.relation == MethodFamilyRelation::ImplementedBy)
            );
            assert!(member_family_id(&go, &family).is_none());
            drop(probe);
            let second_probe = GoFamilyPositiveStopProbe::arm_inverse();
            let dispatch =
                virtual_dispatch_implementor_targets(&go, &interface, &CancellationToken::new());
            assert_eq!(
                second_probe.fired_limit(),
                Some(ReceiverBudgetLimit::TotalWork)
            );
            assert!(
                matches!(dispatch, ImplementorTargets::Unproven { .. }),
                "{dispatch:?}"
            );
        }

        #[test]
        #[brokk_bifrost_test_macros::hardwon(
            "#10588: a later stop discarded finalized Go inverse targets before delayed hydration"
        )]
        fn go_family_strict_positive_stop_retains_only_projected_edges() {
            use brokk_bifrost_store::analyzer::store::resolution_operation::go_hierarchy::GoStrictPositiveStopProbe;
            if std::env::var_os("BIFROST_10588_STRICT_SEAM_CHILD").is_none() {
                let qualified = concat!(
                    module_path!(),
                    "::go_family_strict_positive_stop_retains_only_projected_edges"
                );
                let test_name = qualified.split_once("::").unwrap().1;
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([test_name, "--exact", "--nocapture", "--test-threads=1"])
                    .env("BIFROST_10588_STRICT_SEAM_CHILD", "1")
                    .env("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1")
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                assert!(
                    String::from_utf8_lossy(&output.stdout)
                        .contains("test result: ok. 1 passed; 0 failed;"),
                    "{output:?}"
                );
                return;
            }
            let (project, go) = fixture();
            let interface = member(&go, &project, "I");
            let _scope = AnalyzerQueryScope::new(&go);
            let probe = GoStrictPositiveStopProbe::arm();
            let (family, reads) = capture_query_reads(&go, || go.member_family(&interface, None));
            assert_eq!(probe.fired_limit(), Some(ReceiverBudgetLimit::TotalWork));
            assert!(reads.execution_dependences() > 0, "{reads:?}");
            assert_eq!(
                family.reason,
                Some(MemberFamilyReason::HierarchyTruncated),
                "{family:?}"
            );
            assert_eq!(
                family.outcome,
                MemberFamilyOutcome::Incomplete,
                "{family:?}"
            );
            assert_eq!(
                family.descendants.outcome,
                MemberFamilyOutcome::Incomplete,
                "{family:?}"
            );
            assert_eq!(
                family.descendants.reason,
                Some(MemberFamilyReason::HierarchyTruncated),
                "{family:?}"
            );
            let positives = family
                .edges
                .iter()
                .filter(|edge| edge.relation == MethodFamilyRelation::ImplementedBy)
                .count();
            assert_eq!(positives, 1, "{family:?}");
            assert!(member_family_id(&go, &family).is_none());
        }

        #[test]
        fn go_inline_field_methods_remain_open_while_top_level_function_has_no_family() {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.com/app\n\ngo 1.24\n")
                .file(
                    "service.go",
                    "package app\ntype Outer struct { A, B interface { Run() error } }\ntype Worker struct{}\nfunc (Worker) Run() error { return nil }\nfunc Top() {}\n",
                )
                .build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            let declarations = go.declarations(&project.file("service.go"));
            let find = |owner: Option<&str>, name: &str| {
                declarations
                    .iter()
                    .find(|unit| {
                        unit.is_function()
                            && unit.identifier() == name
                            && unit.owner_identifier() == owner
                    })
                    .unwrap_or_else(|| panic!("missing {owner:?}.{name}"))
            };
            let _scope = AnalyzerQueryScope::new(&go);
            for field in ["A", "B"] {
                let family = go.member_family(find(Some(field), "Run"), None);
                assert_eq!(
                    family.outcome,
                    MemberFamilyOutcome::Incomplete,
                    "{family:?}"
                );
                // The current file-wide crosswalk refusal reports ProviderUnavailable.
                assert_eq!(family.reason, Some(MemberFamilyReason::ProviderUnavailable));
                assert!(family.edges.is_empty());
                assert_eq!(family.descendants.outcome, MemberFamilyOutcome::Incomplete);
                assert!(member_family_id(&go, &family).is_none());
            }
            let top_unit = declarations
                .iter()
                .find(|unit| {
                    unit.is_function()
                        && unit.identifier() == "Top"
                        && unit.declaration_segment_count() == 1
                })
                .expect("top-level Top");
            let top = go.member_family(top_unit, None);
            assert_eq!(top.outcome, MemberFamilyOutcome::NoFamily);
            assert_eq!(top.reason, Some(MemberFamilyReason::NotAMethod));
        }

        #[test]
        fn go_multi_unit_struct_neighbor_does_not_poison_worker_family() {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.com/app\n\ngo 1.24\n")
                .file("service.go", "package app\ntype Outer struct { A, B struct { X int } }\ntype Worker struct{}\nfunc (Worker) Run() error { return nil }\n")
                .build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            let declarations = go.declarations(&project.file("service.go"));
            let worker = declarations
                .iter()
                .find(|unit| unit.is_function() && unit.short_name() == "Worker.Run")
                .expect("Worker.Run");
            let _scope = AnalyzerQueryScope::new(&go);
            let family = go.member_family(worker, None);
            assert_eq!(family.outcome, MemberFamilyOutcome::Proven, "{family:?}");
            assert!(family.edges.is_empty(), "{family:?}");
            let mut hierarchy = None;
            go.with_hierarchy_query(&mut |query| hierarchy = Some(query.direct_ancestors(worker)));
            let hierarchy = hierarchy.expect("direct hierarchy query");
            assert!(
                !hierarchy.open.iter().any(|reason| matches!(
                    reason,
                    brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::MemberFamily(
                        MemberFamilyReason::ProviderUnavailable
                    )
                )),
                "{hierarchy:?}"
            );
        }

        #[test]
        fn go_inline_interface_neighbor_must_not_poison_worker() {
            // The inline interface declares a different method name, so it is
            // an unrelated neighbor and must not open Worker.Run's family. An
            // inline interface that does declare Run is a real candidate that
            // has no declaring identity yet (#9370), and that family must stay
            // open: forward_family_with_inline_interface_fields_is_incomplete.
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.com/app\n\ngo 1.24\n")
                .file("service.go", "package app\ntype Outer struct { A, B interface { Stop() error } }\ntype Worker struct{}\nfunc (Worker) Run() error { return nil }\n")
                .build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            let worker = go
                .declarations(&project.file("service.go"))
                .into_iter()
                .find(|unit| unit.short_name() == "Worker.Run")
                .expect("Worker.Run");
            let _scope = AnalyzerQueryScope::new(&go);
            let family = go.member_family(&worker, None);
            assert_eq!(family.outcome, MemberFamilyOutcome::Proven, "{family:?}");
        }

        #[test]
        fn go_empty_interface_neighbor_must_not_poison_worker() {
            unsafe { std::env::set_var("BIFROST_TRIAL_NATIVE_GO_HIERARCHY", "1") };
            let project = InlineTestProject::with_language(Language::Go)
                .file("go.mod", "module example.com/app\n\ngo 1.24\n")
                .file("service.go", "package app\nvar Empty interface{}\ntype Worker struct{}\nfunc (Worker) Run() error { return nil }\n")
                .build();
            let go = GoAnalyzer::new(project.project_dyn());
            persist_live_go_sources_for_test(&go);
            let worker = go
                .declarations(&project.file("service.go"))
                .into_iter()
                .find(|unit| unit.short_name() == "Worker.Run")
                .expect("Worker.Run");
            let _scope = AnalyzerQueryScope::new(&go);
            let family = go.member_family(&worker, None);
            assert_eq!(family.outcome, MemberFamilyOutcome::Proven, "{family:?}");
        }
    }
}
