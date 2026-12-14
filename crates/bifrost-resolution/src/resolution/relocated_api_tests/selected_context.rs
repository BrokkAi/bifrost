#[cfg(test)]
mod tests {
    #[test]
    fn bridge_legacy_flattened_identity_bytes_are_unchanged() {
        let source = super::super::PreloadedFragmentSource::from_lowered_fragments([]);
        brokk_bifrost_resolution_api::resolution::selected_context::fixture_assertions::assert_bridge_legacy_flattened_identity_bytes(&source);
    }

    use crate::resolution::selected_context::go_global_support_1::*;

    use crate::resolution::fact_lowering::fixture_names::definition_node;
    use crate::resolution::fact_lowering::fixture_names::reference_node;
    use crate::resolution::fact_lowering::fixture_names::root_export_token;
    use crate::resolution::fact_lowering::fixture_names::root_import_anchor_semantic;
    use crate::resolution::fact_lowering::fixture_names::root_import_token;
    use crate::resolution::fact_lowering::fixture_names::root_reference_token;
    use crate::resolution::fact_lowering::fixture_names::scope_head_node;

    use std::cell::Cell;

    use brokk_bifrost_core::analyzer::Language;

    use brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts;
    use brokk_bifrost_core::analyzer::resolution_facts::PositionedIdentifierFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinderFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinderKind;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionIdentifierRole;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNameFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNameId;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootExportFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportDemandFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportKind;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportKindFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportSegmentFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootReferenceFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeInheritance;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeKind;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind;

    use brokk_bifrost_core::analyzer::structural::resolution::HoistingClass;

    use super::super::engine::PreloadedFragmentSource;

    use super::super::lexical_identity::lookup_semantic;
    use super::super::lexical_identity::root_export_token_identity;
    use super::super::lexical_identity::root_import_token_identity;

    use super::*;

    #[cfg(test)]
    #[brokk_bifrost_test_macros::hardwon(
        "6c35203a7760: context-owned gap identity was lost during validation and blueprint creation"
    )]
    #[test]
    fn explicitly_owned_context_gap_survives_extension_validation_and_blueprint() {
        use super::super::fact_resolution::SelectedFactOperationBlueprint;
        use super::super::local_identity::{MountRebaser, SelectedSemanticProvenance};
        let generated = SemanticId::for_test(b"selected-context-generated-coverage");
        let source = SemanticId::for_test(b"selected-source-owned-coverage");
        let mut mount = go_mount_context(0);
        mount.root_reverse_inventory_completion = ResolutionCompletion::incomplete([
            ResolutionIncompleteReason::UnsupportedSemantic(generated),
            ResolutionIncompleteReason::UnsupportedSemantic(source),
        ]);
        let expected = [(mount.ordinal(), mount.fragment(), mount.semantic_language())];
        let completion = mount.root_reverse_inventory_completion.clone();
        let table = GoMountTable::from(vec![mount.clone()]);
        let lookup = table.lookup();
        let context = table
            .context(vec![mount])
            .unwrap()
            .with_context_owned_inventory_reason(generated);
        let cancellation = CancellationToken::new();
        let context = context
            .extend_root_bridges(Vec::new(), &cancellation, None, &lookup)
            .unwrap()
            .expect("live extension preserves context evidence ownership");
        for (in_session, context) in [(false, context.clone()), (true, context)] {
            let session = ResolutionSession::unbounded();
            let validated = if in_session {
                context.validate_exact_mounts_in_session(
                    expected.len(),
                    &table.lookup(),
                    &cancellation,
                    &session,
                )
            } else {
                context.validate_exact_mounts(expected.len(), &table.lookup(), &cancellation)
            }
            .unwrap();
            let SelectedResolutionContextValidationOutcome::Ready(inputs) = validated else {
                panic!("live context validation must complete")
            };
            assert_eq!(
                inputs.contextual_reverse_inventory_completion(),
                &completion
            );
            // This test isolates metadata ownership; SQL path publication and
            // token liveness are covered by the actual operation adapter tests.
            let (_, inventory, access, reasons, _, packages, imports, boundaries) =
                inputs.into_parts();
            assert!(boundaries.is_empty());
            assert!(imports.is_empty());
            assert!(packages.is_empty());
            let blueprint =
                SelectedFactOperationBlueprint::from_publication(SelectedContextPathPublication {
                    token: SelectedContextPathToken::new(1),
                    context_digest: [0; 32],
                    callable_static_import_boundaries: Box::new([]),
                    contextual_reverse_inventory_completion: inventory,
                    go_unindexed_imports: Default::default(),
                    go_package_inventory_complete: None,
                    go_package_inventory_fragments: HashMap::default(),
                    declaration_access_source: access,
                    context_owned_gap_identities: reasons,
                    identities: SelectedContextIdentities::new(),
                    shared_semantic_identities: Box::new([]),
                    fragment_local_semantic_identities: Box::new([]),
                });
            assert_eq!(
                blueprint.context_owned_gap_identities(),
                &BTreeSet::from([generated])
            );
            assert_eq!(
                blueprint.contextual_reverse_inventory_completion(),
                &completion
            );
            let names = crate::resolution::test_shared_names();
            let mut rebaser = MountRebaser::new();
            for &identity in blueprint.shared_semantic_identities() {
                rebaser.register_shared_semantic(identity);
            }
            for &reason in blueprint.context_owned_gap_identities() {
                rebaser.register_context_owned_semantic(
                    reason,
                    blueprint
                        .context_owned_semantic_digest(reason)
                        .expect("fixture reason content"),
                    names,
                );
            }
            // The reason keeps the runtime value the completion carries and
            // takes an id no blob published, so a keyed read it reaches
            // matches nothing.
            let Some(SelectedSemanticProvenance::Shared(identity)) =
                rebaser.registered_semantic_provenance(generated)
            else {
                panic!("a context-owned reason registers a shared provenance")
            };
            assert!(
                !identity
                    .shared_name()
                    .expect("a shared provenance names a shared name")
                    .is_interned()
            );
            assert_eq!(
                rebaser.registered_semantic_provenance(source),
                None,
                "raw source evidence must not be guessed into context-owned shared identity"
            );
        }
    }

    #[cfg(test)]
    #[brokk_bifrost_test_macros::hardwon(
        "6c35203a7760: context gap registration accepted a reason absent from inventory evidence"
    )]
    #[test]
    #[should_panic(expected = "requires retained inventory evidence")]
    fn context_gap_registration_requires_its_explicit_evidence() {
        // The operation selected one mount, but a mount with a complete
        // inventory and no bridge takes no entry, so no evidence is retained.
        let table = GoMountTable::from(vec![go_mount_context(0)]);
        let context = table.context(Vec::new()).unwrap();
        context.with_context_owned_inventory_reason(SemanticId::for_test(b"absent-context-reason"));
    }

    #[cfg(test)]
    #[test]
    fn exact_mount_inventory_accumulation_matches_sequential_raw_and_shared_fold() {
        let first = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(b"first"));
        let second =
            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(b"second"));
        let empty = ResolutionCompletion::Complete;
        let raw = ResolutionCompletion::Incomplete(vec![second, first, second].into());
        let shared = ResolutionCompletion::Incomplete(vec![first].into());
        let ResolutionCompletion::Incomplete(shared) = shared else {
            unreachable!()
        };
        let shared =
            ResolutionCompletion::Incomplete(shared.clone_with_poll(&mut || false).unwrap());
        for operands in [
            vec![],
            vec![empty.clone()],
            vec![raw.clone()],
            vec![
                ResolutionCompletion::Complete,
                raw.clone(),
                ResolutionCompletion::Complete,
            ],
            vec![empty, raw.clone()],
            vec![shared.clone(), raw.clone(), shared],
        ] {
            let oracle = operands
                .iter()
                .fold(ResolutionCompletion::Complete, |completion, operand| {
                    completion.combine(operand)
                });
            let mounts = operands
                .into_iter()
                .enumerate()
                .map(|(ordinal, completion)| {
                    let mut mount = go_mount_context(ordinal as u32);
                    mount.root_reverse_inventory_completion = completion;
                    mount
                })
                .collect::<Vec<_>>();
            let expected = mounts
                .iter()
                .map(|mount| (mount.ordinal(), mount.fragment(), mount.semantic_language()))
                .collect::<Vec<_>>();
            let table = GoMountTable::from(mounts);
            let context = table.context(table.carried()).unwrap();
            let SelectedResolutionContextValidationOutcome::Ready(inputs) = context
                .validate_exact_mounts(
                    expected.len(),
                    &table.lookup(),
                    &CancellationToken::default(),
                )
                .unwrap()
            else {
                panic!("uncancelled exact context must publish")
            };
            assert_eq!(inputs.contextual_reverse_inventory_completion(), &oracle);
        }
    }

    #[cfg(test)]
    /// Validating a context against the operation it was built for is
    /// constant work, whatever the inventory size, and it still publishes the
    /// combined reverse inventory evidence of every mount.
    #[test]
    fn exact_mount_validation_charges_constant_work_at_every_inventory_size() {
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
        for count in [1_u32, 32, 256] {
            for limit in [0_usize, 1] {
                let mounts = (0..count)
                    .map(|ordinal| {
                        let mut mount = go_mount_context(ordinal);
                        mount.root_reverse_inventory_completion =
                            ResolutionCompletion::incomplete([
                                ResolutionIncompleteReason::UnsupportedSemantic(
                                    SemanticId::for_test(ordinal.to_be_bytes()),
                                ),
                                ResolutionIncompleteReason::UnsupportedSemantic(
                                    SemanticId::for_test(b"shared"),
                                ),
                            ]);
                        mount
                    })
                    .collect::<Vec<_>>();
                let oracle =
                    mounts
                        .iter()
                        .fold(ResolutionCompletion::Complete, |completion, mount| {
                            completion.combine(&mount.root_reverse_inventory_completion)
                        });
                let expected = mounts
                    .iter()
                    .map(|mount| (mount.ordinal(), mount.fragment(), mount.semantic_language()))
                    .collect::<Vec<_>>();
                let session = ResolutionSession::bounded_with_total_work(
                    ReceiverAnalysisBudget::default(),
                    limit,
                    None,
                );
                let table = GoMountTable::from(mounts);
                let outcome = table
                    .context(table.carried())
                    .unwrap()
                    .validate_exact_mounts_in_session(
                        expected.len(),
                        &table.lookup(),
                        &CancellationToken::default(),
                        &session,
                    )
                    .unwrap();
                match outcome {
                    SelectedResolutionContextValidationOutcome::Ready(inputs) => {
                        assert_eq!(limit, 1);
                        assert_eq!(inputs.contextual_reverse_inventory_completion(), &oracle);
                    }
                    SelectedResolutionContextValidationOutcome::Cancelled => {
                        assert_eq!(limit, 0);
                    }
                }
                assert_eq!(session.finish(()).work().scope_nodes, limit);
            }
        }
    }

    #[cfg(test)]
    #[test]
    fn exact_mount_inventory_reason_cancellation_publishes_no_context() {
        use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisBudget;
        let mut mount = go_mount_context(0);
        mount.root_reverse_inventory_completion =
            ResolutionCompletion::incomplete((0_u32..8192).map(|index| {
                ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                    index.to_be_bytes(),
                ))
            }));
        let expected = [(mount.ordinal(), mount.fragment(), mount.semantic_language())];
        let table = GoMountTable::from(vec![mount.clone()]);
        let context = table.context(vec![mount]).unwrap();
        let session = ResolutionSession::bounded(ReceiverAnalysisBudget::default(), None);
        // Validation checks cancellation on entry and again before it
        // publishes. A token that trips on the second check must publish
        // nothing, however large the retained completion operand is.
        let cancellation = CancellationToken::cancel_after_checks_for_test(2);
        assert!(matches!(
            context
                .validate_exact_mounts_in_session(
                    expected.len(),
                    &table.lookup(),
                    &cancellation,
                    &session
                )
                .unwrap(),
            SelectedResolutionContextValidationOutcome::Cancelled
        ));
        assert_eq!(
            session.finish(()).work().scope_nodes,
            1,
            "validation charges one step whatever the retained evidence holds"
        );
    }

    #[cfg(test)]
    #[test]
    fn exact_mount_validation_observes_pre_cancellation_before_the_expected_source() {
        let table = GoMountTable::from(Vec::new());
        let context = table
            .context(Vec::new())
            .expect("an empty selected context is structurally valid");
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let must_not_read = |_| -> StoreResult<Option<(SelectedResolutionMountOrdinal, Language)>> {
            panic!("pre-cancelled context validation cannot query its expected source")
        };

        assert!(matches!(
            context
                .validate_exact_mounts(0, &must_not_read, &cancellation)
                .expect("context cancellation is semantic"),
            SelectedResolutionContextValidationOutcome::Cancelled
        ));
    }

    #[cfg(test)]
    #[test]
    fn jvm_bridge_requires_structured_identity_and_composes_peer_inventory() {
        let source = BindingFragmentId::at_ordinal(0);
        let target = BindingFragmentId::at_ordinal(1);
        let source_demand = ResolutionLookupSemanticRecipe::new(
            Language::Java,
            ResolutionNamespace::Type,
            "Target",
        );
        let target_demand = ResolutionLookupSemanticRecipe::new(
            Language::Kotlin,
            ResolutionNamespace::Type,
            "Target",
        );
        let route =
            ResolutionLookupSemanticRecipe::new(Language::Java, ResolutionNamespace::Type, "demo");
        let target_definition = definition_node(target, ResolutionSiteId::new(7));
        let bridge = SelectedRootBridgeDescriptor::from_selected_path_tokens_with_jvm_evidence(
            source,
            Language::Java,
            SemanticId::for_test(b"java-kotlin-import"),
            ResolutionRootImportAnchor::Absolute,
            SemanticId::for_test(b"java-kotlin-anchor"),
            target,
            Language::Kotlin,
            SemanticId::for_test(b"kotlin-export"),
            None,
            vec![route],
            source_demand,
            target_demand,
            SelectedJvmBridgeEvidence {
                provenance: SelectedJvmBridgeProvenance::StructuredPackageType {
                    source_package: SemanticId::for_test(b"java-demo-package"),
                    target_package: SemanticId::for_test(b"kotlin-demo-package"),
                },
                source_namespace: ResolutionNamespace::Type,
                target_namespace: ResolutionNamespace::Type,
                visibility: SelectedJvmBridgeVisibility::Public,
                dependency_identity: [7; 32],
                target_declaration: SemanticId::for_test(b"kotlin-target-declaration"),
                target_definition,
            },
            ResolutionCompletion::Complete,
        )
        .with_selected_member_definition(target_definition);
        brokk_bifrost_resolution_api::resolution::selected_context::fixture_assertions::validate_bridge_for_test(&bridge).expect("selected structured JVM route is valid");

        let inventory_gap = ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
            b"kotlin-peer-inventory-gap",
        ));
        let mounts = [
            SelectedResolutionMountContext::new(
                SelectedResolutionMountOrdinal::new(0),
                source,
                Language::Java,
                vec![bridge.clone()],
                ResolutionCompletion::Complete,
            )
            .unwrap(),
            SelectedResolutionMountContext::new(
                SelectedResolutionMountOrdinal::new(1),
                target,
                Language::Kotlin,
                Vec::new(),
                ResolutionCompletion::incomplete([inventory_gap]),
            )
            .unwrap(),
        ];
        let context = SelectedResolutionContextSet::new(
            SelectedContextIdentities::new(),
            mounts,
            2,
            &|fragment| match fragment {
                fragment if fragment == source => Ok(Some((
                    SelectedResolutionMountOrdinal::new(0),
                    Language::Java,
                ))),
                fragment if fragment == target => Ok(Some((
                    SelectedResolutionMountOrdinal::new(1),
                    Language::Kotlin,
                ))),
                _ => Ok(None),
            },
        )
        .expect("source and target are both selected mounts");
        assert!(
            context
                .inventory_completion()
                .contains_reason(inventory_gap),
            "a selected peer-language inventory gap remains part of completion"
        );
    }

    #[cfg(test)]
    #[test]
    #[should_panic(
        expected = "a cross-language selected root bridge needs explicit JVM identity and access evidence"
    )]
    fn matching_spelling_cannot_construct_a_cross_language_bridge() {
        let fragment = BindingFragmentId::for_test(b"cross-language-matching-spelling-source");
        let source =
            ResolutionLookupSemanticRecipe::new(Language::Java, ResolutionNamespace::Type, "Same");
        let target = ResolutionLookupSemanticRecipe::new(
            Language::Kotlin,
            ResolutionNamespace::Type,
            "Same",
        );
        let _ = SelectedRootBridgeDescriptor::for_test(
            fragment,
            Language::Java,
            ResolutionSiteId::new(1),
            ResolutionRootImportAnchor::Absolute,
            BindingFragmentId::for_test(b"cross-language-matching-spelling-target"),
            Language::Kotlin,
            ResolutionScopeId::new(0),
            Vec::new(),
            source,
            target,
            ResolutionCompletion::Complete,
        );
    }

    #[cfg(test)]
    #[test]
    fn mounted_root_tokens_isolate_duplicate_content_remounts() {
        // Two mounts of one content give one catalog position two runtime
        // ids, which is what keeps two remounts of the same file apart. The
        // pin used to compare a recomputation, `identity.mount(fragment)`,
        // against the helper; a token is a catalog position now, so what it
        // compares is the two mounts.
        let first = 1_u32;
        let second = 2_u32;
        assert_ne!(SemanticId::local(first, 4), SemanticId::local(second, 4));
        assert_eq!(
            SemanticId::local(first, 4).local_key(),
            SemanticId::local(second, 4).local_key(),
            "one content position, two mounts"
        );
    }

    #[cfg(test)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5658: activation gaps hid structurally valid Python import routes"
    )]
    fn canonical_lowered_root_paths_expose_exact_selected_halves() {
        let fragment = BindingFragmentId::for_test(b"selected-root-half-classification");
        let root_scope = ResolutionScopeId::new(0);
        let import_site = ResolutionSiteId::new(0);
        let declaration_site = ResolutionSiteId::new(1);
        let reference_site = ResolutionSiteId::new(2);
        let route_name = ResolutionNameId::new(0);
        let demand_name = ResolutionNameId::new(1);
        let facts = FileResolutionFacts {
            names: vec![
                ResolutionNameFact {
                    id: route_name,
                    spelling: "dep".to_owned(),
                },
                ResolutionNameFact {
                    id: demand_name,
                    spelling: "Item".to_owned(),
                },
            ],
            scopes: vec![ResolutionScopeFact {
                id: root_scope,
                parent: None,
                owner: None,
                kind: ResolutionScopeKind::CompilationUnit,
                inheritance: ResolutionScopeInheritance::Lexical,
                start_byte: 0,
                end_byte: 20,
            }],
            sites: vec![
                ResolutionSiteFact {
                    id: import_site,
                    scope: root_scope,
                    kind: ResolutionSiteKind::ImportDeclaration,
                    start_byte: 0,
                    end_byte: 8,
                },
                ResolutionSiteFact {
                    id: declaration_site,
                    scope: root_scope,
                    kind: ResolutionSiteKind::TypeDeclaration,
                    start_byte: 9,
                    end_byte: 20,
                },
                ResolutionSiteFact {
                    id: reference_site,
                    scope: root_scope,
                    kind: ResolutionSiteKind::TypeReference,
                    start_byte: 12,
                    end_byte: 16,
                },
            ],
            root_imports: vec![ResolutionRootImportFact {
                site: import_site,
                root_scope,
                anchor: ResolutionRootImportAnchor::Lexical,
                position: None,
            }],
            root_import_kinds: vec![ResolutionRootImportKindFact {
                import_site,
                kind: ResolutionRootImportKind::Glob,
            }],
            root_import_segments: vec![ResolutionRootImportSegmentFact {
                import_site,
                position: 0,
                name: route_name,
            }],
            root_import_demands: vec![ResolutionRootImportDemandFact {
                import_site,
                namespace: ResolutionNamespace::Type,
                name: demand_name,
            }],
            root_references: vec![ResolutionRootReferenceFact {
                reference: reference_site,
                root_scope,
                anchor: ResolutionRootImportAnchor::Absolute,
                prefix_reference: None,
                owner_continued: false,
            }],
            root_reference_segments: Vec::new(),
            root_exports: vec![ResolutionRootExportFact {
                root_scope,
                declaration: declaration_site,
                namespace: ResolutionNamespace::Type,
            }],
            identifiers: vec![
                PositionedIdentifierFact {
                    site: declaration_site,
                    name: demand_name,
                    role: ResolutionIdentifierRole::Declaration,
                    namespace: ResolutionNamespace::Type,
                    qualifier: None,
                },
                PositionedIdentifierFact {
                    site: reference_site,
                    name: demand_name,
                    role: ResolutionIdentifierRole::Reference,
                    namespace: ResolutionNamespace::Type,
                    qualifier: None,
                },
            ],
            binders: vec![ResolutionBinderFact {
                declaration: declaration_site,
                scope: root_scope,
                kind: ResolutionBinderKind::Type,
                hoisting: HoistingClass::ScopeWide,
                activation_start: 0,
                activation_end: 20,
            }],
            ..FileResolutionFacts::default()
        };

        let artifact = crate::resolution::lower_for_test(fragment, Language::Rust, &facts);
        let lowered = artifact.lexical().clone();
        let halves = lowered
            .paths()
            .iter()
            .filter_map(|&(path_id, ref path)| {
                classify_selected_root_path_half(
                    &CatalogRootImportAnchors::new(artifact.identities()),
                    CandidatePathIdentity::new(fragment, path_id),
                    path,
                    &CancellationToken::default(),
                )
                .expect("a fixture's catalog answers its own anchors")
            })
            .collect::<Vec<_>>();

        assert_eq!(halves.len(), 3);
        let source_gap =
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                lookup_semantic(
                    crate::resolution::test_shared_names(),
                    Language::Rust,
                    ResolutionNamespace::Type,
                    "source-gap",
                ),
            )]);
        let mut incomplete_reference_count = 0;
        for &(path_id, ref path) in lowered.paths() {
            let Some(half) = classify_selected_root_path_half(
                &CatalogRootImportAnchors::new(artifact.identities()),
                CandidatePathIdentity::new(fragment, path_id),
                path,
                &CancellationToken::default(),
            )
            .expect("a fixture's catalog answers its own anchors") else {
                continue;
            };
            let incomplete_path = path.clone().with_additional_completion(&source_gap);
            let incomplete_half = classify_selected_root_path_half(
                &CatalogRootImportAnchors::new(artifact.identities()),
                CandidatePathIdentity::new(fragment, path_id),
                &incomplete_path,
                &CancellationToken::default(),
            )
            .expect("a fixture's catalog answers its own anchors");
            match half {
                SelectedRootPathHalf::Reference { .. } => {
                    incomplete_reference_count += 1;
                    assert!(
                        matches!(
                            incomplete_half,
                            Some(SelectedRootPathHalf::Reference { .. })
                        ),
                        "incomplete reference evidence must remain selectable"
                    );
                }
                SelectedRootPathHalf::Export { .. } => {
                    let Some(SelectedRootPathHalf::Export {
                        incomplete_reasons, ..
                    }) = incomplete_half
                    else {
                        panic!("incomplete export evidence must remain selectable");
                    };
                    assert!(!incomplete_reasons.is_empty());
                }
                SelectedRootPathHalf::Import { .. } => {
                    assert!(
                        matches!(incomplete_half, Some(SelectedRootPathHalf::Import { .. })),
                        "activation incompleteness must retain a structural import route"
                    );
                }
            }
        }
        assert_eq!(incomplete_reference_count, 1);
        let (export_id, export_path) = lowered
            .paths()
            .iter()
            .find(|(_, path)| {
                path.start().node() == BindingNodeId::universal_root()
                    && path.end().node() == definition_node(fragment, declaration_site)
            })
            .expect("canonical export path");
        let export_half = classify_selected_root_path_half(
            &CatalogRootImportAnchors::new(artifact.identities()),
            CandidatePathIdentity::new(fragment, *export_id),
            export_path,
            &CancellationToken::default(),
        )
        .expect("a fixture's catalog answers its own anchors")
        .expect("canonical export half");
        let demand =
            ResolutionLookupSemanticRecipe::new(Language::Rust, ResolutionNamespace::Type, "Item");
        // This bridge composes against a real export half, so it brings the
        // tokens that half carries rather than minting fixture ones: an
        // export token is the blob's catalog position and only the blob can
        // state it.
        let SelectedRootPathHalf::Export {
            token: export_token,
            ..
        } = export_half
        else {
            panic!("the canonical export half is an export");
        };
        let bridge = SelectedRootBridgeDescriptor::from_selected_path_tokens(
            fragment,
            Language::Rust,
            root_import_token(fragment, import_site, ResolutionNamespace::Type),
            ResolutionRootImportAnchor::Lexical,
            root_import_anchor_semantic(fragment, ResolutionRootImportAnchor::Lexical),
            fragment,
            Language::Rust,
            export_token,
            vec![ResolutionLookupSemanticRecipe::new(
                Language::Rust,
                ResolutionNamespace::Type,
                "dep",
            )],
            demand.clone(),
            demand,
            ResolutionCompletion::Complete,
        );
        let (_, token_path) = compile_bridge(
            &super::super::PreloadedFragmentSource::from_lowered_fragments([]),
            &SelectedContextIdentities::new(),
            &bridge,
            crate::resolution::test_shared_names(),
            &CancellationToken::default(),
        )
        .unwrap();
        let composed = token_path
            .concatenate(export_path)
            .expect("canonical bridge and export compose");
        let (_, exact_path) = compile_bridge(
            &super::super::PreloadedFragmentSource::from_lowered_fragments([]),
            &SelectedContextIdentities::new(),
            &bridge
                .clone()
                .with_selected_export(crate::resolution::test_shared_names(), &export_half),
            crate::resolution::test_shared_names(),
            &CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(exact_path.start().node(), composed.start().node());
        assert_eq!(
            exact_path.start().symbols().fixed(),
            composed.start().symbols().fixed()
        );
        assert_eq!(exact_path.end().node(), composed.end().node());
        assert_eq!(
            exact_path.end().symbols().fixed(),
            composed.end().symbols().fixed()
        );
        assert_eq!(exact_path.precedence(), composed.precedence());
        assert_eq!(exact_path.witness(), composed.witness());
        assert_eq!(exact_path.completion(), composed.completion());
        let incomplete_export = export_path.clone().with_additional_completion(&source_gap);
        let incomplete_export_half = classify_selected_root_path_half(
            &CatalogRootImportAnchors::new(artifact.identities()),
            CandidatePathIdentity::new(fragment, *export_id),
            &incomplete_export,
            &CancellationToken::default(),
        )
        .expect("a fixture's catalog answers its own anchors")
        .expect("incomplete export retains its exact authority");
        let incomplete_composed = token_path
            .concatenate(&incomplete_export)
            .expect("bridge and incomplete export compose");
        let (_, incomplete_exact) = compile_bridge(
            &super::super::PreloadedFragmentSource::from_lowered_fragments([]),
            &SelectedContextIdentities::new(),
            &bridge.with_selected_export(
                crate::resolution::test_shared_names(),
                &incomplete_export_half,
            ),
            crate::resolution::test_shared_names(),
            &CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(
            incomplete_exact.completion(),
            incomplete_composed.completion()
        );
        assert_ne!(
            incomplete_exact.completion(),
            &ResolutionCompletion::Complete
        );
        assert!(
            exact_path.concatenate(export_path,).is_err(),
            "an exact endpoint cannot branch through the shared export token again"
        );
        let import_half = halves
            .iter()
            .find(|half| matches!(half, SelectedRootPathHalf::Import { .. }))
            .expect("lowered root import half");
        let SelectedRootPathHalf::Import {
            activation,
            route,
            source_start,
            source_scope_head,
            anchor,
            precedence,
            anchor_semantic,
            token,
            demand,
            ..
        } = import_half
        else {
            unreachable!();
        };
        assert_eq!(*activation, None);
        assert_eq!(
            route.as_ref(),
            &[lookup_semantic(
                crate::resolution::test_shared_names(),
                Language::Rust,
                ResolutionNamespace::Type,
                "dep"
            )]
        );
        assert_eq!(*source_scope_head, scope_head_node(fragment, root_scope));
        assert_eq!(*source_start, *source_scope_head);
        assert_eq!(*anchor, ResolutionRootImportAnchor::Lexical);
        assert_eq!(
            precedence
                .iter()
                .map(|step| (step.tier, step.ordinal))
                .collect::<Vec<_>>(),
            [
                (PrecedenceTier::LexicalBinding, 1),
                (PrecedenceTier::LexicalBinding, 0),
                (PrecedenceTier::LexicalBinding, 1),
            ]
        );
        assert_eq!(
            *anchor_semantic,
            root_import_anchor_semantic(fragment, ResolutionRootImportAnchor::Lexical)
        );
        assert_eq!(
            *token,
            root_import_token(fragment, import_site, ResolutionNamespace::Type)
        );
        assert_eq!(
            *demand,
            lookup_semantic(
                crate::resolution::test_shared_names(),
                Language::Rust,
                ResolutionNamespace::Type,
                "Item"
            )
        );
        assert!(
            halves.contains(&SelectedRootPathHalf::Export {
                identity: halves
                    .iter()
                    .find_map(|half| match half {
                        SelectedRootPathHalf::Export { identity, .. } => Some(*identity),
                        SelectedRootPathHalf::Import { .. } => None,
                        SelectedRootPathHalf::Reference { .. } => None,
                    })
                    .expect("lowered root export half"),
                demand: lookup_semantic(
                    crate::resolution::test_shared_names(),
                    Language::Rust,
                    ResolutionNamespace::Type,
                    "Item"
                ),
                token: root_export_token(fragment, root_scope, ResolutionNamespace::Type),
                definition: definition_node(fragment, declaration_site),
                incomplete_reasons: Box::new([]),
            })
        );
        assert!(
            halves.contains(&SelectedRootPathHalf::Reference {
                source_origin: Default::default(),
                identity: halves
                    .iter()
                    .find_map(|half| match half {
                        SelectedRootPathHalf::Reference { identity, .. } => Some(*identity),
                        SelectedRootPathHalf::Import { .. }
                        | SelectedRootPathHalf::Export { .. } => {
                            None
                        }
                    })
                    .expect("lowered direct root reference half"),
                source_reference: reference_node(fragment, reference_site),
                source_scope_head: scope_head_node(fragment, root_scope),
                anchor_semantic: root_import_anchor_semantic(
                    fragment,
                    ResolutionRootImportAnchor::Absolute,
                ),
                lexical_scope_head: None,
                prefix_reference: None,
                owner_continued: false,
                rust_lexically_shadowable: None,
                route: Vec::new().into_boxed_slice(),
                anchor: ResolutionRootImportAnchor::Absolute,
                token: root_reference_token(fragment, reference_site, ResolutionNamespace::Type),
                demand: lookup_semantic(
                    crate::resolution::test_shared_names(),
                    Language::Rust,
                    ResolutionNamespace::Type,
                    "Item"
                ),
            })
        );

        let reference_origin = {
            use crate::resolution::vocabulary_codes::{semantic_role_code, site_kind_code};
            let site = lowered
                .semantics()
                .iter()
                .find(|site| {
                    site.site() == reference_site
                        && site.role() == super::super::lowering_dto::LoweredSemanticRole::Reference
                })
                .unwrap();
            super::super::CandidatePathOrigin {
                role: Some(semantic_role_code(site.role())),
                site_kind: site
                    .published_site_metadata()
                    .map(|metadata| site_kind_code(metadata.site_kind())),
            }
        };
        let source = PreloadedFragmentSource::from_lowered_fragments([lowered]);
        let mut visited_imports = Vec::new();
        let every_mount = [SelectedResolutionMountOrdinal::new(0)];
        let import_outcome = visit_selected_root_import_half_pages(
            &SelectedContextIdentities::new(),
            &CatalogRootImportAnchors::new(artifact.identities()),
            &source,
            Some(&every_mount),
            &CancellationToken::new(),
            &mut FactPageVisitor::new(&mut |page| {
                visited_imports.extend_from_slice(page);
                Ok(true)
            }),
        )
        .expect("preloaded root import inventory");
        assert!(import_outcome.is_exhausted());
        assert_eq!(
            visited_imports,
            halves
                .iter()
                .filter(|half| {
                    matches!(
                        half,
                        SelectedRootPathHalf::Import { .. }
                            | SelectedRootPathHalf::Reference { .. }
                    )
                })
                .cloned()
                .map(|half| half.with_source_origin(reference_origin))
                .collect::<Vec<_>>()
        );

        let mut visited_exports = Vec::new();
        let export_outcome = visit_selected_root_export_half_pages(
            &SelectedContextIdentities::new(),
            &CatalogRootImportAnchors::new(artifact.identities()),
            &source,
            Some(&every_mount),
            &CancellationToken::new(),
            &mut FactPageVisitor::new(&mut |page| {
                visited_exports.extend_from_slice(page);
                Ok(true)
            }),
        )
        .expect("preloaded root export inventory");
        assert!(export_outcome.is_exhausted());
        assert_eq!(
            visited_exports,
            halves
                .iter()
                .filter(|half| matches!(half, SelectedRootPathHalf::Export { .. }))
                .cloned()
                .collect::<Vec<_>>()
        );
    }
}
