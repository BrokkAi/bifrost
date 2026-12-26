#[cfg(test)]
mod tests {
    use crate::resolution::lexical_identity::fixture_names::{
        definition_semantic, gap_reason_semantic, reference_semantic, scope_head_node,
        site_type_frontier_semantic, type_slot_semantic,
    };
    use crate::resolution::test_support::{identifier, name, scope, site, slot};
    use brokk_bifrost_core::analyzer::type_layers::{LayerChange, TypeLayers};
    use brokk_bifrost_resolution_api::resolution::typed_facts::typed_fixture_assertions::{
        assert_initialization_transfer_hydration, renormalize_hydrated,
        set_first_intrinsic_completion, set_frontier_role, validate_projection_for_test,
    };

    use brokk_bifrost_core::analyzer::resolution_facts::{
        BindingProjectionFact, DeclarationTypeSlotFact, IntrinsicTypeSeedFact,
        PositionedIdentifierFact, ResolutionCallFact, ResolutionConstructionRequirementFact,
        ResolutionDeclarationVisibilityFact, ResolutionGapFact, ResolutionIdentifierRole,
        ResolutionMemberOwnerFact, ResolutionNameFact, ResolutionNameId, ResolutionScopeFact,
        ResolutionScopeId, ResolutionScopeInheritance, ResolutionScopeKind, ResolutionSiteFact,
        ResolutionSiteId, ResolutionSiteKind, ResolutionSupertypeFact, ResolutionTypeArgumentFact,
        ResolutionTypeSlotFact, ResolutionTypeSlotId, ResolutionTypeTransferFact,
        ResolutionVisibilityEligibilityFact,
    };

    use super::super::model::TypeTransferApplication;
    use super::*;
    use brokk_bifrost_core::analyzer::model::Language;

    fn fragment() -> BindingFragmentId {
        BindingFragmentId::for_test(b"typed-fact-lowering-test-fragment")
    }

    #[test]
    fn executable_scope_owner_projection_preserves_multiple_heads_and_remounts_kind() {
        let facts = FileResolutionFacts {
            names: vec![name(0, "function")],
            scopes: vec![
                scope(0, None, None, ResolutionScopeKind::CompilationUnit, 0, 100),
                scope(1, Some(0), Some(0), ResolutionScopeKind::Executable, 10, 90),
                scope(2, Some(1), Some(0), ResolutionScopeKind::Executable, 20, 80),
            ],
            sites: vec![site(0, 0, ResolutionSiteKind::CallableDeclaration, 1)],
            identifiers: vec![identifier(
                0,
                0,
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Callable,
                None,
            )],
            callable_signatures: vec![ResolutionCallableSignatureFact {
                callable: ResolutionSiteId::new(0),
                type_parameter_count: 0,
                result_types: Vec::new(),
            }],
            ..FileResolutionFacts::default()
        };
        let lowered = crate::resolution::lower_for_test(fragment(), Language::Rust, &facts);
        let owners = lowered.typed().member_scopes();
        assert_eq!(owners.len(), 2);
        assert_eq!(owners[0].definition(), owners[1].definition());
        assert_ne!(owners[0].scope_head(), owners[1].scope_head());
        assert!(
            owners
                .iter()
                .all(|owner| owner.scope_kind() == ResolutionScopeKind::Executable)
        );
        assert_eq!(hydrated_clone(lowered.typed()), *lowered.typed());
        let source = crate::resolution::PreloadedFactResolutionService::from_lowered_fragments(
            [lowered.lexical().clone()],
            [lowered.typed().clone()],
        );
        let heads = owners
            .iter()
            .map(|owner| owner.scope_head())
            .collect::<Vec<_>>();
        let selected = crate::resolution::BatchResolutionFragmentSource::scope_owners_for_heads(
            &source,
            &heads,
            &brokk_bifrost_core::CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(selected, owners);
    }

    #[test]
    fn sparse_generic_type_argument_ordinals_survive_typed_fact_lowering() {
        // This is the typed-fact shape produced by
        // `Pair<[Vec<u8>; 4], String>`: argument 0 is unsupported and has an
        // explicit gap, while String retains its source ordinal 1.
        let facts = FileResolutionFacts {
            names: vec![name(0, "Pair"), name(1, "String")],
            scopes: vec![scope(
                0,
                None,
                None,
                ResolutionScopeKind::CompilationUnit,
                0,
                80,
            )],
            sites: vec![
                site(0, 0, ResolutionSiteKind::TypeReference, 1),
                site(1, 0, ResolutionSiteKind::TypeReference, 35),
                site(2, 0, ResolutionSiteKind::UnsupportedExpression, 8),
            ],
            identifiers: vec![
                identifier(
                    0,
                    0,
                    ResolutionIdentifierRole::Reference,
                    ResolutionNamespace::Type,
                    None,
                ),
                identifier(
                    1,
                    1,
                    ResolutionIdentifierRole::Reference,
                    ResolutionNamespace::Type,
                    None,
                ),
            ],
            type_slots: vec![
                slot(0, 0, ResolutionTypeSlotRole::TargetTypeIdentity),
                slot(1, 1, ResolutionTypeSlotRole::TargetTypeIdentity),
            ],
            type_arguments: vec![ResolutionTypeArgumentFact {
                application: ResolutionTypeSlotId::new(0),
                ordinal: 1,
                argument: ResolutionTypeSlotId::new(1),
                layers: TypeLayers::NONE,
            }],
            gaps: vec![ResolutionGapFact::new(
                ResolutionSiteId::new(2),
                ResolutionGapKind::UnsupportedTypeSyntax,
            )],
            ..FileResolutionFacts::default()
        };

        let typed = crate::resolution::lower_for_test(fragment(), Language::Rust, &facts)
            .typed()
            .clone();

        assert_eq!(typed.type_arguments().len(), 1);
        assert_eq!(typed.type_arguments()[0].ordinal(), 1);
    }

    fn transfer(
        input: u32,
        output: u32,
        kind: ResolutionTypeTransferKind,
        delta: i8,
        value_transform: ResolutionTypeTransferValueTransform,
    ) -> ResolutionTypeTransferFact {
        crate::resolution::test_support::transfer(input, output, kind, delta, value_transform)
    }

    fn visibility_eligibilities(
        declarations: impl IntoIterator<Item = u32>,
    ) -> Vec<ResolutionVisibilityEligibilityFact> {
        declarations
            .into_iter()
            .map(|declaration| ResolutionVisibilityEligibilityFact {
                declaration: ResolutionSiteId::new(declaration),
            })
            .collect()
    }

    fn declared_and_observed_facts() -> FileResolutionFacts {
        FileResolutionFacts {
            names: vec![name(0, "Base"), name(1, "Sub"), name(2, "x"), name(3, "f")],
            scopes: vec![scope(
                0,
                None,
                None,
                ResolutionScopeKind::CompilationUnit,
                0,
                200,
            )],
            sites: vec![
                site(0, 0, ResolutionSiteKind::TypeReference, 1),
                site(1, 0, ResolutionSiteKind::ValueDeclaration, 10),
                // This runtime seed stands for the value produced by `new Sub`;
                // constructor projection is covered independently below.
                site(2, 0, ResolutionSiteKind::Literal, 20),
                site(3, 0, ResolutionSiteKind::CallableDeclaration, 30),
                site(4, 0, ResolutionSiteKind::TypeReference, 31),
            ],
            identifiers: vec![
                identifier(
                    1,
                    2,
                    ResolutionIdentifierRole::Declaration,
                    ResolutionNamespace::Value,
                    None,
                ),
                identifier(
                    3,
                    3,
                    ResolutionIdentifierRole::Declaration,
                    ResolutionNamespace::Callable,
                    None,
                ),
            ],
            type_slots: vec![
                slot(0, 0, ResolutionTypeSlotRole::TargetTypeIdentity),
                slot(1, 1, ResolutionTypeSlotRole::DeclaredValue),
                slot(2, 2, ResolutionTypeSlotRole::ExpressionValue),
                slot(3, 1, ResolutionTypeSlotRole::AssignmentValue),
                slot(4, 4, ResolutionTypeSlotRole::TargetTypeIdentity),
                slot(5, 3, ResolutionTypeSlotRole::DeclaredValue),
                slot(6, 3, ResolutionTypeSlotRole::ReturnValue),
            ],
            declaration_type_slots: vec![
                DeclarationTypeSlotFact {
                    declaration: ResolutionSiteId::new(1),
                    slot: ResolutionTypeSlotId::new(1),
                    role: DeclarationTypeRole::Value,
                },
                DeclarationTypeSlotFact {
                    declaration: ResolutionSiteId::new(3),
                    slot: ResolutionTypeSlotId::new(5),
                    role: DeclarationTypeRole::Return,
                },
            ],
            type_transfers: vec![
                transfer(
                    0,
                    1,
                    ResolutionTypeTransferKind::DeclaredType,
                    0,
                    ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
                ),
                transfer(
                    2,
                    3,
                    ResolutionTypeTransferKind::Assignment,
                    0,
                    ResolutionTypeTransferValueTransform::Preserve,
                ),
                transfer(
                    4,
                    5,
                    ResolutionTypeTransferKind::DeclaredType,
                    0,
                    ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
                ),
                transfer(
                    2,
                    6,
                    ResolutionTypeTransferKind::Return,
                    0,
                    ResolutionTypeTransferValueTransform::Preserve,
                ),
            ],
            intrinsic_type_seeds: vec![
                IntrinsicTypeSeedFact {
                    output: ResolutionTypeSlotId::new(0),
                    name: ResolutionNameId::new(0),
                    kind: IntrinsicTypeKind::LanguageBuiltin,
                    indirection: 0,
                },
                IntrinsicTypeSeedFact {
                    output: ResolutionTypeSlotId::new(2),
                    name: ResolutionNameId::new(1),
                    kind: IntrinsicTypeKind::LanguageBuiltin,
                    indirection: 0,
                },
                IntrinsicTypeSeedFact {
                    output: ResolutionTypeSlotId::new(4),
                    name: ResolutionNameId::new(0),
                    kind: IntrinsicTypeKind::LanguageBuiltin,
                    indirection: 0,
                },
            ],
            callable_signatures: vec![ResolutionCallableSignatureFact {
                callable: ResolutionSiteId::new(3),
                type_parameter_count: 0,
                result_types: Vec::new(),
            }],
            ..FileResolutionFacts::default()
        }
    }

    fn constructor_facts() -> FileResolutionFacts {
        FileResolutionFacts {
            names: vec![name(0, "Sub")],
            scopes: vec![
                scope(0, None, None, ResolutionScopeKind::CompilationUnit, 0, 100),
                scope(1, Some(0), Some(0), ResolutionScopeKind::TypeBody, 10, 90),
            ],
            sites: vec![
                site(0, 0, ResolutionSiteKind::TypeDeclaration, 1),
                site(1, 1, ResolutionSiteKind::ConstructorDeclaration, 20),
                site(2, 0, ResolutionSiteKind::TypeReference, 92),
                site(3, 0, ResolutionSiteKind::ConstructorReference, 93),
                site(4, 0, ResolutionSiteKind::Call, 91),
            ],
            identifiers: vec![
                identifier(
                    0,
                    0,
                    ResolutionIdentifierRole::Declaration,
                    ResolutionNamespace::Type,
                    None,
                ),
                identifier(
                    1,
                    0,
                    ResolutionIdentifierRole::Declaration,
                    ResolutionNamespace::Constructor,
                    None,
                ),
                identifier(
                    2,
                    0,
                    ResolutionIdentifierRole::Reference,
                    ResolutionNamespace::Type,
                    None,
                ),
                identifier(
                    3,
                    0,
                    ResolutionIdentifierRole::Reference,
                    ResolutionNamespace::Constructor,
                    Some(0),
                ),
            ],
            type_slots: vec![
                slot(0, 2, ResolutionTypeSlotRole::TargetTypeIdentity),
                slot(1, 4, ResolutionTypeSlotRole::CallResult),
            ],
            binding_projections: vec![
                BindingProjectionFact {
                    reference: ResolutionSiteId::new(2),
                    output: ResolutionTypeSlotId::new(0),
                    kind: BindingProjectionKind::TargetTypeIdentity,
                },
                BindingProjectionFact {
                    reference: ResolutionSiteId::new(3),
                    output: ResolutionTypeSlotId::new(1),
                    kind: BindingProjectionKind::TargetConstructorOwnerType,
                },
            ],
            calls: vec![ResolutionCallFact {
                call: ResolutionSiteId::new(4),
                callee: ResolutionSiteId::new(3),
                receiver: None,
                result: ResolutionTypeSlotId::new(1),
                extra_result_slots: Vec::new(),
                explicit_type_argument_count: 0,
            }],
            callable_signatures: vec![ResolutionCallableSignatureFact {
                callable: ResolutionSiteId::new(1),
                type_parameter_count: 0,
                result_types: Vec::new(),
            }],
            member_owners: vec![ResolutionMemberOwnerFact {
                member: ResolutionSiteId::new(1),
                owner: ResolutionSiteId::new(0),
                kind: ResolutionMemberKind::Constructor,
                access: ResolutionMemberAccess::Type,
                qualifier_compatibility: ResolutionMemberQualifierCompatibility::TypeOnly,
            }],
            declaration_visibilities: vec![
                ResolutionDeclarationVisibilityFact {
                    declaration: ResolutionSiteId::new(0),
                    visibility: DeclaredVisibility::Public,
                },
                ResolutionDeclarationVisibilityFact {
                    declaration: ResolutionSiteId::new(1),
                    visibility: DeclaredVisibility::Public,
                },
            ],
            visibility_eligibilities: visibility_eligibilities([0, 1]),
            ..FileResolutionFacts::default()
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7314: binding-only member lookup must not certify an invocation"
    )]
    #[should_panic(expected = "binding-only member projection cannot coexist with an invocation")]
    fn binding_only_member_projection_rejects_same_callee_call() {
        let mut facts = constructor_facts();
        facts.type_slots[1].site = ResolutionSiteId::new(3);
        facts.type_slots[1].role = ResolutionTypeSlotRole::ExpressionValue;
        let projection = BindingProjectionFact {
            reference: ResolutionSiteId::new(3),
            output: ResolutionTypeSlotId::new(1),
            kind: BindingProjectionKind::BindingOnlyMemberReference,
        };
        validate_projection_for_test(projection, &facts, Language::Java);
    }

    fn initialization_facts() -> FileResolutionFacts {
        let mut facts = constructor_facts();
        let declaration = ResolutionSiteId::new(5);
        let target = ResolutionTypeSlotId::new(2);
        facts.names.push(name(1, "service"));
        facts
            .sites
            .push(site(5, 0, ResolutionSiteKind::ValueDeclaration, 95));
        facts.identifiers.push(identifier(
            5,
            1,
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Value,
            None,
        ));
        facts
            .type_slots
            .push(slot(2, 5, ResolutionTypeSlotRole::DeclaredValue));
        facts.declaration_type_slots.push(DeclarationTypeSlotFact {
            declaration,
            slot: target,
            role: DeclarationTypeRole::Value,
        });
        facts.type_transfers.push(transfer(
            1,
            2,
            ResolutionTypeTransferKind::Initialization,
            0,
            ResolutionTypeTransferValueTransform::Preserve,
        ));
        facts
    }

    /// `let service = make()?;`: the call result is unwrapped into an
    /// intermediate call result owned by the declaration, which the zero-delta
    /// initialization transfer then carries into the binding.
    fn unwrap_facts() -> FileResolutionFacts {
        let mut facts = initialization_facts();
        facts
            .type_slots
            .push(slot(3, 5, ResolutionTypeSlotRole::CallResult));
        facts.type_transfers.push(transfer(
            1,
            3,
            ResolutionTypeTransferKind::Unwrap,
            -1,
            ResolutionTypeTransferValueTransform::Preserve,
        ));
        facts
            .type_transfers
            .iter_mut()
            .find(|transfer| transfer.kind == ResolutionTypeTransferKind::Initialization)
            .expect("initialization facts carry one initialization transfer")
            .input = ResolutionTypeSlotId::new(3);
        facts
    }

    fn qualified_callable_facts(namespace: ResolutionNamespace) -> FileResolutionFacts {
        FileResolutionFacts {
            names: vec![name(0, "Receiver"), name(1, "target")],
            scopes: vec![scope(
                0,
                None,
                None,
                ResolutionScopeKind::CompilationUnit,
                0,
                100,
            )],
            sites: vec![
                site(0, 0, ResolutionSiteKind::TypeReference, 1),
                site(1, 0, ResolutionSiteKind::MemberReference, 2),
                site(2, 0, ResolutionSiteKind::Call, 3),
            ],
            identifiers: vec![
                identifier(
                    0,
                    0,
                    ResolutionIdentifierRole::Reference,
                    ResolutionNamespace::Type,
                    None,
                ),
                identifier(
                    1,
                    1,
                    ResolutionIdentifierRole::Reference,
                    namespace,
                    Some(0),
                ),
            ],
            type_slots: vec![
                slot(0, 0, ResolutionTypeSlotRole::TargetTypeIdentity),
                slot(1, 2, ResolutionTypeSlotRole::CallResult),
            ],
            binding_projections: vec![
                BindingProjectionFact {
                    reference: ResolutionSiteId::new(0),
                    output: ResolutionTypeSlotId::new(0),
                    kind: BindingProjectionKind::TargetTypeIdentity,
                },
                BindingProjectionFact {
                    reference: ResolutionSiteId::new(1),
                    output: ResolutionTypeSlotId::new(1),
                    kind: BindingProjectionKind::TargetCallableResultType,
                },
            ],
            calls: vec![ResolutionCallFact {
                call: ResolutionSiteId::new(2),
                callee: ResolutionSiteId::new(1),
                receiver: None,
                result: ResolutionTypeSlotId::new(1),
                extra_result_slots: Vec::new(),
                explicit_type_argument_count: 0,
            }],
            ..FileResolutionFacts::default()
        }
    }

    #[test]
    fn callable_routes_preserve_member_dispatch_and_register_independent_source_lookup() {
        let _neutral_rules =
            crate::resolution::language_hooks::neutral_fixture::neutral_rules_fixture(&[
                brokk_bifrost_core::analyzer::Language::Go,
                brokk_bifrost_core::analyzer::Language::Java,
                brokk_bifrost_core::analyzer::Language::Rust,
            ]);
        for language in [Language::Java, Language::Go, Language::Rust] {
            for namespace in [ResolutionNamespace::Value, ResolutionNamespace::Callable] {
                let facts = qualified_callable_facts(namespace);
                assert!(
                    facts.root_references.is_empty(),
                    "ordinary qualified reference fixture"
                );
                let artifact = crate::resolution::lower_resolution_facts_for_selection(
                    fragment(),
                    crate::resolution::test_shared_names(),
                    language,
                    &facts,
                );
                let typed = artifact.typed();
                assert_eq!(typed.qualified_routes().len(), 1);
                let route = &typed.qualified_routes()[0];
                assert_eq!(
                    route.lookup(),
                    lookup_semantic(
                        crate::resolution::test_shared_names(),
                        language,
                        ResolutionNamespace::Callable,
                        "target"
                    )
                );
                assert_eq!(route.namespace(), ResolutionNamespace::Callable);
                assert_eq!(
                    route.source_lookup(),
                    lookup_semantic(
                        crate::resolution::test_shared_names(),
                        language,
                        namespace,
                        "target"
                    )
                );
                assert_eq!(
                    route.projection_kind(),
                    BindingProjectionKind::TargetCallableResultType
                );
                let recipe = artifact
                    .identities()
                    .lookup_recipe(route.source_lookup())
                    .unwrap();
                assert_eq!(recipe.namespace(), namespace);
                assert_eq!(recipe.spelling(), "target");
                if namespace == ResolutionNamespace::Value {
                    assert!(
                        artifact.lexical().paths().iter().all(|(_, path)| {
                            [path.start(), path.end()].iter().all(|endpoint| {
                                endpoint
                                    .symbols()
                                    .fixed()
                                    .iter()
                                    .all(|symbol| symbol.symbol() != route.source_lookup())
                            })
                        }),
                        "non-root qualified lookup is absent from symbol-free lexical gap paths"
                    );
                }
                assert_eq!(
                    route.lookup() == route.source_lookup(),
                    namespace == ResolutionNamespace::Callable
                );
                assert_eq!(hydrated_clone(typed), *typed);
                let remounted = crate::resolution::lower_resolution_facts_for_selection(
                    BindingFragmentId::for_test(b"another-selected-mount"),
                    crate::resolution::test_shared_names(),
                    language,
                    &facts,
                );
                let other = &remounted.typed().qualified_routes()[0];
                assert_ne!(route.reference(), other.reference());
                assert_eq!(route.lookup(), other.lookup());
                assert_eq!(route.source_lookup(), other.source_lookup());
            }
        }
    }

    fn hierarchy_facts() -> FileResolutionFacts {
        FileResolutionFacts {
            names: vec![name(0, "Sub"), name(1, "Base")],
            scopes: vec![
                scope(0, None, None, ResolutionScopeKind::CompilationUnit, 0, 100),
                scope(1, Some(0), Some(0), ResolutionScopeKind::TypeBody, 10, 90),
            ],
            sites: vec![
                site(0, 0, ResolutionSiteKind::TypeDeclaration, 1),
                site(1, 0, ResolutionSiteKind::TypeReference, 5),
            ],
            identifiers: vec![
                identifier(
                    0,
                    0,
                    ResolutionIdentifierRole::Declaration,
                    ResolutionNamespace::Type,
                    None,
                ),
                identifier(
                    1,
                    1,
                    ResolutionIdentifierRole::Reference,
                    ResolutionNamespace::Type,
                    None,
                ),
            ],
            type_slots: vec![slot(0, 1, ResolutionTypeSlotRole::TargetTypeIdentity)],
            binding_projections: vec![BindingProjectionFact {
                reference: ResolutionSiteId::new(1),
                output: ResolutionTypeSlotId::new(0),
                kind: BindingProjectionKind::TargetTypeIdentity,
            }],
            supertypes: vec![ResolutionSupertypeFact {
                subtype: ResolutionSiteId::new(0),
                parent_ordinal: 0,
                supertype_reference: ResolutionSiteId::new(1),
                supertype_slot: ResolutionTypeSlotId::new(0),
                kind: ResolutionSupertypeKind::Superclass,
            }],
            gaps: vec![
                ResolutionGapFact::new(
                    ResolutionSiteId::new(0),
                    ResolutionGapKind::ImplicitConstructor,
                ),
                ResolutionGapFact::new(
                    ResolutionSiteId::new(1),
                    ResolutionGapKind::UnsupportedHierarchyTraversal,
                ),
            ],
            declaration_visibilities: vec![ResolutionDeclarationVisibilityFact {
                declaration: ResolutionSiteId::new(0),
                visibility: DeclaredVisibility::Public,
            }],
            visibility_eligibilities: visibility_eligibilities([0]),
            ..FileResolutionFacts::default()
        }
    }

    fn call_applicability_facts() -> FileResolutionFacts {
        let mut facts = constructor_facts();
        facts.calls[0].explicit_type_argument_count = 2;
        facts.callable_signatures[0].type_parameter_count = 3;
        facts.names.extend([name(1, "first"), name(2, "rest")]);
        facts.sites.extend([
            site(5, 1, ResolutionSiteKind::ValueDeclaration, 30),
            site(6, 1, ResolutionSiteKind::ValueDeclaration, 31),
        ]);
        facts.identifiers.extend([
            identifier(
                5,
                1,
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Value,
                None,
            ),
            identifier(
                6,
                2,
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Value,
                None,
            ),
        ]);
        facts.type_slots.extend([
            slot(2, 5, ResolutionTypeSlotRole::DeclaredValue),
            slot(3, 6, ResolutionTypeSlotRole::DeclaredValue),
            slot(4, 4, ResolutionTypeSlotRole::Argument),
            slot(5, 4, ResolutionTypeSlotRole::Argument),
        ]);
        facts.declaration_type_slots.extend([
            DeclarationTypeSlotFact {
                declaration: ResolutionSiteId::new(5),
                slot: ResolutionTypeSlotId::new(2),
                role: DeclarationTypeRole::Parameter,
            },
            DeclarationTypeSlotFact {
                declaration: ResolutionSiteId::new(6),
                slot: ResolutionTypeSlotId::new(3),
                role: DeclarationTypeRole::Parameter,
            },
        ]);
        // Intentionally reverse both row families. Lowering owns the ordered
        // normalized representation, not producer insertion order.
        facts.call_arguments = vec![
            ResolutionCallArgumentFact {
                call: ResolutionSiteId::new(4),
                list_ordinal: 0,
                ordinal: 1,
                value: ResolutionTypeSlotId::new(5),
                label: None,
            },
            ResolutionCallArgumentFact {
                call: ResolutionSiteId::new(4),
                list_ordinal: 0,
                ordinal: 0,
                value: ResolutionTypeSlotId::new(4),
                label: None,
            },
        ];
        facts.callable_parameters = vec![
            ResolutionCallableParameterFact {
                callable: ResolutionSiteId::new(1),
                list_ordinal: 0,
                ordinal: 1,
                parameter: ResolutionSiteId::new(6),
                value_type: ResolutionTypeSlotId::new(3),
                repeated: true,
            },
            ResolutionCallableParameterFact {
                callable: ResolutionSiteId::new(1),
                list_ordinal: 0,
                ordinal: 0,
                parameter: ResolutionSiteId::new(5),
                value_type: ResolutionTypeSlotId::new(2),
                repeated: false,
            },
        ];
        facts
    }

    fn nested_constructor_facts() -> FileResolutionFacts {
        let mut facts = constructor_facts();
        facts.names.push(name(1, "Outer"));
        facts
            .sites
            .push(site(5, 0, ResolutionSiteKind::TypeDeclaration, 0));
        facts.identifiers.push(identifier(
            5,
            1,
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Type,
            None,
        ));
        facts.scopes.push(scope(
            2,
            Some(0),
            Some(5),
            ResolutionScopeKind::TypeBody,
            0,
            100,
        ));
        facts.sites[0].scope = ResolutionScopeId::new(2);
        facts.scopes[1].parent = Some(ResolutionScopeId::new(2));
        facts.construction_requirements = vec![ResolutionConstructionRequirementFact {
            constructed_type: ResolutionSiteId::new(0),
            required_owner: ResolutionSiteId::new(5),
            kind: ResolutionConstructionRequirementKind::EnclosingInstance,
        }];
        facts.member_owners.push(ResolutionMemberOwnerFact {
            member: ResolutionSiteId::new(0),
            owner: ResolutionSiteId::new(5),
            kind: ResolutionMemberKind::NestedType,
            access: ResolutionMemberAccess::Type,
            qualifier_compatibility: ResolutionMemberQualifierCompatibility::TypeOnly,
        });
        facts
            .declaration_visibilities
            .push(ResolutionDeclarationVisibilityFact {
                declaration: ResolutionSiteId::new(5),
                visibility: DeclaredVisibility::Public,
            });
        facts
            .visibility_eligibilities
            .push(ResolutionVisibilityEligibilityFact {
                declaration: ResolutionSiteId::new(5),
            });
        facts
    }

    fn reversed<T>(items: impl IntoIterator<Item = T>) -> Vec<T> {
        let mut items = items.into_iter().collect::<Vec<_>>();
        items.reverse();
        items
    }

    fn hydrated_clone(lowered: &LoweredTypedFragment) -> LoweredTypedFragment {
        LoweredTypedFragment::new_with_type_relations(
            lowered.fragment(),
            lowered.language(),
            reversed(
                lowered
                    .frontiers()
                    .iter()
                    .map(|row| LoweredTypedFrontier::new(row.slot(), row.role())),
            ),
            reversed(lowered.transfers().iter().map(|row| {
                LoweredTypeTransfer::new(row.source_slot(), row.kind(), row.rule().clone())
            })),
            reversed(lowered.type_components().iter().map(|row| {
                LoweredTypeComponent::new(
                    row.container(),
                    row.constructor(),
                    row.kind(),
                    row.component(),
                )
            })),
            reversed(lowered.type_arguments().iter().copied()),
            reversed(
                lowered
                    .underlying_types()
                    .iter()
                    .map(|row| LoweredUnderlyingType::new(row.definition(), row.slot())),
            ),
            reversed(lowered.generic_type_alias_parameters().iter().copied()),
            reversed(lowered.intrinsic_seeds().iter().map(|row| {
                LoweredIntrinsicSeed::new(row.kind(), row.spelling(), row.frontier().clone())
            })),
            reversed(lowered.projections().iter().map(|row| {
                LoweredBindingProjection::new(row.reference(), row.output_slot(), row.kind())
            })),
            reversed(lowered.qualified_routes().iter().map(|row| {
                LoweredQualifiedSeededRoute::new_with_source_lookup(
                    row.reference(),
                    row.qualifier_slot(),
                    row.lookup(),
                    row.namespace(),
                    row.source_lookup(),
                    row.precedence_ordinal(),
                    row.projection_output_slot(),
                    row.projection_kind(),
                    row.coarse_gap_reason(),
                    row.open_member_surface(),
                )
            })),
            reversed(lowered.declaration_types().iter().map(|row| {
                LoweredDeclarationTypeProperty::new(row.definition(), row.slot(), row.role())
            })),
            reversed(lowered.declaration_visibilities().iter().cloned()),
            reversed(lowered.member_scopes().iter().map(|row| {
                LoweredMemberScopeProperty::owned(
                    row.definition(),
                    row.scope_head(),
                    row.scope_kind(),
                )
            })),
            reversed(lowered.member_owners().iter().map(|row| {
                LoweredMemberOwnerProperty::new(
                    row.definition(),
                    row.owner_definition(),
                    row.owner_scope_head(),
                    row.member_name(),
                    row.kind(),
                    row.access(),
                    row.qualifier_compatibility(),
                )
            })),
            reversed(lowered.deferred_member_owners().iter().map(|row| {
                LoweredDeferredMemberOwner::new(
                    row.definition(),
                    row.owner_frontier(),
                    row.lookup(),
                    row.kind(),
                    row.access(),
                    row.qualifier_compatibility(),
                )
                .with_hierarchy_frontier(row.hierarchy_frontier())
            })),
            reversed(lowered.construction_requirements().iter().map(|row| {
                LoweredConstructionRequirementProperty::new(
                    row.definition(),
                    row.required_owner_definition(),
                    row.kind(),
                )
            })),
            reversed(lowered.supertypes().iter().map(|row| {
                LoweredSourceSupertypeProperty::new(
                    row.definition(),
                    row.reference(),
                    row.frontier(),
                    row.kind(),
                    row.parent_ordinal(),
                )
            })),
            reversed(lowered.property_gaps().iter().map(|row| {
                LoweredDefinitionPropertyGap::new(
                    row.definition(),
                    row.source_site(),
                    row.kind(),
                    row.frontier(),
                    row.reason_semantic(),
                )
            })),
            reversed(lowered.call_obligations().iter().map(|row| {
                let arguments = reversed(row.arguments().iter().map(|argument| {
                    LoweredCallArgumentProperty::new(
                        argument.list_ordinal(),
                        argument.ordinal(),
                        argument.slot(),
                        argument
                            .label()
                            .map(str::to_owned)
                            .map(String::into_boxed_str),
                    )
                }));
                LoweredCallApplicabilityObligation::new(
                    row.call(),
                    row.callee_reference(),
                    row.receiver_slot(),
                    row.result_slot(),
                    row.argument_slots().to_vec(),
                    row.eligible_rules().to_vec(),
                    row.explicit_type_argument_count(),
                    row.applicability_reason(),
                    row.completion().clone(),
                )
                .with_extra_result_slots(row.extra_result_slots().to_vec())
                .with_type_argument_slots(row.type_argument_slots().to_vec())
                .with_owner_type_arguments(
                    row.owner_type_segment(),
                    row.owner_type_argument_slots().to_vec(),
                )
                .with_expected_result_slot(row.expected_result_slot())
                .with_argument_shape(
                    row.language(),
                    arguments,
                    row.argument_lists().to_vec(),
                )
            })),
            reversed(lowered.callable_signatures().iter().map(|row| {
                let parameters = reversed(row.parameters().iter().map(|parameter| {
                    LoweredCallableParameterProperty::new(
                        parameter.ordinal(),
                        parameter.definition(),
                        parameter.slot(),
                        parameter.repeated(),
                    )
                }));
                LoweredCallableSignatureProperty::new(
                    row.definition(),
                    row.type_parameter_count(),
                    parameters,
                    row.completion().clone(),
                )
                .with_result_types(reversed(row.result_types().iter().map(|result| {
                    LoweredCallableResultTypeProperty::new(result.ordinal(), result.slot())
                })))
                .with_result_bindings(row.result_bindings())
                .with_receiver(row.receiver())
                .with_result_type_parameter(row.result_type_parameter())
                .with_result_owner_type_parameter(row.result_owner_type_parameter())
                .with_applicability_shape(
                    row.parameter_lists().to_vec(),
                    row.parameter_applicability().to_vec(),
                    row.extension_receiver(),
                )
            })),
        )
        .with_generic_formal_defaults(reversed(lowered.generic_formal_defaults().iter().copied()))
        .with_generic_formals(reversed(lowered.generic_formals().iter().copied()))
        .with_type_productions(reversed(lowered.type_productions().iter().cloned()))
        .with_binary_operations(reversed(lowered.binary_operations().iter().cloned()))
    }

    fn assert_all_row_slots_are_in_the_inventory(
        facts: &FileResolutionFacts,
        lowered: &LoweredTypedFragment,
    ) {
        let inventory = lowered
            .frontiers()
            .iter()
            .map(LoweredTypedFrontier::slot)
            .collect::<HashSet<_>>();
        let assert_present = |slot| assert!(inventory.contains(&slot), "missing slot {slot:?}");

        for transfer in lowered.transfers() {
            assert_present(transfer.source_slot());
            assert_present(transfer.rule().target_slot());
        }
        for production in lowered.type_productions() {
            assert_present(production.output);
            assert_present(production.element);
        }
        for argument in lowered.type_arguments() {
            assert_present(argument.application());
            assert_present(argument.argument());
        }
        for parameter in lowered.generic_type_alias_parameters() {
            assert_present(parameter.target());
        }
        for seed in lowered.intrinsic_seeds() {
            assert_present(seed.frontier().slot());
        }
        for argument in lowered.type_arguments() {
            assert_present(argument.application());
            assert_present(argument.argument());
        }
        for projection in lowered.projections() {
            assert_present(projection.output_slot());
        }
        for route in lowered.qualified_routes() {
            assert_present(route.qualifier_slot());
            assert_present(route.projection_output_slot());
        }
        for property in lowered.declaration_types() {
            assert_present(property.slot());
        }
        for property in lowered.supertypes() {
            assert_present(property.frontier());
        }
        for obligation in lowered.call_obligations() {
            if let Some(receiver) = obligation.receiver_slot() {
                assert_present(receiver);
            }
            assert_present(obligation.result_slot());
            for &argument in obligation.argument_slots() {
                assert_present(argument);
            }
            for &argument in obligation
                .type_argument_slots()
                .iter()
                .chain(obligation.owner_type_argument_slots())
                .chain(obligation.expected_result_slot().iter())
                .chain(obligation.owner_type_segment().iter())
            {
                assert_present(argument);
            }
        }
        for signature in lowered.callable_signatures() {
            for parameter in signature.parameters() {
                assert_present(parameter.slot());
            }
        }
        for gap in lowered.property_gaps() {
            if !inventory.contains(&gap.frontier()) {
                assert_eq!(
                    gap.frontier(),
                    site_type_frontier_semantic(lowered.fragment(), gap.source_site())
                );
                assert!(
                    facts
                        .type_slots
                        .iter()
                        .all(|slot| slot.site != gap.source_site()),
                    "only a gap on a site without a real type slot may use a synthetic frontier"
                );
            }
        }
    }

    fn minimal_hydrated_fragment(
        frontiers: Vec<LoweredTypedFrontier>,
        transfers: Vec<LoweredTypeTransfer>,
        intrinsic_seeds: Vec<LoweredIntrinsicSeed>,
        projections: Vec<LoweredBindingProjection>,
    ) -> LoweredTypedFragment {
        LoweredTypedFragment::new(
            fragment(),
            Language::Rust,
            frontiers,
            transfers,
            intrinsic_seeds,
            projections,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    }

    fn hydrated_intrinsic_fragment(
        role: ResolutionTypeSlotRole,
        values: Vec<ResolutionSlotValue>,
        completion: ResolutionCompletion,
    ) -> LoweredTypedFragment {
        let slot = SemanticId::for_test(b"hydrated-intrinsic-slot");
        minimal_hydrated_fragment(
            vec![LoweredTypedFrontier::new(slot, role)],
            Vec::new(),
            vec![LoweredIntrinsicSeed::new(
                IntrinsicTypeKind::LanguageBuiltin,
                "test_intrinsic",
                TypedFrontierState::new(slot, values, completion),
            )],
            Vec::new(),
        )
    }

    #[test]
    fn callable_signature_polled_clone_matches_canonical_construction_and_cancels_atomically() {
        let parameters = (0_u32..300)
            .map(|ordinal| {
                let bytes = ordinal.to_le_bytes();
                LoweredCallableParameterProperty::new(
                    ordinal,
                    SemanticId::for_test([b"parameter-definition".as_slice(), &bytes].concat()),
                    SemanticId::for_test([b"parameter-slot".as_slice(), &bytes].concat()),
                    ordinal == 299,
                )
            })
            .collect::<Vec<_>>();
        let completion = crate::resolution::test_sparse_completion((0_u32..300).map(|ordinal| {
            let bytes = ordinal.to_le_bytes();
            ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::for_test(
                [b"signature-reason".as_slice(), &bytes].concat(),
            ))
        }));
        let signature = LoweredCallableSignatureProperty::new(
            SemanticId::for_test(b"polled-signature"),
            3,
            parameters,
            completion,
        );

        let cloned = signature
            .clone_with_poll(&mut || false)
            .expect("live signature clone");
        assert_eq!(cloned, signature);
        let canonical = LoweredCallableSignatureProperty::from_canonical_parts_with_poll(
            signature.definition(),
            signature.type_parameter_count(),
            signature.parameters().to_vec().into_boxed_slice(),
            signature.result_types().to_vec().into_boxed_slice(),
            signature.result_bindings().to_vec().into_boxed_slice(),
            signature.receiver(),
            signature.completion().clone(),
            &mut || false,
        )
        .expect("live canonical signature construction");
        assert_eq!(canonical, signature);

        let mut parameter_polls = 0_usize;
        assert!(
            signature
                .clone_with_poll(&mut || {
                    parameter_polls += 1;
                    parameter_polls == 17
                })
                .is_none()
        );
        assert_eq!(parameter_polls, 17);

        let completion_only = LoweredCallableSignatureProperty::new(
            SemanticId::for_test(b"completion-only-polled-signature"),
            0,
            Vec::new(),
            signature.completion().clone(),
        );
        let mut completion_polls = 0_usize;
        assert!(
            completion_only
                .clone_with_poll(&mut || {
                    completion_polls += 1;
                    completion_polls == 17
                })
                .is_none()
        );
        assert_eq!(completion_polls, 17);
    }

    #[test]
    #[should_panic(
        expected = "intrinsic type seed completion cannot persist operation-local cancellation"
    )]
    fn hydration_rejects_operation_local_cancellation_evidence() {
        let mut lowered = crate::resolution::lower_for_test(
            fragment(),
            Language::Java,
            &declared_and_observed_facts(),
        )
        .typed()
        .clone();
        set_first_intrinsic_completion(
            &mut lowered,
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
        );
        let _ = renormalize_hydrated(lowered);
    }

    #[test]
    fn hydration_accepts_an_empty_incomplete_unsupported_intrinsic_role() {
        let reason = SemanticId::for_test(b"unsupported-intrinsic-role");
        let lowered = hydrated_intrinsic_fragment(
            ResolutionTypeSlotRole::AssignmentValue,
            Vec::new(),
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                reason,
            )]),
        );
        assert!(
            lowered.intrinsic_seeds()[0]
                .frontier()
                .possible_values()
                .is_empty()
        );
        assert!(matches!(
            lowered.intrinsic_seeds()[0].frontier().completion(),
            ResolutionCompletion::Incomplete(_)
        ));
    }

    #[test]
    fn declared_base_types_remain_separate_from_observed_sub_values() {
        let facts = declared_and_observed_facts();
        let lowered = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
            .typed()
            .clone();
        let base_type = lowered
            .intrinsic_seeds()
            .iter()
            .find(|seed| {
                seed.frontier().slot()
                    == type_slot_semantic(fragment(), ResolutionTypeSlotId::new(0))
            })
            .expect("Base annotation seed");
        let sub_value = lowered
            .intrinsic_seeds()
            .iter()
            .find(|seed| {
                seed.frontier().slot()
                    == type_slot_semantic(fragment(), ResolutionTypeSlotId::new(2))
            })
            .expect("new Sub value seed");
        assert!(matches!(
            base_type.frontier().possible_values(),
            [ResolutionSlotValue::TypeObject(_, _)]
        ));
        assert!(matches!(
            sub_value.frontier().possible_values(),
            [ResolutionSlotValue::Runtime { .. }]
        ));

        let declared = lowered
            .transfers()
            .iter()
            .find(|transfer| transfer.kind() == ResolutionTypeTransferKind::DeclaredType)
            .expect("declared Base transfer");
        let observed = lowered
            .transfers()
            .iter()
            .find(|transfer| transfer.kind() == ResolutionTypeTransferKind::Assignment)
            .expect("observed Sub assignment");
        assert_eq!(
            declared.rule().value_transform(),
            TypeTransferValueTransform::ToRuntime { addressable: false }
        );
        let base = base_type.frontier().possible_values()[0];
        assert!(matches!(
            declared.rule().apply(base),
            TypeTransferApplication::Value(ResolutionSlotValue::Runtime { .. })
        ));
        assert_eq!(
            observed
                .rule()
                .apply(sub_value.frontier().possible_values()[0]),
            TypeTransferApplication::Value(sub_value.frontier().possible_values()[0])
        );

        let declared_slots = lowered
            .declaration_types()
            .iter()
            .map(LoweredDeclarationTypeProperty::slot)
            .collect::<HashSet<_>>();
        assert!(declared_slots.contains(&type_slot_semantic(
            fragment(),
            ResolutionTypeSlotId::new(1)
        )));
        assert!(declared_slots.contains(&type_slot_semantic(
            fragment(),
            ResolutionTypeSlotId::new(5)
        )));
        assert!(!declared_slots.contains(&type_slot_semantic(
            fragment(),
            ResolutionTypeSlotId::new(3)
        )));
        assert!(!declared_slots.contains(&type_slot_semantic(
            fragment(),
            ResolutionTypeSlotId::new(6)
        )));
    }

    #[test]
    fn constructor_projection_uses_distinct_namespace_and_owner_scope() {
        let _neutral_rules =
            crate::resolution::language_hooks::neutral_fixture::neutral_rules_fixture(&[
                brokk_bifrost_core::analyzer::Language::Java,
            ]);
        let facts = constructor_facts();
        let lowered = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
            .typed()
            .clone();
        let constructor_reference = reference_semantic(fragment(), ResolutionSiteId::new(3));
        let constructor_definition = definition_semantic(fragment(), ResolutionSiteId::new(1));
        let owner_definition = definition_semantic(fragment(), ResolutionSiteId::new(0));
        let projection = lowered
            .projections()
            .iter()
            .find(|projection| projection.reference() == constructor_reference)
            .expect("constructor projection");
        assert_eq!(
            projection.kind(),
            BindingProjectionKind::TargetConstructorOwnerType
        );
        let owner = lowered
            .member_owners()
            .iter()
            .find(|property| property.definition() == constructor_definition)
            .expect("constructor owner property");
        assert_eq!(owner.owner_definition(), owner_definition);
        assert_eq!(owner.kind(), ResolutionMemberKind::Constructor);
        assert_eq!(owner.access(), ResolutionMemberAccess::Type);
        assert_eq!(
            owner.owner_scope_head(),
            scope_head_node(fragment(), ResolutionScopeId::new(1))
        );

        let route = lowered
            .qualified_routes()
            .iter()
            .find(|route| route.reference() == constructor_reference)
            .expect("constructor seeded route");
        assert_eq!(route.namespace(), ResolutionNamespace::Constructor);
        assert_eq!(route.precedence_ordinal(), 0);
        assert_eq!(
            route.lookup(),
            lookup_semantic(
                crate::resolution::test_shared_names(),
                Language::Java,
                ResolutionNamespace::Constructor,
                "Sub"
            )
        );
        assert_eq!(
            route.coarse_gap_reason(),
            gap_reason_semantic(
                fragment(),
                ResolutionSiteId::new(3),
                LoweringGapOrigin::QualifiedReference,
            )
        );
    }

    #[test]
    fn qualifier_compatibility_is_not_inferred_from_declaration_access() {
        let _neutral_rules =
            crate::resolution::language_hooks::neutral_fixture::neutral_rules_fixture(&[
                brokk_bifrost_core::analyzer::Language::Java,
            ]);
        let mut facts = constructor_facts();
        facts.names.push(name(1, "STATIC_FIELD"));
        facts
            .sites
            .push(site(5, 1, ResolutionSiteKind::ValueDeclaration, 40));
        facts.identifiers.push(identifier(
            5,
            1,
            ResolutionIdentifierRole::Declaration,
            ResolutionNamespace::Value,
            None,
        ));
        facts.member_owners.push(ResolutionMemberOwnerFact {
            member: ResolutionSiteId::new(5),
            owner: ResolutionSiteId::new(0),
            kind: ResolutionMemberKind::Field,
            access: ResolutionMemberAccess::Type,
            qualifier_compatibility: ResolutionMemberQualifierCompatibility::RuntimeOrType,
        });
        facts
            .declaration_visibilities
            .push(ResolutionDeclarationVisibilityFact {
                declaration: ResolutionSiteId::new(5),
                visibility: DeclaredVisibility::Public,
            });
        facts
            .visibility_eligibilities
            .push(ResolutionVisibilityEligibilityFact {
                declaration: ResolutionSiteId::new(5),
            });
        let lowered = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
            .typed()
            .clone();
        let property = lowered
            .member_owners()
            .iter()
            .find(|property| property.kind() == ResolutionMemberKind::Field)
            .expect("static field property");
        assert_eq!(property.access(), ResolutionMemberAccess::Type);
        assert_eq!(
            property.qualifier_compatibility(),
            ResolutionMemberQualifierCompatibility::RuntimeOrType
        );
    }

    #[test]
    fn intrinsic_seed_category_is_explicit_and_unsupported_roles_are_incomplete() {
        let mut facts = declared_and_observed_facts();
        facts
            .type_slots
            .push(slot(7, 2, ResolutionTypeSlotRole::AssignmentValue));
        facts.intrinsic_type_seeds.push(IntrinsicTypeSeedFact {
            output: ResolutionTypeSlotId::new(7),
            name: ResolutionNameId::new(1),
            kind: IntrinsicTypeKind::LanguageBuiltin,
            indirection: 0,
        });
        let lowered = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
            .typed()
            .clone();
        let unsupported = lowered
            .intrinsic_seeds()
            .iter()
            .find(|seed| {
                seed.frontier().slot()
                    == type_slot_semantic(fragment(), ResolutionTypeSlotId::new(7))
            })
            .expect("unsupported intrinsic role remains represented");
        let base = lowered
            .intrinsic_seeds()
            .iter()
            .find(|seed| {
                seed.frontier().slot()
                    == type_slot_semantic(fragment(), ResolutionTypeSlotId::new(0))
            })
            .expect("first intrinsic seed remains represented");
        let sub = lowered
            .intrinsic_seeds()
            .iter()
            .find(|seed| {
                seed.frontier().slot()
                    == type_slot_semantic(fragment(), ResolutionTypeSlotId::new(2))
            })
            .expect("second intrinsic seed remains represented");
        assert_eq!(base.spelling(), "Base");
        assert_eq!(sub.spelling(), "Sub");
        assert_ne!(
            base.frontier().possible_values()[0].ty().identity(),
            sub.frontier().possible_values()[0].ty().identity(),
            "distinct intrinsic spellings retain distinct shared identities"
        );
        assert!(unsupported.frontier().possible_values().is_empty());
        assert!(matches!(
            unsupported.frontier().completion(),
            ResolutionCompletion::Incomplete(_)
        ));
    }

    #[test]
    fn reference_provenance_is_lowered_applied_and_identity_significant() {
        let mut facts = FileResolutionFacts {
            names: vec![name(0, "T")],
            scopes: vec![scope(
                0,
                None,
                None,
                ResolutionScopeKind::CompilationUnit,
                0,
                20,
            )],
            sites: vec![site(0, 0, ResolutionSiteKind::Literal, 1)],
            type_slots: vec![
                slot(0, 0, ResolutionTypeSlotRole::ExpressionValue),
                slot(1, 0, ResolutionTypeSlotRole::AssignmentValue),
            ],
            type_transfers: vec![ResolutionTypeTransferFact {
                input: ResolutionTypeSlotId::new(0),
                output: ResolutionTypeSlotId::new(1),
                kind: ResolutionTypeTransferKind::Assignment,
                change: LayerChange::push(TypeLayers::SHARED_REFERENCE),
                value_transform: ResolutionTypeTransferValueTransform::Preserve,
            }],
            intrinsic_type_seeds: vec![IntrinsicTypeSeedFact {
                output: ResolutionTypeSlotId::new(0),
                name: ResolutionNameId::new(0),
                kind: IntrinsicTypeKind::LanguageBuiltin,
                indirection: 2,
            }],
            ..FileResolutionFacts::default()
        };
        let reference = crate::resolution::lower_for_test(fragment(), Language::Rust, &facts)
            .typed()
            .clone();
        let reference_rule = reference.transfers()[0].rule();
        assert_eq!(reference_rule.change().reference_delta(), 1);
        let input = reference.intrinsic_seeds()[0].frontier().possible_values()[0];
        let TypeTransferApplication::Value(mixed) = reference_rule.apply(input) else {
            panic!("the reference adjustment is representable")
        };
        assert_eq!(mixed.ty().indirection(), 3);
        assert_eq!(mixed.ty().reference_indirection(), 1);
        assert!(!mixed.ty().has_only_reference_indirection());

        facts.type_transfers[0].change = LayerChange::push(TypeLayers::pointers(1));
        let raw = crate::resolution::lower_for_test(fragment(), Language::Rust, &facts)
            .typed()
            .clone();
        assert_ne!(
            reference_rule.semantic(),
            raw.transfers()[0].rule().semantic(),
            "reference provenance participates in transfer-rule identity"
        );
    }

    #[test]
    fn type_identity_transfer_preserves_an_occurrence_owned_type_frontier() {
        let facts = FileResolutionFacts {
            names: vec![name(0, "Service")],
            scopes: vec![scope(
                0,
                None,
                None,
                ResolutionScopeKind::CompilationUnit,
                0,
                20,
            )],
            sites: vec![
                site(0, 0, ResolutionSiteKind::TypeReference, 1),
                site(1, 0, ResolutionSiteKind::TypeReference, 2),
            ],
            type_slots: vec![
                slot(0, 0, ResolutionTypeSlotRole::TargetTypeIdentity),
                slot(1, 1, ResolutionTypeSlotRole::TargetTypeIdentity),
            ],
            type_transfers: vec![ResolutionTypeTransferFact {
                input: ResolutionTypeSlotId::new(0),
                output: ResolutionTypeSlotId::new(1),
                kind: ResolutionTypeTransferKind::TypeIdentity,
                change: LayerChange::NONE,
                value_transform: ResolutionTypeTransferValueTransform::Preserve,
            }],
            intrinsic_type_seeds: vec![IntrinsicTypeSeedFact {
                output: ResolutionTypeSlotId::new(0),
                name: ResolutionNameId::new(0),
                kind: IntrinsicTypeKind::LanguageBuiltin,
                indirection: 0,
            }],
            ..FileResolutionFacts::default()
        };
        let lowered = crate::resolution::lower_for_test(fragment(), Language::Rust, &facts)
            .typed()
            .clone();
        let transfer = &lowered.transfers()[0];
        assert_eq!(transfer.kind(), ResolutionTypeTransferKind::TypeIdentity);
        let input = lowered.intrinsic_seeds()[0].frontier().possible_values()[0];
        let TypeTransferApplication::Value(output) = transfer.rule().apply(input) else {
            panic!("identity transfer preserves one value")
        };
        assert_eq!(output, input);
    }

    #[test]
    fn initialization_transfer_contract_is_enforced_at_source() {
        let _neutral_rules =
            crate::resolution::language_hooks::neutral_fixture::neutral_rules_fixture(&[
                brokk_bifrost_core::analyzer::Language::Rust,
            ]);
        let valid = initialization_facts();
        let lowered = crate::resolution::lower_for_test(fragment(), Language::Rust, &valid)
            .typed()
            .clone();
        let initialization = lowered
            .transfers()
            .iter()
            .find(|transfer| transfer.kind() == ResolutionTypeTransferKind::Initialization)
            .expect("lowered initialization transfer");
        assert_eq!(initialization.rule().change().indirection_delta(), 0);
        assert_eq!(initialization.rule().change().reference_delta(), 0);
        assert_eq!(
            initialization.rule().value_transform(),
            TypeTransferValueTransform::Preserve
        );

        let mut nonzero = valid.clone();
        let nonzero_transfer = nonzero.type_transfers.last_mut().unwrap();
        nonzero_transfer.change = LayerChange::push(TypeLayers::SHARED_REFERENCE);
        let mut wrong_category = valid.clone();
        wrong_category
            .type_transfers
            .last_mut()
            .unwrap()
            .value_transform =
            ResolutionTypeTransferValueTransform::ToRuntime { addressable: true };
        let mut wrong_source_role = valid.clone();
        wrong_source_role.type_transfers.last_mut().unwrap().input = ResolutionTypeSlotId::new(0);
        let mut wrong_target_role = valid.clone();
        wrong_target_role
            .type_slots
            .push(slot(3, 5, ResolutionTypeSlotRole::AssignmentValue));
        wrong_target_role
            .declaration_type_slots
            .last_mut()
            .unwrap()
            .slot = ResolutionTypeSlotId::new(3);
        wrong_target_role.type_transfers.last_mut().unwrap().output = ResolutionTypeSlotId::new(3);

        for invalid in [
            nonzero,
            wrong_category,
            wrong_source_role,
            wrong_target_role,
        ] {
            assert!(
                std::panic::catch_unwind(|| {
                    crate::resolution::lower_for_test(fragment(), Language::Rust, &invalid)
                        .typed()
                        .clone()
                })
                .is_err(),
                "invalid source initialization transfer must be rejected"
            );
        }
    }

    #[test]
    fn initialization_transfer_contract_is_enforced_after_hydration() {
        let _neutral_rules =
            crate::resolution::language_hooks::neutral_fixture::neutral_rules_fixture(&[
                brokk_bifrost_core::analyzer::Language::Rust,
            ]);
        let valid =
            crate::resolution::lower_for_test(fragment(), Language::Rust, &initialization_facts())
                .typed()
                .clone();
        assert_initialization_transfer_hydration(
            valid,
            type_slot_semantic(fragment(), ResolutionTypeSlotId::new(0)),
        );
    }

    #[test]
    fn complete_no_value_transform_is_preserved_as_a_rule() {
        let mut facts = declared_and_observed_facts();
        let declared = facts
            .type_transfers
            .iter_mut()
            .find(|fact| fact.kind == ResolutionTypeTransferKind::DeclaredType)
            .expect("declared type transfer fixture");
        declared.value_transform = ResolutionTypeTransferValueTransform::ToNoValue;
        declared.change = LayerChange::NONE;
        let (input_slot, output_slot) = (declared.input, declared.output);

        let lowered = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
            .typed()
            .clone();
        // After the lowering: the catalog that numbers these slots is the one
        // this lowering built, and a fixture names a position by asking it.
        let expected_source = type_slot_semantic(fragment(), input_slot);
        let expected_target = type_slot_semantic(fragment(), output_slot);
        let transfer = lowered
            .transfers()
            .iter()
            .find(|transfer| {
                transfer.kind() == ResolutionTypeTransferKind::DeclaredType
                    && transfer.source_slot() == expected_source
                    && transfer.rule().target_slot() == expected_target
            })
            .expect("lowered declared type transfer");
        let rule = transfer.rule();
        assert_eq!(
            rule.value_transform(),
            TypeTransferValueTransform::ToNoValue
        );
        let input = lowered
            .intrinsic_seeds()
            .iter()
            .find(|seed| seed.frontier().slot() == transfer.source_slot())
            .expect("typed seed")
            .frontier()
            .possible_values()[0];
        assert_eq!(rule.apply(input), TypeTransferApplication::NoValue);
    }

    #[test]
    fn nested_type_lookup_and_enclosing_instance_are_separate_properties() {
        let _neutral_rules =
            crate::resolution::language_hooks::neutral_fixture::neutral_rules_fixture(&[
                brokk_bifrost_core::analyzer::Language::Java,
            ]);
        let facts = nested_constructor_facts();
        let lowered = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
            .typed()
            .clone();
        let nested = lowered
            .member_owners()
            .iter()
            .find(|owner| owner.kind() == ResolutionMemberKind::NestedType)
            .expect("nested type lookup property");
        let requirement = lowered.construction_requirements()[0];
        assert_eq!(nested.access(), ResolutionMemberAccess::Type);
        assert_eq!(
            nested.qualifier_compatibility(),
            ResolutionMemberQualifierCompatibility::TypeOnly
        );
        assert_eq!(nested.definition(), requirement.definition());
        assert_eq!(
            nested.owner_definition(),
            requirement.required_owner_definition()
        );
    }

    #[test]
    fn input_row_permutation_preserves_the_complete_typed_artifact() {
        let _neutral_rules =
            crate::resolution::language_hooks::neutral_fixture::neutral_rules_fixture(&[
                brokk_bifrost_core::analyzer::Language::Java,
            ]);
        let facts = call_applicability_facts();
        let expected = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
            .typed()
            .clone();
        let mut permuted = facts.clone();
        permuted.names.reverse();
        permuted.scopes.reverse();
        permuted.sites.reverse();
        permuted.identifiers.reverse();
        permuted.binders.reverse();
        permuted.type_slots.reverse();
        permuted.declaration_type_slots.reverse();
        permuted.binding_projections.reverse();
        permuted.type_transfers.reverse();
        permuted.intrinsic_type_seeds.reverse();
        permuted.calls.reverse();
        permuted.call_arguments.reverse();
        permuted.callable_signatures.reverse();
        permuted.callable_parameters.reverse();
        permuted.member_owners.reverse();
        permuted.supertypes.reverse();
        permuted.construction_requirements.reverse();
        permuted.gaps.reverse();
        assert_eq!(
            crate::resolution::lower_for_test(fragment(), Language::Java, &permuted)
                .typed()
                .clone(),
            expected
        );
    }

    /// A hierarchy gap on a type reference that no supertype property names is
    /// a frontier-owned incompleteness: a trait's abstract `Self`, or a `dyn`,
    /// `impl Trait` or bounded head. It lowers without a definition property
    /// row rather than being rejected.
    #[brokk_bifrost_test_macros::hardwon(
        "6a9b710f7dc8: frontier-owned hierarchy gaps were rejected without a definition owner"
    )]
    #[test]
    fn frontier_owned_hierarchy_gap_lowers_without_a_definition_property() {
        let mut facts = hierarchy_facts();
        facts.supertypes.clear();
        let owned = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
            .typed()
            .clone();
        assert!(
            owned
                .property_gaps()
                .iter()
                .all(|gap| gap.kind() != ResolutionGapKind::UnsupportedHierarchyTraversal),
            "a frontier-owned hierarchy gap owns no definition property row"
        );
    }

    #[test]
    // One lowering runs both halves now, so the lexical half's own check on
    // the same fact rejects first; the two messages differ in wording and
    // agree on what a hierarchy gap may name.
    #[should_panic(expected = "must name a type declaration")]
    fn hierarchy_gap_on_a_value_declaration_is_rejected_at_construction() {
        let mut facts = hierarchy_facts();
        facts.supertypes.clear();
        facts.sites[1].kind = ResolutionSiteKind::ValueDeclaration;
        let _ = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
            .typed()
            .clone();
    }

    #[test]
    fn artifact_never_confuses_unresolved_references_with_definition_targets() {
        let _neutral_rules =
            crate::resolution::language_hooks::neutral_fixture::neutral_rules_fixture(&[
                brokk_bifrost_core::analyzer::Language::Java,
            ]);
        let mut facts = constructor_facts();
        let hierarchy = hierarchy_facts();
        facts.names.push(name(1, "Base"));
        facts
            .sites
            .push(site(5, 0, ResolutionSiteKind::TypeReference, 95));
        facts.identifiers.push(identifier(
            5,
            1,
            ResolutionIdentifierRole::Reference,
            ResolutionNamespace::Type,
            None,
        ));
        facts
            .type_slots
            .push(slot(2, 5, ResolutionTypeSlotRole::TargetTypeIdentity));
        facts.binding_projections.push(BindingProjectionFact {
            reference: ResolutionSiteId::new(5),
            output: ResolutionTypeSlotId::new(2),
            kind: BindingProjectionKind::TargetTypeIdentity,
        });
        facts.supertypes = vec![ResolutionSupertypeFact {
            subtype: ResolutionSiteId::new(0),
            parent_ordinal: 0,
            supertype_reference: ResolutionSiteId::new(5),
            supertype_slot: ResolutionTypeSlotId::new(2),
            kind: hierarchy.supertypes[0].kind,
        }];
        let lowered = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
            .typed()
            .clone();
        let definitions = lowered
            .member_scopes()
            .iter()
            .map(LoweredMemberScopeProperty::definition)
            .chain(
                lowered
                    .member_owners()
                    .iter()
                    .map(LoweredMemberOwnerProperty::definition),
            )
            .collect::<HashSet<_>>();
        assert!(
            lowered
                .projections()
                .iter()
                .all(|projection| !definitions.contains(&projection.reference()))
        );
        assert!(
            lowered
                .qualified_routes()
                .iter()
                .all(|route| !definitions.contains(&route.reference()))
        );
        assert!(
            lowered
                .call_obligations()
                .iter()
                .all(|obligation| !definitions.contains(&obligation.callee_reference()))
        );
        assert!(
            lowered
                .supertypes()
                .iter()
                .all(|property| !definitions.contains(&property.reference()))
        );
    }
}
