//! Java-shaped resolution fixture shared by the engine's own tests and the
//! store's engine tests (via the `test-support` feature).

use super::*;
use crate::resolution::test_support::{
    binder, identifier, name, scope, selected_transfer, selected_transfer_with, site, slot,
};
use brokk_bifrost_core::analyzer::resolution_facts::*;
use brokk_bifrost_core::analyzer::structural::resolution::HoistingClass;

pub struct JavaFixture {
    pub service: PreloadedFactResolutionService,
    pub lexical: LoweredResolutionFragment,
    pub typed: LoweredTypedFragment,
    pub references: HashMap<u32, SemanticId>,
    pub definitions: HashMap<u32, SemanticId>,
    pub int_type: SemanticId,
}

pub fn transfer(
    input: u32,
    output: u32,
    kind: ResolutionTypeTransferKind,
    value_transform: ResolutionTypeTransferValueTransform,
) -> ResolutionTypeTransferFact {
    crate::resolution::test_support::transfer(input, output, kind, 0, value_transform)
}

pub fn fragment() -> BindingFragmentId {
    BindingFragmentId::for_test(b"fact-resolution-java-fixture")
}

/// Normalized Java-shaped facts for `A a; a.f; a.b().c; new A()` where
/// `b` returns `B`.
pub fn java_chain_facts() -> FileResolutionFacts {
    FileResolutionFacts {
        names: vec![
            name(0, "A"),
            name(1, "B"),
            name(2, "a"),
            name(3, "b"),
            name(4, "c"),
            name(5, "f"),
            name(6, "int"),
        ],
        scopes: vec![
            scope(
                0,
                None,
                None,
                ResolutionScopeKind::CompilationUnit,
                0,
                1_000,
            ),
            scope(1, Some(0), Some(0), ResolutionScopeKind::TypeBody, 10, 190),
            scope(2, Some(0), Some(1), ResolutionScopeKind::TypeBody, 210, 390),
        ],
        sites: vec![
            site(0, 0, ResolutionSiteKind::TypeDeclaration, 1),
            site(1, 0, ResolutionSiteKind::TypeDeclaration, 201),
            site(2, 0, ResolutionSiteKind::ValueDeclaration, 600),
            site(3, 1, ResolutionSiteKind::CallableDeclaration, 20),
            site(4, 1, ResolutionSiteKind::ValueDeclaration, 30),
            site(5, 2, ResolutionSiteKind::ValueDeclaration, 220),
            site(6, 1, ResolutionSiteKind::ConstructorDeclaration, 40),
            site(7, 0, ResolutionSiteKind::TypeReference, 590),
            site(8, 0, ResolutionSiteKind::ValueReference, 610),
            site(9, 0, ResolutionSiteKind::MemberReference, 611),
            site(10, 0, ResolutionSiteKind::ValueReference, 620),
            site(11, 0, ResolutionSiteKind::MemberReference, 621),
            site(12, 0, ResolutionSiteKind::MemberReference, 622),
            site(13, 1, ResolutionSiteKind::TypeReference, 21),
            site(14, 1, ResolutionSiteKind::TypeReference, 31),
            site(15, 2, ResolutionSiteKind::TypeReference, 221),
            site(16, 0, ResolutionSiteKind::Call, 619),
            site(17, 0, ResolutionSiteKind::TypeReference, 630),
            site(18, 0, ResolutionSiteKind::ConstructorReference, 631),
            site(19, 0, ResolutionSiteKind::Call, 629),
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
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Type,
                None,
            ),
            identifier(
                2,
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
            identifier(
                4,
                5,
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Value,
                None,
            ),
            identifier(
                5,
                4,
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Value,
                None,
            ),
            identifier(
                6,
                0,
                ResolutionIdentifierRole::Declaration,
                ResolutionNamespace::Constructor,
                None,
            ),
            identifier(
                7,
                0,
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::Type,
                None,
            ),
            identifier(
                8,
                2,
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::TypeOrValue,
                None,
            ),
            identifier(
                9,
                5,
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::TypeOrValue,
                Some(3),
            ),
            identifier(
                10,
                2,
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::TypeOrValue,
                None,
            ),
            identifier(
                11,
                3,
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::Callable,
                Some(8),
            ),
            identifier(
                12,
                4,
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::TypeOrValue,
                Some(12),
            ),
            identifier(
                13,
                1,
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::Type,
                None,
            ),
            identifier(
                17,
                0,
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::Type,
                None,
            ),
            identifier(
                18,
                0,
                ResolutionIdentifierRole::Reference,
                ResolutionNamespace::Constructor,
                Some(16),
            ),
        ],
        binders: vec![
            binder(
                0,
                0,
                ResolutionBinderKind::Type,
                HoistingClass::ScopeWide,
                0,
                1_000,
            ),
            binder(
                1,
                0,
                ResolutionBinderKind::Type,
                HoistingClass::ScopeWide,
                0,
                1_000,
            ),
            binder(
                2,
                0,
                ResolutionBinderKind::Local,
                HoistingClass::SourceOrder,
                601,
                1_000,
            ),
            binder(
                3,
                1,
                ResolutionBinderKind::Callable,
                HoistingClass::ScopeWide,
                10,
                190,
            ),
            binder(
                4,
                1,
                ResolutionBinderKind::Field,
                HoistingClass::ScopeWide,
                10,
                190,
            ),
            binder(
                5,
                2,
                ResolutionBinderKind::Field,
                HoistingClass::ScopeWide,
                210,
                390,
            ),
            binder(
                6,
                1,
                ResolutionBinderKind::Constructor,
                HoistingClass::ScopeWide,
                10,
                190,
            ),
        ],
        type_slots: vec![
            slot(0, 7, ResolutionTypeSlotRole::TargetTypeIdentity),
            slot(1, 2, ResolutionTypeSlotRole::DeclaredValue),
            slot(2, 8, ResolutionTypeSlotRole::ExpressionValue),
            slot(3, 9, ResolutionTypeSlotRole::Receiver),
            slot(4, 9, ResolutionTypeSlotRole::ExpressionValue),
            slot(5, 14, ResolutionTypeSlotRole::TargetTypeIdentity),
            slot(6, 4, ResolutionTypeSlotRole::DeclaredValue),
            slot(7, 10, ResolutionTypeSlotRole::ExpressionValue),
            slot(8, 16, ResolutionTypeSlotRole::Receiver),
            slot(9, 16, ResolutionTypeSlotRole::CallResult),
            slot(10, 13, ResolutionTypeSlotRole::TargetTypeIdentity),
            slot(11, 3, ResolutionTypeSlotRole::DeclaredValue),
            slot(12, 12, ResolutionTypeSlotRole::Receiver),
            slot(13, 12, ResolutionTypeSlotRole::ExpressionValue),
            slot(14, 15, ResolutionTypeSlotRole::TargetTypeIdentity),
            slot(15, 5, ResolutionTypeSlotRole::DeclaredValue),
            slot(16, 17, ResolutionTypeSlotRole::TargetTypeIdentity),
            slot(17, 19, ResolutionTypeSlotRole::CallResult),
        ],
        declaration_type_slots: vec![
            DeclarationTypeSlotFact {
                declaration: ResolutionSiteId::new(2),
                slot: ResolutionTypeSlotId::new(1),
                role: DeclarationTypeRole::Value,
            },
            DeclarationTypeSlotFact {
                declaration: ResolutionSiteId::new(4),
                slot: ResolutionTypeSlotId::new(6),
                role: DeclarationTypeRole::Value,
            },
            DeclarationTypeSlotFact {
                declaration: ResolutionSiteId::new(3),
                slot: ResolutionTypeSlotId::new(11),
                role: DeclarationTypeRole::Return,
            },
            DeclarationTypeSlotFact {
                declaration: ResolutionSiteId::new(5),
                slot: ResolutionTypeSlotId::new(15),
                role: DeclarationTypeRole::Value,
            },
        ],
        binding_projections: vec![
            BindingProjectionFact {
                reference: ResolutionSiteId::new(7),
                output: ResolutionTypeSlotId::new(0),
                kind: BindingProjectionKind::TargetTypeIdentity,
            },
            BindingProjectionFact {
                reference: ResolutionSiteId::new(8),
                output: ResolutionTypeSlotId::new(2),
                kind: BindingProjectionKind::TargetTypeOrDeclaredValueType,
            },
            BindingProjectionFact {
                reference: ResolutionSiteId::new(9),
                output: ResolutionTypeSlotId::new(4),
                kind: BindingProjectionKind::TargetTypeOrDeclaredValueType,
            },
            BindingProjectionFact {
                reference: ResolutionSiteId::new(10),
                output: ResolutionTypeSlotId::new(7),
                kind: BindingProjectionKind::TargetTypeOrDeclaredValueType,
            },
            BindingProjectionFact {
                reference: ResolutionSiteId::new(11),
                output: ResolutionTypeSlotId::new(9),
                kind: BindingProjectionKind::TargetCallableResultType,
            },
            BindingProjectionFact {
                reference: ResolutionSiteId::new(12),
                output: ResolutionTypeSlotId::new(13),
                kind: BindingProjectionKind::TargetTypeOrDeclaredValueType,
            },
            BindingProjectionFact {
                reference: ResolutionSiteId::new(13),
                output: ResolutionTypeSlotId::new(10),
                kind: BindingProjectionKind::TargetTypeIdentity,
            },
            BindingProjectionFact {
                reference: ResolutionSiteId::new(17),
                output: ResolutionTypeSlotId::new(16),
                kind: BindingProjectionKind::TargetTypeIdentity,
            },
            BindingProjectionFact {
                reference: ResolutionSiteId::new(18),
                output: ResolutionTypeSlotId::new(17),
                kind: BindingProjectionKind::TargetConstructorOwnerType,
            },
        ],
        type_transfers: vec![
            transfer(
                0,
                1,
                ResolutionTypeTransferKind::DeclaredType,
                ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
            ),
            transfer(
                2,
                3,
                ResolutionTypeTransferKind::Receiver,
                ResolutionTypeTransferValueTransform::Preserve,
            ),
            transfer(
                5,
                6,
                ResolutionTypeTransferKind::DeclaredType,
                ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
            ),
            transfer(
                7,
                8,
                ResolutionTypeTransferKind::Receiver,
                ResolutionTypeTransferValueTransform::Preserve,
            ),
            transfer(
                10,
                11,
                ResolutionTypeTransferKind::DeclaredType,
                ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
            ),
            transfer(
                9,
                12,
                ResolutionTypeTransferKind::Receiver,
                ResolutionTypeTransferValueTransform::Preserve,
            ),
            transfer(
                14,
                15,
                ResolutionTypeTransferKind::DeclaredType,
                ResolutionTypeTransferValueTransform::ToRuntime { addressable: false },
            ),
        ],
        intrinsic_type_seeds: vec![
            IntrinsicTypeSeedFact {
                output: ResolutionTypeSlotId::new(5),
                name: ResolutionNameId::new(6),
                kind: IntrinsicTypeKind::Primitive,
                indirection: 0,
            },
            IntrinsicTypeSeedFact {
                output: ResolutionTypeSlotId::new(14),
                name: ResolutionNameId::new(6),
                kind: IntrinsicTypeKind::Primitive,
                indirection: 0,
            },
        ],
        calls: vec![
            ResolutionCallFact {
                call: ResolutionSiteId::new(16),
                callee: ResolutionSiteId::new(11),
                receiver: Some(ResolutionTypeSlotId::new(8)),
                result: ResolutionTypeSlotId::new(9),
                extra_result_slots: Vec::new(),
                explicit_type_argument_count: 0,
            },
            ResolutionCallFact {
                call: ResolutionSiteId::new(19),
                callee: ResolutionSiteId::new(18),
                receiver: None,
                result: ResolutionTypeSlotId::new(17),
                extra_result_slots: Vec::new(),
                explicit_type_argument_count: 0,
            },
        ],
        callable_receiver_origins: vec![ResolutionCallableReceiverOriginFact {
            reference: ResolutionSiteId::new(11),
            origin: ResolutionCallableReceiverOrigin::ExplicitExpression,
        }],
        // Site 9 models a typed field lookup: its receiver `a` is site 8,
        // whose projected value feeds site 9's qualifier slot. The call
        // site 12 consumes the chained call's result. The call and
        // constructor likewise consume typed receiver/type slots.
        typed_receiver_prefix_absences: vec![
            ResolutionSiteId::new(9),
            ResolutionSiteId::new(11),
            ResolutionSiteId::new(12),
            ResolutionSiteId::new(18),
        ],
        callable_signatures: vec![
            ResolutionCallableSignatureFact {
                callable: ResolutionSiteId::new(3),
                type_parameter_count: 0,
                result_types: Vec::new(),
            },
            ResolutionCallableSignatureFact {
                callable: ResolutionSiteId::new(6),
                type_parameter_count: 0,
                result_types: Vec::new(),
            },
        ],
        member_owners: vec![
            ResolutionMemberOwnerFact {
                member: ResolutionSiteId::new(3),
                owner: ResolutionSiteId::new(0),
                kind: ResolutionMemberKind::Method,
                access: ResolutionMemberAccess::Instance,
                qualifier_compatibility: ResolutionMemberQualifierCompatibility::RuntimeOnly,
            },
            ResolutionMemberOwnerFact {
                member: ResolutionSiteId::new(4),
                owner: ResolutionSiteId::new(0),
                kind: ResolutionMemberKind::Field,
                access: ResolutionMemberAccess::Instance,
                qualifier_compatibility: ResolutionMemberQualifierCompatibility::RuntimeOnly,
            },
            ResolutionMemberOwnerFact {
                member: ResolutionSiteId::new(5),
                owner: ResolutionSiteId::new(1),
                kind: ResolutionMemberKind::Field,
                access: ResolutionMemberAccess::Instance,
                qualifier_compatibility: ResolutionMemberQualifierCompatibility::RuntimeOnly,
            },
            ResolutionMemberOwnerFact {
                member: ResolutionSiteId::new(6),
                owner: ResolutionSiteId::new(0),
                kind: ResolutionMemberKind::Constructor,
                access: ResolutionMemberAccess::Type,
                qualifier_compatibility: ResolutionMemberQualifierCompatibility::TypeOnly,
            },
        ],
        declaration_visibilities: [0, 1, 3, 4, 5, 6]
            .map(|declaration| ResolutionDeclarationVisibilityFact {
                declaration: ResolutionSiteId::new(declaration),
                visibility: DeclaredVisibility::Public,
            })
            .to_vec(),
        visibility_eligibilities: [0, 1, 3, 4, 5, 6]
            .map(|declaration| ResolutionVisibilityEligibilityFact {
                declaration: ResolutionSiteId::new(declaration),
            })
            .to_vec(),
        ..FileResolutionFacts::default()
    }
}

pub fn java_fixture_from_facts(facts: FileResolutionFacts) -> JavaFixture {
    let lexical = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
        .lexical()
        .clone();
    let references = lexical
        .semantics()
        .iter()
        .filter(|semantic| semantic.role() == LoweredSemanticRole::Reference)
        .map(|semantic| (semantic.site().get(), semantic.semantic()))
        .collect::<HashMap<_, _>>();
    let definitions = lexical
        .semantics()
        .iter()
        .filter(|semantic| semantic.role() == LoweredSemanticRole::Definition)
        .map(|semantic| (semantic.site().get(), semantic.semantic()))
        .collect::<HashMap<_, _>>();
    let typed = crate::resolution::lower_for_test(fragment(), Language::Java, &facts)
        .typed()
        .clone();
    let int_type = typed.intrinsic_seeds()[0].frontier().possible_values()[0]
        .ty()
        .identity();
    JavaFixture {
        service: PreloadedFactResolutionService::from_lowered_fragments(
            [lexical.clone()],
            [typed.clone()],
        ),
        lexical,
        typed,
        references,
        definitions,
        int_type,
    }
}
