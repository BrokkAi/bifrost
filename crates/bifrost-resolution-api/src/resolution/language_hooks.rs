//! The language capabilities the resolution engine consults while resolving.
//!
//! The store's `StoreLanguageSupport` is the registration authority. The engine
//! reaches the same support object through a link-time lookup.

use super::registry_vocabulary::{TypeComponentProjection, TypeComponentSelection};
use super::selected_type_reads::{
    SelectedExternalRouteCoverage, SelectedTypeHeadSource, SelectedWrapperBoundary,
    SelectedWrapperPath,
};
use crate::language_support::StoreLanguageSupport;
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::type_layers::LayerChange;

/// A selected read distinguishes unavailable evidence, cancellation and an
/// exhausted answer, including a complete empty collection.
pub enum ContextualSelectedRead<T> {
    Cancelled,
    Unknown,
    Complete(T),
}

pub struct ContextualDeclaredType {
    pub slot: super::SemanticId,
    pub change: LayerChange,
}

/// Selected reads needed to decide a contextual closure signature.
pub trait ContextualFunctionTypeSource {
    fn spend(&mut self) -> bool;
    fn shapes(
        &mut self,
        owners: &[super::SemanticId],
    ) -> brokk_bifrost_store_api::error::Result<Option<Vec<super::fact_source::FormalFunctionShape>>>;
    fn trait_boundaries(
        &mut self,
        shape: &super::fact_source::FormalFunctionShape,
    ) -> brokk_bifrost_store_api::error::Result<Option<Vec<super::SemanticId>>>;
    fn selected_type_head(
        &mut self,
        _slot: super::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<ContextualSelectedRead<super::SemanticId>> {
        Ok(ContextualSelectedRead::Unknown)
    }
    fn selected_reference(
        &mut self,
        _reference: super::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<ContextualSelectedRead<super::SemanticId>> {
        Ok(ContextualSelectedRead::Unknown)
    }
    fn declaration_facts(
        &mut self,
        _definitions: &[super::SemanticId],
    ) -> brokk_bifrost_store_api::error::Result<
        ContextualSelectedRead<Vec<super::fact_source::JavaInheritanceDeclaration>>,
    > {
        Ok(ContextualSelectedRead::Unknown)
    }
    fn source_type_body(
        &mut self,
        _owner: super::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<ContextualSelectedRead<bool>> {
        Ok(ContextualSelectedRead::Unknown)
    }
    fn generic_formals(
        &mut self,
        _owner: super::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<
        ContextualSelectedRead<Vec<super::typed_facts::LoweredGenericFormal>>,
    > {
        Ok(ContextualSelectedRead::Unknown)
    }
    fn declared_arguments(
        &mut self,
        _slot: super::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<
        ContextualSelectedRead<Vec<super::typed_facts::LoweredDeclaredTypeArgument>>,
    > {
        Ok(ContextualSelectedRead::Unknown)
    }
    fn parent_edges(
        &mut self,
        _owner: super::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<
        ContextualSelectedRead<Vec<super::typed_facts::LoweredSupertypeProperty>>,
    > {
        Ok(ContextualSelectedRead::Unknown)
    }
    fn members(
        &mut self,
        _owner: super::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<
        ContextualSelectedRead<Vec<super::typed_facts::LoweredMemberOwnerProperty>>,
    > {
        Ok(ContextualSelectedRead::Unknown)
    }
    fn signatures(
        &mut self,
        _definition: super::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<
        ContextualSelectedRead<Vec<super::typed_facts::LoweredCallableSignatureProperty>>,
    > {
        Ok(ContextualSelectedRead::Unknown)
    }
    fn declared_types(
        &mut self,
        _slot: super::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<ContextualSelectedRead<Vec<ContextualDeclaredType>>>
    {
        Ok(ContextualSelectedRead::Unknown)
    }
    fn head_source(&mut self) -> &mut dyn SelectedTypeHeadSource;
    fn external_identities(
        &mut self,
        boundary: super::SemanticId,
    ) -> brokk_bifrost_store_api::error::Result<Option<Vec<super::SemanticId>>>;
}

pub struct ContextualFunctionTypeRequest<'a> {
    pub target: super::SemanticId,
    pub formal: super::SemanticId,
    pub written: super::SemanticId,
    pub owners: &'a [super::SemanticId],
}

pub enum ContextualFunctionTypeRead {
    Cancelled,
    Unknown,
    Shape(Vec<super::fact_source::FormalFunctionShapeType>),
}

/// Operation-owned namespace classification; implementations retain only bounded
/// exact-read memos for the lifetime of the selected typed source.
pub trait NamespaceDefinitionClassifier {
    fn definitions(
        &self,
        selection: &dyn crate::inventory::SelectedMountInventory,
        definitions: &[super::SemanticId],
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Vec<super::SemanticId>>;
}

pub type NamespaceDefinitionProvider = fn() -> Box<dyn NamespaceDefinitionClassifier>;

unsafe extern "Rust" {
    // Defined by the store from its language registry, including query-local
    // neutral fixture overlays in tests.
    safe fn __brokk_bifrost_resolution_language_hooks_v1(
        language: Language,
    ) -> Option<&'static dyn StoreLanguageSupport>;
}

// The crate's own test binary links no store registry. Tests that name no
// fixture resolve every language with the neutral fixture hooks.
#[cfg(test)]
mod test_registry {
    use super::*;

    #[unsafe(no_mangle)]
    fn __brokk_bifrost_resolution_language_hooks_v1(
        language: Language,
    ) -> Option<&'static dyn StoreLanguageSupport> {
        let index = Language::ANALYZABLE
            .iter()
            .position(|entry| *entry == language)?;
        static TABLE: std::sync::OnceLock<crate::language_support::StoreLanguageTable> =
            std::sync::OnceLock::new();
        TABLE.get_or_init(crate::language_support::test_fixture::precedence_fixture_supports)[index]
    }
}

/// Capabilities of a registered language.
#[doc(hidden)]
pub fn language_hooks(language: Language) -> Option<&'static dyn StoreLanguageSupport> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(hooks) = fixture_overlay::overlay(language) {
        return Some(hooks);
    }
    __brokk_bifrost_resolution_language_hooks_v1(language)
}

/// The default `selected_wrapper_payload`: no head is a wrapper, and every
/// boundary keeps one empty unprojected path with unrecorded coverage.
#[doc(hidden)]
pub fn default_selected_wrapper_payload(
    boundaries: &[crate::resolution::SemanticId],
) -> Option<Vec<SelectedWrapperBoundary>> {
    Some(
        boundaries
            .iter()
            .map(|&semantic| SelectedWrapperBoundary {
                coverage: SelectedExternalRouteCoverage::Unrecorded,
                semantic,
                canonical_proven_paths: Vec::new(),
                paths: vec![SelectedWrapperPath {
                    path: Vec::new(),
                    projection: None,
                }],
            })
            .collect(),
    )
}

/// The default `type_component_projection`: element, key and value component
/// transfers over a non-indirected operand.
#[doc(hidden)]
pub fn default_type_component_projection(
    transfer: brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeTransferKind,
    constructor: Option<
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionTypeConstructorKind,
    >,
    operand: crate::resolution::ResolutionSlotValue,
) -> Option<TypeComponentProjection> {
    use brokk_bifrost_core::analyzer::resolution_facts::{
        ResolutionTypeComponentKind as Component, ResolutionTypeConstructorKind as Constructor,
        ResolutionTypeTransferKind as Transfer,
    };
    if operand.ty().indirection() != 0 {
        return None;
    }
    let kind = match (transfer, constructor) {
        (
            Transfer::ComponentValue,
            Some(
                Constructor::Array
                | Constructor::Slice
                | Constructor::Sequence
                | Constructor::Channel
                | Constructor::ChannelBoth
                | Constructor::ChannelSend
                | Constructor::ChannelReceive,
            ),
        )
        | (
            Transfer::ComponentKey,
            Some(
                Constructor::Channel
                | Constructor::ChannelBoth
                | Constructor::ChannelSend
                | Constructor::ChannelReceive,
            ),
        ) => Component::Element,
        (Transfer::ComponentElement | Transfer::ComponentKey | Transfer::ComponentValue, _) => {
            transfer.component_kind().expect("component transfer")
        }
        _ => return None,
    };
    Some(TypeComponentProjection {
        selection: TypeComponentSelection::Component(kind),
        addressable: None,
    })
}

/// Resolve hook support, distinguishing an absent language from default hooks.
#[doc(hidden)]
pub fn language_hooks_for_hook(
    language: Language,
    hook: &str,
) -> Option<&'static dyn StoreLanguageSupport> {
    if language == Language::None {
        return None;
    }
    Some(
        language_hooks(language)
            .unwrap_or_else(|| panic!("unregistered language {language:?} for hook {hook}")),
    )
}

/// Solver test fixtures, excluded from the production API boundary.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod fixture_overlay {
    use super::{Language, StoreLanguageSupport};
    use std::cell::RefCell;
    type Table = Vec<(Language, &'static dyn StoreLanguageSupport)>;
    thread_local! { static OVERLAYS: RefCell<Vec<Table>> = const { RefCell::new(Vec::new()) }; }
    pub struct Guard {
        depth: usize,
        _thread: std::marker::PhantomData<std::rc::Rc<()>>,
    }
    pub fn push(table: Table) -> Guard {
        let depth = OVERLAYS.with(|overlays| {
            let mut overlays = overlays.borrow_mut();
            overlays.push(table);
            overlays.len()
        });
        Guard {
            depth,
            _thread: std::marker::PhantomData,
        }
    }
    pub fn overlay(language: Language) -> Option<&'static dyn StoreLanguageSupport> {
        OVERLAYS.with(|overlays| {
            overlays.borrow().iter().rev().find_map(|table| {
                table
                    .iter()
                    .find_map(|&(entry, hooks)| (entry == language).then_some(hooks))
            })
        })
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            OVERLAYS.with(|overlays| {
                let mut overlays = overlays.borrow_mut();
                assert_eq!(overlays.len(), self.depth);
                overlays.pop().expect("live fixture overlay");
            });
        }
    }
}

/// What a language means by a type name written where a call is expected
/// (`Client(host)`). This is the one language input to the shared rule that
/// lets a callee lookup land on a type: the lookup also searches the Type
/// namespace, and the answer's types are interpreted through this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum TypeInCallPosition {
    /// A type is not callable (Java, Rust): the call names only callables.
    Nothing,
    /// The call is a conversion to the type (Go): the type itself is the
    /// answer, and no callable signature is involved.
    Conversion,
    /// The call invokes a constructor of the type (Kotlin): the answer's
    /// type targets are replaced by the type's constructor members.
    Constructors,
    /// The call applies the type's `apply` members (Scala): `Client(host)` is
    /// `Client.apply(host)`. An object target is replaced by its `apply`
    /// members, a class target by its companion's `apply` members, or by its
    /// constructors when the companion declares no `apply`.
    ApplyMembers,
}

/// What a registered language means by a type name in call position.
pub fn type_in_call_position(language: Language) -> TypeInCallPosition {
    language_hooks_for_hook(language, "type_in_call_position")
        .map_or(TypeInCallPosition::Nothing, |hooks| {
            hooks.type_in_call_position()
        })
}
