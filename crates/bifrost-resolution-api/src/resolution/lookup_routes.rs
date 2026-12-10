//! Language-policy lookup routes for structurally selected references.

use brokk_bifrost_core::analyzer::{Language, resolution_facts::ResolutionNamespace};

#[doc(hidden)]
pub fn lookup_routes(namespace: ResolutionNamespace) -> &'static [(u32, ResolutionNamespace)] {
    match namespace {
        ResolutionNamespace::TypeOrValue => &[
            (0, ResolutionNamespace::Value),
            (1, ResolutionNamespace::Type),
        ],
        ResolutionNamespace::Type => &[(0, ResolutionNamespace::Type)],
        ResolutionNamespace::Value => &[(0, ResolutionNamespace::Value)],
        ResolutionNamespace::Callable => &[(0, ResolutionNamespace::Callable)],
        ResolutionNamespace::Constructor => &[(0, ResolutionNamespace::Constructor)],
        ResolutionNamespace::Macro => &[(0, ResolutionNamespace::Macro)],
        ResolutionNamespace::Constant => &[(0, ResolutionNamespace::Constant)],
        ResolutionNamespace::Package => &[(0, ResolutionNamespace::Package)],
    }
}

/// The lookups an unqualified lexical reference makes. A callee in a language
/// whose types can be called also searches the Type namespace: the lookup that
/// lands on a type is interpreted by `type_in_call_position` when the call is
/// resolved.
#[doc(hidden)]
pub fn lexical_lookup_routes(
    language: Language,
    namespace: ResolutionNamespace,
) -> &'static [(u32, ResolutionNamespace)] {
    if namespace == ResolutionNamespace::Callable
        && super::language_hooks::type_in_call_position(language)
            == super::language_hooks::TypeInCallPosition::Constructors
    {
        &[
            (0, ResolutionNamespace::Callable),
            (1, ResolutionNamespace::Type),
        ]
    } else {
        lookup_routes(namespace)
    }
}
