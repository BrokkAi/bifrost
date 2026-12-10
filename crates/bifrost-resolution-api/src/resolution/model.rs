//! Compatibility path for the storage-neutral resolution algebra.
use brokk_bifrost_core::analyzer::Language;
pub use brokk_bifrost_store_api::resolution::model::*;
pub use brokk_bifrost_store_api::resolution::{
    FrozenLabel, FrozenReason, ReasonLabel, SemanticLabel, UnlistedLabel,
};
/// Lower is stronger. Language-specific order is supplied here; path
/// comparison remains shared and independent of language.
pub fn binding_origin_rank(language: Language, origin: BindingOrigin) -> Option<u32> {
    crate::resolution::language_hooks::language_hooks_for_hook(language, "precedence_rules")
        .and_then(|support| support.precedence_rules().origin_rank(origin))
}
