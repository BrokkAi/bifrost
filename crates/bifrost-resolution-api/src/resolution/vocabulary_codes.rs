//! Persisted integer codes of the resolution vocabularies, shared by lowering
//! (which stamps them on candidate origins) and the store's row encoders.

use crate::resolution::LoweredSemanticRole;
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::resolution_facts::{
    ALL_RESOLUTION_SITE_KINDS, ResolutionSiteKind,
};

/// The integer code of one enumeration value: its declaration position in the
/// vocabulary that owns it. One rule for every enumeration, so nothing here
/// invents a numbering of its own.
#[doc(hidden)]
pub fn code<T: PartialEq + Copy>(all: &[T], value: T) -> i64 {
    let index = all
        .iter()
        .position(|candidate| *candidate == value)
        .expect("an enumeration value belongs to its own vocabulary");
    i64::try_from(index).expect("a vocabulary position fits an integer")
}

pub fn site_kind_code(kind: ResolutionSiteKind) -> i64 {
    code(ALL_RESOLUTION_SITE_KINDS, kind)
}

/// `0` a reference, `1` a definition.
#[doc(hidden)]
pub const fn semantic_role_code(role: LoweredSemanticRole) -> i64 {
    match role {
        LoweredSemanticRole::Reference => 0,
        LoweredSemanticRole::Definition => 1,
    }
}

/// A single applicability rule for canonical family and count encodings.
pub fn resolution_family_applies(language: Language, family: &str) -> bool {
    match family {
        "reference_package_contexts" => language == Language::Scala,
        "binary_operations" => matches!(language, Language::Rust | Language::Kotlin),
        "structural_trait_impls" | "rust_impl_declarations" => language == Language::Rust,
        "csharp_friend_attributes" => language == Language::CSharp,
        "reference_execution_contexts" => language == Language::Java,
        _ => true,
    }
}
