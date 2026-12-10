//! Storage-independent resolution engine for Bifrost.

pub use brokk_bifrost_resolution_api::*;

#[allow(dead_code, unused_imports)]
pub mod resolution;
#[doc(hidden)]
pub mod solver_operation;

pub mod language_support {
    pub use brokk_bifrost_resolution_api::language_support::*;
    include!("language_fixture.rs");
}

// Only the standalone unit-test executable supplies this partial registry.
#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_knowledge_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge> {
    use brokk_bifrost_core::analyzer::Language;
    match language {
        Language::Rust => Some(&brokk_bifrost_rust::RustKnowledge),
        Language::Python => Some(&brokk_bifrost_python::PythonKnowledge),
        Language::Go => Some(&brokk_bifrost_go::GoKnowledge),
        Language::Java => Some(&brokk_bifrost_jvm::JavaKnowledge),
        Language::Kotlin => Some(&brokk_bifrost_jvm::KotlinKnowledge),
        Language::Scala => Some(&brokk_bifrost_jvm::ScalaKnowledge),
        Language::None => None,
        other => panic!(
            "standalone test registry for brokk-bifrost-resolution does not register language knowledge for {other:?}"
        ),
    }
}

// The standalone unit-test executable links brokk-bifrost-resolution-api,
// whose objects reference these store seams, and no store. MSVC fails the link
// on those references even though no test reaches them (LNK2019).
#[cfg(test)]
mod standalone_store_seams {
    #[unsafe(no_mangle)]
    extern "C" fn __brokk_bifrost_store_backend_v1(
        _expected_contract: *const std::sync::atomic::AtomicU8,
    ) -> *const () {
        unreachable!("brokk-bifrost-resolution unit tests link no store backend")
    }

    #[unsafe(no_mangle)]
    fn __brokk_bifrost_store_jvm_external_projection_identity_v1() -> [u8; 32] {
        unreachable!("brokk-bifrost-resolution unit tests link no JVM external projection")
    }
}
