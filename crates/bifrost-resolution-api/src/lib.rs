//! Storage-independent resolution contracts for Bifrost.
//!
//! Both `brokk-bifrost-store` and `brokk-bifrost-analysis` consume this engine.
//! The crate boundary keeps `brokk-bifrost-store-api` small; the engine has no
//! SQL and no dependency on the store.

pub mod graph_stage;
pub mod inventory;
pub mod operation;

// Preserve the resolution module lint policy from its engine declaration.
#[allow(dead_code, unused_imports)]
pub mod resolution;
#[doc(hidden)]
pub mod span_index;

pub mod active_models;
pub mod model_catalog;
pub mod model_provenance;
pub mod semantic_composition;

pub mod paired_view;
pub mod store_api;

pub mod backend;
pub mod prepared_publication;

pub mod store_residual_api;

pub mod store_active_models;
pub mod store_csharp_api;
pub mod store_declaration_api;
pub mod store_dependency_evidence_api;
pub mod store_jvm_python_api;
pub mod store_relational_api;
pub mod store_rust_go_api;
pub mod store_rust_go_types;

pub mod csharp_compilation;
pub mod declaration_placements;
pub mod language_support;
pub mod workspace_inputs;

pub mod cache_budget;

pub mod jvm_external_inventory;

pub mod maven;
pub mod maven_xml;

// The standalone unit-test executable links brokk-bifrost-semantic, whose
// objects reference this registry seam, and no language registry. MSVC fails
// the link on that reference even though no test reaches it (LNK2019).
#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_knowledge_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge> {
    use brokk_bifrost_core::analyzer::Language;
    match language {
        Language::None => None,
        other => panic!(
            "standalone test registry for brokk-bifrost-resolution-api does not register language knowledge for {other:?}"
        ),
    }
}
