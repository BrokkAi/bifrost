//! SQLite-backed analyzer store and resolution support for Bifrost.

pub use brokk_bifrost_core::*;
pub mod analyzer {
    pub use brokk_bifrost_core::analyzer::definition_lookup::sort_units;
    pub use brokk_bifrost_core::analyzer::*;
    pub use brokk_bifrost_core::analyzer::{
        capabilities::*, config::*, fq_name::*, model::*, parsed_file::*, project::*,
        query_token::*,
    };
    pub use brokk_bifrost_semantic::analyzer::semantic;
    pub use semantic::{content_identity, digest, invalidation, topology};
    pub mod semantic_model {
        pub use crate::analyzer::store::{active_models::*, model_catalog::*};
        pub use brokk_bifrost_semantic_model::analyzer::semantic_model::*;
        pub mod runtime {
            pub use crate::analyzer::store::active_models::*;
            pub use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::*;
        }
    }
    pub mod structural {
        pub use brokk_bifrost_core::analyzer::structural::resolution::*;
        pub use brokk_bifrost_core::analyzer::structural::*;
    }
    pub mod read_ledger;
    pub use brokk_bifrost_resolution::graph_stage;
    pub use brokk_bifrost_resolution::inventory;
    pub use brokk_bifrost_resolution::operation;
    pub use brokk_bifrost_resolution::resolution;
    pub use brokk_bifrost_resolution::span_index;
    pub mod store;
}

pub use brokk_bifrost_resolution::operation::{
    JvmSelectedOperation, JvmSelectedOperationExt, PythonSelectedOperation,
    PythonSelectedOperationExt, RustSelectedOperation, RustSelectedOperationExt, SelectedOperation,
    SelectedOperationExt,
};

#[doc(hidden)]
pub use brokk_bifrost_resolution::operation::go::{GoSelectedOperation, GoSelectedOperationExt};

pub use brokk_bifrost_resolution::store_api::{AnalyzerStoreApi, FullSelectedOperation};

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
        Language::Cpp => Some(&brokk_bifrost_cpp::CppKnowledge),
        Language::CSharp => Some(&brokk_bifrost_csharp::CSharpKnowledge),
        Language::Ruby => Some(&brokk_bifrost_ruby::RubyKnowledge),
        Language::Php => Some(&brokk_bifrost_php::PhpKnowledge),
        Language::Go => Some(&brokk_bifrost_go::GoKnowledge),
        Language::JavaScript => Some(&brokk_bifrost_js_ts::JavascriptKnowledge),
        Language::TypeScript => Some(&brokk_bifrost_js_ts::TypescriptKnowledge),
        Language::Java => Some(&brokk_bifrost_jvm::JavaKnowledge),
        Language::Kotlin => Some(&brokk_bifrost_jvm::KotlinKnowledge),
        Language::Scala => Some(&brokk_bifrost_jvm::ScalaKnowledge),
        Language::None => None,
    }
}
