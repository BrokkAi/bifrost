pub mod analyzer {
    pub use brokk_bifrost_analysis::analyzer::*;
    pub(crate) use rust::crate_identity::RustOverlayCrates;
    pub use rust::rust_is_field_declaration_name;
    #[cfg(any(test, feature = "test-support"))]
    pub use rust::selected_reverse::{
        RustSelectedReverseOutcome, RustSelectedReverseQueries, with_rust_selected_reverse_queries,
    };
    pub use rust::{
        CARGO_LOCK_ASSOCIATIONS, RUST_TOOLCHAIN_ECOSYSTEM, RustAnalyzer, RustDependencyPackAdapter,
        RustReferenceContext, RustReferenceNamespace, RustdocJsonPackProducer,
        acquire_rust_file_dependency_evidence,
        failure_handlers::{
            RustFailureIdentities, rust_failure_handler_body_shapes,
            rust_failure_handler_identities,
        },
        macro_binding_access::{
            MacroDefinitionInventory, RustMacroBindingAccess, rust_macro_binding_access,
        },
        resolve_rust_semantic_pack_dependencies, rust_declaration_is_enum_variant,
        rust_declaration_matches_reference_namespace, rust_file_dependency_evidence,
        rust_reference_namespace,
    };
    pub use rust::{RustCallResultUseIndex, rust_call_result_use};
    pub use rust::{
        RustNativeObligationProof, rust_call_is_standard_drop, rust_native_result_obligation,
    };
    #[cfg(any(test, feature = "test-support"))]
    pub use rust::{
        reset_rust_tree_parse_counters_for_test, rust_scope_index_build_count_for_test,
        rust_tree_parse_count_for_test, rust_tree_parse_request_count_for_test,
        rust_tree_parsed_bytes_for_test,
    };

    pub mod rust;
    pub mod semantic {
        pub use brokk_bifrost_analysis::analyzer::semantic::*;
        pub mod workspace_oracle {
            pub use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::*;
            pub mod rust;
        }
    }
    pub mod usages {
        pub use brokk_bifrost_analysis::analyzer::usages::*;
        pub mod get_definition {
            pub use brokk_bifrost_analysis::analyzer::usages::get_definition::*;
            pub mod rust;
        }
    }
}

pub use analyzer::rust::*;
pub use analyzer::semantic::workspace_oracle::rust::*;
pub use brokk_bifrost_analysis::{CancellationToken, cancellation, hash, path_utils, profiling};

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_supports_v1()
-> &'static brokk_bifrost_analysis::analyzer::languages::LanguageTable {
    use brokk_bifrost_analysis::analyzer::languages::{LanguageSupport, LanguageTable};
    use std::sync::OnceLock;

    static TABLE: OnceLock<LanguageTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        LanguageTable::partial_for_tests(vec![&RustSupport as &dyn LanguageSupport])
    })
}

#[cfg(test)]
pub use brokk_bifrost_analysis::inline_project;

pub use brokk_bifrost_analysis::analyzer::{
    RustAnalyzerConfig, RustDependencyApiEvidence, RustPackageApiArtifact, RustSelectedTarget,
};

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support;

#[cfg(test)]
#[global_allocator]
static HEAP_PIN_ALLOCATOR:
    brokk_bifrost_store::analyzer::store::resolution_operation::heap_pin::HeapPinAllocator =
    brokk_bifrost_store::analyzer::store::resolution_operation::heap_pin::HeapPinAllocator;

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_store_language_supports_v1()
-> &'static brokk_bifrost_store::analyzer::store::StoreLanguageTable {
    static TABLE: std::sync::OnceLock<brokk_bifrost_store::analyzer::store::StoreLanguageTable> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| __brokk_bifrost_language_supports_v1().store_supports())
}

#[cfg(test)]
/// Serializes unit tests in this crate that assert exact request-memo hit counts
/// (keyed by process-global `analyzer_input_epoch()`) against tests that advance
/// `analyzer_input_epoch()` directly or by replacing/invalidating an analyzer's
/// active semantic model snapshot, preventing in-process flakes under `cargo test --lib`.
pub(crate) static ANALYZER_INPUT_EPOCH_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod registration_tests;

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_solver_language_hooks_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<
    &'static dyn brokk_bifrost_resolution::resolution::solver_language_hooks::SolverLanguageHooks,
> {
    let _ = language;
    None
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
        Language::None => None,
        other => panic!(
            "standalone test registry for brokk-bifrost-rust-analysis does not register language knowledge for {other:?}"
        ),
    }
}
