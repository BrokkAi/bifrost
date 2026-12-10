//! Link-time assembly of the complete language implementation table.

use brokk_bifrost_analysis::analyzer::languages::{LanguageSupport, LanguageTable};
use brokk_bifrost_cpp_analysis::CppSupport;
use brokk_bifrost_csharp_analysis::CSharpSupport;
use brokk_bifrost_go_analysis::GoSupport;
use brokk_bifrost_js_ts_analysis::{JavascriptSupport, TypescriptSupport};
use brokk_bifrost_jvm_analysis::{JavaSupport, KotlinSupport, ScalaSupport};
use brokk_bifrost_php_analysis::PhpSupport;
use brokk_bifrost_python_analysis::PythonSupport;
use brokk_bifrost_ruby_analysis::RubySupport;
use brokk_bifrost_rust_analysis::RustSupport;
use std::sync::OnceLock;

#[unsafe(no_mangle)]
fn __brokk_bifrost_language_supports_v1() -> &'static LanguageTable {
    static TABLE: OnceLock<LanguageTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        LanguageTable::complete(vec![
            &JavaSupport as &dyn LanguageSupport,
            &KotlinSupport,
            &ScalaSupport,
            &CSharpSupport as &dyn LanguageSupport,
            &GoSupport as &dyn LanguageSupport,
            &RustSupport as &dyn LanguageSupport,
            &PhpSupport as &dyn LanguageSupport,
            &CppSupport as &dyn LanguageSupport,
            &PythonSupport as &dyn LanguageSupport,
            &RubySupport as &dyn LanguageSupport,
            &JavascriptSupport as &dyn LanguageSupport,
            &TypescriptSupport as &dyn LanguageSupport,
        ])
    })
}

#[unsafe(no_mangle)]
fn __brokk_bifrost_store_language_supports_v1()
-> &'static brokk_bifrost_analysis::analyzer::store::StoreLanguageTable {
    static TABLE: std::sync::OnceLock<brokk_bifrost_analysis::analyzer::store::StoreLanguageTable> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| __brokk_bifrost_language_supports_v1().store_supports())
}

/// Static language knowledge without constructing the analyzer table.
#[unsafe(no_mangle)]
pub fn __brokk_bifrost_language_knowledge_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge> {
    use brokk_bifrost_core::analyzer::Language;
    match language {
        Language::None => None,
        Language::Rust => Some(RustSupport.knowledge()),
        Language::Python => Some(PythonSupport.knowledge()),
        Language::Cpp => Some(CppSupport.knowledge()),
        Language::CSharp => Some(CSharpSupport.knowledge()),
        Language::Ruby => Some(RubySupport.knowledge()),
        Language::Php => Some(PhpSupport.knowledge()),
        Language::Go => Some(GoSupport.knowledge()),
        Language::JavaScript => Some(JavascriptSupport.knowledge()),
        Language::TypeScript => Some(TypescriptSupport.knowledge()),
        Language::Java => Some(JavaSupport.knowledge()),
        Language::Kotlin => Some(KotlinSupport.knowledge()),
        Language::Scala => Some(ScalaSupport.knowledge()),
    }
}

#[unsafe(no_mangle)]
fn __brokk_bifrost_solver_language_hooks_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<
    &'static dyn brokk_bifrost_resolution::resolution::solver_language_hooks::SolverLanguageHooks,
> {
    match language {
        brokk_bifrost_core::analyzer::Language::Go => Some(&GoSupport),
        brokk_bifrost_core::analyzer::Language::Java => Some(&JavaSupport),
        brokk_bifrost_core::analyzer::Language::Kotlin => Some(&KotlinSupport),
        brokk_bifrost_core::analyzer::Language::Scala => Some(&ScalaSupport),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn language_knowledge_matches_semantic_static_rules() {
        use brokk_bifrost_core::analyzer::Language;
        for language in [
            Language::None,
            Language::Rust,
            Language::Python,
            Language::Cpp,
            Language::CSharp,
            Language::Ruby,
            Language::Php,
            Language::Go,
            Language::JavaScript,
            Language::TypeScript,
            Language::Java,
            Language::Kotlin,
            Language::Scala,
        ] {
            let actual =
                brokk_bifrost_analysis::analyzer::semantic::languages::language_knowledge(language);
            let expected = brokk_bifrost_analysis::analyzer::languages::language_support(language)
                .map(|support| support.knowledge());
            match (actual, expected) {
                (Some(actual), Some(expected)) => {
                    assert_eq!(actual.language(), language);
                    assert_eq!(actual.language(), expected.language(), "{language:?}");
                    assert_eq!(
                        actual.external_declaration_languages(),
                        expected.external_declaration_languages(),
                        "{language:?}"
                    );
                    assert_eq!(
                        actual.models_compose_from_catalog_rows(),
                        expected.models_compose_from_catalog_rows(),
                        "{language:?}"
                    );
                    assert_eq!(
                        actual.package_separator(),
                        expected.package_separator(),
                        "{language:?}"
                    );
                    assert_eq!(
                        actual.qualified_call_separator(),
                        expected.qualified_call_separator(),
                        "{language:?}"
                    );
                    assert_eq!(
                        actual.highlight_query(),
                        expected.highlight_query(),
                        "{language:?}"
                    );
                    assert_eq!(
                        actual.model_declarations_project_runtime_values(),
                        expected.model_declarations_project_runtime_values(),
                        "{language:?}"
                    );
                    assert_eq!(
                        actual.model_declarations_supply_runtime_bases(),
                        expected.model_declarations_supply_runtime_bases(),
                        "{language:?}"
                    );
                    assert_eq!(
                        actual.intrinsic_owners_use_source_member_rules(),
                        expected.intrinsic_owners_use_source_member_rules(),
                        "{language:?}"
                    );
                    assert_eq!(
                        actual.inferred_local_type_is_initializer_type(),
                        expected.inferred_local_type_is_initializer_type(),
                        "{language:?}"
                    );
                    assert_eq!(
                        actual.has_resolution_decided_applications(),
                        expected.has_resolution_decided_applications(),
                        "{language:?}"
                    );
                }
                (None, None) => {}
                _ => panic!("knowledge mismatch for {language:?}"),
            }
        }
    }

    #[test]
    fn request_owners_compose_models_from_catalog_rows() {
        use brokk_bifrost_analysis::analyzer::languages::registered_language_supports;
        use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
            CatalogOptions, SemanticPackCatalog,
        };
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
        use brokk_bifrost_core::analyzer::project::{Project, TestProject};
        use std::sync::Arc;

        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        for support in registered_language_supports() {
            let language = support.knowledge().language();
            let root = tempfile::tempdir().unwrap();
            let project: Arc<dyn Project> = Arc::new(TestProject::new(root.path(), language));
            let store =
                brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::open_ephemeral()
                    .unwrap();
            let context =
                store_context_from_store(project.as_ref(), std::sync::Arc::new(store), false);
            let delegate = support
                .build_analyzer(project, Default::default(), context, None)
                .unwrap();
            if delegate
                .analyzer()
                .request_row_reader_source(&catalog.pinned_catalog_source(
                    &brokk_bifrost_analysis::analyzer::store::cache_budget::StoreCacheBudget::new(
                        &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
                    ),
                ))
                .is_some_and(|source| !source.reads_through_activation())
            {
                assert!(
                    support.knowledge().models_compose_from_catalog_rows(),
                    "{language:?} supplies a request owner without catalog row composition"
                );
            }
        }
    }
}
