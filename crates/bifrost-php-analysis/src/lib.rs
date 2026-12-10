pub mod analyzer {
    pub mod php;
    pub use php::dependency_evidence::{
        COMPOSER_ECOSYSTEM, ComposerVersion, ComposerVersionRange, PHP_TOOLCHAIN_ECOSYSTEM,
        composer_dependency_version_matches, composer_project,
    };
    pub use php::{
        PhpAnalyzer, PhpCallResultUseIndex, PhpDependencyPackAdapter, php_declared_scalar_types,
        resolve_php_semantic_pack_dependencies,
    };
    pub mod usages {
        pub mod get_definition {
            pub mod php;
        }
        pub mod get_type {
            pub mod php;
            pub(crate) use php::resolve_php_type_bounded;
        }
        pub mod php_graph;
    }
}
pub use analyzer::php::{
    PhpAnalyzer, PhpDependencyPackAdapter, PhpSupport, resolve_php_semantic_pack_dependencies,
};
pub use analyzer::usages::php_graph::PhpUsageGraphStrategy;
#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_supports_v1()
-> &'static brokk_bifrost_analysis::analyzer::languages::LanguageTable {
    use brokk_bifrost_analysis::analyzer::languages::{LanguageSupport, LanguageTable};
    use std::sync::OnceLock;

    static TABLE: OnceLock<LanguageTable> = OnceLock::new();
    TABLE
        .get_or_init(|| LanguageTable::partial_for_tests(vec![&PhpSupport as &dyn LanguageSupport]))
}

#[cfg(test)]
pub use brokk_bifrost_analysis::inline_project;

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_store_language_supports_v1()
-> &'static brokk_bifrost_analysis::analyzer::store::StoreLanguageTable {
    static TABLE: std::sync::OnceLock<brokk_bifrost_analysis::analyzer::store::StoreLanguageTable> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| __brokk_bifrost_language_supports_v1().store_supports())
}

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_solver_language_hooks_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::resolution::solver_language_hooks::SolverLanguageHooks>{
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
        Language::Php => Some(&brokk_bifrost_php::PhpKnowledge),
        Language::None => None,
        other => panic!(
            "standalone test registry for brokk-bifrost-php-analysis does not register language knowledge for {other:?}"
        ),
    }
}
