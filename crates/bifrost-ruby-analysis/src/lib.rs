pub mod analyzer {
    pub mod ruby;
    pub use ruby::dependency_evidence::{
        GemVersion, RUBY_TOOLCHAIN_ECOSYSTEM, RUBYGEMS_ECOSYSTEM, RubyVersionRange,
        ruby_bundle_project, ruby_dependency_version_matches,
    };
    pub use ruby::{
        RubyAnalyzer, RubyDependencyPackAdapter, resolve_ruby_semantic_pack_dependencies,
    };
    pub mod usages {
        pub mod get_definition {
            pub mod ruby;
        }
        pub mod get_type {
            pub(crate) use ruby::resolve_ruby_type_bounded;
            pub mod ruby;
        }
        pub mod ruby_graph;
    }
}

pub use analyzer::ruby::{
    RubyAnalyzer, RubyDependencyPackAdapter, RubyGemArchivePackProducer, RubySupport,
    resolve_ruby_semantic_pack_dependencies,
};
pub use analyzer::usages::ruby_graph::RubyUsageGraphStrategy;

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_supports_v1()
-> &'static brokk_bifrost_analysis::analyzer::languages::LanguageTable {
    use brokk_bifrost_analysis::analyzer::languages::{LanguageSupport, LanguageTable};
    use std::sync::OnceLock;

    static TABLE: OnceLock<LanguageTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        LanguageTable::partial_for_tests(vec![&RubySupport as &dyn LanguageSupport])
    })
}

#[cfg(test)]
pub use brokk_bifrost_analysis::inline_project;

pub use analyzer::ruby::{RubyCallResultUseIndex, ruby_declared_scalar_types};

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
        Language::Ruby => Some(&brokk_bifrost_ruby::RubyKnowledge),
        Language::None => None,
        other => panic!(
            "standalone test registry for brokk-bifrost-ruby-analysis does not register language knowledge for {other:?}"
        ),
    }
}
