pub mod analyzer {
    pub mod python;
    pub use python::packaging as python_packaging;
    pub use python::runtime_artifact as python_runtime_artifact;
    pub use python::{
        PythonAnalyzer, PythonImportBinding,
        external::{
            PythonArtifactPackProducer, PythonDependencyPackAdapter,
            resolve_python_semantic_pack_dependencies,
        },
        python_builtin_exception_is_subclass, python_builtin_exception_name,
    };

    pub mod usages {
        pub mod get_definition {
            pub mod python;
        }
        pub mod get_type {
            pub mod python;
        }
        pub mod python_graph;
    }
}

pub use analyzer::python::*;

pub use analyzer::usages::python_graph::PythonExportUsageGraphStrategy;
pub use analyzer::{
    PythonArtifactPackProducer, PythonDependencyPackAdapter, python_packaging,
    python_runtime_artifact, resolve_python_semantic_pack_dependencies,
};

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_supports_v1()
-> &'static brokk_bifrost_analysis::analyzer::languages::LanguageTable {
    use brokk_bifrost_analysis::analyzer::languages::{LanguageSupport, LanguageTable};
    use std::sync::OnceLock;
    static TABLE: OnceLock<LanguageTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        LanguageTable::partial_for_tests(vec![&PythonSupport as &dyn LanguageSupport])
    })
}
#[cfg(test)]
pub use brokk_bifrost_analysis::inline_project;
#[cfg(test)]
mod refusing_project;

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
        Language::Python => Some(&brokk_bifrost_python::PythonKnowledge),
        Language::None => None,
        other => panic!(
            "standalone test registry for brokk-bifrost-python-analysis does not register language knowledge for {other:?}"
        ),
    }
}

#[cfg(test)]
fn prepare_python_workspace_for_test(
    workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
) {
    let token = brokk_bifrost_analysis::CancellationToken::new();
    let outcome = workspace
        .ensure_resolution_for_languages(
            &[brokk_bifrost_core::analyzer::Language::Python],
            &token,
            &token,
        )
        .unwrap();
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{outcome:?}"
    );
}

#[cfg(test)]
fn prepare_python_analyzer_for_test(analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer) {
    let token = brokk_bifrost_analysis::CancellationToken::new();
    let outcome = analyzer.ensure_resolution_for_tool(&token, &token).unwrap();
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{outcome:?}"
    );
}
