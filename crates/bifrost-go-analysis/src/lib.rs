pub mod analyzer {
    pub mod go;

    #[cfg(test)]
    pub(crate) fn prepared_go_test_syntax(
        source: &str,
        tree: tree_sitter::Tree,
    ) -> brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree {
        use std::sync::Arc;

        use brokk_bifrost_core::analyzer::model::{Language, LanguageDialect};
        use brokk_bifrost_core::analyzer::prepared_syntax::{
            PreparedSourceOrigin, PreparedSyntaxSource, PreparedSyntaxTree,
        };

        PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::<str>::from(source)),
            tree,
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            LanguageDialect::Standard(Language::Go),
            PreparedSourceOrigin::Disk,
        )
    }

    pub use go::GoArtifactCallableTarget;
    pub use go::build_evidence::{
        GO_MODULE_ECOSYSTEM, GO_TOOLCHAIN_ECOSYSTEM, GoBuildSnapshot, GoToolchainVersion,
        GoVersion, GoVersionRange, collect_go_build_evidence, go_build_project, go_build_workspace,
        go_dependency_version_matches,
    };
    #[cfg(any(test, feature = "test-support"))]
    pub use go::native_call_relations::{GoNativeCallRelations, go_native_incoming_calls};
    #[cfg(any(test, feature = "test-support"))]
    pub use go::native_rename::{GoNativeRenameProvider, go_native_rename};
    #[cfg(any(test, feature = "test-support"))]
    pub use go::native_usages::GoNativeUsageStrategy;
    #[cfg(any(test, feature = "test-support"))]
    pub use go::persist_live_go_sources_for_test;
    #[cfg(any(test, feature = "test-support"))]
    pub use go::selected_reverse::{
        GoNativeSelectedInverseProvider, GoNativeSelectedReferenceIndex, GoSelectedReverseOutcome,
        go_selected_inverse_for,
    };
    pub use go::{
        GoAggregateOperand, GoAggregateSourceBinding, GoAnalyzer,
        GoAnonymousCallableIdentityBindingError, GoBoundAnonymousCallableIdentity,
        GoCallableCaptureBindingError, GoCaptureSlot, GoCaptureSlotPlan,
        GoCatalogAnonymousCallableBindingError, GoDeclaredTypeShape, GoDeclaredTypeUnknown,
        GoDependencyPackAdapter, GoExternalField, GoExternalFieldGap, GoExternalFieldMemory,
        GoExternalFieldQuery, GoFieldReplayRoute, GoFunctionParameterShape, GoFunctionTypeShape,
        GoMaterializedAnonymousCallable, GoModulePackProducer, GoOuterTypeShape, GoPinnedPackage,
        GoReceiverOwnerUnknown, GoReceiverTypeOwner, GoSourceAnchor, GoSourceByteRange,
        GoSourceDeclarationIdentity, GoSourceDeclarationKind, GoSourceIdentityAnalysis,
        GoSourceIdentityGap, GoSourceIdentityGapKind, GoSourceName, GoSourceTypeNode,
        GoStructFieldIdentity, analyze_go_package_source_identities,
        bind_catalog_go_anonymous_callable_target, bind_go_aggregate_operand_source,
        bind_go_anonymous_callable_identity, bind_go_external_field_source,
        go_aggregate_object_is_singleton, go_failure_handler_body_shapes,
        materialize_go_anonymous_callable, observe_go_aggregate_object, resolve_go_external_field,
        resolve_go_semantic_pack_dependencies,
    };
    pub use go::{GoCallResultUseIndex, go_call_result_use};
    pub use go::{go_explicit_binding_type_identity, go_selected_callable_result_type_identities};
    pub use go::{
        go_native_error_bound_function_value_obligations,
        go_native_error_function_value_obligations, go_native_error_result_obligation,
        go_native_obligation_exclusion, reference_assertion_payload_type_is_exact,
        workspace_reference_assertion_accepts_payload,
    };

    pub mod usages {
        pub mod get_definition {
            pub mod go;
        }
    }
}

pub use analyzer::go::*;
#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_supports_v1()
-> &'static brokk_bifrost_analysis::analyzer::languages::LanguageTable {
    use brokk_bifrost_analysis::analyzer::languages::{LanguageSupport, LanguageTable};
    use std::sync::OnceLock;

    static TABLE: OnceLock<LanguageTable> = OnceLock::new();
    TABLE.get_or_init(|| LanguageTable::partial_for_tests(vec![&GoSupport as &dyn LanguageSupport]))
}

#[cfg(test)]
pub use brokk_bifrost_analysis::inline_project;

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_store_language_supports_v1()
-> &'static brokk_bifrost_store::analyzer::store::StoreLanguageTable {
    static TABLE: std::sync::OnceLock<brokk_bifrost_store::analyzer::store::StoreLanguageTable> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| __brokk_bifrost_language_supports_v1().store_supports())
}

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_solver_language_hooks_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<
    &'static dyn brokk_bifrost_resolution::resolution::solver_language_hooks::SolverLanguageHooks,
> {
    match language {
        brokk_bifrost_core::analyzer::Language::Go => Some(&GoSupport),
        _ => None,
    }
}

// Only the standalone unit-test executable supplies this partial registry.
#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_knowledge_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge> {
    use brokk_bifrost_core::analyzer::Language;
    match language {
        Language::Go => Some(&brokk_bifrost_go::GoKnowledge),
        Language::Java => Some(&brokk_bifrost_jvm::JavaKnowledge),
        Language::Kotlin => Some(&brokk_bifrost_jvm::KotlinKnowledge),
        Language::Scala => Some(&brokk_bifrost_jvm::ScalaKnowledge),
        Language::None => None,
        other => panic!(
            "standalone test registry for brokk-bifrost-go-analysis does not register language knowledge for {other:?}"
        ),
    }
}

#[cfg(test)]
mod registration_tests;
