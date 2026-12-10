/// Operational causes carried by producer-owned derivation reason values.
/// These labels describe outcomes, never source syntax or rendered messages.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DerivationExecutionCause {
    Cancelled,
    // An operational limit stopped the work: a deadline, a fixed work limit
    // or a refused charge. This is the reporting cause. It does not say
    // whether a rerun repeats the stop, so it does not decide reuse; the
    // reuse verdict uses `ExecutionCause::BudgetRefusal` only for a typed
    // repeatable charge refusal and `ExecutionCause::Other` otherwise.
    // (A plain comment: JsonSchema would publish a doc comment as a variant
    // description and change the schema.)
    Budget,
    Snapshot,
    Provider,
}

impl DerivationExecutionCause {
    /// Unknown labels are operational until their producer's cause is audited.
    pub fn from_reason(reason: &str) -> Option<Self> {
        reason::classify_known(reason).unwrap_or(Some(Self::Provider))
    }
}

/// Producer-owned labels. One table also generates the regression inventory.
pub mod reason {
    use super::DerivationExecutionCause;
    macro_rules! reasons {
        ($($name:ident = $label:expr => $cause:expr),* $(,)?) => {
            $(pub const $name: &str = $label;)*
            pub fn classify_known(label: &str) -> Option<Option<DerivationExecutionCause>> {
                match label {
                    $($name => Some($cause),)*
                    _ => None,
                }
            }
            #[cfg(test)]
            const ALL: &[(&str, Option<DerivationExecutionCause>)] = &[$(($name, $cause)),*];
        };
    }
    // Legacy wrappers outside statement reachability still fail closed. Their
    // typed producers must carry causes rather than classify this label.
    pub const QUERY_INCOMPLETE: &str = "query_incomplete";

    reasons! {
        RUST_ROOT_BINDING_EDITION_2015 = "rust_root_binding.edition_2015" => None,
        RUST_ROOT_BINDING_EDITION_UNKNOWN = "rust_root_binding.edition_unknown" => None,
        RUST_ROOT_BINDING_CFG = "rust_root_binding.cfg" => None,
        RUST_ROOT_BINDING_KEYWORD = "rust_root_binding.keyword" => None,
        RUST_ROOT_BINDING_TOKEN_TREE = "rust_root_binding.token_tree" => None,
        RUST_ROOT_BINDING_AMBIGUOUS = "rust_root_binding.ambiguous" => None,
        RUST_ROOT_BINDING_SITE_INSIDE_ATTRIBUTE_MACRO = "rust_root_binding.site_inside_attribute_macro" => None,
        RUST_ROOT_BINDING_UNSUPPORTED = "rust_root_binding.unsupported" => None,
        JAVA_CALLER_PUBLIC_IDENTITY_MISSING = "java_caller_public_identity_missing" => Some(DerivationExecutionCause::Provider),
        JAVA_REFERENCE_EXECUTION_CONTEXT_UNKNOWN = "java_reference_execution_context_unknown" => None,
        JAVA_REFERENCE_EXECUTION_CONTEXT_CAPABILITY_ABSENT = "java_reference_execution_context_capability_absent" => Some(DerivationExecutionCause::Provider),
        JAVA_REFERENCE_EXECUTION_CONTEXT_ROW_ABSENT = "java_reference_execution_context_row_absent" => Some(DerivationExecutionCause::Snapshot),
        JAVA_REFERENCE_EXECUTION_CONTEXT_CORRUPT = "java_reference_execution_context_corrupt" => Some(DerivationExecutionCause::Provider),
        RUST_COPY_CENSUS_MISSING = "rust_copy.census_missing" => None,
        RUST_COPY_CENSUS_CORRUPT = "rust_copy.census_corrupt" => None,
        RUST_COPY_BOUNDARY_MACRO = "rust_copy.boundary_macro" => None,
        RUST_COPY_BOUNDARY_DERIVE = "rust_copy.boundary_derive" => None,
        RUST_COPY_BOUNDARY_EXPANDING_ATTRIBUTE = "rust_copy.boundary_expanding_attribute" => None,
        RUST_COPY_BOUNDARY_INTERNAL_ATTRIBUTE = "rust_copy.boundary_internal_attribute" => None,
        RUST_COPY_BOUNDARY_SYNTAX_ERROR = "rust_copy.boundary_syntax_error" => None,
        RUST_COPY_MODULE_UNIVERSE_OPEN = "rust_copy.module_universe_open" => None,
        RUST_COPY_UNRESOLVED_SUBJECT = "rust_copy.unresolved_subject" => None,
        RUST_COPY_ALIAS_SUBJECT = "rust_copy.alias_subject" => None,
        RUST_COPY_UNPAIRED_IMPL = "rust_copy.unpaired_impl" => None,
        RUST_COPY_MATCHING_TRAIT_IMPL = "rust_copy.matching_trait_impl" => None,
        RUST_COPY_PUBLICATION_INCOMPLETE = "rust_copy.publication_incomplete" => None,
        RUST_COPY_TARGET_UNAVAILABLE = "rust_copy.target_unavailable" => Some(DerivationExecutionCause::Provider),
        RUST_STD_PATH_FRONTIER_NO_VERDICT = "rust_std_path_frontier.no_verdict" => None,
        JVM_INDEX_CAPPED_ENTRIES = "jvm.index.capped_entries" => None,
        ARTIFACT_MEMBERS_LIMIT = "limit.artifact_members" => None,
        KOTLIN_CLASSIFICATION_CAPPED = "kotlin.classification_capped" => None,
        KOTLIN_CLASSIFICATION_MALFORMED = "kotlin.classification_malformed" => None,
        PREPROCESSING_PRESENT = "preprocessing_present" => None,
        MACRO_POSSIBLE = "macro_possible" => None,
        CPP_ANALYZER_UNAVAILABLE = "cpp_analyzer_unavailable" => Some(DerivationExecutionCause::Provider),
        NOT_CPP = "not_cpp" => None,
        ANCHOR_SYNTAX_MISSING = "anchor_syntax_missing" => None,
        RETURN_SEMANTICS_MISSING = "return_semantics_missing" => None,
        ASSIGNMENT_SEMANTICS_MISSING = "assignment_semantics_missing" => None,
        RESOLVED_CALL_IDENTITY_UNAVAILABLE = "resolved_call_identity_unavailable" => None,
        CALL_FUNCTION_MISSING = "call_function_missing" => None,
        RESOLVED_CALL_NAME_MISSING = "resolved_call_name_missing" => None,
        RESOLVED_CALL_IDENTITY_MISMATCH = "resolved_call_identity_mismatch" => None,
        CALL_SEMANTICS_MISSING = "call_semantics_missing" => None,
        RESOLVED_CALL_HEADER_OWNER_MISSING = "resolved_call_header_owner_missing" => None,
        CALL_ARGUMENTS_MISSING = "call_arguments_missing" => None,
        CALL_ARGUMENT_MISSING = "call_argument_missing" => None,
        CALL_ARGUMENT_UNREADABLE = "call_argument_unreadable" => None,
        CALL_ARGUMENT_ALIAS_UNKNOWN = "call_argument_alias_unknown" => None,
        CSHARP_CONDITIONAL_BRANCH_UNSEEN = "csharp_conditional_branch_unseen" => None,
        OPEN_BOUNDARY = "OpenBoundary" => Some(DerivationExecutionCause::Provider),
        JVM_EXPRESSION_PREFIX_UNPROVEN = "jvm-expression-prefix-unproven" => None,
        EXTERNAL_DECLARED_UNINDEXED = "external_declared_unindexed" => Some(DerivationExecutionCause::Provider),
        HIERARCHY_AMBIGUOUS = "hierarchy_ambiguous" => None,
        COVERAGE_INCOMPLETE = "coverage_incomplete" => None,
        PROVIDER_UNAVAILABLE = "provider_unavailable" => Some(DerivationExecutionCause::Provider),
        FORWARD_SATISFACTION_INCOMPLETE = "forward_satisfaction_incomplete" => None,
        GO_ALIAS_TERMINAL_INCOMPLETE = "alias target has no complete selected terminal" => None,
        AMBIGUOUS_MEMBER = "ambiguous_member" => None,
        AMBIGUOUS_PROCEDURE = "ambiguous_procedure" => None,
        AMBIGUOUS_STATEMENT_SPAN = "ambiguous_statement_span" => None,
        ASSESSMENT_INCOMPLETE = "assessment_incomplete" => Some(DerivationExecutionCause::Provider),
        BODY_FIELD_MISSING = "body_field_missing" => None,
        CANCELLED = "cancelled" => Some(DerivationExecutionCause::Cancelled),
        CAUGHT_TYPE_UNRESOLVED = "caught_type_unresolved" => None,
        CLEANUP_KIND_UNRECOGNIZED = "cleanup_kind_unrecognized" => None,
        CLEANUP_OUTCOME_UNPROVEN = "cleanup_outcome_unproven" => None,
        CLEANUP_SEMANTICS_UNPUBLISHED = "cleanup_semantics_unpublished" => None,
        CLEANUP_SOURCE_MAPPING_MISSING = "cleanup_source_mapping_missing" => None,
        FIXED_LIMIT = "fixed_limit" => None,
        COMPARISON_BUDGET = "comparison_budget" => Some(DerivationExecutionCause::Budget),
        CONDITION_FIELD_MISSING = "condition_field_missing" => None,
        CONTROL_BUDGET_EXHAUSTED = "control_budget_exhausted" => Some(DerivationExecutionCause::Budget),
        CONTROL_EVIDENCE_INCOMPLETE = "control_evidence_incomplete" => None,
        CONTROL_FRONTIER_INCOMPLETE = "control_frontier_incomplete" => None,
        DEFERRED_BODY = "deferred_body" => None,
        OPTIONAL_SYNTAX = "optional_syntax" => None,
        EFFECTFUL_BODY = "effectful_body" => None,
        EFFECTFUL_CONDITION = "effectful_condition" => None,
        HANDLER_IDENTITY_UNPROVEN = "handler_identity_unproven" => None,
        LEXICAL_BINDING_UNAVAILABLE = "lexical_binding_unavailable" => None,
        LEXICAL_ENVIRONMENT_INCOMPLETE = "lexical_environment_incomplete" => None,
        MEMBER_RESOLUTION_UNAVAILABLE = "member_resolution_unavailable" => None,
        MISSING_BODY = "missing_body" => None,
        MISSING_BRANCH_FIELD = "missing_branch_field" => None,
        MISSING_STATEMENT_ENTRY = "missing_statement_entry" => None,
        MISSING_TRY_BODY = "missing_try_body" => None,
        NO_ENCLOSING_PROCEDURE = "no_enclosing_procedure" => None,
        NON_LOCAL_REFERENCE = "non_local_reference" => None,
        PARTIAL_PROCEDURE = "partial_procedure" => None,
        PARTIAL_PRODUCER = "partial_producer" => None,
        PENDING_CLEANUP_STATE_BUDGET_EXHAUSTED = "pending_cleanup_state_budget_exhausted" => Some(DerivationExecutionCause::Budget),
        PREPARED_SYNTAX_UNAVAILABLE = "prepared_syntax_unavailable" => Some(DerivationExecutionCause::Provider),
        PROCEDURE_MAPPING_INEXACT = "procedure_mapping_inexact" => None,
        PROCEDURE_MAPPING_MISSING = "procedure_mapping_missing" => None,
        PROCEDURE_SEMANTIC_QUALITY_INCOMPLETE = "procedure_semantic_quality_incomplete" => None,
        PROCEDURE_SYNTAX_AMBIGUOUS = "procedure_syntax_ambiguous" => None,
        PROCEDURE_SYNTAX_INEXACT = "procedure_syntax_inexact" => None,
        PROCEDURE_SYNTAX_MISSING = "procedure_syntax_missing" => None,
        PROCEDURE_SYNTAX_RECOVERY = "procedure_syntax_recovery" => None,
        METHOD_OVERRIDE_LIMIT = "method_override_limit" => Some(DerivationExecutionCause::Budget),
        METHOD_OVERRIDE_INCOMPLETE = "method_override_incomplete" => Some(DerivationExecutionCause::Provider),
        SNAPSHOT_MISMATCH = "snapshot_mismatch" => Some(DerivationExecutionCause::Snapshot),
        SOURCE_BUDGET_EXHAUSTED = "source_budget_exhausted" => Some(DerivationExecutionCause::Budget),
        SOURCE_IDENTITY_MISMATCH = "source_identity_mismatch" => Some(DerivationExecutionCause::Snapshot),
        SOURCE_LIMIT = "source_limit" => Some(DerivationExecutionCause::Budget),
        SYNTAX_SOURCE_READ_FAILED = "syntax_source_read_failed" => Some(DerivationExecutionCause::Provider),
        SYNTAX_STORE_READ_FAILED = "syntax_store_read_failed" => Some(DerivationExecutionCause::Provider),
        SYNTAX_PREPARATION_DEADLINE = "syntax_preparation_deadline" => Some(DerivationExecutionCause::Budget),
        STALE_SOURCE = "stale_source" => Some(DerivationExecutionCause::Snapshot),
        SYNTAX_RECOVERY = "syntax_recovery" => None,
        SYNTAX_UNAVAILABLE = "syntax_unavailable" => Some(DerivationExecutionCause::Provider),
        TARGET_RECEIVER_READ_UNAVAILABLE = "target_receiver_read_unavailable" => Some(DerivationExecutionCause::Provider),
        UNKNOWN = "unknown" => Some(DerivationExecutionCause::Provider),
        UNPROVEN_ACTIVATION = "unproven_activation" => None,
        UNSUPPORTED_CALLABLE_KIND = "unsupported_callable_kind" => None,
        UNSUPPORTED_CASE_FACT = "unsupported_case_fact" => None,
        UNSUPPORTED_CONDITION = "unsupported_condition" => None,
        UNSUPPORTED_LANGUAGE = "unsupported_language" => None,
        UNSUPPORTED_RELATION = "unsupported_relation" => None,
        WORK_LIMIT = "work_limit" => Some(DerivationExecutionCause::Budget),
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7278: unrecognized operational reason labels defaulted to content"
    )]
    fn every_registered_reason_constant_is_classified_and_unknowns_fail_closed() {
        // This inventories declared constants, not arbitrary future literals
        // outside the table. Producer regressions must also exercise their
        // emitted reasons, since their public result fields remain strings.
        for &(label, expected) in ALL {
            assert_eq!(classify_known(label), Some(expected), "{label}");
            assert_eq!(
                DerivationExecutionCause::from_reason(label),
                expected,
                "{label}"
            );
        }
        assert_eq!(classify_known(QUERY_INCOMPLETE), None);
        assert_eq!(
            DerivationExecutionCause::from_reason("future_execution_stop"),
            Some(DerivationExecutionCause::Provider)
        );
    }
}
