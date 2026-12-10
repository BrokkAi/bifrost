//! Producer label tables shared by query schema and execution.

pub const CALL_SYNTAX_KIND_LABELS: &[&str] = &["function", "method", "constructor", "super"];
pub const EXPRESSION_INPUT_KIND_LABELS: &[&str] = &["receiver", "parameter"];
pub const RECEIVER_OUTCOME_LABELS: &[&str] = &[
    "stopped",
    "precise",
    "ambiguous",
    "incomplete",
    "unknown",
    "unsupported",
    "exceeded_budget",
];
pub const RECEIVER_COVERAGE_LABELS: &[&str] =
    &["unsupported", "truncated", "open", "unknown", "exhaustive"];
pub const RECEIVER_EVIDENCE_KIND_LABELS: &[&str] = &[
    "allocation_site",
    "instance_type",
    "class_or_static_object",
    "module_or_export_object",
    "current_receiver",
    "factory_return",
];
pub const RECEIVER_EVIDENCE_PROOF_LABELS: &[&str] = &["precise", "ambiguous"];
pub const DISPATCH_OUTCOME_LABELS: &[&str] = &[
    "resolved",
    "ambiguous",
    "unknown",
    "unsupported",
    "unproven",
    "exceeded_budget",
    "cancelled",
];
pub const DISPATCH_ARM_LABELS: &[&str] = &["proven_dispatch", "may_dispatch"];
pub const MEMBER_FAMILY_COVERAGE_LABELS: &[&str] = &["exhaustive", "open"];
pub const MEMBER_FAMILY_EDGE_PROOF_LABELS: &[&str] = &["proven", "unproven"];
pub const MEMBER_FAMILY_EDGE_COMPLETENESS_LABELS: &[&str] = &["complete"];
pub const PYTHON_HIERARCHY_FACT_KIND_LABELS: &[&str] = &[
    "hierarchy",
    "declaration_hierarchy",
    "declaration_override",
    "base",
    "mro",
    "member",
    "override",
    "call_lifecycle",
    "call_context",
    "override_signature",
    "inference_failure",
];
pub const PYTHON_HIERARCHY_OUTCOME_LABELS: &[&str] = &[
    "complete",
    "inconsistent",
    "incomplete",
    "unsupported",
    "resolved",
    "unresolved",
    "non_class",
    "external",
    "selected",
    "overrides",
    "no_override",
    "missing_call",
    "multiple_calls",
    "called",
    "no_issue",
    "super_mismatch",
    "explicit_delete_call",
    "approved_cleanup",
    "init_calls_subclass",
];
pub const PYTHON_HIERARCHY_REASON_LABELS: &[&str] = &[
    "not_class",
    "unresolved_base",
    "non_class_base",
    "external_base",
    "implicit_generic_undecided_source_base",
    "implicit_generic_undecided_factory",
    "missing_runtime_bases",
    "conflicting_runtime_bases",
    "ambiguous_runtime_base",
    "unsupported_base_expression",
    "unknown_member_surface",
    "base_branch_members_unavailable",
    "duplicate_base",
    "cyclic_bases",
    "inconsistent_linearization",
    "not_effective_member",
    "visit_limit",
    "cancelled",
    "unsupported_language",
    "unresolved_dispatch",
    "dynamic_dispatch",
    "conditional_call",
    "receiver_binding_unknown",
    "target_receiver_read_unavailable",
    "incomplete_hierarchy",
    "unsupported_call_shape",
    "unresolved_super_binding",
    "deferred_body",
];
pub const PYTHON_BASE_RESOLUTION_LABELS: &[&str] =
    &["resolved", "unresolved", "non_class", "external"];
pub const PYTHON_HIERARCHY_COVERAGE_LABELS: &[&str] = &["complete", "open"];
pub const BINDING_STATUS: &[&str] = &[
    "imported",
    "local",
    "unresolved",
    "ambiguous",
    "unsupported",
    "incomplete",
];
pub const COMPLETION: &[&str] = &["complete", "incomplete"];
pub const COVERAGE: &[&str] = &["complete", "partial"];
pub const MEMBER_SELECTION_OUTCOME_LABELS: &[&str] = &["selected", "unresolved", "untraced"];
pub const MEMBER_SELECTION_TRACE_COMPLETENESS_LABELS: &[&str] =
    &["full", "selection_only", "absent"];
pub const MEMBER_SELECTION_COVERAGE_LABELS: &[&str] = &["exhaustive", "open", "unsupported"];
pub const FLOW_STATE_COMPLETENESS_LABELS: &[&str] = &["complete", "partial"];
pub const CONTROL_RELATION_COMPLETENESS_LABELS: &[&str] = &["complete", "partial"];
pub const CROSS_DOMAIN_OPERATOR_LABELS: &[&str] = &["correlate", "require_both"];
pub const CROSS_DOMAIN_ROW_DOMAIN_LABELS: &[&str] = &["correlated", "code", "configuration"];
pub const CROSS_DOMAIN_RELATION_LABELS: &[&str] = &[
    "configuration_key",
    "configuration_code",
    "dependency_configuration",
];
pub const REWRITE_PATH_COMPLETENESS_LABELS: &[&str] = &["complete", "partial"];
pub const CODE_QUERY_FLOW_STATUS_LABELS: &[&str] = &[
    "complete",
    "partial",
    "ambiguous",
    "unknown",
    "unproven",
    "unsupported",
    "semantic_budget_exhausted",
    "solver_budget_exhausted",
    "semantic_cancelled",
    "solver_cancelled",
    "query_cancelled",
];
pub const CODE_QUERY_RESULT_SUBJECT_OUTCOME_LABELS: &[&str] = &[
    "proven",
    "repeatable_origin",
    "unsupported",
    "ambiguous",
    "uncertain_receiver",
    "missing_origin",
    "cancelled",
    "budget_exhausted",
    "incomplete",
];
pub const CODE_QUERY_CANDIDATE_REF_LABELS: &[&str] = &[
    "unit",
    "modeled",
    "intrinsic",
    "lexical",
    "binding",
    "import_binder",
    "external_route",
];
pub const PROGRAM_POINT_INTERIOR: &str = "interior";
pub const CODE_QUERY_PROGRAM_POINT_BOUNDARY_LABELS: &[&str] = &[
    "entry",
    "normal_exit",
    "exceptional_exit",
    PROGRAM_POINT_INTERIOR,
];
pub const CROSS_DOMAIN_BINDING_LABELS: &[&str] = &["unique", "ambiguous"];
pub const BUILD_SETTING_SOURCE_LABELS: &[&str] = &["configuration", "toolchain", "host"];
pub const BUILD_FILE_STATUS_LABELS: &[&str] = &["included", "excluded", "unknown"];
pub const BUILD_TARGET_SCOPE_LABELS: &[&str] = &["any", "restricted", "none", "unknown"];
