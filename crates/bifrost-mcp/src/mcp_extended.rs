use crate::mcp_common::tool_descriptor;
use crate::rql::{
    ALL_KINDS, ALL_OWNER_RELATIONS, ALL_SITE_CLASSES, DEFAULT_LIMIT, MAX_BINDING_NAME_LENGTH,
    MAX_CAPTURE_LENGTH, MAX_GLOB_LENGTH, MAX_KWARG_NAME_LENGTH, MAX_KWARGS, MAX_LANGUAGE_FILTERS,
    MAX_PATTERN_DEPTH, MAX_PATTERN_NODES, MAX_QUERY_BRANCHES, MAX_QUERY_STEPS,
    MAX_ROLE_LIST_ENTRIES, MAX_STRING_PREDICATE_LENGTH, MAX_WHERE_GLOBS, SCHEMA_VERSION,
};
use brokk_bifrost_rql_api::schema::{
    ALL_CODE_QUERY_EXECUTION_MODES, ALL_CONFIGURATION_FACTS_FILTER_FIELDS,
    ALL_CROSS_DOMAIN_RELATION_FIELDS, ALL_QUERY_PLAN_SOURCES, ALL_QUERY_STEP_OPS,
    ALL_REFERENCE_KINDS, ALL_USAGE_KINDS, CallReachabilityField, ConfigurationFactsFilterField,
    ExportFilterField, GenerationSiteFilterField, MAX_GUARDED_PATH_DEPTH, QueryField,
    QueryStepField, QueryStepOp, constrained_step_option_labels, control_relation_filter_labels,
    environment_filter_labels, export_form_labels, flow_state_filter_labels,
    generation_input_labels, generation_kind_labels, occurrence_filter_labels,
    reference_kind_label, rewrite_path_filter_labels, supported_query_schema_versions,
};
use brokk_bifrost_rql_api::structural::{
    ContractCaseKindFilter, GuardedPathDirection, GuardedPathEventFilter, ValueTransferDirection,
    ValueTransferPort,
};
use serde_json::{Value, json};

pub const EXTENDED_TOOL_NAMES: &[&str] = &[
    "query_code",
    "list_policies",
    "run_policy",
    "explain_policy",
    "flow_query",
    "get_symbol_locations",
    "get_symbol_ancestors",
    "most_relevant_files",
    "file_graph",
];

/// The longest `explain_policy` finding identity: a policy finding id renders
/// as 32 lowercase hex bytes.
pub(crate) const EXPLAIN_POLICY_FINDING_ID_LENGTH: usize = 64;

/// The exact `explain_policy` workspace generation length: the analyzer's
/// whole-workspace content identity renders as 32 lowercase hex bytes.
pub(crate) const EXPLAIN_POLICY_WORKSPACE_GENERATION_LENGTH: usize = 64;

/// The largest explicit near-miss candidate list `explain_policy` accepts.
/// Larger than the default retained ranking, because a caller may nominate
/// more subjects than it wants back and let the ranking choose.
pub(crate) const MAX_EXPLAIN_POLICY_NEAR_MISS_CANDIDATES: usize = 64;

/// The largest bounded query budget one near-miss ranking may ask for. A seed
/// declares far fewer predicates than this in practice; the ceiling exists so
/// a request cannot widen the budget without limit.
pub(crate) const MAX_EXPLAIN_POLICY_NEAR_MISS_EXECUTIONS: usize = 64;

/// One explicit source position, as `explain_policy` spells it in both the
/// single-candidate and the near-miss request forms.
fn explain_policy_candidate_schema(description: &str) -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_RUN_POLICY_PATH_BYTES,
                "description": "Workspace-relative path of the candidate position."
            },
            "byte_start": {
                "type": "integer",
                "minimum": 0,
                "description": "Byte offset of the candidate position."
            },
            "byte_end": {
                "type": "integer",
                "minimum": 0,
                "description": "Exclusive end byte offset. Omit for a point candidate at byte_start."
            }
        },
        "required": ["path", "byte_start"],
        "additionalProperties": false,
        "description": description
    })
}

/// One `flow_query` point: a file, a position and an optional role.
fn flow_query_point_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_RUN_POLICY_PATH_BYTES,
                "description": "Workspace-relative path of the point's file."
            },
            "line": {
                "type": "integer",
                "minimum": 1,
                "description": "1-based line. Give with column, or give byte_offset."
            },
            "column": {
                "type": "integer",
                "minimum": 1,
                "description": "1-based column counting characters (each tab counts as 1 character). Give with line."
            },
            "byte_offset": {
                "type": "integer",
                "minimum": 0,
                "description": "Byte offset into the file. Use this or line with column."
            },
            "role": {
                "type": "string",
                "enum": ["value", "call", "binding", "argument", "receiver", "return"],
                "default": "value",
                "description": "What the point is. A produced value (value, call result, return, binding) is observed after its effects; an argument or receiver is observed before the call."
            },
            "argument_index": {
                "type": "integer",
                "minimum": 0,
                "description": "Zero-based argument position. Only with role argument."
            },
            "result_index": {
                "type": "integer",
                "minimum": 0,
                "description": "Zero-based normal result position for multi-result calls (such as Go (T, error) calls). Only with question value_flow and role value or call."
            }
        },
        "required": ["path"],
        "additionalProperties": false
    })
}

pub(crate) const MAX_RUN_POLICY_PATH_BYTES: usize = 1_024;
pub(crate) const MAX_RUN_POLICY_SELECTOR_BYTES: usize = 256;
pub(crate) const MAX_RUN_POLICY_DIFF_BASE_BYTES: usize = 256;

fn query_step_input_variants() -> Vec<Value> {
    let (parameter_name_minimum, parameter_name_maximum) = QueryStepField::ParameterName
        .value_shape()
        .string_length_bounds()
        .expect("parameter-name shape has string bounds");
    let (capture_name_minimum, capture_name_maximum) = QueryStepField::Capture
        .value_shape()
        .string_length_bounds()
        .expect("capture-name shape has string bounds");
    let (protocol_ref_minimum, protocol_ref_maximum) = QueryStepField::ProtocolRef
        .value_shape()
        .string_length_bounds()
        .expect("protocol-ref shape has string bounds");
    let (plan_ref_minimum, plan_ref_maximum) = QueryStepField::PlanRef
        .value_shape()
        .string_length_bounds()
        .expect("plan-ref shape has string bounds");
    let (taint_ref_minimum, taint_ref_maximum) = QueryStepField::TaintRef
        .value_shape()
        .string_length_bounds()
        .expect("taint-ref shape has string bounds");
    let plain = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| {
            !op.allows_hierarchy_options()
                && !op.allows_reference_options()
                && !op.allows_call_options()
                && !op.allows_call_site_options()
                && !op.allows_receiver_options()
                && !op.allows_field_write_value_options()
                && !op.allows_typestate_options()
                && !op.allows_value_flow_options()
                && !op.allows_taint_options()
                && !op.allows_witness_options()
                && !op.allows_occurrence_options()
                && !op.allows_binding_options()
                && !op.allows_candidate_options()
                && !op.allows_binding_of_options()
                && !op.allows_edge_options()
                && !op.allows_state_event_options()
                && !op.allows_flow_relation_options()
                && !op.allows_guarded_path_options()
                && !op.allows_contract_case_options()
                && !op.allows_value_transfer_options()
                && !op.allows_control_relation_options()
                && !op.allows_rewrite_path_options()
                && !op.allows_segment_options()
                && op.label() != "call_input"
                && *op != QueryStepOp::SiblingArgument
        })
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let hierarchy = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_hierarchy_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let references = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_reference_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let calls = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_call_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let call_sites = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_call_site_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    // `member_targets` has its own variant below: it alone takes the
    // `member_form` and `trivial_property` options.
    let receiver_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_receiver_options() && op.label() != "member_targets")
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let field_write_value_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_field_write_value_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let typestate_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_typestate_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let value_flow_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_value_flow_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let witness_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_witness_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let taint_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_taint_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let occurrence_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_occurrence_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let binding_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_binding_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let candidate_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_candidate_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let binding_of_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_binding_of_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let edge_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_edge_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let state_event_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_state_event_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let flow_relation_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_flow_relation_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let rewrite_path_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_rewrite_path_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let control_relation_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_control_relation_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let segment_steps = ALL_QUERY_STEP_OPS
        .iter()
        .copied()
        .filter(|op| op.allows_segment_options())
        .map(|op| op.label())
        .collect::<Vec<_>>();
    let occurrence_classes = occurrence_filter_labels(QueryStepField::OccurrenceClasses);
    let occurrence_roles = occurrence_filter_labels(QueryStepField::OccurrenceRoles);
    let occurrence_namespaces = occurrence_filter_labels(QueryStepField::OccurrenceNamespaces);
    let reference_kinds = ALL_REFERENCE_KINDS
        .iter()
        .copied()
        .map(reference_kind_label)
        .collect::<Vec<_>>();
    vec![
        json!({
            "type": "object",
            "properties": { "op": { "type": "string", "enum": plain } },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "const": QueryStepOp::SiblingArgument.label() },
                "formal_name": { "type": "string", "minLength": parameter_name_minimum, "maxLength": parameter_name_maximum },
                "formal_index": { "type": "integer", "minimum": 0 },
                "where": {
                    "type": "array", "minItems": 1, "maxItems": brokk_bifrost_rql_api::query::MAX_ROW_PREDICATES,
                    "items": {
                        "type": "object",
                        "properties": {
                            "field": { "const": "site.value" },
                            "op": { "const": "eq" },
                            "value": { "oneOf": [
                                { "type": "object", "properties": { "string": { "type": "string" } }, "required": ["string"], "additionalProperties": false },
                                { "type": "object", "properties": { "boolean": { "type": "boolean" } }, "required": ["boolean"], "additionalProperties": false },
                                { "type": "object", "properties": { "site_null": { "const": true } }, "required": ["site_null"], "additionalProperties": false }
                            ] }
                        },
                        "required": ["field", "op", "value"],
                        "additionalProperties": false
                    }
                }
            },
            "required": ["op", "where"],
            "oneOf": [{ "required": ["formal_name"] }, { "required": ["formal_index"] }],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": { "op": { "type": "string", "enum": hierarchy.clone() } },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": hierarchy.clone() },
                "depth": { "type": "integer", "minimum": 1 }
            },
            "required": ["op", "depth"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": field_write_value_steps },
                "receiver_identity_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": QueryStepField::ReceiverIdentityId.description()
                },
                "member_target_id": {
                    "type": "string",
                    "minLength": 1,
                    "description": QueryStepField::MemberTargetId.description()
                }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": hierarchy },
                "transitive": { "const": true }
            },
            "required": ["op", "transitive"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": references },
                "reference_kinds": {
                    "type": "array",
                    "minItems": 1,
                    "uniqueItems": true,
                    "items": { "type": "string", "enum": reference_kinds.clone() }
                },
                "proof": { "type": "string", "enum": ["proven", "unproven"] },
                "surface": { "type": "string", "enum": ["external_usages", "lsp_references"] }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "const": QueryStepOp::ContractCases.label() },
                "kind": { "type": "string", "enum": ContractCaseKindFilter::LABELS, "default": "all" },
                "depth": { "type": "integer", "minimum": 0, "maximum": MAX_GUARDED_PATH_DEPTH, "default": 1 }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "const": QueryStepOp::ValueTransfers.label() },
                "direction": { "type": "string", "enum": ValueTransferDirection::LABELS, "default": ValueTransferDirection::Upstream.label() },
                "port": { "type": "string", "enum": ValueTransferPort::LABELS, "default": ValueTransferPort::Return.label() },
                "depth": { "type": "integer", "minimum": 0, "maximum": MAX_GUARDED_PATH_DEPTH, "default": 2 }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "const": QueryStepOp::GuardedPaths.label() },
                "direction": { "type": "string", "enum": GuardedPathDirection::LABELS, "default": GuardedPathDirection::Outgoing.label() },
                "event": { "type": "string", "enum": GuardedPathEventFilter::LABELS, "default": GuardedPathEventFilter::All.label() },
                "depth": { "type": "integer", "minimum": 0, "maximum": MAX_GUARDED_PATH_DEPTH, "default": 1 }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": calls },
                "depth": { "type": "integer", "minimum": 1 },
                "proof": { "type": "string", "enum": ["proven", "unproven"] }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": call_sites },
                "proof": { "type": "string", "enum": ["proven", "unproven"] }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "const": "call_input" },
                "receiver": { "const": true }
            },
            "required": ["op", "receiver"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "const": "call_input" },
                "parameter_index": { "type": "integer", "minimum": 0 }
            },
            "required": ["op", "parameter_index"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "const": "call_input" },
                "parameter_name": {
                    "type": "string",
                    "minLength": parameter_name_minimum,
                    "maxLength": parameter_name_maximum
                }
            },
            "required": ["op", "parameter_name"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": receiver_steps },
                "capture": {
                    "type": "string",
                    "minLength": capture_name_minimum,
                    "maxLength": capture_name_maximum
                }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "const": "member_targets" },
                "capture": {
                    "type": "string",
                    "minLength": capture_name_minimum,
                    "maxLength": capture_name_maximum
                },
                "member_form": constrained_label_array(
                    constrained_step_option_labels(QueryStepField::MemberForms),
                    QueryStepField::MemberForms.description()
                ),
                "trivial_property": {
                    "type": "boolean",
                    "description": QueryStepField::TrivialProperty.description()
                }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": typestate_steps },
                "protocol_ref": {
                    "type": "string",
                    "minLength": protocol_ref_minimum,
                    "maxLength": protocol_ref_maximum,
                    "description": QueryStepField::ProtocolRef.description()
                }
            },
            "required": ["op", "protocol_ref"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": value_flow_steps },
                "plan_ref": {
                    "type": "string",
                    "minLength": plan_ref_minimum,
                    "maxLength": plan_ref_maximum,
                    "description": QueryStepField::PlanRef.description()
                }
            },
            "required": ["op", "plan_ref"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": taint_steps },
                "taint_ref": {
                    "type": "string",
                    "minLength": taint_ref_minimum,
                    "maxLength": taint_ref_maximum,
                    "description": QueryStepField::TaintRef.description()
                }
            },
            "required": ["op", "taint_ref"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": witness_steps },
                "max_steps": {
                    "type": "integer",
                    "minimum": 0,
                    "description": QueryStepField::MaxSteps.description()
                },
                "max_bytes": {
                    "type": "integer",
                    "minimum": 0,
                    "description": QueryStepField::MaxBytes.description()
                }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": occurrence_steps },
                "class": {
                    "type": "array",
                    "minItems": 1,
                    "uniqueItems": true,
                    "items": { "type": "string", "enum": occurrence_classes.clone() }
                },
                "role": {
                    "type": "array",
                    "minItems": 1,
                    "uniqueItems": true,
                    "items": { "type": "string", "enum": occurrence_roles.clone() }
                },
                "namespace": {
                    "type": "array",
                    "minItems": 1,
                    "uniqueItems": true,
                    "items": { "type": "string", "enum": occurrence_namespaces.clone() }
                }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": binding_steps },
                "kind": binding_kind_array(),
                "name": binding_name_array(),
                "hoisting": binding_hoisting_array()
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": candidate_steps },
                "tier": candidate_tier_array(),
                "outcome": candidate_outcome_array(),
                "boundary": candidate_boundary_array()
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": binding_of_steps },
                "include_shadowed": {
                    "type": "boolean",
                    "const": true,
                    "description": QueryStepField::IncludeShadowed.description()
                }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": edge_steps },
                "reference_kinds": {
                    "type": "array",
                    "minItems": 1,
                    "uniqueItems": true,
                    "items": { "type": "string", "enum": reference_kinds },
                    "description": QueryStepField::ReferenceKinds.description()
                },
                "proof": {
                    "type": "string",
                    "enum": ["proven", "unproven"],
                    "description": QueryStepField::Proof.description()
                },
                "surface": {
                    "type": "string",
                    "enum": ["external_usages", "lsp_references"],
                    // Unlike references_of, the edge surface has no default:
                    // the canonical edge answer includes editor-only rows, so
                    // omitting the field must not silently narrow the set.
                    "description": QueryStepField::Surface.description()
                },
                "usage": edge_usage_kind_array(),
                "relation": edge_relation_array(),
                "site_class": edge_site_class_array()
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": state_event_steps },
                "event_class": flow_state_label_array(QueryStepField::StateEventClasses),
                "subject": flow_state_label_array(QueryStepField::StateEventSubjects)
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": flow_relation_steps },
                "flow_relation": flow_state_label_array(QueryStepField::FlowRelations),
                "certainty": flow_state_label_array(QueryStepField::FlowCertainties)
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": control_relation_steps },
                "control_relation": control_relation_label_array(QueryStepField::ControlRelations),
                "exit_partition":
                    control_relation_label_array(QueryStepField::ControlExitPartitions)
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": rewrite_path_steps },
                "domain": rewrite_path_label_array(QueryStepField::RewriteDomains),
                "rewrite_outcome": rewrite_path_label_array(QueryStepField::RewriteOutcomes)
            },
            "required": ["op"],
            "additionalProperties": false
        }),
        json!({
            "type": "object",
            "properties": {
                "op": { "type": "string", "enum": segment_steps },
                "resolved": {
                    "type": "boolean",
                    "const": true,
                    "description": QueryStepField::Resolved.description()
                }
            },
            "required": ["op"],
            "additionalProperties": false
        }),
    ]
}

fn constrained_label_array(labels: Vec<&'static str>, description: &str) -> Value {
    json!({
        "type": "array",
        "minItems": 1,
        "uniqueItems": true,
        "items": { "type": "string", "enum": labels },
        "description": description
    })
}

fn binding_kind_array() -> Value {
    constrained_label_array(
        environment_filter_labels(QueryStepField::BindingKinds),
        QueryStepField::BindingKinds.description(),
    )
}

fn binding_name_array() -> Value {
    json!({
        "type": "array",
        "minItems": 1,
        "uniqueItems": true,
        "items": { "type": "string", "minLength": 1, "maxLength": MAX_BINDING_NAME_LENGTH },
        "description": QueryStepField::BindingNames.description()
    })
}

fn binding_hoisting_array() -> Value {
    constrained_label_array(
        environment_filter_labels(QueryStepField::BindingHoisting),
        QueryStepField::BindingHoisting.description(),
    )
}

fn candidate_tier_array() -> Value {
    candidate_filter_array(QueryStepField::CandidateTiers)
}

fn candidate_outcome_array() -> Value {
    constrained_label_array(
        environment_filter_labels(QueryStepField::CandidateOutcomes),
        QueryStepField::CandidateOutcomes.description(),
    )
}

fn candidate_boundary_array() -> Value {
    candidate_filter_array(QueryStepField::CandidateBoundaries)
}

fn candidate_filter_array(field: QueryStepField) -> Value {
    constrained_label_array(environment_filter_labels(field), field.description())
}

/// One explanation adapter's supported analysis families, as prose.
///
/// Read from the policy crate's published lists so a new adapter updates the
/// tool description by rebuilding rather than by remembering.
fn analysis_type_list(analysis_types: &[crate::policy::PolicyAnalysisType]) -> String {
    analysis_types
        .iter()
        .map(|analysis_type| analysis_type.label())
        .collect::<Vec<_>>()
        .join(", ")
}

/// One flow-state constrained-value axis, read from the schema registry so the
/// MCP surface cannot drift from the parser's vocabulary (#1480).
fn flow_state_label_array(field: QueryStepField) -> Value {
    constrained_label_array(flow_state_filter_labels(field), field.description())
}

/// One bounded-rewrite constrained-value axis, read from the schema registry
/// so the MCP surface cannot drift from the parser's vocabulary (#1480).
fn rewrite_path_label_array(field: QueryStepField) -> Value {
    constrained_label_array(rewrite_path_filter_labels(field), field.description())
}

/// One control-relation constrained-value axis, read from the schema registry
/// so the MCP surface cannot drift from the parser's vocabulary (#2443).
fn control_relation_label_array(field: QueryStepField) -> Value {
    constrained_label_array(control_relation_filter_labels(field), field.description())
}

fn edge_usage_kind_array() -> Value {
    constrained_label_array(
        ALL_USAGE_KINDS
            .iter()
            .map(|kind| kind.wire_label())
            .collect(),
        QueryStepField::EdgeUsageKinds.description(),
    )
}

fn edge_relation_array() -> Value {
    constrained_label_array(
        ALL_OWNER_RELATIONS
            .iter()
            .map(|relation| relation.label())
            .collect(),
        QueryStepField::EdgeRelations.description(),
    )
}

fn edge_site_class_array() -> Value {
    constrained_label_array(
        ALL_SITE_CLASSES.iter().map(|class| class.label()).collect(),
        QueryStepField::EdgeSiteClasses.description(),
    )
}

/// The `scopes` seed's filter object.
fn scope_seed_filter_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "kind": {
                "type": "array",
                "minItems": 1,
                "uniqueItems": true,
                "items": { "type": "string" },
                "description": "Normalized kinds a scope's anchoring fact may carry. The synthesized whole-file scope has no anchoring fact, so a non-empty kind filter never selects it."
            }
        },
        "additionalProperties": false,
        "description": "Seed lexical scope rows straight from workspace facts. Every file contributes a synthesized whole-file scope plus one row per scope-forming node, parent-linked so scope-ancestors is a chain walk."
    })
}

/// The `paths` seed's filter object.
fn path_seed_filter_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "min_segments": {
                "type": "integer",
                "minimum": 1,
                "description": "Keep only paths with at least this many segments. A path always has at least two; one segment is a bare identifier, not a path."
            }
        },
        "additionalProperties": false,
        "description": "Seed qualified-path rows straight from workspace facts: one row per linear chain (a.b.C, a::b::C), anchored at its terminal segment. segments_of returns the ordered decoded segments; with resolved: true each segment carries its own prefix resolution."
    })
}

/// The `bindings` seed's filter object, shared with the `bindings_in` step.
fn binding_seed_filter_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "kind": binding_kind_array(),
            "name": binding_name_array(),
            "hoisting": binding_hoisting_array()
        },
        "additionalProperties": false,
        "description": "Seed lexical binding rows straight from workspace facts. Each row carries the interval over which the binding is in effect, its declaring scope, and its hoisting class; filters are conjunctive across axes and disjunctive within one."
    })
}

/// The `occurrences` seed's filter object, shared with the two occurrence
/// steps so an author spells the same filter the same way everywhere.
fn occurrence_filter_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "class": {
                "type": "array",
                "minItems": 1,
                "uniqueItems": true,
                "items": { "type": "string", "enum": occurrence_filter_labels(QueryStepField::OccurrenceClasses) }
            },
            "role": {
                "type": "array",
                "minItems": 1,
                "uniqueItems": true,
                "items": { "type": "string", "enum": occurrence_filter_labels(QueryStepField::OccurrenceRoles) }
            },
            "namespace": {
                "type": "array",
                "minItems": 1,
                "uniqueItems": true,
                "items": { "type": "string", "enum": occurrence_filter_labels(QueryStepField::OccurrenceNamespaces) }
            }
        },
        "additionalProperties": false,
        "description": "Seed classified identifier occurrences straight from workspace facts. Filters are conjunctive across class/role/namespace and disjunctive within one axis; an empty object selects every occurrence the adapters classify."
    })
}

// The native and MCP wire descriptions differ only in where the step reference
// is and in the wire's paging note.
macro_rules! query_code_description {
    ($steps_guidance:literal, $surface_note:literal) => {
        concat!(
            "Query normalized code structure with CodeQuery or RQL. Match declarations and syntax, compose compatible typed branches with union, intersect, or except, then apply typed semantic steps. ",
            $steps_guidance,
            " Set branches must produce the same terminal domain, and a common steps suffix can continue from that domain. Steps that run a registered analysis take a host-registered reference and project retained production evidence; they do not compile selectors, run propagation, or imply policy classification.",
            $surface_note,
            " Example: {\"schema_version\":\"1\",\"match\":{\"kind\":\"method\",\"name\":\"run\"}}. Guide: https://bifrost.brokk.ai/code-querying/"
        )
    };
}

/// The `query_code` discovery description. Stable prose against the
/// `MCP_DISCOVERY_TEXT_MAX_CHARS` budget: it names no step, so adding a step
/// family cannot grow it. A test asserts that no registry step label appears
/// here.
const QUERY_CODE_DESCRIPTION: &str = query_code_description!(
    "The steps parameter schema documents every available step: its name, its typed signature, and what it returns.",
    ""
);

/// The MCP wire variant of `QUERY_CODE_DESCRIPTION`: the wire schema names the
/// steps without the generated reference, and results are paged.
pub(crate) const MCP_QUERY_CODE_DESCRIPTION: &str = query_code_description!(
    "The steps parameter schema names every available step and its options; the `bifrost://query-code/steps` resource and `bifrost --help query_code` give each step's typed signature and what it returns.",
    " MCP results and profile page diagnostics; use query_code_diagnostics to continue. Explain is planning-only, with no diagnostic inventory."
);

/// What a nested set branch says about its own `steps`. A branch accepts the
/// same step vocabulary as the root, so the generated reference is attached
/// once, to the top-level `steps` parameter, rather than repeating several
/// thousand characters into `$defs/queryPlan` in the same payload.
const BRANCH_QUERY_STEPS_DESCRIPTION: &str = "Ordered typed transformations for this branch. Same step vocabulary as the top-level steps parameter, whose description carries the step reference.";

/// The MCP wire variant of `BRANCH_QUERY_STEPS_DESCRIPTION`, for a root `steps`
/// parameter that carries no step reference.
pub(crate) const MCP_BRANCH_QUERY_STEPS_DESCRIPTION: &str = "Ordered typed transformations for this branch. Same step vocabulary as the top-level steps parameter.";

// The composition rules both `steps` descriptions state, ahead of where each
// one says the step reference is.
macro_rules! query_steps_description {
    ($reference_guidance:literal) => {
        concat!(
            "Ordered typed transformations applied in order. Each step consumes one typed domain and produces another, so a pipeline is valid when adjacent step signatures compose, and the last step fixes the result domain. ",
            $reference_guidance
        )
    };
}

/// The prose that introduces the generated step reference on the top-level
/// `steps` parameter. It states how to read a reference line and nothing that
/// the registry itself already states.
const QUERY_STEPS_DESCRIPTION_PREFACE: &str = query_steps_description!(
    "Every step this build accepts is listed below as `name (input -> output): meaning`."
);

/// The MCP wire description of the top-level `steps` parameter. The generated
/// reference is most of the native schema's size, so a client that needs it
/// reads the MCP resource or the CLI help instead of paying for it in every
/// `tools/list`.
pub(crate) const MCP_QUERY_STEPS_DESCRIPTION: &str = query_steps_description!(
    "The items schema names every step this build accepts and its options. Read the `bifrost://query-code/steps` resource or run `bifrost --help query_code` for each step's typed signature and meaning."
);

fn query_plan_properties(
    pattern_schema_description: &str,
    query_step_variants: &[Value],
) -> serde_json::Map<String, Value> {
    json!({
        "match": {
            "type": "object",
            "description": pattern_schema_description
        },
        "inside": {
            "type": "object",
            "description": "Optional containment constraint: the match must be lexically inside a node matching this pattern (same shape as match)."
        },
        "inside_decl": {
            "type": "object",
            "description": "Optional declaration-bounded containment: the match must be inside a node matching this pattern without crossing a callable declaration (same shape as match)."
        },
        "inside_iteration": {
            "type": "object",
            "description": "Optional iteration-bounded containment: the match must be in a per-iteration part of a loop matching this pattern (same shape as match)."
        },
        "not_inside": {
            "type": "object",
            "description": "Optional negative containment: the match must NOT be inside a node matching this pattern."
        },
        "where": {
            "type": "array",
            "maxItems": MAX_WHERE_GLOBS,
            "oneOf": [
                { "items": { "type": "string", "maxLength": MAX_GLOB_LENGTH } },
                { "minItems": 1, "items": { "type": "array", "minItems": 1, "maxItems": MAX_WHERE_GLOBS, "items": { "type": "string", "maxLength": MAX_GLOB_LENGTH } } }
            ],
            "description": "Optional project-relative path scope. A flat list is OR; a list of non-empty lists is AND between groups and OR within each group. The total glob budget applies across groups. Absolute paths/globs inside the active workspace are normalized before execution."
        },
        "languages": {
            "type": "array",
            "maxItems": MAX_LANGUAGE_FILTERS,
            "items": { "type": "string" },
            "description": "Optional language filter (e.g. \"python\"). Languages without structural support are reported in diagnostics."
        },
        "union": {
            "type": "array",
            "minItems": 2,
            "maxItems": MAX_QUERY_BRANCHES,
            "items": { "$ref": "#/$defs/queryPlan" },
            "description": "Compatible typed query branches combined by endpoint union."
        },
        "intersect": {
            "type": "array",
            "minItems": 2,
            "maxItems": MAX_QUERY_BRANCHES,
            "items": { "$ref": "#/$defs/queryPlan" },
            "description": "Compatible typed query branches combined by endpoint intersection."
        },
        "except": {
            "type": "array",
            "minItems": 2,
            "maxItems": MAX_QUERY_BRANCHES,
            "items": { "$ref": "#/$defs/queryPlan" },
            "description": "First compatible typed branch minus every later branch."
        },
        "occurrences": occurrence_filter_schema(),
        "scopes": scope_seed_filter_schema(),
        "bindings": binding_seed_filter_schema(),
        "paths": path_seed_filter_schema(),
        "dependency_evidence": dependency_evidence_filter_schema(),
        "generation_sites": generation_site_filter_schema(),
        "exports": export_filter_schema(),
        "configuration_facts": configuration_facts_filter_schema(),
        "call_reachability": call_reachability_filter_schema(),
        "correlate": correlate_filter_schema(),
        "require_both": require_both_filter_schema(),
        "join": join_filter_schema(),
        "steps": {
            "type": "array",
            "maxItems": MAX_QUERY_STEPS,
            "items": { "oneOf": query_step_variants },
            "description": BRANCH_QUERY_STEPS_DESCRIPTION
        }
    })
    .as_object()
    .expect("query plan properties are an object")
    .clone()
}

/// The `generation_sites` seed's filter object.
fn generation_site_filter_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "kind": constrained_label_array(generation_kind_labels(), GenerationSiteFilterField::Kinds.description()),
            "input": constrained_label_array(generation_input_labels(), GenerationSiteFilterField::Inputs.description())
        },
        "additionalProperties": false,
        "description": QueryField::GenerationSites.description()
    })
}

/// The `exports` seed's filter object.
fn export_filter_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "form": constrained_label_array(export_form_labels(), ExportFilterField::Forms.description()),
            "name": {
                "type": "array",
                "minItems": 1,
                "uniqueItems": true,
                "items": { "type": "string", "minLength": 1, "maxLength": MAX_BINDING_NAME_LENGTH },
                "description": ExportFilterField::Names.description()
            }
        },
        "additionalProperties": false,
        "description": QueryField::Exports.description()
    })
}

/// The `configuration_facts` seed's filter object. Numeric bounds, ordinals,
/// and routes keep their JSON shapes; the label axes are string arrays that the
/// engine validates against the configuration vocabulary.
fn configuration_facts_filter_schema() -> Value {
    let properties = ALL_CONFIGURATION_FACTS_FILTER_FIELDS
        .iter()
        .map(|field| {
            (
                field.label().to_owned(),
                configuration_facts_axis_schema(*field),
            )
        })
        .collect::<serde_json::Map<String, Value>>();
    json!({
        "type": "object",
        "properties": properties,
        "additionalProperties": false,
        "description": QueryField::ConfigurationFacts.description()
    })
}

fn configuration_facts_axis_schema(field: ConfigurationFactsFilterField) -> Value {
    let description = field.description();
    match field {
        ConfigurationFactsFilterField::ValueLt
        | ConfigurationFactsFilterField::ValueLe
        | ConfigurationFactsFilterField::ValueGt
        | ConfigurationFactsFilterField::ValueGe => {
            json!({ "type": "number", "description": description })
        }
        ConfigurationFactsFilterField::ValueRegex => json!({
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_STRING_PREDICATE_LENGTH,
            "description": description
        }),
        ConfigurationFactsFilterField::XmlPeerMinSharedChildren => {
            json!({ "type": "integer", "minimum": 0, "description": description })
        }
        ConfigurationFactsFilterField::FactOrdinals => json!({
            "type": "array",
            "items": { "type": "integer", "minimum": 0 },
            "description": description
        }),
        ConfigurationFactsFilterField::Routes => {
            json!({ "type": "array", "description": description })
        }
        _ => json!({
            "type": "array",
            "items": { "type": "string" },
            "description": description
        }),
    }
}

/// The `correlate` seed's input object: one registered relation over a code
/// query and a configuration query.
fn correlate_filter_schema() -> Value {
    let relation_labels = ALL_CROSS_DOMAIN_RELATION_FIELDS
        .iter()
        .map(|relation| relation.label())
        .collect::<Vec<_>>();
    json!({
        "type": "object",
        "properties": {
            "relation": {
                "type": "object",
                "minProperties": 1,
                "maxProperties": 1,
                "propertyNames": { "enum": relation_labels },
                "description": "Exactly one registered relation, keyed by its label."
            },
            "code": { "$ref": "#/$defs/queryPlan" },
            "configuration": { "$ref": "#/$defs/queryPlan" }
        },
        "required": ["relation", "code", "configuration"],
        "additionalProperties": false,
        "description": QueryField::Correlate.description()
    })
}

/// The `require_both` seed's input object: a code query and a configuration
/// query that must both produce rows, without relating them.
fn require_both_filter_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "code": { "$ref": "#/$defs/queryPlan" },
            "configuration": { "$ref": "#/$defs/queryPlan" }
        },
        "required": ["code", "configuration"],
        "additionalProperties": false,
        "description": QueryField::RequireBoth.description()
    })
}

fn join_filter_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "kind": { "type": "string", "enum": ["inner", "anti"] },
            "on": { "type": "array", "minItems": 2, "maxItems": 2, "items": { "type": "string", "minLength": 1 } },
            "left": { "$ref": "#/$defs/queryPlan" },
            "right": { "$ref": "#/$defs/queryPlan" }
        },
        "required": ["kind", "on", "left", "right"],
        "additionalProperties": false,
        "description": QueryField::Join.description()
    })
}

fn call_reachability_filter_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sources": { "$ref": "#/$defs/queryPlan" },
            "sinks": { "$ref": "#/$defs/queryPlan" },
            "depth": {
                "type": "integer",
                "minimum": 1,
                "description": CallReachabilityField::Depth.description()
            }
        },
        "required": ["sources", "sinks"],
        "additionalProperties": false,
        "description": QueryField::CallReachability.description()
    })
}

fn dependency_evidence_filter_schema() -> Value {
    let properties=brokk_bifrost_rql_api::schema::ALL_DEPENDENCY_EVIDENCE_FILTER_FIELDS.iter().map(|field| {
        (field.label().to_owned(),json!({"type":"array","maxItems":128,"items":{"type":"string","minLength":1},"description":field.description()}))
    }).collect::<serde_json::Map<String,Value>>();
    json!({"type":"object","properties":properties,"additionalProperties":false,"description":brokk_bifrost_rql_api::schema::QueryField::DependencyEvidence.description()})
}

fn query_plan_source_variants() -> Vec<Value> {
    let seed_scope_fields = [
        "inside",
        "inside_decl",
        "inside_iteration",
        "not_inside",
        "where",
        "languages",
    ];
    let sources = ALL_QUERY_PLAN_SOURCES
        .iter()
        .map(|source| source.label())
        .collect::<Vec<_>>();
    sources
        .iter()
        .map(|source| {
            let mut excluded = sources
                .iter()
                .filter(|candidate| *candidate != source)
                .copied()
                .collect::<Vec<_>>();
            // `where` and `languages` scope an occurrence seed exactly as they
            // scope a structural one; only the pattern-containment fields are
            // structural-seed-only. The configuration seed has no language axis,
            // and dependency evidence has an ecosystem axis instead.
            match *source {
                "match" => {}
                "dependency_evidence" | "configuration_facts" => excluded.extend([
                    "inside",
                    "inside_decl",
                    "inside_iteration",
                    "not_inside",
                    "languages",
                ]),
                "occurrences" | "scopes" | "bindings" | "paths" | "generation_sites"
                | "exports" | "call_reachability" | "correlate" | "require_both" | "join" => {
                    excluded.extend(["inside", "inside_decl", "inside_iteration", "not_inside"]);
                }
                _ => excluded.extend(seed_scope_fields),
            }
            json!({
                "required": [source],
                "not": {
                        "anyOf": excluded
                            .into_iter()
                            .map(|field| json!({ "required": [field] }))
                            .collect::<Vec<_>>()
                }
            })
        })
        .collect()
}

fn query_plan_schema(pattern_schema_description: &str, query_step_variants: &[Value]) -> Value {
    json!({
        "type": "object",
        "properties": query_plan_properties(pattern_schema_description, query_step_variants),
        "oneOf": query_plan_source_variants(),
        "additionalProperties": false
    })
}

pub(crate) fn extended_tool_descriptors() -> Vec<Value> {
    let max_policy_files = crate::policy::PolicyBatchBudget::default().max_policies();
    let kind_vocabulary = ALL_KINDS
        .iter()
        .map(|kind| kind.label())
        .collect::<Vec<_>>()
        .join(", ");
    let role_vocabulary = crate::rql::kinds::ALL_ROLES
        .iter()
        .map(|role| role.label())
        .collect::<Vec<_>>()
        .join(", ");
    let pattern_schema_description = format!(
        "A structural pattern object. Fields are optional: kind (one normalized kind or an array forming a subtype-aware union; vocabulary: {kind_vocabulary}), not_kind (kind or array to exclude), name (string for exact match or {{\"regex\": ...}}, max {MAX_STRING_PREDICATE_LENGTH} bytes), text ({{\"regex\": ...}}, max {MAX_STRING_PREDICATE_LENGTH} bytes), capture (max {MAX_CAPTURE_LENGTH} bytes), has / not_has (descendant patterns), and role sub-patterns valid for the declared kind: {role_vocabulary}. Query budget: max {MAX_PATTERN_NODES} pattern nodes, max depth {MAX_PATTERN_DEPTH}, max {MAX_ROLE_LIST_ENTRIES} role-list entries per list, max {MAX_KWARGS} kwargs, max keyword length {MAX_KWARG_NAME_LENGTH} bytes."
    );
    let query_step_variants = query_step_input_variants();
    let query_plan_schema = query_plan_schema(&pattern_schema_description, &query_step_variants);
    let mut query_code_properties =
        query_plan_properties(&pattern_schema_description, &query_step_variants);
    // The native descriptor carries the step reference, generated from the RQL
    // registry: `bifrost --help query_code` prints it, and the MCP wire
    // descriptor replaces it with pointers to that help and to the MCP resource
    // that serves the same text. Spelling the vocabulary in the tool
    // description instead spent roughly fifteen characters of the
    // `MCP_DISCOVERY_TEXT_MAX_CHARS` budget per added step and forced a prose
    // trim every time a step family landed.
    let steps_description = format!(
        "{QUERY_STEPS_DESCRIPTION_PREFACE}\n{}",
        brokk_bifrost_rql_api::schema::query_step_reference()
    );
    query_code_properties
        .get_mut("steps")
        .expect("query plan properties declare steps")["description"] = json!(steps_description);
    let execution_modes = ALL_CODE_QUERY_EXECUTION_MODES
        .iter()
        .map(|mode| mode.label())
        .collect::<Vec<_>>();
    let schema_versions = supported_query_schema_versions()
        .into_iter()
        .map(|version| version.to_string())
        .collect::<Vec<_>>();
    query_code_properties.extend(
        json!({
            "limit": {
                "type": "integer",
                "default": DEFAULT_LIMIT,
                "minimum": 1,
                "description": "Maximum number of terminal results to return after pipeline deduplication. Rendering is also bounded by the response byte budget and reports truncation when exhausted."
            },
            "result_detail": {
                "type": "string",
                "enum": ["compact", "full"],
                "default": "compact",
                "description": "Use compact for context-efficient snippets and line ranges. Use full when follow-up tools need deterministic match IDs, line/column ranges, decorator ranges, and capture ranges."
            },
            "execution_mode": {
                "type": "string",
                "enum": execution_modes,
                "default": "results",
                "description": QueryField::ExecutionMode.description()
            },
            "schema_version": {
                "type": "string",
                "default": SCHEMA_VERSION.to_string(),
                "enum": schema_versions,
                "description": "Optional query schema version. Omit it or pin one of the supported string versions explicitly."
            },
            "query_file": {
                "type": "string",
                "description": "Workspace-relative query file. Use .rql for an RQL S-expression or .json for a complete canonical CodeQuery. Exclusive with inline query fields."
            }
        })
        .as_object()
        .expect("root query properties are an object")
        .clone(),
    );
    let inline_query_variants = query_plan_source_variants()
        .into_iter()
        .map(|variant| {
            json!({
                "allOf": [
                    variant,
                    { "not": { "required": ["query_file"] } }
                ]
            })
        })
        .collect::<Vec<_>>();
    let query_file_exclusions = query_code_properties
        .keys()
        .filter(|field| field.as_str() != "query_file")
        .map(|field| json!({ "required": [field] }))
        .collect::<Vec<_>>();
    vec![
        tool_descriptor(
            "query_code",
            QUERY_CODE_DESCRIPTION,
            json!({
                "type": "object",
                "properties": query_code_properties,
                "oneOf": [
                    {
                        "oneOf": inline_query_variants
                    },
                    {
                        "required": ["query_file"],
                        "not": {
                            "anyOf": query_file_exclusions
                        }
                    }
                ],
                "$defs": { "queryPlan": query_plan_schema }
            }),
        ),
        tool_descriptor(
            "list_policies",
            "List the deterministic host-configured policy catalog (empty before rules are supplied), including stable pack, policy, category, language, capability, and semantic-hash metadata. Does not construct or query a workspace analyzer.",
            json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        ),
        tool_descriptor(
            "run_policy",
            // The report schema version is read from the policy crate rather
            // than written out, so a schema bump cannot leave this text stale
            // the way "schema-2" did through versions 3 and 4.
            &format!(
                "Evaluate host-configured policy selections and/or explicit workspace-relative .rqlp \
                 files against the active immutable workspace snapshot. Returns the canonical \
                 schema-{} report and computed policy status.",
                crate::policy::PolicyReportDocument::SCHEMA_VERSION,
            ),
            json!({
                "type": "object",
                "properties": {
                    "sources": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "CLI source selection: files, directories or globs within the workspace. Omitted or empty selects the whole workspace. No count limit; stdio has no finite request-size limit."
                    },
                    "selected_roots": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_RUN_POLICY_PATH_BYTES,
                            "description": "One workspace-relative file path within the active workspace."
                        },
                        "description": "Selects file-anchored findings by primary path on the active resident workspace. Runs report selected-roots scope and may evaluate dependencies and operands anywhere in the workspace. A proven disjoint match or relational assertion run can finish without evaluating the policy; ordinary assertions use normal evaluation, which can run generated row queries. Input and static diagnostics, including guard, metadata, pack and selection notes, remain; evaluation-only workspace row, vacuity and coverage notes and evaluation stops are omitted. As with file-local selected evaluation, an unresolved call in an unexamined file outside the selection cannot trigger a fail-closed verdict. The policy's on-unknown setting still applies to retained incompleteness. On unchanged inputs a run previously stopped by an evaluation budget may report a complete selected result. Whole-program and file-set findings retain workspace scope. In mixed policies the workspace scope explains that ordinary findings are restricted to selected_roots. Omitting the field reports whole-workspace results. An empty array selects no file anchors. Cannot be combined with `sources`, `diff_base`, or `diff_scoped`."
                    },
                    "inline_suppression_prefix": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": crate::policy::MAX_INLINE_SUPPRESSION_PREFIX_BYTES,
                        "pattern": "^[A-Za-z0-9_-]+$",
                        "description": "Inline suppression directive prefix (default bifrost), as in the CLI's --inline-suppression-prefix."
                    },

                    "policy_files": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_RUN_POLICY_PATH_BYTES,
                            "description": "One workspace-relative .rqlp policy path."
                        },
                        "minItems": 1,
                        "maxItems": max_policy_files,
                        "uniqueItems": true,
                        "description": "Optional explicit workspace policy roots to evaluate together."
                    },
                    "policy_packs": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_RUN_POLICY_SELECTOR_BYTES
                        },
                        "minItems": 1,
                        "maxItems": max_policy_files,
                        "uniqueItems": true,
                        "description": "Optional host-configured pack ids. Selectors intersect: with policy_ids or policy_categories, only policies in this pack that also satisfy those run."
                    },
                    "policy_categories": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_RUN_POLICY_SELECTOR_BYTES
                        },
                        "minItems": 1,
                        "maxItems": max_policy_files,
                        "uniqueItems": true,
                        "description": "Optional host-configured policy categories. Selectors intersect: with policy_packs or policy_ids, only policies in this category that also satisfy those run."
                    },
                    "policy_ids": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_RUN_POLICY_SELECTOR_BYTES
                        },
                        "minItems": 1,
                        "maxItems": max_policy_files,
                        "uniqueItems": true,
                        "description": "Optional stable host-configured policy ids. Selectors intersect: with policy_packs or policy_categories, an id outside them selects nothing and is an error."
                    },
                    "suppression_file": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": crate::policy::MAX_POLICY_SUPPRESSION_PATH_BYTES,
                        "description": "Optional workspace-relative suppression JSON path. When set, it replaces the default files. By default Bifrost reads .bifrost/suppressions.json, .bifrost/suppressions.private.json, and .bifrost/suppressions.local.json, in that order."
                    },
                    "scope_file": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": crate::policy::MAX_POLICY_SCOPE_PATH_BYTES,
                        "description": "Optional workspace-relative directory-scope JSON path. Defaults to .bifrost/policy-scope.json."
                    },
                    "baseline_file": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": crate::policy::MAX_POLICY_BASELINE_PATH_BYTES,
                        "description": "Optional workspace-relative bulk-acceptance baseline JSON path. Defaults to .bifrost/baseline.json."
                    },
                    "evaluation_date": {
                        "type": "string",
                        "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$",
                        "description": "Explicit UTC calendar date used for suppression expiration."
                    },
                    "fail_on": {
                        "type": "string",
                        "enum": ["never", "finding", "note", "warning", "error"],
                        "default": "warning",
                        "description": "Finding threshold used to compute the returned policy status."
                    },
                    "diff_base": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_RUN_POLICY_DIFF_BASE_BYTES,
                        "description": "Optional git revision to diff against: the same policies also evaluate that commit's content, each finding is classified new or persisting, and only new findings gate. Any revision git rev-parse accepts."
                    },
                    "diff_scoped": {
                        "type": "boolean",
                        "default": false,
                        "description": "When true, with diff_base, the taint composition binds sinks only in procedures overlapping changed hunks from the diff base, and reports only findings whose sink lies in those procedures. The run carries a scope record that names the examined procedure ranges; an empty result is then no claim about sinks outside them. Other policies and the ICFG taint engine still run over the whole workspace and say so in their scope record. Requires diff_base and incremental true."
                    },
                    "incremental": {
                        "type": "boolean",
                        "default": true,
                        "description": "When true, full and diff scans reuse policy units from this repository's analyzer cache only after verifying their inputs, and publish the complete units they recompute. When false, evaluate every policy in full without policy-unit cache access. Canonical findings and exit status are the same either way."
                    },
                    "policy_cost_hints": {
                        "type": "object",
                        "maxProperties": crate::policy::PolicyBatchBudget::default().max_policies(),
                        "propertyNames": { "minLength": 1 },
                        "additionalProperties": { "type": "integer", "minimum": 0 },
                        "description": "Optional policy id to expected evaluation milliseconds. Parallel batches start unknown policies first, then hinted policies by descending cost. Advisory only; never changes the report."
                    },
                    "policy_deadlines_ms": {
                        "type": "object",
                        "maxProperties": crate::policy::PolicyBatchBudget::default().max_policies(),
                        "propertyNames": { "minLength": 1 },
                        "additionalProperties": { "type": "integer", "minimum": 1 },
                        "description": "Optional policy id to the most milliseconds the call may spend on that policy: preparing it and evaluating it, not counting time it waits for a worker. A policy that reaches its limit ends inconclusive with reason `rule_deadline_exceeded` and the exit status is unreliable; the other policies continue, and `report.execution.timed_out_policy_ids` lists it. A policy without an entry runs until the request budget. The request budget still bounds the whole call."
                    },
                    "stream_runs": {
                        "type": "boolean",
                        "default": false,
                        "description": "When true and the request carries a progress token, each policy's run is sent as soon as that policy finishes, as a `notifications/progress` whose `_meta[\"io.bifrost/policy-run\"]` is `{policy_id, progress, run}`; `progress` is `completed`, `interrupted`, `timed_out` or `pending`. These runs are sent before the result, in the order policies finish, and are not yet reviewed: suppressions, the scope file, the baseline and the diff_base classification apply only in the final report, which stays authoritative. Delivery is best effort: a client that cannot keep up may miss one. A call run as an MCP task streams nothing, and neither does a `selected_roots` request: read its final response for the complete report."
                    },
                    "include_stage_timings": {
                        "type": "boolean",
                        "default": false,
                        "description": "When true, the result carries a `stage_timings` sibling with wall-clock per-stage attribution (selection, suppression preflight, workspace snapshot, registration, preparation, diff base, evaluation, report construction). Timings are non-deterministic by nature and are delivered beside the canonical report, which stays byte-identical across invocations either way."
                    }
                },
                "required": ["evaluation_date"],
                "anyOf": [
                    { "required": ["policy_files"] },
                    { "required": ["policy_packs"] },
                    { "required": ["policy_categories"] },
                    { "required": ["policy_ids"] }
                ],
                "additionalProperties": false
            }),
        ),
        tool_descriptor(
            "explain_policy",
            // The format tag and both supported-family lists are read from the
            // policy crate, so a schema bump or a new adapter cannot leave this
            // text stale.
            &format!(
                "Explain one policy's verdict against the active immutable workspace snapshot. \
                 Pass `finding_id` to ask why a retained finding exists, `candidate` to ask why \
                 one explicit source position produced none, or `near_misses` to ask which \
                 subjects came closest. For a flow or taint policy a candidate is a pair: \
                 `candidate` is the observation (sink) position and `candidate_source` the \
                 origin (source) position, and the answer runs the production solver over only \
                 the analysis regions that bind both. The first two return a bounded, deterministic {} \
                 document: a node tree whose every node carries an outcome of satisfied, failed, \
                 or unknown, where unknown means the analyzer could not decide and is never \
                 evidence of absence. `near_misses` returns the sibling {} document: subjects \
                 ordered by how many of the policy's own declared predicates each one missed, \
                 each naming the predicate that dropped it, with the same three outcomes and the \
                 same rule that unknown is never evidence of absence and never counts as \
                 distance. This is a query about a policy, not a gate: it returns no status and \
                 no exit code. The selection must resolve to exactly one policy. `finding_id` is \
                 answered for {} policies, `candidate` for {} policies, and `near_misses` for {} \
                 policies; any other family reports an explicit adapter-unavailable condition. Candidates are \
                 never scanned for by default: supply the position you want explained, supply the \
                 list you want ranked, or ask `near_misses.enumerate_from_policy_seed` for a \
                 separately budgeted search that the policy's own seed scope bounds. Every answer \
                 states the `workspace_generation` it was produced under; pass that value back as \
                 `workspace_generation` to be refused rather than answered once the workspace has \
                 moved on. Every answer carries `semantic_models`; unless ready or no_models, the root is `unknown`.",
                crate::policy::POLICY_EXPLANATION_FORMAT,
                crate::policy::POLICY_NEAR_MISS_FORMAT,
                analysis_type_list(crate::policy::WHY_ADAPTER_ANALYSIS_TYPES),
                analysis_type_list(crate::policy::WHY_NOT_ADAPTER_ANALYSIS_TYPES),
                analysis_type_list(crate::policy::NEAR_MISS_ADAPTER_ANALYSIS_TYPES),
            ),
            json!({
                "type": "object",
                "properties": {
                    "policy_files": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_RUN_POLICY_PATH_BYTES,
                            "description": "One workspace-relative .rqlp policy path."
                        },
                        "minItems": 1,
                        "maxItems": 1,
                        "uniqueItems": true,
                        "description": "The workspace policy file to explain."
                    },
                    "policy_packs": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_RUN_POLICY_SELECTOR_BYTES
                        },
                        "minItems": 1,
                        "maxItems": 1,
                        "uniqueItems": true,
                        "description": "A built-in pack id that selects exactly one policy."
                    },
                    "policy_categories": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_RUN_POLICY_SELECTOR_BYTES
                        },
                        "minItems": 1,
                        "maxItems": 1,
                        "uniqueItems": true,
                        "description": "A built-in policy category that selects exactly one policy."
                    },
                    "policy_ids": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_RUN_POLICY_SELECTOR_BYTES
                        },
                        "minItems": 1,
                        "maxItems": 1,
                        "uniqueItems": true,
                        "description": "One stable built-in policy id."
                    },
                    "finding_id": {
                        "type": "string",
                        "minLength": EXPLAIN_POLICY_FINDING_ID_LENGTH,
                        "maxLength": EXPLAIN_POLICY_FINDING_ID_LENGTH,
                        "pattern": "^[0-9a-f]{64}$",
                        "description": "Ask why: the stable identity of a finding the policy's own run retains, as run_policy reports it."
                    },
                    "candidate": explain_policy_candidate_schema(
                        "Ask why-not: one explicit source position the policy did not report. For a flow or taint policy this is the observation (sink) position."
                    ),
                    "candidate_source": explain_policy_candidate_schema(
                        "With `candidate`, for a flow or taint policy only: the origin (source) position the tracked value enters at. Required for those families and refused for the others."
                    ),
                    "workspace_generation": {
                        "type": "string",
                        "minLength": EXPLAIN_POLICY_WORKSPACE_GENERATION_LENGTH,
                        "maxLength": EXPLAIN_POLICY_WORKSPACE_GENERATION_LENGTH,
                        "pattern": "^[0-9a-f]{64}$",
                        "description": "Answer only if the workspace still has this generation, and otherwise refuse with a stated mismatch instead of explaining a different workspace. The value is the workspace_generation field every explanation and ranking returns: read one answer, then pin it on every later question about the same report."
                    },
                    "near_misses": {
                        "type": "object",
                        "properties": {
                            "candidates": {
                                "type": "array",
                                "items": explain_policy_candidate_schema(
                                    "One explicit source position to measure."
                                ),
                                "minItems": 1,
                                "maxItems": MAX_EXPLAIN_POLICY_NEAR_MISS_CANDIDATES,
                                "description": "Rank exactly these positions. Nothing is searched for."
                            },
                            "enumerate_from_policy_seed": {
                                "type": "boolean",
                                "description": "Search for candidates inside the policy's own seed scope: its kind union, language filter and path globs, with every other declared predicate relaxed. Never a whole-repository scan, and refused when the seed declares no kind union."
                            },
                            "max_candidates": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": MAX_EXPLAIN_POLICY_NEAR_MISS_CANDIDATES,
                                "description": "How many ranked subjects to retain. What the bound removed is reported in the ranking's truncation record."
                            },
                            "max_executions": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": MAX_EXPLAIN_POLICY_NEAR_MISS_EXECUTIONS,
                                "description": "How many bounded queries the ranking may run, the enumerating one included. A ladder the bound cuts short leaves every surviving subject unknown rather than selected."
                            }
                        },
                        "oneOf": [
                            { "required": ["candidates"], "not": { "required": ["enumerate_from_policy_seed"] } },
                            { "required": ["enumerate_from_policy_seed"], "not": { "required": ["candidates"] } }
                        ],
                        "additionalProperties": false,
                        "description": "Ask which came closest: rank candidate subjects by how many of the policy's own declared predicates each one missed."
                    }
                },
                "oneOf": [
                    { "required": ["finding_id"], "not": { "anyOf": [{ "required": ["candidate"] }, { "required": ["candidate_source"] }, { "required": ["near_misses"] }] } },
                    { "required": ["candidate"], "not": { "anyOf": [{ "required": ["finding_id"] }, { "required": ["near_misses"] }] } },
                    { "required": ["near_misses"], "not": { "anyOf": [{ "required": ["finding_id"] }, { "required": ["candidate"] }, { "required": ["candidate_source"] }] } }
                ],
                "anyOf": [
                    { "required": ["policy_files"] },
                    { "required": ["policy_packs"] },
                    { "required": ["policy_categories"] },
                    { "required": ["policy_ids"] }
                ],
                "additionalProperties": false
            }),
        ),
        tool_descriptor(
            "flow_query",
            "Answer a flow or reachability question between program points selected by file and position. \
             `value_flow` asks whether the value at one point reaches another: one `from` with one or \
             more `to` candidates, or several `from` candidates with one `to`. Use `result_index` to select \
             a normal result of a multi-result call. `control_path` asks for a \
             control path between two points of one procedure. `call_path` asks whether the callable of \
             `from` reaches the call at `to` through static calls. An omitted or `value` `from` selects the innermost callable's entry from its declaration name or keyword, \
             a mapped body point (or mapped parameter name), a certified statement, or whitespace directly in its body; \
             unmapped signature tokens/expressions, unowned positions, and nested compile-time regions are refused; `call` \
             selects the call site. The answer has granularity `callable` \
             and says nothing about order from the selected position. Each pair answers `reached` with the \
             engine's witness, `not_reached` only from a complete search, or `incomplete` with the engine's \
             typed reasons. A point that does not select exactly one program point, or a question the \
             engine does not serve, returns `unsupported` with a typed reason. An absent path is not proof \
             when the answer is incomplete. `no_node_at_position` and `unsupported_node` refusals may include \
             `candidates` and `candidates_truncated`: span-correct positions on that line, including nodes \
             continuing onto it, selecting one program point for the requested role (or calls for a \
             `call_path` destination).",
            json!({
                "type": "object",
                "properties": {
                    "question": {
                        "type": "string",
                        "enum": ["value_flow", "control_path", "call_path"],
                        "description": "The question to answer."
                    },
                    "from": {
                        "type": "array",
                        "minItems": 1,
                        "items": flow_query_point_schema(),
                        "description": "Origin points. One, except for value_flow with several candidate sources."
                    },
                    "to": {
                        "type": "array",
                        "minItems": 1,
                        "items": flow_query_point_schema(),
                        "description": "Destination points. One, except for value_flow with several candidate sinks."
                    }
                },
                "required": ["question", "from", "to"],
                "additionalProperties": false
            }),
        ),
        tool_descriptor(
            "get_symbol_locations",
            "Get project-relative file paths and line ranges for known symbols after search_symbols; use before opening exact definitions.",
            crate::mcp_common::symbol_names_schema(),
        ),
        tool_descriptor(
            "get_symbol_ancestors",
            "Get nearest-parent-first ancestor class symbols for known classes after search_symbols; use when class inheritance context matters. Partial answers retain definite ancestors and add complete=false, incomplete_reasons and grouped alternatives.",
            crate::mcp_common::symbol_names_schema(),
        ),
        tool_descriptor(
            "most_relevant_files",
            "Given seed source files, rank related code by imports and git history; use after finding one relevant file to expand context. Every returned file carries a `test` classification (test, test_support, production, ambiguous); filter client-side when you want non-test files (usually by dropping test and test_support, since a project without a src/main convention never reports production) and raise `limit` to cover what you will drop.",
            json!({
                "type": "object",
                "properties": {
                    "seed_file_paths": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Project-relative seed files used to rank related files, or absolute paths inside the active workspace."
                    },
                    "seed_weights": {
                        "type": "array",
                        "items": { "type": "number", "exclusiveMinimum": 0.0 },
                        "description": "Optional raw per-seed weights aligned by index with seed_file_paths. When omitted, every seed uses weight 1.0."
                    },
                    "recency_half_life": {
                        "type": ["number", "null"],
                        "default": 250.0,
                        "exclusiveMinimum": 0.0,
                        "description": "Optional git recency half-life in commits. Omit for the default 250-commit exponential decay, or pass null for uniform weighting."
                    },
                    "ranking_mode": {
                        "type": "string",
                        "enum": ["cascade", "history_imports", "usage_graph", "usage_graph_exact"],
                        "default": "cascade",
                        "description": "Ranking source. cascade is the default: priority tiers over test/source mirrors, shared basenames, git co-edit, directory membership and import adjacency, and it still ranks in a repository with no usable history. history_imports is the git-first/import-fill ranking; usage_graph runs PageRank on the fast structured file graph; usage_graph_exact ranks the exact symbol-level caller-to-callee graph. Both usage modes use the history/import ranking to fill remaining slots. If graph construction is cancelled or exceeds the interactive budget, the response is marked incomplete and returns deterministic history/import ranking instead."
                    },
                    "limit": {
                        "type": "integer",
                        "default": 20,
                        "minimum": 0,
                        "description": "Maximum number of related files to return."
                    }
                },
                "required": ["seed_file_paths"]
            }),
        ),
        tool_descriptor(
            "file_graph",
            "Return the indexed workspace's fast file-to-file dependency graph in one call: by default, every indexed source file (`files`, including files with no edges) and each structured direct dependency (`edges`, from the dependent or importing file to the file it imports). Optional `paths` selects exact workspace-relative keys from `files` or directory prefixes at slash boundaries. Absolute paths are rejected. A trailing slash is directory-only and `.` selects all. Only selected files appear in `files`, with all outgoing edges even to unselected targets. Unmatched selectors make the result incomplete. This is the coarse file graph (imports and structured direct file dependencies), not the exact symbol-level `usage_graph`. Rust edges cover `use` imports and explicit external `mod` declarations such as `mod child;`, not path-only qualified references without `use`. A Go import links the importing file to every file of the imported package, and files in the same Go package have no edges between them. Check `complete` and `incomplete` before treating a missing edge as proof of absence.",
            json!({
                "type": "object",
                "properties": {
                    "paths": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"type": "string", "minLength": 1},
                        "description": "Use exact workspace-relative keys from `files` or directory names. Absolute paths are rejected. A trailing slash selects only files under that directory and `.` selects all. Returns the selected files and their outgoing edges; an unmatched selector makes the result incomplete."
                    }
                },
                "additionalProperties": false
            }),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::collections::HashSet;

    #[test]
    fn configuration_value_regex_schema_matches_decoder_shape_and_bound() {
        let schema = configuration_facts_axis_schema(ConfigurationFactsFilterField::ValueRegex);
        assert_eq!(schema["type"], "string");
        assert_eq!(schema["minLength"], 1);
        assert_eq!(schema["maxLength"], MAX_STRING_PREDICATE_LENGTH);
    }

    #[test]
    #[hardwon(
        "#3839: the query_code schema omitted generation_sites, exports, configuration_facts, correlate, and require_both"
    )]
    fn query_code_schema_names_every_plan_source() {
        let query_code = extended_tool_descriptors()
            .into_iter()
            .find(|descriptor| descriptor["name"] == "query_code")
            .expect("query_code descriptor");
        let properties = &query_code["inputSchema"]["properties"];
        let variants = query_code["inputSchema"]["$defs"]["queryPlan"]["oneOf"]
            .as_array()
            .expect("query plan source variants");
        assert_eq!(variants.len(), ALL_QUERY_PLAN_SOURCES.len());
        for source in ALL_QUERY_PLAN_SOURCES {
            let label = source.label();
            assert!(
                properties.get(label).is_some(),
                "query_code has no property for source {label}"
            );
            assert!(
                variants
                    .iter()
                    .any(|variant| variant["required"] == json!([label])),
                "query plan has no oneOf variant for source {label}"
            );
        }
        assert_eq!(
            properties["call_reachability"]["required"],
            json!(["sources", "sinks"])
        );
        assert_eq!(
            properties["call_reachability"]["properties"]["depth"]["minimum"],
            1
        );
        let call_reachability = variants
            .iter()
            .find(|variant| variant["required"] == json!(["call_reachability"]))
            .expect("call_reachability source variant");
        let excluded = call_reachability["not"]["anyOf"]
            .as_array()
            .expect("call_reachability exclusions")
            .iter()
            .map(|entry| entry["required"][0].as_str().expect("excluded field"))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            excluded,
            ALL_QUERY_PLAN_SOURCES
                .iter()
                .map(|source| source.label())
                .chain(["inside", "inside_decl", "inside_iteration", "not_inside"])
                .filter(|field| *field != "call_reachability")
                .collect()
        );
    }

    #[test]
    #[hardwon(
        "63f9a52c1f86: query_code advertised a schema version default a JSON client could not submit"
    )]
    fn tool_schema_enums_are_strings_and_query_version_default_decodes() {
        for descriptor in extended_tool_descriptors() {
            let mut pending = vec![&descriptor["inputSchema"]];
            while let Some(value) = pending.pop() {
                match value {
                    Value::Object(object) => {
                        if let Some(values) = object.get("enum").and_then(Value::as_array) {
                            assert!(values.iter().all(Value::is_string), "{descriptor}");
                        }
                        pending.extend(object.values());
                    }
                    Value::Array(values) => pending.extend(values),
                    _ => {}
                }
            }
            if descriptor["name"] == "query_code" {
                let version = &descriptor["inputSchema"]["properties"]["schema_version"];
                assert_eq!(version["type"], "string");
                let query = crate::rql::CodeQuery::from_json(&json!({
                    "schema_version": version["default"],
                    "match": {"kind": "call"}
                }))
                .expect("advertised default must decode");
                assert_eq!(
                    query.to_canonical_json()["schema_version"],
                    version["default"]
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "#1575: test-file classification was hidden behind a filter and ordinary tests leaked into results"
    )]
    fn most_relevant_files_schema_exposes_ranking_modes() {
        let descriptor = extended_tool_descriptors()
            .into_iter()
            .find(|descriptor| descriptor["name"] == "most_relevant_files")
            .expect("most_relevant_files descriptor");
        let mode = &descriptor["inputSchema"]["properties"]["ranking_mode"];
        assert_eq!(
            mode["enum"],
            json!([
                "cascade",
                "history_imports",
                "usage_graph",
                "usage_graph_exact"
            ])
        );
        assert_eq!(mode["default"], "cascade");
        // #1575: the boolean test filter is gone; each result carries its own
        // classification and the caller applies the policy.
        assert!(
            descriptor["inputSchema"]["properties"]
                .get("include_tests")
                .is_none(),
            "{descriptor:#}"
        );
        assert!(
            descriptor["description"]
                .as_str()
                .expect("description")
                .contains("test_support"),
            "{descriptor:#}"
        );
    }

    #[test]
    fn file_graph_schema_and_description_pin_the_graph_contract() {
        assert!(EXTENDED_TOOL_NAMES.contains(&"file_graph"));
        assert!(!crate::mcp_slopcop::SLOPCOP_TOOL_NAMES.contains(&"file_graph"));
        // The 11 language fixtures return the same graph cold and ensured;
        // PHP is incomplete in both modes. Avoid workspace-wide preparation.
        // If a language later needs backfill for file edges, it should require
        // preparation at its own language/readiness boundary.
        assert!(!crate::searchtools_service::tool_requires_resolution(
            "file_graph"
        ));
        let descriptor = extended_tool_descriptors()
            .into_iter()
            .find(|descriptor| descriptor["name"] == "file_graph")
            .expect("file_graph descriptor");
        let schema = &descriptor["inputSchema"];
        assert_eq!(schema["additionalProperties"], false, "{descriptor:#}");
        assert!(schema.get("required").is_none(), "{descriptor:#}");
        let mut paths = schema["properties"]["paths"].clone();
        let paths_description = paths
            .as_object_mut()
            .and_then(|paths| paths.remove("description"));
        assert!(
            paths_description.is_some_and(|text| text.as_str().is_some_and(|t| !t.is_empty())),
            "{descriptor:#}"
        );
        assert_eq!(
            schema["properties"].as_object().map(|p| p.len()),
            Some(1),
            "{descriptor:#}"
        );
        assert_eq!(
            paths,
            json!({"type":"array","minItems":1,"items":{"type":"string","minLength":1}}),
            "{descriptor:#}"
        );
        let description = descriptor["description"].as_str().expect("description");
        for needle in [
            "mod child;",
            "same Go package have no edges",
            "including files with no edges",
            "Check `complete` and `incomplete`",
        ] {
            assert!(description.contains(needle), "{needle} in {description}");
        }
    }

    #[test]
    fn steps_parameter_schema_documents_every_registry_step() {
        let query_code = extended_tool_descriptors()
            .into_iter()
            .find(|descriptor| descriptor["name"] == "query_code")
            .expect("query_code descriptor");
        let steps_description = query_code["inputSchema"]["properties"]["steps"]["description"]
            .as_str()
            .expect("steps parameter description")
            .to_string();
        assert!(steps_description.starts_with(QUERY_STEPS_DESCRIPTION_PREFACE));
        // The reference is what an MCP client reads instead of the tool
        // description, so every step the build accepts has to be in it with
        // the signature and meaning the registry states.
        for op in ALL_QUERY_STEP_OPS {
            let line = format!("{} ({}): {}", op.label(), op.signature(), op.description());
            assert!(
                steps_description.lines().any(|rendered| rendered == line),
                "steps parameter schema is missing step `{}`",
                op.label()
            );
        }
    }

    #[test]
    #[hardwon("#17743: the MCP schema must admit a structured sibling argument predicate")]
    fn query_code_schema_accepts_sibling_argument() {
        let query_code = extended_tool_descriptors()
            .into_iter()
            .find(|descriptor| descriptor["name"] == "query_code")
            .expect("query_code descriptor");
        let validator = jsonschema::draft202012::new(&query_code["inputSchema"])
            .expect("valid query_code schema");
        let predicate = json!({"field": "site.value", "op": "eq", "value": {"boolean": true}});
        for selector in [json!({"formal_name": "flag"}), json!({"formal_index": 1})] {
            let mut step = json!({"op": "sibling_argument", "where": [predicate.clone()]});
            step.as_object_mut()
                .unwrap()
                .extend(selector.as_object().unwrap().clone());
            let query = json!({"match": {"kind": "call"}, "steps": [
                {"op": "call_shape"}, {"op": "call_bindings"}, step
            ]});
            assert!(validator.is_valid(&query), "schema rejected {query}");
            crate::rql::CodeQuery::from_json(&query).expect("advertised request must decode");
        }
        for step in [
            json!({"op": "sibling_argument", "where": [predicate.clone()]}),
            json!({"op": "sibling_argument", "formal_name": "flag", "formal_index": 1, "where": [predicate.clone()]}),
            json!({"op": "sibling_argument", "formal_name": "flag"}),
        ] {
            let query = json!({"match": {"kind": "call"}, "steps": [
                {"op": "call_shape"}, {"op": "call_bindings"}, step
            ]});
            assert!(!validator.is_valid(&query), "schema accepted {query}");
            assert!(crate::rql::CodeQuery::from_json(&query).is_err());
        }
    }

    #[test]
    fn query_code_schema_exposes_typed_pipeline_steps() {
        let query_code = extended_tool_descriptors()
            .into_iter()
            .find(|descriptor| descriptor["name"] == "query_code")
            .expect("query_code descriptor");
        let steps = &query_code["inputSchema"]["properties"]["steps"];
        assert_eq!(steps["maxItems"], MAX_QUERY_STEPS);
        // The accepted ops and the registry are the same set. A step may appear
        // in several variants because its option shapes are separate variants,
        // so this is set coverage and not a per-variant count. The expectation
        // is derived from the registry rather than transcribed, because a
        // transcribed list silently stops covering the step a later slice adds
        // -- `060129ca8` added three topology steps and this assertion carried
        // the pre-topology list forward.
        let mut accepted: HashSet<&str> = HashSet::new();
        for variant in steps["items"]["oneOf"]
            .as_array()
            .expect("step variants are an array")
        {
            let op = &variant["properties"]["op"];
            match op["enum"].as_array() {
                Some(labels) => accepted.extend(
                    labels
                        .iter()
                        .map(|label| label.as_str().expect("step op labels are strings")),
                ),
                None => {
                    accepted.insert(
                        op["const"]
                            .as_str()
                            .expect("each step variant constrains op by enum or const"),
                    );
                }
            }
        }
        for op in ALL_QUERY_STEP_OPS {
            assert!(
                accepted.remove(op.label()),
                "step `{}` is not accepted by any step variant",
                op.label()
            );
        }
        assert!(
            accepted.is_empty(),
            "step schema accepts ops that are not in the registry: {accepted:?}"
        );
        assert_eq!(
            steps["items"]["oneOf"][3]["properties"]["depth"]["minimum"],
            1
        );
        let guarded_paths = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| variant["properties"]["op"]["const"] == "guarded_paths")
            .expect("guarded-paths traversal schema");
        assert_eq!(
            guarded_paths["properties"]["depth"],
            json!({
                "type": "integer", "minimum": 0, "maximum": 8, "default": 1
            })
        );
        assert_eq!(
            guarded_paths["properties"]["direction"]["enum"],
            json!(["outgoing", "incoming"])
        );
        assert_eq!(
            guarded_paths["properties"]["event"]["enum"],
            json!(["call", "write", "return", "raise", "all"])
        );
        let contract_cases = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| variant["properties"]["op"]["const"] == "contract_cases")
            .expect("contract-cases traversal schema");
        assert_eq!(
            contract_cases["properties"]["kind"]["enum"],
            json!(["return", "error", "panic", "all"])
        );
        assert_eq!(
            contract_cases["properties"]["depth"],
            json!({"type":"integer", "minimum":0, "maximum":8, "default":1})
        );
        let value_transfers = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| variant["properties"]["op"]["const"] == "value_transfers")
            .expect("value-transfers traversal schema");
        assert_eq!(
            value_transfers["properties"]["direction"]["enum"],
            json!(["upstream", "downstream"])
        );
        assert_eq!(
            value_transfers["properties"]["port"]["enum"],
            json!(["return", "argument", "input", "write"])
        );
        assert_eq!(
            value_transfers["properties"]["depth"],
            json!({"type":"integer", "minimum":0, "maximum":8, "default":2})
        );
        let receiver_variant = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["op"]["enum"] == json!(["receiver_targets", "points_to"])
            })
            .expect("receiver traversal schema");
        let member_targets_variant = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| variant["properties"]["op"]["const"] == "member_targets")
            .expect("member-targets traversal schema");
        assert_eq!(
            member_targets_variant["properties"]["member_form"]["items"]["enum"],
            json!(["field", "property", "method", "event", "other"])
        );
        assert_eq!(
            member_targets_variant["properties"]["trivial_property"]["type"],
            "boolean"
        );
        assert_eq!(receiver_variant["properties"]["capture"]["minLength"], 1);
        let typestate_variant = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["op"]["enum"]
                    .as_array()
                    .is_some_and(|ops| ops.iter().any(|op| op == "typestate"))
            })
            .expect("typestate traversal schema");
        assert_eq!(typestate_variant["required"], json!(["op", "protocol_ref"]));
        let value_flow_variant = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["op"]["enum"]
                    .as_array()
                    .is_some_and(|ops| ops.iter().any(|op| op == "value_flow"))
            })
            .expect("value-flow traversal completion schema");
        assert_eq!(value_flow_variant["required"], json!(["op", "plan_ref"]));
        assert_eq!(value_flow_variant["properties"]["plan_ref"]["minLength"], 3);
        let taint_variant = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["op"]["enum"]
                    .as_array()
                    .is_some_and(|ops| ops.iter().any(|op| op == "taint"))
            })
            .expect("taint traversal completion schema");
        assert_eq!(taint_variant["required"], json!(["op", "taint_ref"]));
        assert_eq!(taint_variant["properties"]["taint_ref"]["minLength"], 3);
        let witness_variant = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["op"]["enum"]
                    .as_array()
                    .is_some_and(|ops| ops.iter().any(|op| op == "witness"))
            })
            .expect("witness traversal schema");
        assert_eq!(witness_variant["properties"]["max_steps"]["minimum"], 0);
        assert_eq!(witness_variant["properties"]["max_bytes"]["minimum"], 0);
        assert_eq!(
            receiver_variant["properties"]["capture"]["maxLength"],
            MAX_CAPTURE_LENGTH
        );
        assert_eq!(receiver_variant["required"], json!(["op"]));
        let variants = steps["items"]["oneOf"]
            .as_array()
            .expect("typed query-step variants");
        let variant_ops = |variant: &Value| {
            variant["properties"]["op"]["enum"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .chain(
                    variant["properties"]["op"]["const"]
                        .as_str()
                        .map(str::to_owned),
                )
                .collect::<Vec<_>>()
        };
        let mut advertised_counts = std::collections::BTreeMap::new();
        for variant in variants {
            for label in variant_ops(variant)
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
            {
                *advertised_counts.entry(label).or_insert(0) += 1;
            }
        }
        let advertised = advertised_counts
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        let registered = ALL_QUERY_STEP_OPS
            .iter()
            .map(|op| op.label())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(advertised, registered);

        // The first variant is the option-free form. Operators with a
        // constrained option axis must appear only in their matching variant;
        // hierarchy and call-input operators intentionally have multiple
        // forms for their required options.
        let plain_ops = variant_ops(&variants[0])
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        for op in ALL_QUERY_STEP_OPS {
            let option_bearing = [
                op.allows_hierarchy_options(),
                op.allows_reference_options(),
                op.allows_call_options(),
                op.allows_call_site_options(),
                op.allows_receiver_options(),
                op.allows_field_write_value_options(),
                op.allows_typestate_options(),
                op.allows_value_flow_options(),
                op.allows_taint_options(),
                op.allows_witness_options(),
                op.allows_occurrence_options(),
                op.allows_binding_options(),
                op.allows_candidate_options(),
                op.allows_binding_of_options(),
                op.allows_edge_options(),
                op.allows_state_event_options(),
                op.allows_flow_relation_options(),
                op.allows_guarded_path_options(),
                op.allows_contract_case_options(),
                op.allows_value_transfer_options(),
                op.allows_control_relation_options(),
                op.allows_rewrite_path_options(),
                op.allows_segment_options(),
                *op == QueryStepOp::SiblingArgument,
            ]
            .into_iter()
            .any(std::convert::identity);
            let expected_variants = if op.label() == "call_input" || op.allows_hierarchy_options() {
                3
            } else {
                1
            };
            assert_eq!(
                advertised_counts.get(op.label()),
                Some(&expected_variants),
                "operator {} appears in the wrong number of schema variants",
                op.label()
            );
            if option_bearing {
                assert!(
                    !plain_ops.contains(op.label()),
                    "option-bearing {} leaked into plain",
                    op.label()
                );
            } else if op.label() != "call_input" {
                assert!(
                    plain_ops.contains(op.label()),
                    "plain {} is not accepted",
                    op.label()
                );
            }
        }
        for op in [
            "target_of",
            "source_set_of",
            "topology_edges_of",
            "build_configuration_of",
        ] {
            assert!(
                plain_ops.contains(op),
                "topology operator {op} must be plain"
            );
        }
        let occurrence_variant = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["op"]["enum"]
                    .as_array()
                    .is_some_and(|ops| ops.iter().any(|op| op == "occurrences_in"))
            })
            .expect("occurrence traversal schema");
        assert_eq!(occurrence_variant["required"], json!(["op"]));
        assert!(
            occurrence_variant["properties"]["role"]["items"]["enum"]
                .as_array()
                .is_some_and(|roles| roles.iter().any(|role| role == "binder")),
            "occurrence steps advertise the role vocabulary"
        );
        let edge_variant = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["op"]["enum"]
                    .as_array()
                    .is_some_and(|ops| ops.iter().any(|op| op == "edges_of"))
            })
            .expect("reference-edge traversal schema");
        assert_eq!(
            edge_variant["properties"]["op"]["enum"],
            json!(["edges_of", "edges_from"])
        );
        let state_event_variant = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["op"]["enum"]
                    .as_array()
                    .is_some_and(|ops| ops.iter().any(|op| op == "state_events_of"))
            })
            .expect("state-event traversal schema");
        assert_eq!(
            state_event_variant["properties"]["event_class"]["items"]["enum"],
            json!(["establish", "kill", "read"])
        );
        assert_eq!(
            state_event_variant["properties"]["subject"]["items"]["enum"],
            json!(["binding", "property"])
        );
        assert_eq!(state_event_variant["required"], json!(["op"]));

        let flow_relation_variant = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["op"]["enum"]
                    .as_array()
                    .is_some_and(|ops| ops.iter().any(|op| op == "flow_relations_of"))
            })
            .expect("flow-relation traversal schema");
        assert_eq!(
            flow_relation_variant["properties"]["flow_relation"]["items"]["enum"],
            json!(["reaching", "dominates", "same_evaluation"])
        );
        assert_eq!(
            flow_relation_variant["properties"]["certainty"]["items"]["enum"],
            json!(["exact", "may"])
        );
        // The projections take no options, so they ride in the plain variant
        // exactly like `edge_target` does.
        assert!(
            steps["items"]["oneOf"][0]["properties"]["op"]["enum"]
                .as_array()
                .is_some_and(|ops| ops.iter().any(|op| op == "flow_source")
                    && ops.iter().any(|op| op == "flow_target")),
            "the flow projections must be advertised as option-free steps"
        );

        let rewrite_path_variant = steps["items"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| {
                variant["properties"]["op"]["enum"]
                    .as_array()
                    .is_some_and(|ops| ops.iter().any(|op| op == "rewrite_paths_of"))
            })
            .expect("rewrite-path traversal schema");
        assert_eq!(
            rewrite_path_variant["properties"]["domain"]["items"]["enum"],
            json!(["rust_import_alias"])
        );
        assert_eq!(
            rewrite_path_variant["properties"]["rewrite_outcome"]["items"]["enum"],
            json!(["converged", "cycle", "exceeded_budget"])
        );
        assert_eq!(rewrite_path_variant["required"], json!(["op"]));

        // The edge filter's `surface` is optional with no default, because the
        // canonical edge answer includes editor-only rows.
        assert_eq!(edge_variant["required"], json!(["op"]));
        assert!(
            edge_variant["properties"]["surface"]
                .get("default")
                .is_none(),
            "the edge surface axis must not advertise a default"
        );
        assert_eq!(
            edge_variant["properties"]["site_class"]["items"]["enum"],
            json!(["use_site", "declaration_site"])
        );
        assert_eq!(
            query_code["inputSchema"]["properties"]["schema_version"]["enum"],
            json!(["1"])
        );
        assert_eq!(
            query_code["inputSchema"]["properties"]["execution_mode"]["enum"],
            json!(["results", "explain", "profile"])
        );
        assert_eq!(
            query_code["inputSchema"]["properties"]["execution_mode"]["default"],
            "results"
        );
        for op in ["union", "intersect", "except"] {
            let composition = &query_code["inputSchema"]["properties"][op];
            assert_eq!(composition["minItems"], 2);
            assert_eq!(composition["maxItems"], MAX_QUERY_BRANCHES);
            assert_eq!(composition["items"]["$ref"], "#/$defs/queryPlan");
        }
        assert_eq!(
            query_code["inputSchema"]["$defs"]["queryPlan"]["additionalProperties"],
            false
        );
        let nested_plan = &query_code["inputSchema"]["$defs"]["queryPlan"];
        assert!(
            nested_plan["properties"].get("execution_mode").is_none(),
            "execution mode is a root-only query control"
        );
        for field in [
            "match",
            "inside",
            "inside_decl",
            "inside_iteration",
            "not_inside",
            "occurrences",
            "dependency_evidence",
            "where",
            "languages",
            "union",
            "intersect",
            "except",
        ] {
            assert_eq!(
                query_code["inputSchema"]["properties"][field], nested_plan["properties"][field],
                "root and nested plan schemas drifted for {field}"
            );
        }
        // A branch accepts exactly the steps the root accepts. Only the prose
        // differs: the generated step reference is attached once, to the root
        // parameter, and the branch points at it rather than repeating several
        // thousand characters into the same payload.
        let root_steps = &query_code["inputSchema"]["properties"]["steps"];
        let nested_steps = &nested_plan["properties"]["steps"];
        for field in ["type", "maxItems", "items"] {
            assert_eq!(
                root_steps[field], nested_steps[field],
                "root and nested step schemas drifted for {field}"
            );
        }
        assert_eq!(nested_steps["description"], BRANCH_QUERY_STEPS_DESCRIPTION);
        for op in ["union", "intersect", "except"] {
            let variant = nested_plan["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .find(|variant| variant["required"] == json!([op]))
                .expect("set source variant");
            let excluded = variant["not"]["anyOf"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["required"][0].as_str().unwrap())
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                excluded,
                ALL_QUERY_PLAN_SOURCES
                    .iter()
                    .map(|source| source.label())
                    .chain([
                        "inside",
                        "inside_decl",
                        "inside_iteration",
                        "languages",
                        "not_inside",
                        "where",
                    ])
                    .filter(|field| *field != op)
                    .collect()
            );
        }
        let query_file_variant = &query_code["inputSchema"]["oneOf"][1];
        let excluded = query_file_variant["not"]["anyOf"]
            .as_array()
            .expect("query_file exclusions")
            .iter()
            .map(|entry| entry["required"][0].as_str().expect("excluded field name"))
            .collect::<std::collections::BTreeSet<_>>();
        let inline_properties = query_code["inputSchema"]["properties"]
            .as_object()
            .expect("query_code properties")
            .keys()
            .map(String::as_str)
            .filter(|field| *field != "query_file")
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(excluded, inline_properties);
    }

    #[test]
    fn explain_policy_schema_is_bounded_to_one_policy_and_one_question() {
        let descriptor = extended_tool_descriptors()
            .into_iter()
            .find(|descriptor| descriptor["name"] == "explain_policy")
            .expect("explain_policy descriptor");
        let schema = &descriptor["inputSchema"];
        assert_eq!(schema["additionalProperties"], false);

        // One policy: every selector accepts exactly one entry.
        for selector in [
            "policy_files",
            "policy_packs",
            "policy_categories",
            "policy_ids",
        ] {
            let property = &schema["properties"][selector];
            assert_eq!(property["minItems"], 1, "{selector}");
            assert_eq!(property["maxItems"], 1, "{selector}");
            assert_eq!(property["uniqueItems"], true, "{selector}");
        }
        assert_eq!(
            schema["properties"]["policy_files"]["items"]["maxLength"],
            MAX_RUN_POLICY_PATH_BYTES
        );
        assert_eq!(
            schema["properties"]["policy_ids"]["items"]["maxLength"],
            MAX_RUN_POLICY_SELECTOR_BYTES
        );
        assert_eq!(
            schema["anyOf"].as_array().map(Vec::len),
            Some(4),
            "at least one selector is required"
        );

        // One question: the three targets exclude each other pairwise, and a
        // flow candidate's source position belongs to the candidate question.
        assert_eq!(
            schema["oneOf"],
            json!([
                { "required": ["finding_id"], "not": { "anyOf": [{ "required": ["candidate"] }, { "required": ["candidate_source"] }, { "required": ["near_misses"] }] } },
                { "required": ["candidate"], "not": { "anyOf": [{ "required": ["finding_id"] }, { "required": ["near_misses"] }] } },
                { "required": ["near_misses"], "not": { "anyOf": [{ "required": ["finding_id"] }, { "required": ["candidate"] }, { "required": ["candidate_source"] }] } }
            ])
        );
        assert_eq!(
            schema["properties"]["candidate_source"]["required"],
            json!(["path", "byte_start"])
        );
        let finding_id = &schema["properties"]["finding_id"];
        assert_eq!(finding_id["pattern"], "^[0-9a-f]{64}$");
        assert_eq!(finding_id["minLength"], EXPLAIN_POLICY_FINDING_ID_LENGTH);
        assert_eq!(finding_id["maxLength"], EXPLAIN_POLICY_FINDING_ID_LENGTH);
        let candidate = &schema["properties"]["candidate"];
        assert_eq!(candidate["required"], json!(["path", "byte_start"]));
        assert_eq!(candidate["additionalProperties"], false);
        assert_eq!(candidate["properties"]["byte_end"]["type"], "integer");
        assert_eq!(candidate["properties"]["byte_start"]["minimum"], 0);

        // The workspace pin is spelled exactly as the answer prints it, so a
        // caller can round-trip the value it read without reformatting.
        let generation = &schema["properties"]["workspace_generation"];
        assert_eq!(generation["pattern"], "^[0-9a-f]{64}$");
        assert_eq!(
            generation["minLength"],
            EXPLAIN_POLICY_WORKSPACE_GENERATION_LENGTH
        );
        assert_eq!(
            generation["maxLength"],
            EXPLAIN_POLICY_WORKSPACE_GENERATION_LENGTH
        );
        assert!(
            schema["oneOf"]
                .as_array()
                .expect("the three questions")
                .iter()
                .all(|branch| branch["required"] != json!(["workspace_generation"])),
            "the pin is not a fourth question: {schema:#}"
        );

        // Nothing gate-shaped: an explanation is a query.
        for gating in ["fail_on", "diff_base", "baseline_file", "evaluation_date"] {
            assert!(
                schema["properties"].get(gating).is_none(),
                "`{gating}` has no meaning for an explanation: {descriptor:#}"
            );
        }

        let description = descriptor["description"]
            .as_str()
            .expect("explain_policy description");
        assert!(
            description.contains(crate::policy::POLICY_EXPLANATION_FORMAT),
            "the versioned format is interpolated, never written out: {description}"
        );
        assert!(
            description.contains("never evidence of absence"),
            "the unknown-is-not-failed contract is stated: {description}"
        );
        assert!(
            description.contains("not a gate"),
            "the exit-status contract is stated: {description}"
        );
    }

    /// Issue 2500: the near-miss request form is bounded by construction, and
    /// its two enumeration routes exclude each other, so a request can never
    /// mean "search the repository".
    #[test]
    fn explain_policy_near_miss_schema_is_bounded_and_never_a_repository_scan() {
        let descriptor = extended_tool_descriptors()
            .into_iter()
            .find(|descriptor| descriptor["name"] == "explain_policy")
            .expect("explain_policy descriptor");
        let near_misses = &descriptor["inputSchema"]["properties"]["near_misses"];
        assert_eq!(near_misses["additionalProperties"], false);

        // Enumeration is the caller's list or the policy's own seed scope,
        // never both and never neither.
        assert_eq!(
            near_misses["oneOf"],
            json!([
                { "required": ["candidates"], "not": { "required": ["enumerate_from_policy_seed"] } },
                { "required": ["enumerate_from_policy_seed"], "not": { "required": ["candidates"] } }
            ])
        );

        let candidates = &near_misses["properties"]["candidates"];
        assert_eq!(candidates["minItems"], 1);
        assert_eq!(
            candidates["maxItems"],
            MAX_EXPLAIN_POLICY_NEAR_MISS_CANDIDATES
        );
        assert_eq!(
            candidates["items"],
            descriptor["inputSchema"]["properties"]["candidate"]
                .as_object()
                .map(|candidate| {
                    let mut items = candidate.clone();
                    items.insert(
                        "description".to_string(),
                        Value::String("One explicit source position to measure.".to_string()),
                    );
                    Value::Object(items)
                })
                .expect("the candidate schema is an object"),
            "one candidate shape serves both request forms"
        );

        // Both budgets are bounded on each side.
        for (bound, maximum) in [
            ("max_candidates", MAX_EXPLAIN_POLICY_NEAR_MISS_CANDIDATES),
            ("max_executions", MAX_EXPLAIN_POLICY_NEAR_MISS_EXECUTIONS),
        ] {
            let property = &near_misses["properties"][bound];
            assert_eq!(property["type"], "integer", "{bound}");
            assert_eq!(property["minimum"], 1, "{bound}");
            assert_eq!(property["maximum"], maximum, "{bound}");
        }

        let description = descriptor["description"]
            .as_str()
            .expect("explain_policy description");
        assert!(
            description.contains(crate::policy::POLICY_NEAR_MISS_FORMAT),
            "the sibling ranking format is interpolated, never written out: {description}"
        );
        assert!(
            description.contains("never counts as distance"),
            "the unknown-is-not-distance contract is stated: {description}"
        );
        assert!(
            description.contains("never scanned for by default"),
            "the enumeration contract is stated: {description}"
        );
    }

    #[test]
    fn run_policy_schema_requires_bounded_mixed_inputs() {
        let descriptor = extended_tool_descriptors()
            .into_iter()
            .find(|descriptor| descriptor["name"] == "run_policy")
            .expect("run_policy descriptor");
        let schema = &descriptor["inputSchema"];
        let policy_files = &schema["properties"]["policy_files"];
        assert_eq!(schema["properties"]["sources"]["type"], "array");
        assert!(schema["properties"]["sources"].get("maxItems").is_none());
        assert_eq!(
            schema["properties"]["inline_suppression_prefix"]["maxLength"],
            crate::policy::MAX_INLINE_SUPPRESSION_PREFIX_BYTES
        );
        assert_eq!(schema["required"], json!(["evaluation_date"]));
        assert_eq!(schema["anyOf"].as_array().map(Vec::len), Some(4));
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(policy_files["minItems"], 1);
        assert_eq!(
            policy_files["maxItems"],
            crate::policy::PolicyBatchBudget::default().max_policies()
        );
        assert_eq!(policy_files["uniqueItems"], true);
        assert_eq!(
            policy_files["items"]["maxLength"],
            MAX_RUN_POLICY_PATH_BYTES
        );
        for selector in ["policy_packs", "policy_categories", "policy_ids"] {
            let property = &schema["properties"][selector];
            assert_eq!(property["minItems"], 1);
            assert_eq!(
                property["maxItems"],
                crate::policy::PolicyBatchBudget::default().max_policies()
            );
            assert_eq!(property["uniqueItems"], true);
            assert_eq!(
                property["items"]["maxLength"],
                MAX_RUN_POLICY_SELECTOR_BYTES
            );
        }
        assert_eq!(
            schema["properties"]["evaluation_date"]["pattern"],
            "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
        );
        assert_eq!(
            schema["properties"]["suppression_file"]["maxLength"],
            crate::policy::MAX_POLICY_SUPPRESSION_PATH_BYTES
        );
        assert_eq!(
            schema["properties"]["scope_file"]["maxLength"],
            crate::policy::MAX_POLICY_SCOPE_PATH_BYTES
        );
        assert_eq!(schema["properties"]["baseline_file"]["type"], "string");
        assert_eq!(schema["properties"]["baseline_file"]["minLength"], 1);
        assert_eq!(
            schema["properties"]["baseline_file"]["maxLength"],
            crate::policy::MAX_POLICY_BASELINE_PATH_BYTES
        );
        assert_eq!(
            schema["properties"]["fail_on"]["enum"],
            json!(["never", "finding", "note", "warning", "error"])
        );
        assert_eq!(schema["properties"]["fail_on"]["default"], "warning");
        assert_eq!(schema["properties"]["diff_base"]["type"], "string");
        assert_eq!(schema["properties"]["diff_base"]["minLength"], 1);
        assert_eq!(
            schema["properties"]["diff_base"]["maxLength"],
            MAX_RUN_POLICY_DIFF_BASE_BYTES
        );
        assert_eq!(schema["properties"]["selected_roots"]["type"], "array");
        assert_eq!(
            schema["properties"]["selected_roots"]["items"]["type"],
            "string"
        );
        assert_eq!(
            schema["properties"]["selected_roots"]["items"]["minLength"],
            1
        );
        assert_eq!(
            schema["properties"]["selected_roots"]["items"]["maxLength"],
            MAX_RUN_POLICY_PATH_BYTES
        );
        assert_eq!(
            schema["properties"]["include_stage_timings"]["type"],
            "boolean"
        );
        assert_eq!(
            schema["properties"]["include_stage_timings"]["default"],
            false
        );
    }
}
