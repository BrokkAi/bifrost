use super::*;

/// Parameter decorator rows keep the decorator application anchored to its
/// parameter while resolving aliased imports structurally. A same-named
/// decoy remains a separate binding, so policies can select the module target
/// without relying on the local spelling (#2644). Concrete method and
/// constructor parameters must carry the complete semantic owner, ordinal,
/// and value-port identity; syntax-only rows remain explicitly incomplete.
#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn decorated_parameter_rows_expose_aliased_import_identity_and_near_miss() {
    let source = r#"
import { Query as NestQuery } from "@nestjs/common";
import { Query as DecoyQuery } from "./decoy";

class Controller {
    constructor(@NestQuery() @DecoyQuery() id: string, other: string) {}

    method(@NestQuery() @DecoyQuery() @Unknown() value: string, @NestQuery() page: number) {}
}
"#;
    let project = InlineTestProject::new()
        .file("app.ts", source)
        .file("decoy.ts", "export function Query() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "parameter" },
        "steps": [{ "op": "decorator_bindings" }],
        "result_detail": "full"
    }))
    .expect("decorator binding query");

    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    assert_eq!(result.results.len(), 6, "{}", result.render_text());
    let rows = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::DecoratedParameter { value } => value,
            other => panic!("expected decorated parameter row, got {other:?}"),
        })
        .collect::<Vec<_>>();
    let nest = rows
        .iter()
        .filter(|row| row.module.as_deref() == Some("@nestjs/common"))
        .collect::<Vec<_>>();
    assert_eq!(nest.len(), 3, "{rows:#?}");
    assert!(
        nest.iter().all(|row| {
            row.decorator_name == "NestQuery"
                && row.imported_name.as_deref() == Some("Query")
                && row.binding_status == "imported"
                && row.owner_id.is_some()
                && row.procedure_id.is_some()
                && row.value_id.is_some()
                && row.parameter_ordinal.is_some()
                && row.port_id.is_some()
                && row.completion == "complete"
                && row.coverage == "complete"
        }),
        "NestQuery rows must be complete: {nest:#?}"
    );
    let mut nest_ordinals = nest
        .iter()
        .map(|row| row.parameter_ordinal.expect("complete parameter ordinal"))
        .collect::<Vec<_>>();
    nest_ordinals.sort_unstable();
    assert_eq!(nest_ordinals, vec![0, 0, 1], "{nest:#?}");
    let same_ordinal = nest
        .iter()
        .filter(|row| row.parameter_ordinal == Some(0))
        .collect::<Vec<_>>();
    assert_eq!(
        same_ordinal.len(),
        2,
        "constructor and method ordinal zero: {nest:#?}"
    );
    assert_ne!(same_ordinal[0].owner_id, same_ordinal[1].owner_id);
    assert_ne!(same_ordinal[0].procedure_id, same_ordinal[1].procedure_id);
    assert_ne!(same_ordinal[0].value_id, same_ordinal[1].value_id);
    assert_ne!(same_ordinal[0].port_id, same_ordinal[1].port_id);
    let mut nest_procedures = nest
        .iter()
        .map(|row| row.procedure_id.as_ref().expect("complete procedure id"))
        .collect::<Vec<_>>();
    nest_procedures.sort_unstable();
    nest_procedures.dedup();
    assert_eq!(
        nest_procedures.len(),
        2,
        "constructor and method owners: {nest:#?}"
    );

    let decoy = rows
        .iter()
        .filter(|row| row.module.as_deref() == Some("./decoy"))
        .collect::<Vec<_>>();
    assert_eq!(decoy.len(), 2, "{rows:#?}");
    assert!(
        decoy.iter().all(|row| {
            row.decorator_name == "DecoyQuery"
                && row.imported_name.as_deref() == Some("Query")
                && row.binding_status == "imported"
                && row.completion == "complete"
                && row.coverage == "complete"
                && row.owner_id.is_some()
                && row.procedure_id.is_some()
                && row.value_id.is_some()
                && row.parameter_ordinal.is_some()
                && row.port_id.is_some()
        }),
        "decoy rows must be complete: {decoy:#?}"
    );

    // Two decorators on one parameter share the exact semantic parameter
    // identity while retaining distinct decorator identities.
    for decoy_row in &decoy {
        let matching_nest = nest
            .iter()
            .find(|row| row.parameter_id == decoy_row.parameter_id)
            .expect("each decoy decorator has its NestQuery decorator");
        assert_ne!(matching_nest.decorator_id, decoy_row.decorator_id);
        assert_eq!(matching_nest.owner_id, decoy_row.owner_id);
        assert_eq!(matching_nest.procedure_id, decoy_row.procedure_id);
        assert_eq!(matching_nest.value_id, decoy_row.value_id);
        assert_eq!(matching_nest.parameter_ordinal, decoy_row.parameter_ordinal);
        assert_eq!(matching_nest.port_id, decoy_row.port_id);
        assert_eq!(matching_nest.range, decoy_row.range);
        assert_eq!(
            matching_nest.range.start_column,
            matching_nest.decorator_range.start_column
        );
        assert!(matching_nest.range.end_column > matching_nest.decorator_range.end_column);
        assert!(
            decoy_row.decorator_range.start_column > matching_nest.decorator_range.start_column
        );
    }

    let unknown = rows
        .iter()
        .find(|row| row.decorator_name == "Unknown")
        .expect("unresolved decorator row");
    assert_eq!(unknown.binding_status, "unresolved");
    assert_eq!(unknown.completion, "incomplete");
    assert_eq!(unknown.coverage, "partial");
    assert!(unknown.reason.is_some());
    assert!(unknown.owner_id.is_some());
    assert!(unknown.procedure_id.is_some());
    assert!(unknown.value_id.is_some());
    assert!(unknown.parameter_ordinal.is_some());
    assert!(unknown.port_id.is_some());
    assert!(rows.iter().all(|row| row.decorator_id.is_some()));

    let filtered_query = CodeQuery::from_json(&json!({
        "match": { "kind": "parameter" },
        "steps": [{
            "op": "decorator_bindings",
            "module": "@nestjs/common",
            "imported_name": "Query"
        }]
    }))
    .expect("exact identity filter query");
    let filtered = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &filtered_query,
    );
    assert_eq!(filtered.results.len(), 3, "{}", filtered.render_text());
    assert_eq!(filtered.completion(), CodeQueryCompletion::Complete);
    assert!(
        filtered.results.iter().all(|item| {
            let CodeQueryResultValue::DecoratedParameter { value } = &item.value else {
                return false;
            };
            value.module.as_deref() == Some("@nestjs/common")
                && value.imported_name.as_deref() == Some("Query")
                && value.completion == "complete"
                && value.coverage == "complete"
                && value.procedure_id.is_some()
                && value.value_id.is_some()
                && value.parameter_ordinal.is_some()
                && value.port_id.is_some()
        }),
        "filtered rows must be complete: {}",
        filtered.render_text()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#2816: do not claim a complete semantic port for a syntax-only decorated parameter"
)]
fn decorated_parameter_without_semantic_procedure_stays_incomplete() {
    let source = r#"
import { Query as NestQuery } from "@nestjs/common";

interface Contract {
    method(@NestQuery() value: string): void;
}
"#;
    let project = InlineTestProject::new().file("app.ts", source).build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "parameter" },
        "steps": [{
            "op": "decorator_bindings",
            "module": "@nestjs/common",
            "imported_name": "Query"
        }],
        "result_detail": "full"
    }))
    .expect("decorator binding query");

    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let [item] = result.results.as_slice() else {
        panic!(
            "expected one decorated interface parameter: {}",
            result.render_text()
        );
    };
    let CodeQueryResultValue::DecoratedParameter { value } = &item.value else {
        panic!("expected decorated parameter row, got {:?}", item.value);
    };
    assert_eq!(value.binding_status, "imported");
    assert_eq!(value.module.as_deref(), Some("@nestjs/common"));
    assert_eq!(value.imported_name.as_deref(), Some("Query"));
    assert!(value.owner_id.is_some());
    assert!(value.parameter_ordinal.is_none());
    assert!(value.procedure_id.is_none());
    assert!(value.value_id.is_none());
    assert!(value.port_id.is_none());
    assert_eq!(value.completion, "incomplete");
    assert_eq!(value.coverage, "partial");
    assert!(
        value
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("no semantic Parameter value")),
        "row: {value:#?}"
    );
    assert!(matches!(
        result.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn detailed_execution_aligns_evidence_hashes_owners_and_direct_work() {
    let source = r#"export function handler(input: string) {
sink(input);
}
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), PathBuf::from("app.ts"));
    file.write(source).expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "call", "callee": { "name": "sink" } },
        "result_detail": "full"
    }))
    .expect("query");

    let detailed =
        execute_code_query_detailed(&analyzer, &query, CodeQueryExecutionLimits::default(), None);

    assert_eq!(detailed.result.results.len(), 1);
    assert!(
        detailed.profile.is_none(),
        "ordinary detailed execution should not pay profiling overhead"
    );
    assert_eq!(detailed.evidence.len(), 1);
    let evidence = &detailed.evidence[0];
    assert_eq!(evidence.result_index, 0);
    assert_eq!(evidence.domain, DetailedCodeQueryDomain::StructuralMatch);
    assert!(matches!(
        &evidence.key,
        DetailedCodeQueryKey::StructuralMatch {
            kind,
            analyzer_id: Some(_),
        } if kind == "call"
    ));
    let byte_span = evidence.byte_span.clone().expect("match byte span");
    assert_eq!(&source[byte_span.clone()], "sink(input)");
    assert_eq!(
        evidence.source_slice_sha256,
        Some(Sha256::digest(&source.as_bytes()[byte_span]).into())
    );
    assert!(matches!(
        &evidence.stable_owner_candidate,
        Some(CodeQueryStableOwnerCandidate::Derived {
            derivation: CodeQueryStableOwnerDerivation::CanonicalAstIdentity,
            semantic_key,
            ..
        }) if semantic_key.contains("handler") && semantic_key.contains("sink")
    ));
    assert_eq!(detailed.work.scanned_files, 1);
    assert_eq!(
        detailed.work.scanned_source_bytes,
        u64::try_from(source.len()).expect("source length")
    );
    assert!(detailed.work.fact_nodes > 0);
    assert!(detailed.work.pipeline_rows >= 1);
    assert_eq!(detailed.work.examined_references, 0);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn detailed_field_write_evidence_is_anchored_to_the_rhs_ast() {
    let source = r#"class Box { value = ""; }
export function write(input: string) {
    const box = new Box();
    box.value = input;
}
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), PathBuf::from("app.ts"));
    file.write(source).expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "match": {
            "kind": "assignment",
            "operator": { "text": { "regex": "^=$" } },
            "left": {
                "kind": "field_access",
                "capture": "write_target",
                "name": "value"
            },
            "right": { "capture": "dangerous" }
        },
        "steps": [
            { "op": "member_targets", "capture": "write_target" },
            { "op": "field_write_value" }
        ],
        "result_detail": "full"
    }))
    .expect("field-write query");

    let detailed =
        execute_code_query_detailed(&analyzer, &query, CodeQueryExecutionLimits::default(), None);
    assert_eq!(
        detailed.result.results.len(),
        1,
        "{}",
        detailed.result.render_text()
    );
    let row = match &detailed.result.results[0].value {
        CodeQueryResultValue::FieldWriteValue { value } => value,
        other => panic!("expected field-write value, got {other:?}"),
    };
    assert_eq!(row.text, "input");
    assert_ne!(row.assignment_ast_id, row.rhs_ast_id);

    let evidence = &detailed.evidence[0];
    assert_eq!(evidence.domain, DetailedCodeQueryDomain::FieldWriteValue);
    assert!(matches!(
        &evidence.key,
        DetailedCodeQueryKey::FieldWriteValue {
            id,
            assignment_ast_id,
            rhs_ast_id,
            receiver_identity_id,
            member_target_id,
        } if id == &row.id
            && assignment_ast_id == &row.assignment_ast_id
            && rhs_ast_id == &row.rhs_ast_id
            && receiver_identity_id == &row.receiver_identity_id
            && member_target_id == &row.member_target_id
    ));
    let byte_span = evidence.byte_span.clone().expect("RHS byte span");
    assert_eq!(&source[byte_span.clone()], "input");
    assert_eq!(
        evidence.source_slice_sha256,
        Some(Sha256::digest(&source.as_bytes()[byte_span]).into())
    );
    assert!(matches!(
        &evidence.identities,
        DetailedCodeQueryProvenanceIdentities::Primary(Some(_))
    ));
    assert!(matches!(
        &evidence.stable_owner_candidate,
        Some(CodeQueryStableOwnerCandidate::Derived {
            derivation: CodeQueryStableOwnerDerivation::CanonicalAstIdentity,
            ..
        })
    ));
    assert!(
        evidence
            .provenance
            .iter()
            .flat_map(|trace| trace.steps.iter())
            .any(|step| step.result.domain == DetailedCodeQueryDomain::MemberTargetAnalysis)
    );
    assert!(
        evidence
            .provenance
            .iter()
            .flat_map(|trace| trace.steps.iter())
            .any(|step| step.result.domain == DetailedCodeQueryDomain::FieldWriteValue)
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn detailed_file_terminal_is_artifact_only() {
    let source = "export function handler() { sink(); }\n";
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), PathBuf::from("app.ts"));
    file.write(source).expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "call", "callee": { "name": "sink" } },
        "steps": [{ "op": "file_of" }],
        "result_detail": "full"
    }))
    .expect("query");

    let detailed =
        execute_code_query_detailed(&analyzer, &query, CodeQueryExecutionLimits::default(), None);

    assert!(matches!(
        detailed.result.results[0].value,
        CodeQueryResultValue::File { ref value } if value.path == "app.ts"
    ));
    assert_eq!(detailed.evidence[0].domain, DetailedCodeQueryDomain::File);
    assert_eq!(detailed.evidence[0].key, DetailedCodeQueryKey::File);
    assert!(detailed.evidence[0].byte_span.is_none());
    assert!(detailed.evidence[0].source_slice_sha256.is_none());
    assert!(detailed.evidence[0].stable_owner_candidate.is_none());
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn detailed_execution_covers_every_semantic_terminal_domain() {
    let source = r#"export function target(payload: string) { return payload; }
export function caller() { return target("secret"); }
class Service { run() {} }
export function invoke(service: Service) { service.run(); }
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), PathBuf::from("app.ts"));
    file.write(source).expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let cases = [
        (
            DetailedCodeQueryDomain::Declaration,
            json!({
                "match": { "kind": "function", "name": "target" },
                "steps": [{ "op": "enclosing_decl" }],
                "result_detail": "full"
            }),
        ),
        (
            DetailedCodeQueryDomain::ReferenceSite,
            json!({
                "match": { "kind": "function", "name": "target" },
                "steps": [
                    { "op": "enclosing_decl" },
                    { "op": "references_of", "proof": "proven" }
                ],
                "result_detail": "full"
            }),
        ),
        (
            DetailedCodeQueryDomain::CallSite,
            json!({
                "match": { "kind": "function", "name": "target" },
                "steps": [
                    { "op": "enclosing_decl" },
                    { "op": "call_sites_to", "proof": "proven" }
                ],
                "result_detail": "full"
            }),
        ),
        (
            DetailedCodeQueryDomain::ExpressionSite,
            json!({
                "match": { "kind": "function", "name": "target" },
                "steps": [
                    { "op": "enclosing_decl" },
                    { "op": "call_sites_to", "proof": "proven" },
                    { "op": "call_input", "parameter_index": 0 }
                ],
                "result_detail": "full"
            }),
        ),
        (
            DetailedCodeQueryDomain::ReceiverAnalysis,
            json!({
                "match": { "kind": "call", "callee": { "name": "run" } },
                "steps": [{ "op": "receiver_targets" }],
                "result_detail": "full"
            }),
        ),
    ];

    for (expected_domain, query) in cases {
        let query = CodeQuery::from_json(&query).expect("query");
        let detailed = execute_code_query_detailed(
            &analyzer,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(
            detailed.result.results.len(),
            1,
            "terminal domain {expected_domain:?}: {}",
            detailed.result.render_text()
        );
        let evidence = &detailed.evidence[0];
        assert_eq!(evidence.domain, expected_domain);
        assert_eq!(evidence.result_index, 0);
        assert_eq!(evidence.file, file);
        assert!(evidence.byte_span.is_some());
        if expected_domain == DetailedCodeQueryDomain::ReceiverAnalysis {
            assert!(evidence.source_slice_sha256.is_none());
            assert!(evidence.stable_owner_candidate.is_none());
        } else {
            let byte_span = evidence.byte_span.clone().expect("byte span");
            assert_eq!(
                evidence.source_slice_sha256,
                Some(Sha256::digest(&source.as_bytes()[byte_span]).into())
            );
            assert!(matches!(
                &evidence.stable_owner_candidate,
                Some(CodeQueryStableOwnerCandidate::Declaration { id, .. })
                    if id.starts_with("decl:v1:")
            ));
        }
    }
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn cross_file_declaration_hydration_is_charged_or_degrades_to_weak_evidence() {
    let target_source = "export function target() {}\n";
    let caller_source =
        "import { target } from './target';\nexport function caller() { target(); }\n";
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let target_file = ProjectFile::new(root.clone(), PathBuf::from("target.ts"));
    let caller_file = ProjectFile::new(root.clone(), PathBuf::from("caller.ts"));
    target_file.write(target_source).expect("write target");
    caller_file.write(caller_source).expect("write caller");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "where": ["target.ts"],
        "match": { "kind": "function", "name": "target" },
        "steps": [
            { "op": "enclosing_decl" },
            { "op": "callers", "proof": "proven" }
        ],
        "result_detail": "full"
    }))
    .expect("query");

    let complete =
        execute_code_query_detailed(&analyzer, &query, CodeQueryExecutionLimits::default(), None);
    assert_eq!(complete.result.results.len(), 1);
    assert_eq!(
        complete.evidence[0].domain,
        DetailedCodeQueryDomain::Declaration
    );
    assert_eq!(complete.evidence[0].file, caller_file);
    assert!(complete.evidence[0].source_slice_sha256.is_some());
    assert!(complete.work.scanned_source_bytes >= caller_source.len() as u64);

    let tight_limit = usize::try_from(complete.work.scanned_source_bytes)
        .expect("work fits usize")
        .saturating_sub(1);
    let partial = execute_code_query_detailed(
        &analyzer,
        &query,
        CodeQueryExecutionLimits {
            max_scanned_source_bytes: tight_limit,
            ..CodeQueryExecutionLimits::default()
        },
        None,
    );
    assert_eq!(
        partial.result.results.len(),
        1,
        "the already-produced declaration remains available"
    );
    assert_eq!(partial.evidence[0].file, caller_file);
    assert!(partial.evidence[0].source_slice_sha256.is_none());
    assert!(partial.result.truncated);
    assert!(partial.result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
            && diagnostic.impact() == CodeQueryDiagnosticImpact::Incomplete
    }));
    assert!(partial.work.scanned_source_bytes <= tight_limit as u64);
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn cross_file_call_nested_rendering_cannot_retry_an_exhausted_source() {
    let target_source = "export function target() {}\n";
    let caller_source =
        "import { target } from './target';\nexport function caller() { target(); }\n";
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("target.ts"))
        .write(target_source)
        .expect("write target");
    let caller_file = ProjectFile::new(root.clone(), PathBuf::from("caller.ts"));
    caller_file.write(caller_source).expect("write caller");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "where": ["target.ts"],
        "match": { "kind": "function", "name": "target" },
        "steps": [
            { "op": "enclosing_decl" },
            { "op": "call_sites_to", "proof": "proven" }
        ],
        "result_detail": "full"
    }))
    .expect("query");

    let complete =
        execute_code_query_detailed(&analyzer, &query, CodeQueryExecutionLimits::default(), None);
    assert_eq!(complete.result.results.len(), 1);
    assert_eq!(complete.evidence[0].file, caller_file);
    assert!(complete.evidence[0].source_slice_sha256.is_some());
    let tight_limit = usize::try_from(complete.work.scanned_source_bytes)
        .expect("work fits usize")
        .saturating_sub(1);

    let partial = execute_code_query_detailed(
        &analyzer,
        &query,
        CodeQueryExecutionLimits {
            max_scanned_source_bytes: tight_limit,
            ..CodeQueryExecutionLimits::default()
        },
        None,
    );
    assert_eq!(partial.result.results.len(), 1);
    assert!(partial.evidence[0].source_slice_sha256.is_none());
    assert!(partial.work.scanned_source_bytes <= tight_limit as u64);
    let CodeQueryResultValue::CallSite { value } = &partial.result.results[0].value else {
        panic!("expected call-site result");
    };
    assert!(
        value.caller.node_range.is_none(),
        "nested caller rendering must use the negative cache rather than retrying"
    );
    assert!(
        value
            .callee
            .as_ref()
            .is_some_and(|callee| callee.node_range.is_some())
    );
    assert!(partial.result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code() == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
    }));
}

#[test]
fn receiver_budget_projects_one_remaining_fact_cap_across_all_work() {
    let base = ReceiverAnalysisBudget::default();
    let fact_axes = |budget: ReceiverAnalysisBudget| {
        budget
            .max_summary_expansions
            .checked_add(budget.max_hierarchy_order_work)
            .expect("fact axes do not overflow")
    };
    // Summary is allocated first; hierarchy-order work gets the rest. Visiting
    // scope reserves no facts (#13216).
    let full_axes = base.max_summary_expansions + base.max_hierarchy_order_work;
    for facts in [0, 1, 100, full_axes - 1, full_axes] {
        assert!(fact_axes(receiver_budget_for_remaining_work(base, facts, usize::MAX)) <= facts);
    }

    let bounded = receiver_budget_for_remaining_work(base, 100, usize::MAX);
    assert_eq!(bounded.max_summary_expansions, base.max_summary_expansions);
    assert_eq!(
        bounded.max_hierarchy_order_work,
        100 - base.max_summary_expansions
    );

    let short = receiver_budget_for_remaining_work(base, full_axes - 1, usize::MAX);
    assert_eq!(short.max_summary_expansions, base.max_summary_expansions);
    assert_eq!(
        short.max_hierarchy_order_work,
        base.max_hierarchy_order_work - 1
    );
    let full = receiver_budget_for_remaining_work(base, full_axes, usize::MAX);
    assert_eq!(full, base);

    let tiny = receiver_budget_for_remaining_work(base, 1, 1);
    assert_eq!(tiny.max_targets, 1);
    let empty = receiver_budget_for_remaining_work(base, 0, 0);
    assert_eq!(fact_axes(empty), 0);

    let ample = receiver_budget_for_remaining_work(base, usize::MAX, usize::MAX);
    assert_eq!(ample, base);

    // A custom base whose summary allowance overflows when added to the
    // hierarchy allowance still fits the budget.
    let overflowing = ReceiverAnalysisBudget {
        max_summary_expansions: usize::MAX,
        ..base
    };
    let bounded = receiver_budget_for_remaining_work(overflowing, usize::MAX, usize::MAX);
    assert_eq!(bounded.max_summary_expansions, usize::MAX);
    assert_eq!(bounded.max_hierarchy_order_work, 0);
}

#[test]
fn tiny_receiver_budget_returns_an_explicit_exceeded_row() {
    // Visiting scope has no allowance (#13216); the summary axis still stops.
    let no_summaries = || ReceiverAnalysisBudget {
        max_summary_expansions: 0,
        ..ReceiverAnalysisBudget::default()
    };
    let source = r#"class Service { run() {} value = ""; }
function makeService() { return new Service(); }
export function caller(input: string) {
const service = makeService();
service.run();
service.value = input;
}
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), PathBuf::from("app.ts"));
    file.write(source).expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "call", "callee": { "name": "run" } },
        "steps": [{ "op": "receiver_targets" }]
    }))
    .expect("query");

    let result = execute_with_receiver_budget_for_test(&analyzer, &query, no_summaries());

    assert!(result.truncated, "{}", result.render_text());
    assert!(result.render_text().contains("limit -> summary_expansions"));
    assert!(matches!(
        result.results[0].value,
        CodeQueryResultValue::ReceiverAnalysis { ref value }
            if value.outcome == "exceeded_budget" && value.limit == Some("summary_expansions")
    ));

    let file_query = CodeQuery::from_json(&json!({
        "match": { "kind": "call", "callee": { "name": "run" } },
        "steps": [{ "op": "receiver_targets" }, { "op": "file_of" }]
    }))
    .expect("file query");
    let file_result = execute_with_receiver_budget_for_test(&analyzer, &file_query, no_summaries());
    assert!(file_result.truncated);
    assert!(matches!(
        file_result.results[0].value,
        CodeQueryResultValue::File { ref value } if value.path == "app.ts"
    ));

    let outcome_query = CodeQuery::from_json(&json!({
        "match": { "kind": "call", "callee": { "name": "run" } },
        "steps": [
            { "op": "receiver_targets" },
            { "op": "receiver_outcome" }
        ],
        "result_detail": "full"
    }))
    .expect("outcome query");
    let outcome = execute_with_receiver_budget_for_test(&analyzer, &outcome_query, no_summaries());
    assert!(matches!(
        outcome.results.as_slice(),
        [CodeQueryResultItem {
            value: CodeQueryResultValue::ReceiverOutcome { value },
            ..
        }] if value.outcome == "exceeded_budget"
            && value.coverage == "truncated"
            && value.candidate_count == 0
            && value.site_id == value.id
    ));

    let evidence_query = CodeQuery::from_json(&json!({
        "match": { "kind": "call", "callee": { "name": "run" } },
        "steps": [
            { "op": "receiver_targets" },
            { "op": "receiver_evidence" }
        ]
    }))
    .expect("evidence query");
    let evidence =
        execute_with_receiver_budget_for_test(&analyzer, &evidence_query, no_summaries());
    assert!(evidence.results.is_empty());

    let field_write_query = CodeQuery::from_json(&json!({
        "match": {
            "kind": "assignment",
            "operator": { "text": { "regex": "^=$" } },
            "left": {
                "kind": "field_access",
                "capture": "write_target",
                "name": "value"
            },
            "right": { "capture": "dangerous" }
        },
        "steps": [
            { "op": "member_targets", "capture": "write_target" },
            { "op": "field_write_value" }
        ]
    }))
    .expect("field-write query");
    let field_write =
        execute_with_receiver_budget_for_test(&analyzer, &field_write_query, no_summaries());
    assert!(
        field_write.results.is_empty(),
        "{}",
        field_write.render_text()
    );
    assert!(field_write.truncated, "{}", field_write.render_text());
    assert!(field_write.diagnostics.iter().any(|diagnostic| {
        diagnostic.code() == CodeQueryDiagnosticCode::ReceiverAnalysisPartial
            && diagnostic.message().contains("summary_expansions")
    }));
}

#[test]
fn call_shape_rows_expose_ordered_groups_and_arguments() {
    let source = r#"class Service { run(a: number, b: number) {} }
export function caller(service: Service) { service.run(1, 2); }
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), PathBuf::from("app.ts"));
    file.write(source).expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = |steps: &[&str]| {
        CodeQuery::from_json(&json!({
            "match": { "kind": "call", "callee": { "name": "run" } },
            "steps": steps.iter().map(|op| json!({ "op": op })).collect::<Vec<_>>(),
            "result_detail": "full"
        }))
        .expect("call shape query")
    };

    let shape = execute(&analyzer, &query(&["call_shape"]));
    let CodeQueryResultValue::CallShape { value: shape_row } = &shape.results[0].value else {
        panic!("expected call shape row: {}", shape.render_text())
    };
    assert_eq!(shape_row.call_kind, "method");
    assert_eq!(shape_row.coverage, "exact");
    assert_eq!(shape_row.group_count, 1);
    assert_eq!(shape_row.callee_name.as_deref(), Some("run"));
    assert_eq!(shape_row.argument_count, 2);
    assert_eq!(shape_row.id, shape_row.site_id);
    assert!(!shape_row.site_ast_id.is_empty());
    assert!(shape_row.callee_range.is_some());

    let groups = execute(&analyzer, &query(&["call_shape", "call_argument_groups"]));
    let CodeQueryResultValue::CallArgumentGroup { value: group } = &groups.results[0].value else {
        panic!("expected argument group row: {}", groups.render_text())
    };
    assert_eq!(group.site_id, shape_row.site_id);
    assert_eq!(group.group_index, 0);
    assert_eq!(group.kind, "ordinary");
    assert_eq!(group.argument_count, 2);

    let arguments = execute(
        &analyzer,
        &query(&["call_shape", "call_argument_groups", "call_arguments"]),
    );
    assert_eq!(arguments.results.len(), 2, "{}", arguments.render_text());
    for (index, item) in arguments.results.iter().enumerate() {
        let CodeQueryResultValue::CallArgument { value: argument } = &item.value else {
            panic!("expected argument row: {}", arguments.render_text())
        };
        assert_eq!(argument.group_id, group.id);
        assert_eq!(argument.site_id, shape_row.site_id);
        assert_eq!(argument.argument_index, index);
        assert!(!argument.spread);
    }

    let file_result = execute(&analyzer, &query(&["call_shape", "file_of"]));
    assert!(matches!(
        file_result.results[0].value,
        CodeQueryResultValue::File { ref value } if value.path == "app.ts"
    ));
}

#[test]
fn receiver_evidence_rows_join_to_their_mandatory_outcome() {
    let source = r#"class Service { run() {} }
export function caller(service: Service) { service.run(); }
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), PathBuf::from("app.ts"));
    file.write(source).expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = |terminal| {
        CodeQuery::from_json(&json!({
            "match": { "kind": "call", "callee": { "name": "run" } },
            "steps": [
                { "op": "receiver_targets" },
                { "op": terminal }
            ],
            "result_detail": "full"
        }))
        .expect("receiver row query")
    };

    let outcome = execute(&analyzer, &query("receiver_outcome"));
    let evidence = execute(&analyzer, &query("receiver_evidence"));
    let CodeQueryResultValue::ReceiverOutcome { value: outcome } = &outcome.results[0].value else {
        panic!("expected receiver outcome")
    };
    assert_eq!(outcome.outcome, "precise");
    assert_eq!(outcome.coverage, "exhaustive");
    assert_eq!(outcome.candidate_count, 1);
    assert!(outcome.site_ast_id.is_some());
    assert_eq!(evidence.results.len(), 1, "{}", evidence.render_text());
    let CodeQueryResultValue::ReceiverEvidence { value: evidence } = &evidence.results[0].value
    else {
        panic!("expected receiver evidence")
    };
    assert_eq!(evidence.site_id, outcome.site_id);
    assert_eq!(evidence.ordinal, 0);
    assert_eq!(evidence.chain_hop, 0);
    assert_eq!(evidence.proof, "precise");
    assert_eq!(evidence.completeness, "exhaustive");
    assert!(evidence.declaration_id.is_some());
}

#[test]
fn member_occurrence_ast_id_correlates_receiver_and_resolution_rows() {
    let source = r#"class Service { run() {} }
export function caller(service: Service) { service.run(); }
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = |terminal: &str| {
        let mut steps = vec![json!({ "op": terminal })];
        if terminal == "member_targets" {
            steps.push(json!({ "op": "receiver_outcome" }));
        }
        CodeQuery::from_json(&json!({
            "where": ["app.ts"],
            "occurrences": {
                "role": ["member_position"]
            },
            "steps": steps,
            "result_detail": "full"
        }))
        .expect("occurrence relation query")
    };

    let candidates = execute(&analyzer, &query("candidates_of"));
    let outcomes = execute(&analyzer, &query("member_targets"));
    let CodeQueryResultValue::ResolutionCandidate { value: candidate } =
        &candidates.results[0].value
    else {
        panic!("expected resolution candidate")
    };
    let CodeQueryResultValue::ReceiverOutcome { value: outcome } = &outcomes.results[0].value
    else {
        panic!("expected receiver outcome")
    };
    assert_eq!(
        outcome.site_ast_id.as_deref(),
        Some(candidate.ast_id.as_str())
    );
    assert_eq!(outcome.outcome, "precise");
}

#[test]
fn receiver_factory_evidence_is_a_stable_parent_linked_chain() {
    let source = r#"class Service { run() {} }
function makeService() { return new Service(); }
export function caller() { const service = makeService(); service.run(); }
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "match": {
            "kind": "call",
            "callee": { "name": "run" },
            "receiver": { "capture": "receiver" }
        },
        "steps": [
            { "op": "points_to", "capture": "receiver" },
            { "op": "receiver_evidence" }
        ],
        "result_detail": "full"
    }))
    .expect("factory evidence query");

    let first = execute(&analyzer, &query);
    let second = execute(&analyzer, &query);
    assert_eq!(first.results.len(), 2, "{}", first.render_text());
    let rows = first
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::ReceiverEvidence { value } => value,
            _ => panic!("expected receiver evidence"),
        })
        .collect::<Vec<_>>();
    assert_eq!(rows[0].evidence_kind, "factory_return");
    assert!(rows[0].factory_id.is_some());
    assert_eq!(rows[0].parent_evidence_id, None);
    assert_eq!(
        rows[1].parent_evidence_id.as_deref(),
        Some(rows[0].id.as_str())
    );
    assert_eq!(rows[1].chain_hop, 1);
    let second_ids = second
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::ReceiverEvidence { value } => value.id.as_str(),
            _ => panic!("expected receiver evidence"),
        })
        .collect::<Vec<_>>();
    assert_eq!(
        second_ids,
        rows.iter().map(|row| row.id.as_str()).collect::<Vec<_>>()
    );
}

/// An aliased receiver resolves through the alias to the same typed evidence
/// as the direct binding, and the row set is deterministic across runs.
#[test]
fn aliased_receiver_evidence_rows_are_deterministic_and_typed() {
    let source = r#"class Service { run() {} }
export function caller() { const service = new Service(); const alias = service; alias.run(); }
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = |terminal| {
        CodeQuery::from_json(&json!({
            "match": {
                "kind": "call",
                "callee": { "name": "run" },
                "receiver": { "capture": "receiver" }
            },
            "steps": [
                { "op": "points_to", "capture": "receiver" },
                { "op": terminal }
            ],
            "result_detail": "full"
        }))
        .expect("aliased receiver query")
    };

    let outcome = execute(&analyzer, &query("receiver_outcome"));
    let CodeQueryResultValue::ReceiverOutcome { value: outcome } = &outcome.results[0].value else {
        panic!("expected receiver outcome")
    };
    assert_eq!(outcome.outcome, "precise", "{outcome:#?}");
    assert_eq!(outcome.coverage, "exhaustive");

    let first = execute(&analyzer, &query("receiver_evidence"));
    let second = execute(&analyzer, &query("receiver_evidence"));
    let rows = |result: &CodeQueryResult| {
        result
            .results
            .iter()
            .map(|item| match &item.value {
                CodeQueryResultValue::ReceiverEvidence { value } => {
                    (value.id.clone(), value.evidence_kind, value.ordinal)
                }
                _ => panic!("expected receiver evidence"),
            })
            .collect::<Vec<_>>()
    };
    let first_rows = rows(&first);
    assert!(!first_rows.is_empty(), "{}", first.render_text());
    assert_eq!(first_rows, rows(&second), "alias evidence must be stable");
    assert!(
        first.results.iter().any(
            |item| matches!(&item.value, CodeQueryResultValue::ReceiverEvidence { value }
                if value.evidence_kind == "allocation_site"
                    && value.declaration_fq_name.as_deref() == Some("Service"))
        ),
        "the alias resolves to the allocation of Service: {}",
        first.render_text()
    );
}

#[test]
fn call_site_rows_join_exactly_to_their_ordered_program_points() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"call-point-join\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            "pub fn target() {}\npub fn caller() { target(); target(); }\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let calls = CodeQuery::from_json(&json!({
        "match": { "kind": "function", "name": "caller" },
        "steps": [
            { "op": "enclosing_decl" },
            { "op": "call_sites_from" }
        ],
        "result_detail": "full"
    }))
    .expect("call-site query");
    let calls = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &calls,
    );
    assert_eq!(calls.results.len(), 2, "{}", calls.render_text());
    let call_rows = calls
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::CallSite { value } => value,
            other => panic!("expected call-site rows, got {other:?}"),
        })
        .collect::<Vec<_>>();
    assert_ne!(call_rows[0].site_id, call_rows[1].site_id);
    let point_ids = call_rows
        .iter()
        .map(|row| {
            row.program_point_id
                .as_deref()
                .expect("each exact source call joins to one semantic point")
        })
        .collect::<Vec<_>>();
    assert_ne!(point_ids[0], point_ids[1]);

    let relation_query = CodeQuery::from_json(&json!({
        "match": { "kind": "function", "name": "caller" },
        "steps": [
            { "op": "procedure_of" },
            { "op": "control_relations", "control_relation": ["dominates"] }
        ]
    }))
    .expect("control relation query");
    let relations = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &relation_query,
    );
    assert!(
        relations.results.iter().any(|item| {
            matches!(&item.value,
                CodeQueryResultValue::ControlRelation { value }
                    if value.relation == "dominates"
                        && value.completeness == "complete"
                        && value.source.id == point_ids[0]
                        && value.target.id == point_ids[1])
        }),
        "the call-site point IDs must join the complete CFG relation endpoints: {}",
        relations.render_text()
    );
}

#[test]
fn rust_points_to_candidate_rows_keep_allocation_and_field_identity() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file(
            "Cargo.toml",
            "[package]\nname = \"resource-identity\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .file(
            "src/lib.rs",
            r#"use std::sync::Mutex;
pub struct Service(u32);
impl Service { pub fn run(&self) {} }
pub struct Shared { pub lock: Mutex<()>, pub other: Mutex<()> }
pub struct TupleShared(pub Mutex<()>, pub Mutex<()>);
mod helpers;
static SERVICE_A: Service = Service(1);
static SERVICE_B: Service = Service(2);
static SHARED: Shared = Shared { lock: Mutex::new(()), other: Mutex::new(()) };
static TUPLE_SHARED: TupleShared = TupleShared(Mutex::new(()), Mutex::new(()));
pub fn allocations() {
    let alias = &SERVICE_A;
    alias.run();
    SERVICE_A.run();
    SERVICE_B.run();
    let dynamic = Service(3);
    dynamic.run();
}
pub fn fields() {
    helpers::lock_first(&SHARED);
    helpers::lock_again(&SHARED);
    helpers::lock_other(&SHARED);
}
pub fn tuple_fields() {
    helpers::tuple_first(&TUPLE_SHARED);
    helpers::tuple_first_again(&TUPLE_SHARED);
    helpers::tuple_other(&TUPLE_SHARED);
}
pub fn lock_static_first() { let _guard = SHARED.lock.lock().unwrap(); }
pub fn lock_static_again() { let _guard = SHARED.lock.lock().unwrap(); }
pub fn lock_static_other() { let _guard = SHARED.other.lock().unwrap(); }
pub fn tuple_static_first() { let _guard = TUPLE_SHARED.0.lock().unwrap(); }
pub fn tuple_static_again() { let _guard = TUPLE_SHARED.0.lock().unwrap(); }
pub fn tuple_static_other() { let _guard = TUPLE_SHARED.1.lock().unwrap(); }
"#,
        )
        .file(
            "src/helpers.rs",
            r#"use crate::Shared;
pub fn lock_first(shared: &Shared) { let _guard = shared.lock.lock().unwrap(); }
pub fn lock_again(shared: &Shared) { let _guard = shared.lock.lock().unwrap(); }
pub fn lock_other(shared: &Shared) { let _guard = shared.other.lock().unwrap(); }
pub fn tuple_first(shared: &crate::TupleShared) { let _guard = shared.0.lock().unwrap(); }
pub fn tuple_first_again(shared: &crate::TupleShared) { let _guard = shared.0.lock().unwrap(); }
pub fn tuple_other(shared: &crate::TupleShared) { let _guard = shared.1.lock().unwrap(); }
"#,
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());

    let query = |function: &str, callee: &str, receiver: &str| {
        CodeQuery::from_json(&json!({
            "match": {
                "kind": "call",
                "callee": { "name": callee },
                "receiver": { "capture": receiver }
            },
            "inside": { "kind": "function", "name": function },
            "steps": [
                { "op": "points_to", "capture": receiver },
                { "op": "points_to_candidates" }
            ],
            "result_detail": "full"
        }))
        .expect("points-to candidate query")
    };
    let execute = |query: &CodeQuery| {
        execute_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            query,
        )
    };

    let allocations = execute(&query("allocations", "run", "service"));
    assert_eq!(
        allocations.results.len(),
        4,
        "{}",
        allocations.render_text()
    );
    let allocation_rows = allocations
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::PointsToCandidate { value } => value,
            other => panic!("expected points-to candidate, got {other:?}"),
        })
        .collect::<Vec<_>>();
    assert!(
        allocation_rows.iter().all(|row| {
            !row.site_id.is_empty()
                && row.program_point_id.is_some()
                && row.proof == "proven"
                && row.completeness == "complete"
        }),
        "each operand candidate joins its semantic call point: {allocation_rows:#?}"
    );
    assert!(
        allocation_rows[..3].iter().all(|row| {
            row.object_id.is_some()
                && row.object_cardinality == Some("singleton")
                && row.proof == "proven"
                && row.completeness == "complete"
                && row.coverage == "exhaustive"
        }),
        "each proven static root has one complete candidate: {allocation_rows:#?}"
    );
    assert_eq!(allocation_rows[0].object_id, allocation_rows[1].object_id);
    assert_ne!(allocation_rows[1].object_id, allocation_rows[2].object_id);
    assert_eq!(allocation_rows[3].object_id, None);
    assert_eq!(allocation_rows[3].coverage, "open");

    let first_result = execute(&query("lock_static_first", "lock", "mutex"));
    let again_result = execute(&query("lock_static_again", "lock", "mutex"));
    let other_result = execute(&query("lock_static_other", "lock", "mutex"));
    let candidate = |result: &CodeQueryResult| {
        assert_eq!(result.results.len(), 1, "{}", result.render_text());
        let CodeQueryResultValue::PointsToCandidate { value } = &result.results[0].value else {
            panic!("expected one points-to candidate: {}", result.render_text());
        };
        *value.clone()
    };
    let first = candidate(&first_result);
    let again = candidate(&again_result);
    let other = candidate(&other_result);
    assert!(
        [&first, &again, &other].iter().all(|row| {
            row.object_id.is_some()
                && row.object_cardinality == Some("singleton")
                && row.proof == "proven"
                && row.completeness == "complete"
                && row.coverage == "exhaustive"
                && row.program_point_id.is_some()
        }),
        "resolved field paths retain complete identity through helper bindings: {first:#?} {again:#?} {other:#?}"
    );
    assert_eq!(first.object_id, again.object_id);
    assert_ne!(first.object_id, other.object_id);

    let tuple_first_result = execute(&query("tuple_static_first", "lock", "mutex"));
    let tuple_again_result = execute(&query("tuple_static_again", "lock", "mutex"));
    let tuple_other_result = execute(&query("tuple_static_other", "lock", "mutex"));
    let tuple_first = candidate(&tuple_first_result);
    let tuple_again = candidate(&tuple_again_result);
    let tuple_other = candidate(&tuple_other_result);
    assert!(
        [&tuple_first, &tuple_again, &tuple_other]
            .iter()
            .all(|row| {
                row.object_id.is_some()
                    && row.object_cardinality == Some("singleton")
                    && row.proof == "proven"
                    && row.completeness == "complete"
                    && row.coverage == "exhaustive"
            }),
        "tuple-index field paths retain complete identity: {tuple_first:#?} {tuple_again:#?} {tuple_other:#?}"
    );
    assert_eq!(tuple_first.object_id, tuple_again.object_id);
    assert_ne!(tuple_first.object_id, tuple_other.object_id);
}

/// A receiver that may hold either of two allocation types keeps both
/// candidates visible: the outcome row is ambiguous with open coverage, and
/// each candidate type has its own evidence row.
#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn ambiguous_receiver_keeps_both_types_as_open_evidence() {
    let source = r#"class ServiceA { run() {} }
class ServiceB { run() {} }
export function caller(flag: boolean) {
  const service = flag ? new ServiceA() : new ServiceB();
  service.run();
}
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = |terminal| {
        CodeQuery::from_json(&json!({
            "match": {
                "kind": "call",
                "callee": { "name": "run" },
                "receiver": { "capture": "receiver" }
            },
            "steps": [
                { "op": "points_to", "capture": "receiver" },
                { "op": terminal }
            ],
            "result_detail": "full"
        }))
        .expect("ambiguous receiver query")
    };

    let outcome = execute(&analyzer, &query("receiver_outcome"));
    assert_eq!(outcome.results.len(), 1, "{}", outcome.render_text());
    let CodeQueryResultValue::ReceiverOutcome { value: outcome } = &outcome.results[0].value else {
        panic!("expected receiver outcome, got {}", outcome.render_text())
    };
    assert_eq!(outcome.outcome, "ambiguous", "{outcome:#?}");
    assert_eq!(
        outcome.coverage, "open",
        "an ambiguous receiver is never an exhaustive single answer: {outcome:#?}"
    );

    let evidence = execute(&analyzer, &query("receiver_evidence"));
    let types = evidence
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::ReceiverEvidence { value } => value.declaration_fq_name.clone(),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        types.iter().any(|fq_name| fq_name == "ServiceA")
            && types.iter().any(|fq_name| fq_name == "ServiceB"),
        "both candidate types stay visible as evidence rows: {}",
        evidence.render_text()
    );
    assert_eq!(
        outcome.candidate_count,
        evidence.results.len(),
        "the outcome row accounts for exactly the emitted evidence rows"
    );
}

/// Every reference occurrence projects exactly one member-selection summary
/// row from the production resolver's candidate trace, and the summary's
/// selected set agrees with the ordinary get-definition answer.
#[test]
fn member_selection_summary_projects_the_production_trace() {
    let source = r#"class Service { run() {} }
class Other { run() {} }
export function caller(service: Service) { service.run(); }
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "where": ["app.ts"],
        "occurrences": { "role": ["member_position"] },
        "steps": [{ "op": "member_selection" }],
        "result_detail": "full"
    }))
    .expect("member selection query");

    let first = execute(&analyzer, &query);
    let second = execute(&analyzer, &query);
    assert_eq!(first.results.len(), 1, "{}", first.render_text());
    let CodeQueryResultValue::MemberSelection { value: row } = &first.results[0].value else {
        panic!("expected member selection, got {}", first.render_text())
    };
    assert_eq!(row.member, "run");
    assert_eq!(row.outcome, "selected", "{row:#?}");
    assert!(row.selected_count >= 1);
    assert!(row.candidate_count >= row.selected_count);
    assert!(!row.site_ast_id.is_empty());
    assert!(matches!(row.trace_completeness, "full" | "selection_only"));
    match row.trace_completeness {
        "full" => assert_eq!(row.coverage, "exhaustive"),
        _ => assert_eq!(row.coverage, "open"),
    }
    let CodeQueryResultValue::MemberSelection { value: again } = &second.results[0].value else {
        panic!("expected member selection")
    };
    assert_eq!(again.id, row.id, "the summary row identity is stable");

    // The summary joins to the candidate rows it summarizes by AST identity.
    let candidates = execute(
        &analyzer,
        &CodeQuery::from_json(&json!({
            "where": ["app.ts"],
            "occurrences": { "role": ["member_position"] },
            "steps": [{ "op": "candidates_of" }],
            "result_detail": "full"
        }))
        .expect("candidate query"),
    );
    let candidate_rows = candidates
        .results
        .iter()
        .filter_map(|item| match &item.value {
            CodeQueryResultValue::ResolutionCandidate { value } => Some(value),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(candidate_rows.len(), row.candidate_count, "{candidates:#?}");
    assert!(
        candidate_rows
            .iter()
            .all(|candidate| candidate.ast_id == row.site_ast_id),
        "candidate rows join the summary by ast identity"
    );
}

/// An unresolvable receiver still emits its mandatory outcome row. The row
/// states `unknown` with unknown coverage and zero evidence rows, so an empty
/// evidence relation can never masquerade as a proven-empty value set.
#[test]
fn unknown_receiver_reports_one_outcome_row_with_no_evidence() {
    let source = r#"export function caller(service) { service.run(); }
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("app.ts"))
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = |terminal| {
        CodeQuery::from_json(&json!({
            "match": { "kind": "call", "callee": { "name": "run" } },
            "steps": [
                { "op": "receiver_targets" },
                { "op": terminal }
            ],
            "result_detail": "full"
        }))
        .expect("unknown receiver query")
    };

    let outcome = execute(&analyzer, &query("receiver_outcome"));
    assert_eq!(outcome.results.len(), 1, "{}", outcome.render_text());
    let CodeQueryResultValue::ReceiverOutcome { value: outcome } = &outcome.results[0].value else {
        panic!("expected receiver outcome, got {}", outcome.render_text())
    };
    assert_eq!(outcome.outcome, "unknown", "{outcome:#?}");
    assert_eq!(outcome.coverage, "unknown");
    assert_eq!(outcome.candidate_count, 0);
    assert!(outcome.site_ast_id.is_some());

    let evidence = execute(&analyzer, &query("receiver_evidence"));
    assert!(
        evidence.results.is_empty(),
        "an unknown site has an outcome row and zero evidence rows: {}",
        evidence.render_text()
    );
}

/// A dynamic receiver has no analyzable value set. The mandatory outcome row
/// states `unsupported` explicitly and no evidence row exists, so absence can
/// never be read as a proven-empty set.
#[test]
fn dynamic_receiver_reports_an_unsupported_outcome_row_with_no_evidence() {
    let source = r#"
namespace Demo;
public class Caller {
    public void Call(dynamic opaque) { opaque.Run(); }
}
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "Caller.cs")
        .write(source)
        .expect("write source");
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::CSharp)),
        AnalyzerConfig::default(),
    )
    .expect("ephemeral workspace should build");
    let query = |terminal| {
        CodeQuery::from_json(&json!({
            "match": { "kind": "call", "callee": { "name": "Run" } },
            "steps": [
                { "op": "receiver_targets" },
                { "op": terminal }
            ],
            "result_detail": "full"
        }))
        .expect("dynamic receiver query")
    };

    let outcome = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query("receiver_outcome"),
    );
    let CodeQueryResultValue::ReceiverOutcome { value: outcome } = &outcome.results[0].value else {
        panic!("expected receiver outcome, got {}", outcome.render_text())
    };
    assert_eq!(outcome.outcome, "unsupported", "{outcome:#?}");
    assert_eq!(outcome.coverage, "unsupported");
    assert_eq!(outcome.candidate_count, 0);
    assert_eq!(outcome.reason, Some("csharp_dynamic_receiver_unsupported"));

    let evidence = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query("receiver_evidence"),
    );
    assert!(
        evidence.results.is_empty(),
        "an unsupported site has an outcome row and zero evidence rows: {}",
        evidence.render_text()
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn csharp_cross_file_receiver_step_reuses_bounded_reference_facts() {
    let definitions = r#"
namespace Demo;
public class Service {
    public void Run() {}
}
"#;
    let usage = r#"
namespace Demo;
public class Caller {
    public void Call(Service service) { service.Run(); }
}
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "Definitions.cs")
        .write(definitions)
        .expect("write definitions");
    ProjectFile::new(root.clone(), "Usage.cs")
        .write(usage)
        .expect("write usage");
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::CSharp)),
        AnalyzerConfig::default(),
    )
    .expect("ephemeral workspace should build");
    let query = CodeQuery::from_json(&json!({
        "where": ["Definitions.cs"],
        "match": { "kind": "method", "name": "Run" },
        "steps": [
            { "op": "enclosing_decl" },
            { "op": "references_of", "proof": "proven" },
            { "op": "member_targets" }
        ]
    }))
    .expect("cross-file receiver query");
    let provider = workspace
        .analyzer()
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::CSharp)
        .expect("C# structural provider");
    let extractions_before = provider.structural_extraction_count();
    let hydrations_before = provider.structural_hydration_count();

    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );

    assert_eq!(
        (provider.structural_extraction_count() - extractions_before)
            + (provider.structural_hydration_count() - hydrations_before),
        2,
        "the seed and reference traversal each materialize their own file; receiver analysis must not materialize a third file"
    );
    assert!(
        matches!(
            result.results.as_slice(),
            [CodeQueryResultItem {
                value: CodeQueryResultValue::MemberTargetAnalysis { value },
                ..
            }] if value.outcome == "precise"
                && matches!(
                    value.member_targets.as_slice(),
                    [target] if target.fq_name == "Demo.Service.Run"
                )
        ),
        "{}",
        result.render_text()
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn cancelled_composed_query_retains_no_partial_rows() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), PathBuf::from("app.ts"));
    file.write("function alpha() {}\nfunction beta() {}\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "union": [
            { "match": { "kind": "function", "name": "alpha" } },
            { "match": { "kind": "function", "name": "beta" } }
        ]
    }))
    .expect("query");
    let cancellation = CancellationToken::default();
    cancellation.cancel();

    let result = execute_with_cancellation(
        &analyzer,
        &query,
        CodeQueryExecutionLimits::default(),
        &cancellation,
    );

    assert!(result.results.is_empty());
    assert!(result.truncated);
    assert_eq!(result.diagnostics.len(), 1);
    assert!(result.diagnostics.semantic()[0].branch.is_empty());
    assert!(
        result.diagnostics.semantic()[0]
            .message
            .contains("cancelled")
    );
}

#[test]
fn cancellation_after_positive_rows_retains_aligned_partial_evidence() {
    let source = r#"export function caller() {
alpha();
beta();
gamma();
}
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), PathBuf::from("app.ts"));
    file.write(source).expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let query = CodeQuery::from_json(&json!({
        "match": { "kind": "call" },
        "result_detail": "full"
    }))
    .expect("query");

    let detailed = (2..64)
        .find_map(|checks| {
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            let detailed = execute_code_query_detailed(
                &analyzer,
                &query,
                CodeQueryExecutionLimits::default(),
                Some(&cancellation),
            );
            (detailed
                .result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::Cancelled)
                && detailed.work.pipeline_rows >= 3
                && !detailed.result.results.is_empty()
                && detailed.result.results.len() < 3)
                .then_some(detailed)
        })
        .expect("a deterministic cancellation checkpoint during detailed row rendering");

    assert!(detailed.result.truncated);
    assert!(detailed.result.results.len() < 3);
    assert_eq!(detailed.result.results.len(), detailed.evidence.len());
    assert!(
        detailed
            .evidence
            .iter()
            .enumerate()
            .all(|(index, evidence)| evidence.result_index == index
                && evidence.source_slice_sha256.is_some())
    );
    assert!(detailed.work.pipeline_rows >= detailed.evidence.len() as u64);
    assert_eq!(detailed.result.completion(), CodeQueryCompletion::Cancelled);
}

#[test]
fn canonical_ast_keys_stay_within_the_stable_identity_limit() {
    let shallow = vec![("module", None), ("function", Some("run"))];
    let key = bounded_canonical_ast_key(&shallow).expect("shallow key");
    assert_eq!(key, serde_json::to_string(&shallow).expect("json"));

    // A chain deep enough to overflow 256 bytes verbatim (closures in
    // closures) must still produce a valid bounded key that keeps the
    // outermost and innermost context and stays deterministic.
    let deep: Vec<(&str, Option<&str>)> = (0..40)
        .map(|depth| {
            if depth % 2 == 0 {
                ("call", Some("unwrap_or_else_with_a_long_name"))
            } else {
                ("lambda", None)
            }
        })
        .collect();
    let key = bounded_canonical_ast_key(&deep).expect("bounded key");
    assert!(key.len() <= 256, "key must fit the identity limit: {key}");
    let segments: Vec<(String, Option<String>)> =
        serde_json::from_str(&key).expect("bounded key stays canonical JSON");
    assert!(
        segments.iter().any(|(kind, name)| kind == "elided"
            && name.as_deref().is_some_and(|name| name.starts_with('h'))),
        "long chains elide their middle: {key}"
    );
    assert_eq!(
        segments.first().map(|(kind, _)| kind.as_str()),
        Some("call")
    );
    assert_eq!(
        segments.last().map(|(kind, _)| kind.as_str()),
        Some("lambda")
    );
    assert_eq!(
        bounded_canonical_ast_key(&deep).expect("deterministic"),
        key
    );

    // Distinct chains must keep distinct keys even when both are elided.
    let mut other = deep.clone();
    other[20] = ("call", Some("a_different_middle_segment"));
    assert_ne!(bounded_canonical_ast_key(&other).expect("other key"), key);
}

/// Assert that every field the registry declares for this row's domain
/// projects, that its projected scalar has the declared type, and that a
/// non-nullable field is never absent -- the schema/projector reconciliation
/// that only a `debug_assert` inside `field()` performs today.
fn assert_row_projects_its_whole_registered_surface(value: &CodeQueryResultValue) {
    let row = value.row();
    let domain = row.domain();
    assert!(
        !domain.row_fields().is_empty(),
        "{} declares no addressable surface",
        domain.label()
    );
    for field in domain.row_fields() {
        let projected = match row.field(field.name) {
            Ok(projected) => projected,
            Err(error) => {
                assert!(
                    error.unknown_reason().is_some(),
                    "registered field must project a value or typed unknown: {error}"
                );
                continue;
            }
        };
        match projected {
            Some(scalar) => assert_eq!(
                scalar.scalar_type(),
                field.scalar_type,
                "{}.{} projected the wrong scalar type",
                domain.label(),
                field.name
            ),
            None => assert!(
                field.nullable,
                "{}.{} is required but projected no value",
                domain.label(),
                field.name
            ),
        }
    }
    assert!(
        row.field("not_a_registered_field").is_err(),
        "an unregistered field must be rejected, not silently absent"
    );
}

/// Issue #2438. Both shapes of a `call_binding` row -- a bound actual/formal
/// pair and the mandatory terminal row -- project their complete registered
/// surface, beside the call-shape rows they join. The registry and the
/// projector are otherwise reconciled only by a `debug_assert` that a row
/// nobody projects never reaches.
#[test]
fn call_row_domains_project_every_registered_field_on_real_rows() {
    let source = r#"class App {
  static int helper(int first, int second) { return first + second; }
  static int caller() { return helper(1, 2); }
  static int missing(String text) { return text.length(); }
}
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root.clone(), PathBuf::from("App.java"));
    file.write(source).expect("write source");
    let analyzer = JavaAnalyzer::from_project(TestProject::new(root, Language::Java));
    let query = |callee: &str, steps: &[&str]| {
        CodeQuery::from_json(&json!({
            "match": { "kind": "call", "callee": { "name": callee } },
            "steps": steps.iter().map(|op| json!({ "op": op })).collect::<Vec<_>>(),
            "result_detail": "full"
        }))
        .expect("call query")
    };

    let bound = execute(
        &analyzer,
        &query("helper", &["call_shape", "call_bindings"]),
    );
    assert_eq!(bound.results.len(), 2, "{}", bound.render_text());
    assert!(
        matches!(bound.completion(), CodeQueryCompletion::Incomplete { .. }),
        "analyzer-only bindings lack exact dispatch evidence: {}",
        bound.render_text()
    );
    for item in &bound.results {
        assert_eq!(
            item.value.detailed_domain(),
            DetailedCodeQueryDomain::CallBinding
        );
        let CodeQueryResultValue::CallBinding { value } = &item.value else {
            unreachable!("domain assertion above established a call binding")
        };
        assert_eq!(value.dispatch_outcome, "unknown");
        assert_eq!(value.dispatch_coverage, "open");
        assert!(value.semantic_target_id.is_none());
        assert_row_projects_its_whole_registered_surface(&item.value);
    }

    // The terminal shape of the same domain: an unresolvable callee.
    let terminal = execute(
        &analyzer,
        &query("length", &["call_shape", "call_bindings"]),
    );
    assert_eq!(terminal.results.len(), 1, "{}", terminal.render_text());
    assert_row_projects_its_whole_registered_surface(&terminal.results[0].value);

    for steps in [
        &["call_shape"][..],
        &["call_shape", "call_argument_groups"][..],
        &["call_shape", "call_argument_groups", "call_arguments"][..],
    ] {
        let result = execute(&analyzer, &query("helper", steps));
        assert!(!result.results.is_empty(), "{}", result.render_text());
        for item in &result.results {
            assert_row_projects_its_whole_registered_surface(&item.value);
        }
    }
}

/// Issue #2515. Every enum-typed row field publishes the value domain a policy
/// literal is checked against, and nothing else does.
///
/// A `ConstrainedEnum` field with no domain would be unvalidatable, so the
/// constructors make that a compile error; this test states the other half --
/// that a declared domain is a usable one, and that a field which is not an
/// enum never claims a domain it cannot honour.
#[test]
fn every_enum_row_field_publishes_a_usable_value_domain() {
    for domain in ALL_DETAILED_CODE_QUERY_DOMAINS {
        for field in domain.row_fields() {
            let where_ = format!("{}.{}", domain.label(), field.name);
            if let Some(CodeQueryEnumDomain::Undecided { labels, members }) = field.value_domain {
                assert!(!members.is_empty(), "{where_} has no undecided members");
                for member in members {
                    assert!(
                        labels.contains(member),
                        "{where_} has undeclared sentinel {member}"
                    );
                }
            }
            match (field.scalar_type, field.value_domain) {
                (
                    CodeQueryRowScalarType::ConstrainedEnum,
                    Some(
                        CodeQueryEnumDomain::Labels(labels)
                        | CodeQueryEnumDomain::Undecided { labels, .. },
                    ),
                ) => {
                    assert!(
                        !labels.is_empty(),
                        "{where_} declares an empty value domain"
                    );
                    let mut seen = std::collections::HashSet::new();
                    for label in labels {
                        assert!(!label.is_empty(), "{where_} declares an empty label");
                        assert!(seen.insert(label), "{where_} repeats the label `{label}`");
                    }
                }
                (
                    CodeQueryRowScalarType::ConstrainedEnum,
                    Some(CodeQueryEnumDomain::Unenumerable(reason)),
                ) => assert!(
                    !reason.is_empty(),
                    "{where_} is exempt from value checking without stating why"
                ),
                (CodeQueryRowScalarType::ConstrainedEnum, None) => {
                    panic!("{where_} is an enum field with no value domain")
                }
                (_, Some(_)) => panic!("{where_} is not an enum field but declares a value domain"),
                (_, None) => {}
            }
        }
    }
}

#[test]
fn result_contract_use_schema_exposes_exact_call_argument_identity() {
    let fields = DetailedCodeQueryDomain::ResultContractUse.row_fields();
    let use_kind = fields
        .iter()
        .find(|field| field.name == "use_kind")
        .expect("result-contract use kind field");
    assert!(
        use_kind
            .value_domain
            .expect("use kind has a finite domain")
            .admits("call_argument")
    );
    let parameter_ordinal = fields
        .iter()
        .find(|field| field.name == "parameter_ordinal")
        .expect("result-contract call-argument ordinal field");
    assert_eq!(
        parameter_ordinal.scalar_type,
        CodeQueryRowScalarType::Integer
    );
    assert!(parameter_ordinal.nullable);
    assert_eq!(parameter_ordinal.value_domain, None);
}

#[test]
fn result_contract_rows_publish_finite_result_predicate_values() {
    for (domain, fields, names) in [
        (
            "call_result_contract",
            DetailedCodeQueryDomain::CallResultContract.row_fields(),
            &["predicate", "result_success_predicate"][..],
        ),
        (
            "result_contract_use",
            DetailedCodeQueryDomain::ResultContractUse.row_fields(),
            &[
                "acquisition_predicate",
                "result_success_predicate",
                "required_predicate",
            ][..],
        ),
    ] {
        for name in names {
            let field = fields
                .iter()
                .find(|field| field.name == *name)
                .unwrap_or_else(|| panic!("missing {domain}.{name}"));
            let values = field
                .value_domain
                .and_then(CodeQueryEnumDomain::labels)
                .expect("a result predicate has a finite registered domain");
            assert_eq!(
                values,
                [
                    "null",
                    "non_null",
                    "true",
                    "false",
                    "eof",
                    "nonzero",
                    "minus_one"
                ],
                "{domain}.{name}"
            );
        }
    }
}

#[test]
fn result_contract_failure_use_schema_separates_call_and_structural_site_identity() {
    let fields = DetailedCodeQueryDomain::ResultContractFailureUse.row_fields();
    for name in [
        "consumer_call_id",
        "consumer_site_id",
        "consumer_site_ast_id",
    ] {
        let field = fields
            .iter()
            .find(|field| field.name == name)
            .unwrap_or_else(|| panic!("missing failure-use identity field `{name}`"));
        assert_eq!(field.scalar_type, CodeQueryRowScalarType::StableId);
        assert!(field.nullable);
    }
    let provenance = fields
        .iter()
        .find(|field| field.name == "failure_provenance")
        .expect("failure provenance field avoids the result-envelope provenance key");
    let domain = provenance
        .value_domain
        .expect("failure provenance has a finite registered domain");
    for label in [
        "condition_result",
        "distinct_zero_binding",
        "distinct_binding",
        "independent",
        "unknown",
    ] {
        assert!(domain.admits(label), "missing failure provenance `{label}`");
    }
}

/// `declaration.kind` is refined to a normalized structural kind when the seed
/// matched the declaration's own span and otherwise falls back to the code
/// unit's coarse type, so its published domain must be exactly the union of the
/// two vocabularies -- no more (which would admit a literal no row can hold)
/// and no less (which would reject a legitimate one). `await` is a structural
/// expression kind and cannot refine a declaration row.
#[test]
fn the_declaration_kind_domain_is_exactly_the_union_of_its_two_producers() {
    let published = DetailedCodeQueryDomain::Declaration
        .row_fields()
        .iter()
        .find(|field| field.name == "kind")
        .and_then(|field| field.value_domain)
        .and_then(CodeQueryEnumDomain::labels)
        .expect("declaration.kind publishes an enumerated domain");
    let expected: std::collections::BTreeSet<&str> = NormalizedKind::LABELS
        .iter()
        .filter_map(|label| NormalizedKind::from_label(label))
        .filter(|kind| relations::refined_declaration_kind(*kind))
        .map(NormalizedKind::label)
        .chain(CodeUnitType::DISPLAY_LOWERCASE_LABELS.iter().copied())
        .collect();
    let published: std::collections::BTreeSet<&str> = published.iter().copied().collect();
    assert_eq!(published, expected);
}

#[test]
fn detailed_row_field_registry_covers_every_domain_without_duplicate_fields() {
    let mut labels = std::collections::HashSet::new();
    for domain in ALL_DETAILED_CODE_QUERY_DOMAINS {
        assert!(labels.insert(domain.label()), "duplicate domain label");
        assert!(
            !domain.row_fields().is_empty(),
            "{} must declare an addressable scalar surface",
            domain.label()
        );
        let mut field_names = std::collections::HashSet::new();
        for field in domain.row_fields() {
            assert!(
                field_names.insert(field.name),
                "duplicate field {}.{}",
                domain.label(),
                field.name
            );
        }
    }
}

#[test]
fn occurrence_row_projection_exposes_typed_identity_and_rejects_unknown_fields() {
    let target = CodeQueryDeclaration {
        path: "src/lib.rs".to_string(),
        language: "rust",
        kind: "function",
        fq_name: "crate::target".to_string(),
        start_line: 1,
        end_line: 1,
        signature: None,
        id: Some("decl-1".to_string()),
        site_id: Some("decl-1:0-1".to_string()),
        node_range: None,
        semantic_model: None,
    };
    let result = CodeQueryResultValue::Occurrence {
        value: Box::new(CodeQueryOccurrence {
            id: "occurrence-1".to_string(),
            ast_id: "ast-1".to_string(),
            path: "src/lib.rs".to_string(),
            language: "rust",
            class: "reference",
            role: "call_callee",
            namespace: "value",
            range: CodeQueryRange {
                start_line: 2,
                start_column: 5,
                end_line: 2,
                end_column: 11,
            },
            start_byte: 20,
            end_byte: 26,
            enclosing_symbol: Some("crate::caller".to_string()),
            raw_spelling: "target".to_string(),
            decoded_spelling: None,
            target: CodeQueryOccurrenceTarget::Resolved {
                units: vec![target],
            },
        }),
    };
    let row = result.row();

    assert_eq!(row.domain(), DetailedCodeQueryDomain::Occurrence);
    assert_eq!(
        row.field("ast_id").expect("registered field"),
        Some(CodeQueryRowScalarRef::StableId("ast-1"))
    );
    assert_eq!(
        row.field("target_id").expect("registered field"),
        Some(CodeQueryRowScalarRef::DeclarationIdentity("decl-1"))
    );
    assert_eq!(
        row.field("target_count").expect("registered field"),
        Some(CodeQueryRowScalarRef::Integer(1))
    );

    let error = row.field("range").expect_err("ranges are not join keys");
    assert_eq!(error.domain(), DetailedCodeQueryDomain::Occurrence);
    assert_eq!(error.field(), "range");
}

#[test]
fn occurrence_row_projection_does_not_invent_one_identity_for_ambiguous_targets() {
    let declaration = |id: &str| CodeQueryDeclaration {
        path: "src/lib.rs".to_string(),
        language: "rust",
        kind: "function",
        fq_name: format!("crate::{id}"),
        start_line: 1,
        end_line: 1,
        signature: None,
        id: Some(id.to_string()),
        site_id: Some(format!("{id}:0-1")),
        node_range: None,
        semantic_model: None,
    };
    let result = CodeQueryResultValue::Occurrence {
        value: Box::new(CodeQueryOccurrence {
            id: "occurrence-ambiguous".to_string(),
            ast_id: "ast-ambiguous".to_string(),
            path: "src/lib.rs".to_string(),
            language: "rust",
            class: "reference",
            role: "call_callee",
            namespace: "value",
            range: CodeQueryRange {
                start_line: 2,
                start_column: 5,
                end_line: 2,
                end_column: 11,
            },
            start_byte: 20,
            end_byte: 26,
            enclosing_symbol: None,
            raw_spelling: "target".to_string(),
            decoded_spelling: None,
            target: CodeQueryOccurrenceTarget::Resolved {
                units: vec![declaration("decl-1"), declaration("decl-2")],
            },
        }),
    };
    let row = result.row();

    assert_eq!(row.field("target_id").expect("registered field"), None);
    assert_eq!(
        row.field("target_count").expect("registered field"),
        Some(CodeQueryRowScalarRef::Integer(2))
    );
}

/// Issue #2437. Both effect domains are mandatory-row domains: with no active
/// semantic-model pack, every call site and every procedure still publishes one
/// terminal row that states the derivation's status, and every required
/// registered field projects on it. Zero rows can therefore never be read as
/// "this call performs no effect".
#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn effect_row_domains_project_their_registered_surface_without_an_active_pack() {
    let source = r#"class App {
  static int helper(int first) { return first + 1; }
  static int caller() { return helper(1); }
}
"#;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), PathBuf::from("App.java"))
        .write(source)
        .expect("write source");
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::Java)),
        AnalyzerConfig::default(),
    )
    .expect("ephemeral workspace should build");

    let call_effects = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &CodeQuery::from_json(&json!({
            "match": { "kind": "call", "callee": { "name": "helper" } },
            "steps": [{ "op": "call_shape" }, { "op": "call_effects" }],
            "result_detail": "full"
        }))
        .expect("call-effect query"),
    );
    assert_eq!(
        call_effects.results.len(),
        1,
        "{}",
        call_effects.render_text()
    );
    let CodeQueryResultValue::CallEffect { value } = &call_effects.results[0].value else {
        panic!(
            "expected a call effect row, got {}",
            call_effects.render_text()
        )
    };
    assert!(value.terminal, "{value:#?}");
    assert_eq!(value.derivation, "none");
    assert_eq!(value.effect_id, None);
    assert_row_projects_its_whole_registered_surface(&call_effects.results[0].value);

    let procedure_effects = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &CodeQuery::from_json(&json!({
            "match": { "kind": "method", "name": "caller" },
            "steps": [{ "op": "enclosing_decl" }, { "op": "procedure_effects" }],
            "result_detail": "full"
        }))
        .expect("procedure-effect query"),
    );
    assert_eq!(
        procedure_effects.results.len(),
        1,
        "{}",
        procedure_effects.render_text()
    );
    let CodeQueryResultValue::ProcedureEffect { value } = &procedure_effects.results[0].value
    else {
        panic!(
            "expected a procedure effect row, got {}",
            procedure_effects.render_text()
        )
    };
    assert!(value.terminal, "{value:#?}");
    assert_eq!(value.derivation, "none");
    assert_eq!(value.coverage, "exhaustive");
    assert_row_projects_its_whole_registered_surface(&procedure_effects.results[0].value);
}

/// A row rendered from a file that an earlier row's nested rendering probed
/// keeps its own source coordinates.
///
/// `PipelineRenderCache` seals its source loads after the first row so a
/// render pass cannot hydrate the whole workspace. The seal is about the
/// probe, not about the file: recording a refused probe as a negative cache
/// entry used to make the later budgeted retention of that same file a no-op,
/// and every row of that file then rendered the fallback coordinates -- column
/// 1 for both ends -- instead of its own. Here `src/a.ts` resolves into
/// `src/b.ts` and is rendered first, so `src/b.ts` is probed while sealed and
/// its own rows come afterwards.
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "5a70ee1ad520: a refused render probe must not poison a later file's coordinates"
)]
fn a_probe_refused_by_the_render_seal_leaves_that_file_its_own_coordinates() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file(
            "src/a.ts",
            "import { helper } from './b';\nexport function first() {\n  return helper();\n}\n",
        )
        .file(
            "src/b.ts",
            "import { other } from './c';\nexport function helper() {\n  return other();\n}\n",
        )
        .file("src/c.ts", "export function other() {\n  return 1;\n}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_json(&json!({
        "schema_version": 1,
        "occurrences": { "class": "reference" },
        "limit": 100,
        "result_detail": "full"
    }))
    .expect("occurrence query");

    let result = execute_workspace(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &query,
    );
    let rows: Vec<(String, usize, usize)> = result
        .results
        .iter()
        .map(|item| match &item.value {
            CodeQueryResultValue::Occurrence { value } => (
                value.path.clone(),
                value.range.start_column,
                value.start_byte,
            ),
            other => panic!("expected an occurrence row, got {other:?}"),
        })
        .collect();
    assert!(
        rows.iter().any(|(path, _, _)| path == "src/b.ts"),
        "the middle file contributes its own occurrence rows: {rows:?}"
    );
    for (path, start_column, start_byte) in &rows {
        // Every fixture occurrence starts on its own line, so the column is
        // the byte offset from that line's start plus one. A row that lost its
        // source renders column 1 for a token that is not at the line start.
        assert!(
            *start_column > 1 || *start_byte == 0,
            "{path} row at byte {start_byte} rendered the fallback column"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#10985: split prefetch lost receipts on partial refusal and subsequent ordinary cache hits"
)]
fn split_call_binding_refusal_leaves_earlier_files_uncached() {
    use brokk_bifrost_analysis::analyzer::usages::call_relations::CallBindingCache;
    let project = InlineTestProject::new()
        .file("A.java", "class A { void f() { f(); } }")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("A.java");
    let absent = project.file("Z.cpp");
    let range = Range {
        start_byte: 21,
        end_byte: 22,
        start_line: 0,
        end_line: 0,
    };
    let mut cache = CallBindingCache::default();
    assert!(
        cache
            .prefetch_selected_call_targets_with_receipts(
                &workspace,
                [(file.clone(), range), (absent, range)],
                None,
            )
            .is_none()
    );
    // The first file was resolved before the later file refused. It must be
    // resolvable again, with both receipts returned to this caller.
    let (setup, union) = cache
        .prefetch_selected_call_targets_with_receipts(&workspace, [(file.clone(), range)], None)
        .expect("retry returns split receipts");
    use brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt;
    let (_, expected) = QueryReadReceipt::capture(workspace.analyzer(), || {
        setup.replay(workspace.analyzer());
        union.replay(workspace.analyzer());
    });
    let (cached, actual) = QueryReadReceipt::capture(workspace.analyzer(), || {
        cache.resolved_call_target(workspace.analyzer(), &file, range, None)
    });
    assert!(cached.is_some());
    assert_eq!(
        actual.digest(),
        expected.digest(),
        "cache hit must replay resolver dependencies"
    );
    assert_eq!(actual.incomplete_reasons(), expected.incomplete_reasons());
    assert!(
        cache
            .prefetch_selected_call_targets_with_receipts(&workspace, [(file, range)], None,)
            .is_none()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15052: content-derived row ids default to row-file scope and opt-outs are pinned"
)]
fn every_stable_id_field_has_explicit_or_default_identity_scope_and_opt_outs_are_pinned() {
    let mut actual_row_file_path_scoped = Vec::new();
    let mut actual_path_scoped = Vec::new();
    let mut actual_cross_file = Vec::new();
    let mut actual_non_stable_id_named = Vec::new();
    let mut row_file_count = 0usize;

    for domain in ALL_DETAILED_CODE_QUERY_DOMAINS {
        for field in domain.row_fields() {
            let entry = (domain.label(), field.name);
            match field.scalar_type {
                CodeQueryRowScalarType::StableId => match field.identity_scope {
                    CodeQueryIdentityScope::RowFile => {
                        row_file_count += 1;
                    }
                    CodeQueryIdentityScope::RowFilePathScoped => {
                        actual_row_file_path_scoped.push(entry);
                    }
                    CodeQueryIdentityScope::PathScoped => {
                        actual_path_scoped.push(entry);
                    }
                    CodeQueryIdentityScope::CrossFile(reason) => {
                        assert!(
                            !reason.trim().is_empty(),
                            "{}.{} CrossFile opt-out must state what entity it names",
                            domain.label(),
                            field.name
                        );
                        actual_cross_file.push(entry);
                    }
                    CodeQueryIdentityScope::NotAnIdentifier => {
                        panic!(
                            "{}.{} is StableId and must not have identity_scope NotAnIdentifier",
                            domain.label(),
                            field.name
                        );
                    }
                },
                other => {
                    assert_eq!(
                        field.identity_scope,
                        CodeQueryIdentityScope::NotAnIdentifier,
                        "{}.{} ({other:?}) is not StableId so its identity_scope must be NotAnIdentifier",
                        domain.label(),
                        field.name
                    );
                    let id_like = field.name == "id"
                        || field.name == "identity"
                        || field.name.ends_with("_id")
                        || field.name.ends_with("_ids")
                        || field.name.ends_with("_identity")
                        || field.name.ends_with("_site")
                        || field.name.ends_with("_scope");
                    if id_like
                        && !matches!(
                            other,
                            CodeQueryRowScalarType::DeclarationIdentity
                                | CodeQueryRowScalarType::ConstrainedEnum
                                | CodeQueryRowScalarType::Boolean
                                | CodeQueryRowScalarType::Integer
                        )
                    {
                        actual_non_stable_id_named.push(entry);
                    }
                }
            }
        }
    }

    assert!(
        row_file_count > 0,
        "expected content-derived StableId fields to default to RowFile"
    );

    actual_row_file_path_scoped.sort_unstable();
    actual_path_scoped.sort_unstable();
    actual_cross_file.sort_unstable();
    actual_non_stable_id_named.sort_unstable();

    assert_eq!(
        actual_row_file_path_scoped.as_slice(),
        &[
            ("assignment_relation", "id"),
            ("branch_relation", "id"),
            ("failure_handler_state", "id"),
            ("loop_relation", "id"),
            ("python_rule_fact", "id"),
            ("structural_match", "id"),
        ],
        "RowFilePathScoped ids must encode their own row's file"
    );

    // Every .path_scoped() opt-out is audited against its minting site to prove
    // it already folds the path or a workspace-unique identity.
    const EXPECTED_PATH_SCOPED: &[(&str, &str)] = &[
        ("absent_member_finding", "id"),
        ("absent_member_witness", "finding_id"),
        ("absent_member_witness", "id"),
        ("assignment_relation", "assignment_point_id"),
        ("assignment_relation", "procedure_id"),
        ("binding_initializer_call", "establishment_event_id"),
        ("binding_initializer_call", "id"),
        ("build_configuration", "id"),
        ("build_target", "id"),
        ("call_binding", "program_point_id"),
        ("call_result", "call_id"),
        ("call_result", "id"),
        ("call_result", "point_id"),
        ("call_result", "procedure_id"),
        ("call_site", "program_point_id"),
        ("call_site", "site_id"),
        ("callable_metrics", "id"),
        ("callable_metrics", "site_id"),
        ("callable_signature", "id"),
        ("callable_signature", "site_id"),
        ("class_set_row", "id"),
        ("configuration_fact", "id"),
        ("control_edge", "id"),
        ("control_edge", "procedure_id"),
        ("control_edge", "source_id"),
        ("control_edge", "target_id"),
        ("control_relation", "controlling_edge_id"),
        ("control_relation", "id"),
        ("control_relation", "procedure_id"),
        ("control_relation", "source_id"),
        ("control_relation", "target_id"),
        ("cpp_expression", "id"),
        ("cross_domain", "code_id"),
        ("cross_domain", "dependency_id"),
        ("cross_domain", "id"),
        ("declaration", "site_id"),
        ("declaration_state", "id"),
        ("decorated_parameter", "owner_id"),
        ("decorated_parameter", "port_id"),
        ("decorated_parameter", "procedure_id"),
        ("decorated_parameter", "value_id"),
        ("dependency_evidence", "id"),
        ("detached_task_transfer", "call_id"),
        ("detached_task_transfer", "call_point_id"),
        ("detached_task_transfer", "id"),
        ("detached_task_transfer", "procedure_id"),
        ("detached_task_transfer", "value_id"),
        ("field_read", "id"),
        ("field_read", "procedure_id"),
        ("field_read", "program_point_id"),
        ("field_write", "id"),
        ("field_write", "procedure_id"),
        ("field_write", "program_point_id"),
        ("flow_endpoint", "id"),
        ("flow_relation", "id"),
        ("flow_relation", "procedure_id"),
        ("flow_relation", "source_id"),
        ("flow_relation", "target_id"),
        ("flow_witness", "endpoint_id"),
        ("flow_witness", "id"),
        ("guard", "false_edge_id"),
        ("guard", "false_target_id"),
        ("guard", "id"),
        ("guard", "null_target_id"),
        ("guard", "point_id"),
        ("guard", "procedure_id"),
        ("guard", "true_edge_id"),
        ("guard", "true_target_id"),
        ("keyed_read_value", "id"),
        ("loop_relation", "procedure_id"),
        ("loop_relation", "repeat_edge_id"),
        ("nilness_operation", "id"),
        ("nilness_operation", "operation_point_id"),
        ("nilness_operation", "procedure_id"),
        ("pending_cleanup_flow", "cleanup_id"),
        ("pending_cleanup_flow", "id"),
        ("pending_cleanup_flow", "procedure_id"),
        ("pending_cleanup_flow", "source_id"),
        ("pending_cleanup_flow", "target_id"),
        ("points_to_candidate", "program_point_id"),
        ("procedure", "artifact_id"),
        ("procedure", "id"),
        ("procedure_effect", "id"),
        ("procedure_effect", "site_id"),
        ("program_point", "id"),
        ("program_point", "procedure_id"),
        ("python_rule_fact", "variable_id"),
        ("reference_edge", "id"),
        ("result_contract_failure_use", "consumer_call_id"),
        ("result_contract_failure_use", "consumer_point_id"),
        ("result_contract_failure_use", "establishment_point_id"),
        ("result_contract_failure_use", "failure_edge_id"),
        ("result_contract_failure_use", "id"),
        ("result_contract_failure_use", "procedure_id"),
        ("result_contract_use", "id"),
        ("result_contract_use", "operation_point_id"),
        ("result_subject_use", "artifact_id"),
        ("result_subject_use", "id"),
        ("result_subject_use", "origin_id"),
        ("result_subject_use", "procedure_id"),
        ("result_subject_use", "receiver_call_id"),
        ("result_subject_use", "receiver_point_id"),
        ("result_subject_use", "subject_id"),
        ("rewrite_path", "id"),
        ("rust_marker_impl", "id"),
        ("rust_pointer_finding", "id"),
        ("signature_parameter", "id"),
        ("signature_parameter", "signature_id"),
        ("source_set", "id"),
        ("state_event", "id"),
        ("state_event", "procedure_id"),
        ("state_event", "program_point_id"),
        ("statement_reachability", "id"),
        ("statement_reachability", "procedure_id"),
        ("switch_coverage", "id"),
        ("switch_coverage", "procedure_id"),
        ("taint_finding", "id"),
        ("taint_finding", "sink_event_id"),
        ("topology_edge", "id"),
        ("typestate_finding", "id"),
        ("typestate_witness", "finding_id"),
        ("typestate_witness", "id"),
    ];
    assert_eq!(
        actual_path_scoped.as_slice(),
        EXPECTED_PATH_SCOPED,
        "PathScoped opt-out list changed; audit every added opt-out against its minting site"
    );

    // Every .cross_file(...) opt-out names an entity that may live in another
    // file; audit against shipped policies before adding or relying on one.
    const EXPECTED_CROSS_FILE: &[(&str, &str)] = &[
        ("build_configuration", "configuration_id"),
        ("build_target", "build_project_id"),
        ("call_binding", "declared_target_id"),
        ("call_binding", "formal_layout_id"),
        ("call_binding", "model_callable_id"),
        ("call_binding", "receiver_type_id"),
        ("call_binding", "semantic_target_id"),
        ("call_binding", "signature_id"),
        ("call_effect", "target_id"),
        ("call_result_contract", "target_id"),
        ("call_site", "argument_identity"),
        ("call_site", "caller_parameter_identity"),
        ("call_site", "target_id"),
        ("cross_domain", "configuration_id"),
        ("cross_domain", "mapping_id"),
        ("cross_domain", "owner"),
        ("decorated_parameter", "annotation_type_id"),
        ("dependency_evidence", "declared_by"),
        ("dispatch_target", "target_id"),
        ("field_read", "field_id"),
        ("field_write", "field_id"),
        ("field_write_value", "member_target_id"),
        ("field_write_value", "receiver_identity_id"),
        ("flow_endpoint", "plan_ref"),
        ("flow_relation", "source_ast_id"),
        ("flow_relation", "target_ast_id"),
        ("keyed_read_value", "behavior_id"),
        ("keyed_read_value", "exposure_id"),
        ("member_family", "family_id"),
        ("member_family", "id"),
        ("member_family", "member_id"),
        ("member_family_edge", "family_id"),
        ("member_family_edge", "id"),
        ("member_family_edge", "member_id"),
        ("member_family_edge", "target_id"),
        ("procedure_effect", "witness_effect_site_id"),
        ("procedure_effect", "witness_site_id"),
        ("python_hierarchy_fact", "declaration_id"),
        ("python_hierarchy_fact", "id"),
        ("python_hierarchy_fact", "owner_id"),
        ("python_hierarchy_fact", "root_declaration_id"),
        ("python_hierarchy_fact", "root_id"),
        ("python_hierarchy_fact", "target_id"),
        ("python_hierarchy_fact", "target_owner_id"),
        ("python_rule_fact", "owner_id"),
        ("python_rule_fact", "target_id"),
        ("resolution_candidate", "canonical_member_id"),
        ("result_contract_failure_use", "acquisition_id"),
        ("result_contract_failure_use", "acquisition_site_ast_id"),
        ("result_contract_failure_use", "acquisition_site_id"),
        ("result_contract_use", "acquisition_id"),
        ("result_contract_use", "acquisition_site_ast_id"),
        ("result_contract_use", "acquisition_site_id"),
        ("rust_pointer_finding", "origin_id"),
        ("source_set", "target_id"),
        ("topology_edge", "from_id"),
        ("topology_edge", "to_id"),
        ("typestate_finding", "protocol_ref"),
    ];
    assert_eq!(
        actual_cross_file.as_slice(),
        EXPECTED_CROSS_FILE,
        "CrossFile opt-out list changed; audit every entry against shipped policy joins/groups"
    );

    // Non-StableId String fields whose names look like identifiers are pinned
    // here so a new content-derived id cannot bypass StableId's RowFile default
    // by declaring Scalar::String.
    const EXPECTED_NON_STABLE_ID_NAMED: &[(&str, &str)] = &[
        ("call_binding", "model_activation_source_id"),
        ("call_binding", "model_id"),
        ("call_binding", "model_record_id"),
        ("call_binding", "pack_id"),
        ("call_binding", "path_identity"),
        ("call_binding", "selector_summary_id"),
        ("call_binding", "selector_summary_model_id"),
        ("call_binding", "selector_summary_pack_id"),
        ("call_binding", "selector_summary_record_id"),
        ("call_effect", "effect_id"),
        ("call_effect", "model_id"),
        ("call_effect", "pack_id"),
        ("call_effect", "summary_id"),
        ("call_result_contract", "model_id"),
        ("call_result_contract", "pack_id"),
        ("call_result_contract", "summary_id"),
        ("call_result_obligation", "model_id"),
        ("call_result_obligation", "pack_id"),
        ("call_result_obligation", "summary_id"),
        ("detached_task_transfer", "object_id"),
        ("keyed_read_value", "refinement_identity"),
        ("literal_occurrence", "identity"),
        ("points_to_candidate", "object_id"),
        ("procedure_effect", "effect_id"),
        ("procedure_effect", "model_id"),
        ("procedure_effect", "pack_id"),
        ("procedure_effect", "summary_id"),
        ("receiver_evidence", "model_id"),
        ("receiver_evidence", "pack_id"),
        ("result_contract_failure_use", "model_id"),
        ("result_contract_failure_use", "pack_id"),
        ("result_contract_failure_use", "summary_id"),
        ("result_contract_use", "model_id"),
        ("result_contract_use", "pack_id"),
        ("result_contract_use", "summary_id"),
    ];
    assert_eq!(
        actual_non_stable_id_named.as_slice(),
        EXPECTED_NON_STABLE_ID_NAMED,
        "Non-StableId id-named field list changed; use Scalar::StableId for content-derived ids"
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15052: approach C keeps rendered RQL ids unchanged across byte-identical files"
)]
fn byte_identical_files_keep_unchanged_rendered_ids_for_row_file_fields() {
    let source = "import math\ndef hyp(a, b):\n    return math.sqrt(a ** 2 + b ** 2)\n";
    let project = InlineTestProject::with_language(Language::Python)
        .file("a.py", source)
        .file("b.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());

    let call_query = CodeQuery::from_sexp("(result-detail full (language python (call :arity 1)))")
        .expect("call query parses");
    let call_detailed = execute_code_query_detailed(
        workspace.analyzer(),
        &call_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(call_detailed.result.results.len(), 2);
    let rows_by_path: BTreeMap<_, _> = call_detailed
        .result
        .results
        .iter()
        .zip(&call_detailed.evidence)
        .map(|(item, evidence)| {
            let row = item.value.row();
            let path = rel_path_string(&evidence.file);
            let id = row.field("id").unwrap().unwrap();
            let ast_id = row.field("ast_id").unwrap().unwrap();
            (path, (id, ast_id))
        })
        .collect();
    assert_ne!(
        rows_by_path["a.py"].0, rows_by_path["b.py"].0,
        "StructuralMatch.id is PathScoped"
    );
    assert_eq!(
        rows_by_path["a.py"].1, rows_by_path["b.py"].1,
        "StructuralMatch.ast_id stays content-derived and unchanged under approach C"
    );

    let shape_query =
        CodeQuery::from_sexp("(result-detail full (call-shape (language python (call :arity 1))))")
            .expect("call-shape query parses");
    let shape_detailed = execute_code_query_detailed(
        workspace.analyzer(),
        &shape_query,
        CodeQueryExecutionLimits::default(),
        None,
    );
    assert_eq!(shape_detailed.result.results.len(), 2);
    let shape_site_ids: BTreeMap<_, _> = shape_detailed
        .result
        .results
        .iter()
        .zip(&shape_detailed.evidence)
        .map(|(item, evidence)| {
            let path = rel_path_string(&evidence.file);
            let site_id = item.value.row().field("site_id").unwrap().unwrap();
            (path, site_id)
        })
        .collect();
    assert_eq!(
        shape_site_ids["a.py"], shape_site_ids["b.py"],
        "CallShape.site_id stays content-derived and unchanged under approach C"
    );
}
