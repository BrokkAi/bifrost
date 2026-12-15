use std::collections::HashSet;

use serde_json::Value;

use super::*;
use crate::analyzer::semantic_model::{
    SemanticModelActivationProvenance, SemanticModelCompleteness, SemanticModelMatchedCoordinate,
    SemanticModelMatchedEvidence, SemanticModelOriginKind, SemanticModelProof,
    SemanticModelProvenance, TypeRef,
};
use crate::analyzer::usages::python_class_hierarchy::{
    PythonAncestryBasis, PythonModeledClassIdentity, PythonRuntimeBaseClaim,
};

/// Serialize one instance of every canonical result variant.
///
/// The schema comparison makes a newly added variant fail this fixture path
/// until its real Rust value is included. Python then decodes these serde bytes,
/// covering tags, omission/default behavior, diagnostics, and renamed fields.
#[must_use]
pub fn code_query_result_fixtures_json() -> Value {
    // Test-only wire premises for class FixtureDict(dict): dict -> object -> [].
    // Complete topology does not make the partial model a complete member inventory;
    // these illustrative identities do not attest to a real catalog activation.
    let object = PythonModeledClassIdentity {
        qualified_name: "builtins.object".to_owned(),
        symbol_id: "fixture-builtins-object".to_owned(),
    };
    let dict = PythonModeledClassIdentity {
        qualified_name: "builtins.dict".to_owned(),
        symbol_id: "fixture-builtins-dict".to_owned(),
    };
    let ancestry_basis = PythonAncestryBasis {
        claims: [(dict.clone(), vec![object.clone()]), (object, Vec::new())]
            .into_iter()
            .map(|(class, bases)| PythonRuntimeBaseClaim {
                declared_class: class.clone(),
                class: Some(class.clone()),
                declared_bases: bases
                    .iter()
                    .map(|base| TypeRef::Named {
                        name: base.qualified_name.clone(),
                        arguments: Vec::new(),
                        nullable: false,
                    })
                    .collect(),
                bases: bases.into_iter().map(Some).collect(),
                provenance: SemanticModelProvenance {
                    extraction: None,
                    active_model_set_hash: "1".repeat(64),
                    pack_digest: "2".repeat(64),
                    pack_id: "test-only-python-runtime-bases".to_owned(),
                    pack_version: "0.0.0".to_owned(),
                    producer: "query-result-fixtures".to_owned(),
                    producer_version: "1".to_owned(),
                    record_id: class.symbol_id,
                    rule_id: None,
                    origin: SemanticModelOriginKind::DeclarativeModel,
                    activation: SemanticModelActivationProvenance {
                        approximate: false,
                        approximation: None,
                        status: "active".to_owned(),
                        reason: "explicit test-only wire fixture".to_owned(),
                        source_kind: "ephemeral_workspace".to_owned(),
                        source_id: "fixture-python-runtime-bases".to_owned(),
                        matched_evidence: SemanticModelMatchedEvidence {
                            language: "python".to_owned(),
                            ecosystem: "python".to_owned(),
                            package: None,
                            module: None,
                            toolchain: Some(SemanticModelMatchedCoordinate {
                                name: "CPython".to_owned(),
                                version: Some("3.13.5".to_owned()),
                            }),
                            target: None,
                            configuration: None,
                            artifact_sha256: None,
                        },
                    },
                    proof: SemanticModelProof::PackFact,
                    completeness: SemanticModelCompleteness::Partial,
                    ambiguous: false,
                },
            })
            .collect(),
    };
    let model_provenance = ancestry_basis.claims[0].provenance.clone();
    let root = CodeQueryDeclaration {
        path: "fixture.py".to_owned(),
        language: "python",
        kind: "class_definition",
        fq_name: "fixture.FixtureDict".to_owned(),
        start_line: 1,
        end_line: 2,
        id: Some("fixture-dict-subclass".to_owned()),
        ..Default::default()
    };
    let item = |value| {
        Box::new(CodeQueryResultItem {
            value,
            provenance: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
        })
    };
    let occurrence_variants = vec![
        CodeQueryOccurrenceTarget::None,
        CodeQueryOccurrenceTarget::Resolved {
            units: vec![root.clone()],
        },
        CodeQueryOccurrenceTarget::Lexical {
            name: "fixture-local".to_owned(),
            kind: "parameter",
            range: CodeQueryRange {
                start_line: 1,
                start_column: 0,
                end_line: 1,
                end_column: 1,
            },
        },
        CodeQueryOccurrenceTarget::Unresolved {
            status: "incomplete",
        },
        CodeQueryOccurrenceTarget::NotDerived,
    ]
    .into_iter()
    .fold(
        item(CodeQueryResultValue::File {
            value: Default::default(),
        }),
        |right, target| {
            item(CodeQueryResultValue::Pair {
                value: Box::new(CodeQueryPair {
                    left: item(CodeQueryResultValue::Occurrence {
                        value: Box::new(CodeQueryOccurrence {
                            target,
                            ..Default::default()
                        }),
                    }),
                    right,
                }),
            })
        },
    );
    let values = vec![
        CodeQueryResultValue::StructuralMatch {
            value: Default::default(),
        },
        CodeQueryResultValue::Declaration {
            value: Default::default(),
        },
        CodeQueryResultValue::Procedure {
            value: Default::default(),
        },
        CodeQueryResultValue::ProgramPoint {
            value: Default::default(),
        },
        CodeQueryResultValue::ControlEdge {
            value: Default::default(),
        },
        CodeQueryResultValue::TypestateFinding {
            value: Default::default(),
        },
        CodeQueryResultValue::TypestateWitness {
            value: Default::default(),
        },
        CodeQueryResultValue::FlowEndpoint {
            value: Default::default(),
        },
        CodeQueryResultValue::FlowWitness {
            value: Box::new(CodeQueryFlowWitness {
                steps: [Some("fixture-selected-summary".to_owned()), None]
                    .into_iter()
                    .map(|summary_fingerprint| CodeQueryFlowWitnessStep {
                        kind: CodeQueryFlowWitnessStepKind::Edge { edge_kind: "model" },
                        summary_fingerprint,
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            }),
        },
        CodeQueryResultValue::ClassSetRow {
            value: Default::default(),
        },
        CodeQueryResultValue::AbsentMemberFinding {
            value: Default::default(),
        },
        CodeQueryResultValue::AbsentMemberWitness {
            value: Default::default(),
        },
        CodeQueryResultValue::TaintFinding {
            value: Default::default(),
        },
        CodeQueryResultValue::File {
            value: Default::default(),
        },
        CodeQueryResultValue::DependencyEvidence {
            value: Default::default(),
        },
        CodeQueryResultValue::ConfigurationFact {
            value: Box::new(CodeQueryConfigurationFact {
                value_unknown_cause: Some(ConfigurationValueUnknownCause::UnresolvedInterpolation),
                ..Default::default()
            }),
        },
        CodeQueryResultValue::ReferenceSite {
            value: Default::default(),
        },
        CodeQueryResultValue::CallSite {
            value: Default::default(),
        },
        CodeQueryResultValue::ExpressionSite {
            value: Default::default(),
        },
        CodeQueryResultValue::JsxAttributeValue {
            value: Default::default(),
        },
        CodeQueryResultValue::ReceiverAnalysis {
            value: Default::default(),
        },
        CodeQueryResultValue::MemberTargetAnalysis {
            value: Default::default(),
        },
        CodeQueryResultValue::ReceiverOutcome {
            value: Default::default(),
        },
        CodeQueryResultValue::ReceiverEvidence {
            value: Default::default(),
        },
        CodeQueryResultValue::PointsToCandidate {
            value: Default::default(),
        },
        CodeQueryResultValue::FieldWriteValue {
            value: Default::default(),
        },
        CodeQueryResultValue::RuntimeKeyedReadValue {
            value: Default::default(),
        },
        CodeQueryResultValue::CallShape {
            value: Default::default(),
        },
        CodeQueryResultValue::CallResult {
            value: Default::default(),
        },
        CodeQueryResultValue::CallArgumentGroup {
            value: Default::default(),
        },
        CodeQueryResultValue::CallArgument {
            value: Default::default(),
        },
        CodeQueryResultValue::CallBinding {
            value: Default::default(),
        },
        CodeQueryResultValue::CallEffect {
            value: Default::default(),
        },
        CodeQueryResultValue::CallResultContract {
            value: Default::default(),
        },
        CodeQueryResultValue::CallResultObligation {
            value: Box::new(CodeQueryCallResultObligation {
                provenance: Some("native_go_error"),
                ..Default::default()
            }),
        },
        CodeQueryResultValue::ResultSubjectUse {
            value: Default::default(),
        },
        CodeQueryResultValue::ResultContractUse {
            value: Default::default(),
        },
        CodeQueryResultValue::ResultContractFailureUse {
            value: Default::default(),
        },
        CodeQueryResultValue::NilnessOperation {
            value: Box::new(CodeQueryNilnessOperation {
                certainty: "possible",
                reason: Some("nil_path_condition_undecided"),
                ..Default::default()
            }),
        },
        CodeQueryResultValue::SwitchCoverage {
            value: Default::default(),
        },
        CodeQueryResultValue::AssignmentRelation {
            value: Default::default(),
        },
        CodeQueryResultValue::DetachedTaskTransfer {
            value: Default::default(),
        },
        CodeQueryResultValue::ProcedureEffect {
            value: Default::default(),
        },
        CodeQueryResultValue::CallableSignature {
            value: Default::default(),
        },
        CodeQueryResultValue::LiteralOccurrence {
            value: Default::default(),
        },
        CodeQueryResultValue::CallableMetrics {
            value: Default::default(),
        },
        CodeQueryResultValue::SignatureParameter {
            value: Default::default(),
        },
        CodeQueryResultValue::DecoratedParameter {
            value: Box::new(CodeQueryDecoratedParameter {
                annotation_type: Some(Box::new(CodeQueryDeclaration {
                    path: "src/fixture/TraceMarker.java".to_owned(),
                    language: "java",
                    kind: "annotation_type_declaration",
                    fq_name: "fixture.annotations.TraceMarker".to_owned(),
                    start_line: 1,
                    end_line: 1,
                    id: Some("fixture-annotation-trace-marker".to_owned()),
                    ..Default::default()
                })),
                annotation_status: Some(crate::analyzer::JavaAnnotationTypeStatus::Resolved),
                annotation_fq_name: Some("fixture.annotations.TraceMarker".to_owned()),
                annotation_route: Some(crate::analyzer::JavaAnnotationTypeRoute::SourceDeclaration),
                ..Default::default()
            }),
        },
        CodeQueryResultValue::CallableApplicability {
            value: Default::default(),
        },
        CodeQueryResultValue::OverloadSelection {
            value: Default::default(),
        },
        CodeQueryResultValue::MemberSelection {
            value: Default::default(),
        },
        CodeQueryResultValue::DispatchOutcome {
            value: Default::default(),
        },
        CodeQueryResultValue::DispatchTarget {
            value: Default::default(),
        },
        CodeQueryResultValue::MemberFamily {
            value: Default::default(),
        },
        CodeQueryResultValue::MemberFamilyEdge {
            value: Default::default(),
        },
        CodeQueryResultValue::PythonHierarchyFact {
            value: Box::new(CodeQueryPythonHierarchyFact {
                id: "fixture-dict-mro-rank-1".to_owned(),
                root_id: "fixture-dict-subclass".to_owned(),
                ancestry_basis,
                path: root.path.clone(),
                language: "python",
                range: CodeQueryRange {
                    start_line: 1,
                    start_column: 0,
                    end_line: 2,
                    end_column: 4,
                },
                root: Some(root),
                root_declaration_id: Some("fixture-dict-subclass".to_owned()),
                fact_kind: "mro",
                outcome: "complete",
                coverage: "complete",
                ordinal: Some(1),
                declaration: Some(CodeQueryPythonHierarchyEndpoint::ExternalClass {
                    canonical_symbol_id: dict.symbol_id.clone(),
                    qualified_name: dict.qualified_name,
                }),
                declaration_id: Some(dict.symbol_id),
                mro_rank: Some(1),
                ..Default::default()
            }),
        },
        CodeQueryResultValue::Occurrence {
            value: Box::new(CodeQueryOccurrence {
                target: CodeQueryOccurrenceTarget::ModeledExternal {
                    id: "fixture-symbol".to_owned(),
                    fq_name: "fixture.External".to_owned(),
                    kind: crate::analyzer::semantic_model::SemanticModelSymbolKind::Class,
                    semantic_model: Box::new(model_provenance),
                },
                ..Default::default()
            }),
        },
        CodeQueryResultValue::LexicalScope {
            value: Default::default(),
        },
        CodeQueryResultValue::Binding {
            value: Default::default(),
        },
        CodeQueryResultValue::ResolutionCandidate {
            value: Default::default(),
        },
        CodeQueryResultValue::CandidateHop {
            value: Default::default(),
        },
        CodeQueryResultValue::GenerationSite {
            value: Default::default(),
        },
        CodeQueryResultValue::Export {
            value: Default::default(),
        },
        CodeQueryResultValue::DeclarationState {
            value: Default::default(),
        },
        CodeQueryResultValue::ReferenceEdge {
            value: Default::default(),
        },
        CodeQueryResultValue::StateEvent {
            value: Default::default(),
        },
        CodeQueryResultValue::FieldWrite {
            value: Default::default(),
        },
        CodeQueryResultValue::FieldRead {
            value: Default::default(),
        },
        CodeQueryResultValue::BindingInitializerCall {
            value: Default::default(),
        },
        CodeQueryResultValue::FlowRelation {
            value: Default::default(),
        },
        CodeQueryResultValue::ControlRelation {
            value: Default::default(),
        },
        CodeQueryResultValue::BranchRelation {
            value: Default::default(),
        },
        CodeQueryResultValue::Directive {
            value: Box::new(CodeQueryDirective {
                id: "fixture-directive".to_owned(),
                path: "app.ts".to_owned(),
                language: "typescript",
                range: CodeQueryRange::default(),
                directive: "use server".to_owned(),
                scope: "function",
                enclosing_callable_ast_id: Some("fixture-callable".to_owned()),
            }),
        },
        CodeQueryResultValue::CppExpression {
            value: Default::default(),
        },
        CodeQueryResultValue::LoopRelation {
            value: Default::default(),
        },
        CodeQueryResultValue::FailureHandlerState {
            value: Box::new(CodeQueryFailureHandlerState {
                selection: "other",
                try_has_else: "not_applicable",
                ..Default::default()
            }),
        },
        CodeQueryResultValue::StatementReachability {
            value: Default::default(),
        },
        CodeQueryResultValue::PendingCleanupFlow {
            value: Default::default(),
        },
        CodeQueryResultValue::PythonRuleFact {
            value: Box::new(CodeQueryPythonRuleFact {
                script_module: Some("yes"),
                ..Default::default()
            }),
        },
        CodeQueryResultValue::RustMarkerImpl {
            value: Default::default(),
        },
        CodeQueryResultValue::RustPointerFinding {
            value: Box::new(CodeQueryRustPointerFinding {
                source_ranges: vec![CodeQuerySourceSpan {
                    path: "source.rs".into(),
                    range: Default::default(),
                    start_byte: 4,
                    end_byte: 8,
                }],
                source_ranges_omitted: brokk_bifrost_core::omission::OmissionCount::lower_bound(1),
                ..Default::default()
            }),
        },
        CodeQueryResultValue::Guard {
            value: Default::default(),
        },
        CodeQueryResultValue::LockHeld {
            value: Box::new(CodeQueryLockHeld {
                id: "fixture-lock-hold".into(),
                procedure_id: "fixture-lock-procedure".into(),
                path: "lock.rs".into(),
                language: "rust",
                range: Default::default(),
                site: brokk_bifrost_analysis::site_context::SiteContextView {
                    role: brokk_bifrost_analysis::site_context::SiteRoleView::Call,
                    ..Default::default()
                },
                acquire_site: brokk_bifrost_analysis::site_context::SiteContextView {
                    role: brokk_bifrost_analysis::site_context::SiteRoleView::Call,
                    ..Default::default()
                },
                lock: CodeQueryLock {
                    site: brokk_bifrost_analysis::site_context::SiteContextView {
                        role: brokk_bifrost_analysis::site_context::SiteRoleView::Receiver,
                        ..Default::default()
                    },
                    identity: CodeQueryLockIdentity {
                        root: Some(CodeQueryLockRoot {
                            kind: CodeQueryLockRootKind::LocalBinding,
                            name: "holder".into(),
                            binding_start_byte: Some(4),
                            binding_end_byte: Some(10),
                        }),
                        path: vec!["state".into()],
                        class: Some("fixture.Holder.state".into()),
                        inline: true,
                        unknown_cause: None,
                    },
                },
                mode: CodeQueryLockMode::Exclusive,
                hold: CodeQueryLockHold::Unknown,
                completeness: "incomplete",
                cause: Some(CodeQueryLockHeldCause {
                    kind: CodeQueryLockHoldUnknown::GuardMovedIntoCall,
                    control_gap: None,
                    detail: Some("fixture escape".into()),
                    site: None,
                }),
            }),
        },
        CodeQueryResultValue::RewritePath {
            value: Default::default(),
        },
        CodeQueryResultValue::QualifiedPath {
            value: Default::default(),
        },
        CodeQueryResultValue::PathSegment {
            value: Default::default(),
        },
        CodeQueryResultValue::SourceSet {
            value: Default::default(),
        },
        CodeQueryResultValue::BuildTarget {
            value: Default::default(),
        },
        CodeQueryResultValue::FileTargetOwnership {
            value: Default::default(),
        },
        CodeQueryResultValue::TopologyEdge {
            value: Default::default(),
        },
        CodeQueryResultValue::BuildConfiguration {
            value: Default::default(),
        },
        CodeQueryResultValue::CrossDomain {
            value: Default::default(),
        },
        CodeQueryResultValue::GuardedPath {
            value: Box::new({
                let mut row = brokk_bifrost_rql_api::structural::results::guarded_path_fixture();
                let arm = GuardedPathArm {
                    guards: Vec::new(),
                    alternatives: Vec::new(),
                    events: Vec::new(),
                    collapsed_branches: Vec::new(),
                    held: Vec::new(),
                };
                let mut held_arm = arm.clone();
                held_arm.held.push(GuardedPathHeldValue {
                    binding_name: Some("guard".to_owned()),
                    place_id: "fixture-guard".to_owned(),
                    acquired_at: GuardedPathSiteRef {
                        file: "entry.rs".to_owned(),
                        range: None,
                        call_site_id: None,
                        ast_id: None,
                        snippet: None,
                    },
                    receiver_or_place: Some("lock".to_owned()),
                    status: GuardedPathHeldStatus::Proven,
                    proof_basis: GuardedPathHeldProofBasis::PostEventUse,
                    detail: None,
                });
                row.alternatives.push(GuardedPathAlternatives {
                    file: row.event.file.clone(),
                    branch: row.event.range.expect("fixture event range"),
                    join: None,
                    after_guard: 0,
                    arms: vec![held_arm, arm],
                });
                row.route_count = 2;
                row
            }),
        },
        CodeQueryResultValue::ContractCase {
            value: Box::new(brokk_bifrost_rql_api::structural::results::contract_case_fixture()),
        },
        CodeQueryResultValue::ValueTransfer {
            value: Box::new(brokk_bifrost_rql_api::structural::results::value_transfer_fixture()),
        },
        CodeQueryResultValue::Pair {
            value: Box::new(CodeQueryPair {
                left: item(CodeQueryResultValue::Pair {
                    value: Box::new(CodeQueryPair {
                        left: item(CodeQueryResultValue::File {
                            value: Default::default(),
                        }),
                        right: item(CodeQueryResultValue::Declaration {
                            value: Default::default(),
                        }),
                    }),
                }),
                right: occurrence_variants,
            }),
        },
    ];
    let result = CodeQueryResult {
        results: values
            .into_iter()
            .map(|value| {
                let provenance =
                    if matches!(value, CodeQueryResultValue::CallResultObligation { .. }) {
                        vec![CodeQueryProvenance {
                            branch: Vec::new(),
                            seed: CodeQueryResultRef::File {
                                path: "main.go".to_owned(),
                            },
                            steps: Vec::new(),
                        }]
                    } else {
                        Vec::new()
                    };
                CodeQueryResultItem {
                    value,
                    provenance,
                    provenance_truncated: false,
                    row_projection: Vec::new(),
                }
            })
            .collect(),
        truncated: false,
        depth_bound_status: Some(DepthBoundStatus::Unknown),
        session_subset: None,
        diagnostics: vec![CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
            ),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::InvalidPlan,
            impact: CodeQueryDiagnosticImpact::Invalid,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("fixture diagnostic"),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        })]
        .into(),
    };
    let serialized =
        serde_json::to_value(result).expect("the canonical Rust result fixtures are serializable");

    let rows = serialized["results"]
        .as_array()
        .expect("serialized fixtures retain their result rows");
    let actual = rows
        .iter()
        .map(|row| {
            row["result_type"]
                .as_str()
                .expect("serialized fixture row retains its result_type")
        })
        .collect::<HashSet<_>>();
    let schema = code_query_result_json_schema();
    let variants = schema["$defs"]["CodeQueryResultItem"]["oneOf"]
        .as_array()
        .expect("the result item schema is a tagged union");
    let expected = variants
        .iter()
        .map(|variant| {
            variant["properties"]["result_type"]["const"]
                .as_str()
                .expect("a result schema variant has a string tag")
        })
        .collect::<HashSet<_>>();
    assert_eq!(
        rows.len(),
        expected.len(),
        "fixtures contain exactly one row per result variant"
    );
    assert_eq!(
        actual.len(),
        rows.len(),
        "fixture result variants are unique"
    );
    assert_eq!(
        actual, expected,
        "fixture and schema result variants differ"
    );

    let decorated_row = rows
        .iter()
        .find(|row| row["result_type"] == "decorated_parameter")
        .expect("the serialized fixture includes its decorated parameter row");
    assert!(
        decorated_row.get("value").is_none(),
        "tagged result values remain flattened onto the result row"
    );
    assert_eq!(
        decorated_row["annotation_type"]["id"],
        "fixture-annotation-trace-marker"
    );
    assert_eq!(
        decorated_row["annotation_type"]["fq_name"],
        "fixture.annotations.TraceMarker"
    );
    assert_eq!(decorated_row["annotation_status"], "resolved");

    let decorated_schema = variants
        .iter()
        .find(|variant| variant["properties"]["result_type"]["const"] == "decorated_parameter")
        .expect("the canonical schema includes decorated parameters");
    let properties = decorated_schema["properties"]
        .as_object()
        .expect("the decorated parameter schema exposes canonical properties");
    assert!(properties.contains_key("annotation_type"));
    assert!(properties.contains_key("annotation_status"));
    serialized
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "73e64410abdd: canonical fixture omitted the depth status and failed its feature build"
)]
fn canonical_fixture_serializes_depth_status() {
    let fixture = code_query_result_fixtures_json();
    assert_eq!(fixture["depth_bound_status"], "unknown");
}
