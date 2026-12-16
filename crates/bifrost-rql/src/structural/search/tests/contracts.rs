use super::*;
use crate::analyzer::semantic::SemanticBudgetDimension;
use crate::{UsesOmissionEvidence, UsesOmissionSite};

fn diagnostic(
    code: CodeQueryDiagnosticCode,
    impact: CodeQueryDiagnosticImpact,
) -> CodeQueryDiagnostic {
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        call_relation_facts: None,
        undecided_call_sites: Default::default(),
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
            brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
        ),
        related: Vec::new(),
        source: None,
        code,
        impact,
        branch: Vec::new(),
        language: "workspace",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "prose deliberately carries no classification words",
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

/// Row ceilings are independent of the byte reservation, which prices actual allocations.
#[test]
fn row_limits_are_not_derived_from_retained_byte_estimates() {
    let defaults = CodeQuerySemanticLimits::default();
    let estimated = semantic::semantic_budget_limits(defaults);
    assert_eq!(estimated.program_points, defaults.max_rows_per_dimension);

    let requested = defaults.max_rows_per_dimension;
    let published = semantic::semantic_budget_limits(CodeQuerySemanticLimits {
        rows_per_dimension: Some(CodeQuerySemanticRowLimits::from_rows(
            |dimension| match dimension {
                SemanticBudgetDimension::NestedEntries => requested,
                _ => 7,
            },
        )),
        ..defaults
    });
    assert_eq!(published.nested_entries, requested);
    assert_eq!(published.procedures, 7);
    assert_eq!(published.control_edges, 7);
    // The byte lanes are not row dimensions and keep their own limits.
    assert_eq!(published.source_bytes, estimated.source_bytes);
    assert_eq!(published.owned_text_bytes, estimated.owned_text_bytes);
}

/// `nested_entries` combines retained collections with bounded traversal that
/// has no retained row. Treating every unit as a 96-byte `SemanticLocator`
/// reduced the default scalar cap of 1,000,000 to 49,932 and left a fresh
/// two-file exact Go switch query only six entries beyond that derived limit.
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "11641c4518ea: retained-row estimates narrowed heterogeneous nested work"
)]
fn heterogeneous_nested_work_uses_the_authored_row_limit() {
    let defaults = CodeQuerySemanticLimits::default();
    let published = semantic::semantic_budget_limits(defaults);
    assert_eq!(published.nested_entries, defaults.max_rows_per_dimension);

    let requested = 49_938;
    let narrowed = semantic::semantic_budget_limits(CodeQuerySemanticLimits {
        max_rows_per_dimension: requested,
        ..defaults
    });
    assert_eq!(narrowed.nested_entries, requested);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "1fd9b2ce7a51: semantic text capacity was scaled from source volume instead of retained bytes"
)]
fn owned_semantic_text_uses_retention_capacity_not_source_volume() {
    let limits = CodeQuerySemanticLimits {
        max_source_bytes: 1024 * 1024,
        max_retained_bytes: 8 * 1024 * 1024,
        ..CodeQuerySemanticLimits::default()
    };
    let published = semantic::semantic_budget_limits(limits);

    assert_eq!(published.source_bytes, limits.max_source_bytes);
    assert_eq!(published.owned_text_bytes, 4 * 1024 * 1024);
}

pub(super) fn assert_serial_profile_reconciles(profile: &QueryExecutionProfile) {
    assert_eq!(profile.format, "bifrost_code_query_execution_profile/v4");
    assert_eq!(profile.peak_concurrency, 1);
    assert_eq!(profile.scheduler.tasks_enqueued, 0);
    assert_eq!(profile.scheduler.peak_concurrency, 0);
    assert!(
        profile
            .planning_ns
            .saturating_add(profile.execution_ns)
            .saturating_add(profile.rendering_ns)
            <= profile.total_elapsed_ns,
        "named request phases must fit inside total request wall time"
    );
    for observation in &profile.operators {
        assert_eq!(
            observation.total_elapsed_ns,
            observation
                .elapsed_ns
                .saturating_add(observation.dependency_execution_ns),
            "operator self and inline dependency execution must reconcile"
        );
        assert_eq!(observation.dependency_wait_ns, 0);
        assert_eq!(observation.scheduling_overhead_ns, 0);
        assert!(observation.merge_ns <= observation.elapsed_ns);
    }
    let operator_work = profile
        .operators
        .iter()
        .fold(QueryOperatorWorkProfile::default(), |work, observation| {
            work.saturating_add(observation.work)
        });
    assert_eq!(operator_work, profile.execution_work);
    assert_eq!(
        profile
            .execution_work
            .saturating_add(profile.rendering_work),
        profile.work
    );
}

#[cfg_attr(not(scheduled_tests), ignore = "scheduled-only")]
#[test]
fn public_profile_nests_the_exact_ordered_ordinary_result() {
    let source = "class First {}\nclass Second {}\n";
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "src/app.ts")
        .write(source)
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let mut query =
        CodeQuery::from_json(&json!({ "match": { "kind": "class" } })).expect("results query");
    let CodeQueryResponse::Results(ordinary) = execute_request(&analyzer, &query) else {
        panic!("default mode must return ordinary results")
    };
    let ordinary_json = serde_json::to_value(&ordinary).expect("serialize ordinary result");
    assert_eq!(
        serde_json::to_value(CodeQueryResponse::Results(ordinary))
            .expect("serialize ordinary response"),
        ordinary_json,
        "default response must not add an enum envelope"
    );

    query.execution_mode = CodeQueryExecutionMode::Profile;
    let expected_explain = select_physical_plan(
        &query,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        0,
    )
    .expect("profile query should select a plan")
    .public_explain(&query, CODE_QUERY_SCHEDULER_WORKERS);
    let CodeQueryResponse::Profile(profile) = execute_request(&analyzer, &query) else {
        panic!("profile mode must return a profile")
    };

    assert_eq!(profile.explain, expected_explain);
    assert_eq!(
        serde_json::to_value(&profile.result).expect("serialize profiled result"),
        ordinary_json
    );
    assert_eq!(profile.format, CodeQueryProfile::FORMAT);
    assert!(!profile.operators.is_empty());
    assert_eq!(profile.scheduling.peak_concurrency, 1);
    assert!(profile.scheduling.bounded_dispatch.is_none());
}

#[test]
fn response_parts_preserve_each_public_wire_shape() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    ProjectFile::new(root.clone(), "src/app.ts")
        .write("class Example {}\n")
        .expect("write source");
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let mut query = CodeQuery::from_json(&json!({ "match": { "kind": "class" } })).expect("query");

    for mode in [
        CodeQueryExecutionMode::Results,
        CodeQueryExecutionMode::Explain,
        CodeQueryExecutionMode::Profile,
    ] {
        query.execution_mode = mode;
        let response = execute_request(&analyzer, &query);
        let serialized = serde_json::to_value(&response).expect("serialize response");
        let pretty_report = response.render_report_pretty();
        let (actual_mode, result, report) = response.into_parts();
        assert_eq!(actual_mode, mode);
        match mode {
            CodeQueryExecutionMode::Results => {
                assert_eq!(
                    serde_json::to_value(result.expect("ordinary result"))
                        .expect("serialize ordinary result"),
                    serialized
                );
                assert!(report.is_none());
                assert!(pretty_report.is_none());
            }
            CodeQueryExecutionMode::Explain => {
                assert!(result.is_none());
                assert_eq!(report.expect("explain report"), serialized);
                assert!(
                    pretty_report
                        .expect("pretty explain report")
                        .starts_with("{\n  \"format\":")
                );
            }
            CodeQueryExecutionMode::Profile => {
                assert_eq!(
                    serde_json::to_value(result.expect("profiled result"))
                        .expect("serialize profiled result"),
                    serialized["result"]
                );
                assert_eq!(report.expect("profile report"), serialized);
                assert!(
                    pretty_report
                        .expect("pretty profile report")
                        .starts_with("{\n  \"format\":")
                );
            }
        }
    }
}

#[test]
fn shared_provenance_and_diagnostic_presentation_preserves_order_and_deduplicates() {
    let item = CodeQueryResultItem {
        value: CodeQueryResultValue::File {
            value: CodeQueryFile {
                package_fq: None,
                package_syntactic: None,
                path: "src/app.ts".to_string(),
                language: "typescript",
            },
        },
        provenance: vec![
            CodeQueryProvenance {
                branch: vec![1, 0],
                seed: CodeQueryResultRef::File {
                    path: "src/app.ts".to_string(),
                },
                steps: Vec::new(),
            },
            CodeQueryProvenance {
                branch: vec![1, 0],
                seed: CodeQueryResultRef::File {
                    path: "src/app.ts".to_string(),
                },
                steps: Vec::new(),
            },
            CodeQueryProvenance {
                branch: vec![0],
                seed: CodeQueryResultRef::File {
                    path: "src/app.ts".to_string(),
                },
                steps: Vec::new(),
            },
        ],
        provenance_truncated: true,
        row_projection: Vec::new(),
    };
    assert_eq!(
        item.provenance_summary().as_deref(),
        Some("provenance: 3 paths (truncated); branches 1.0, 0")
    );
    let diagnostic = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        call_relation_facts: None,
        undecided_call_sites: Default::default(),
        uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::BroadQuery,
        impact: CodeQueryDiagnosticImpact::Advisory,
        branch: vec![1, 0],
        language: "typescript",
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("broad query"),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    });
    assert_eq!(
        diagnostic.presentation_label(),
        "advisory [broad_query] [branch 1.0]"
    );

    let rendered = CodeQueryResult {
        depth_bound_status: None,
        session_subset: None,
        results: vec![item],
        truncated: false,
        diagnostics: vec![diagnostic].into(),
    }
    .render_text();
    assert!(rendered.contains("  provenance: 3 paths (truncated); branches 1.0, 0\n"));
    assert!(rendered.contains("advisory [broad_query] [branch 1.0]: broad query\n"));
}

#[test]
fn semantic_result_contracts_serialize_render_and_retain_source_evidence() {
    let procedure_id = "11".repeat(32);
    let point_id = "22".repeat(32);
    let edge_id = "33".repeat(32);
    let target_id = "44".repeat(32);
    let path = "src/app.ts";
    let procedure_range = CodeQueryRange {
        start_line: 1,
        start_column: 1,
        end_line: 4,
        end_column: 2,
    };
    let point_range = CodeQueryRange {
        start_line: 2,
        start_column: 3,
        end_line: 2,
        end_column: 14,
    };
    let target_range = CodeQueryRange {
        start_line: 3,
        start_column: 3,
        end_line: 3,
        end_column: 10,
    };
    let complete = CodeQuerySemanticEvidence::new(
        CodeQuerySemanticProof::Proven,
        CodeQuerySemanticCompleteness::Complete,
        None,
    );
    let partial = CodeQuerySemanticEvidence::from_axis_reasons(
        CodeQuerySemanticProof::Unproven,
        CodeQuerySemanticCompleteness::Partial,
        Some("ambiguous enclosing procedure".to_string()),
        Some("exceptional control flow is unsupported".to_string()),
    );
    let point_ref = CodeQueryProgramPointRef {
        id: point_id.clone(),
        procedure_id: procedure_id.clone(),
        path: path.to_string(),
        range: point_range,
        boundary: Some(CodeQueryProgramPointBoundary::Entry),
    };
    let target_ref = CodeQueryProgramPointRef {
        id: target_id.clone(),
        procedure_id: procedure_id.clone(),
        path: path.to_string(),
        range: target_range,
        boundary: None,
    };
    let result = CodeQueryResult {
        depth_bound_status: None,
        session_subset: None,
        results: vec![
            CodeQueryResultItem {
                value: CodeQueryResultValue::Procedure {
                    value: CodeQueryProcedure {
                        id: procedure_id.clone(),
                        artifact_id: "aa".repeat(32),
                        path: path.to_string(),
                        language: "typescript",
                        dialect: "typescript",
                        procedure_kind: "function",
                        range: procedure_range,
                        evidence: complete.clone(),
                    },
                },
                provenance: Vec::new(),
                provenance_truncated: false,
                row_projection: Vec::new(),
            },
            CodeQueryResultItem {
                value: CodeQueryResultValue::ProgramPoint {
                    value: CodeQueryProgramPoint {
                        id: point_id.clone(),
                        procedure_id: procedure_id.clone(),
                        path: path.to_string(),
                        language: "typescript",
                        range: point_range,
                        boundary: Some(CodeQueryProgramPointBoundary::Entry),
                        event_count: 1,
                        evidence: partial.clone(),
                    },
                },
                provenance: Vec::new(),
                provenance_truncated: false,
                row_projection: Vec::new(),
            },
            CodeQueryResultItem {
                value: CodeQueryResultValue::ControlEdge {
                    value: Box::new(CodeQueryControlEdge {
                        id: edge_id.clone(),
                        procedure_id: procedure_id.clone(),
                        path: path.to_string(),
                        language: "typescript",
                        range: point_range,
                        edge_kind: "conditional_true",
                        source: point_ref,
                        target: target_ref,
                        evidence: complete,
                    }),
                },
                provenance: Vec::new(),
                provenance_truncated: false,
                row_projection: Vec::new(),
            },
        ],
        truncated: false,
        diagnostics: Vec::new().into(),
    };

    let serialized = serde_json::to_value(&result).expect("semantic results serialize");
    assert_eq!(serialized["results"][0]["result_type"], "procedure");
    assert_eq!(serialized["results"][1]["result_type"], "program_point");
    assert_eq!(serialized["results"][1]["boundary"], "entry");
    assert_eq!(serialized["results"][1]["evidence"]["proof"], "unproven");
    assert_eq!(
        serialized["results"][1]["evidence"]["completeness"],
        "partial"
    );
    assert_eq!(serialized["results"][2]["result_type"], "control_edge");
    assert_eq!(serialized["results"][2]["edge_kind"], "conditional_true");
    assert_eq!(serialized["results"][2]["source"]["id"], point_id);
    assert_eq!(serialized["results"][2]["target"]["id"], target_id);
    assert!(!serialized.to_string().contains("program_point_id"));
    assert!(!serialized.to_string().contains("control_edge_id"));

    let rendered = result.render_text();
    assert!(rendered.contains("[procedure; function; proof=proven; completeness=complete]"));
    assert!(
        rendered.contains("[program point; entry; proof=unproven; completeness=partial; 1 event]")
    );
    assert!(
        rendered.contains("[control edge; conditional_true; proof=proven; completeness=complete]")
    );

    for reference in [
        CodeQueryResultRef::Procedure {
            id: procedure_id.clone(),
            path: path.to_string(),
            procedure_kind: "function",
            range: procedure_range,
            source_owner: None,
        },
        CodeQueryResultRef::ProgramPoint {
            id: point_id.clone(),
            procedure_id: procedure_id.clone(),
            path: path.to_string(),
            range: point_range,
            boundary: Some(CodeQueryProgramPointBoundary::Entry),
        },
        CodeQueryResultRef::ControlEdge {
            id: edge_id.clone(),
            procedure_id: procedure_id.clone(),
            path: path.to_string(),
            range: point_range,
            edge_kind: "conditional_true",
            source_id: point_id.clone(),
            target_id: target_id.clone(),
        },
    ] {
        let serialized = serde_json::to_value(reference).expect("semantic reference serializes");
        assert!(serialized["id"].as_str().is_some());
        assert_eq!(serialized["path"], path);
        assert!(serialized["range"].is_object());
    }

    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let file = ProjectFile::new(root, path);
    let evidence_for = |index, domain, key: DetailedCodeQueryKey, id: &str| {
        let candidate = CodeQueryStableOwnerCandidate::Derived {
            namespace: "typescript".to_string(),
            derivation: CodeQueryStableOwnerDerivation::SemanticWireId,
            semantic_key: id.to_string(),
        };
        DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index: index,
            domain,
            key,
            file: file.clone(),
            byte_span: Some(0..1),
            stable_owner_candidate: Some(candidate.clone()),
            identities: DetailedCodeQueryProvenanceIdentities::Primary(Some(
                DetailedCodeQueryIdentityCandidate {
                    file: file.clone(),
                    candidate,
                },
            )),
            source_slice_sha256: Some([u8::try_from(index).unwrap(); 32]),
            provenance: Vec::new(),
            decorated_parameter: None,
            call_path_evidence: None,
            source_occurrence: None,
            runtime_keyed_read: None,
        }
    };
    let detailed = DetailedCodeQueryResult {
        terminal_event_certificate: None,
        dispatch_event_certificate: None,
        gap_receipt: GapReceipt::NoGap,
        gap_sites: Default::default(),
        result,
        work: CodeQueryExecutionWork {
            pipeline_rows: 3,
            ..CodeQueryExecutionWork::default()
        },
        budgeted_work: CodeQueryBudgetedWork::default(),
        candidate_site_set: Default::default(),
        evidence: vec![
            evidence_for(
                0,
                DetailedCodeQueryDomain::Procedure,
                DetailedCodeQueryKey::Procedure {
                    id: procedure_id.clone(),
                },
                &procedure_id,
            ),
            evidence_for(
                1,
                DetailedCodeQueryDomain::ProgramPoint,
                DetailedCodeQueryKey::ProgramPoint {
                    id: point_id.clone(),
                    procedure_id: procedure_id.clone(),
                },
                &point_id,
            ),
            evidence_for(
                2,
                DetailedCodeQueryDomain::ControlEdge,
                DetailedCodeQueryKey::ControlEdge {
                    id: edge_id.clone(),
                    procedure_id,
                },
                &edge_id,
            ),
        ],
        output_admission: None,
        profile: None,
        semantic_receipt: None,
        depth_answers: Vec::new(),
        reuse: brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::Content,
    };
    detailed.assert_invariants();
}

#[test]
fn diagnostic_codes_have_exhaustive_stable_impacts_and_completion() {
    use CodeQueryDiagnosticCode as Code;
    use CodeQueryDiagnosticImpact as Impact;

    let cases = [
        (Code::InvalidPlan, Impact::Invalid),
        (Code::Cancelled, Impact::Incomplete),
        (Code::UnsupportedStructuralFeature, Impact::Incomplete),
        (Code::StructuralRoleCoverageIncomplete, Impact::Incomplete),
        (Code::MissingStructuralAdapter, Impact::Incomplete),
        (Code::SourceAdmissionRefused, Impact::Incomplete),
        (Code::RecoveredSyntaxIncomplete, Impact::Incomplete),
        (Code::UnsupportedImportAnalysis, Impact::Incomplete),
        (Code::DynamicImportTarget, Impact::Incomplete),
        (Code::HierarchyIncomplete, Impact::Incomplete),
        (Code::SemanticResultsOmitted, Impact::Incomplete),
        (Code::SemanticWorkspaceRequired, Impact::Incomplete),
        (Code::NoEnclosingProcedure, Impact::Advisory),
        (Code::SemanticCapabilityUnsupported, Impact::Incomplete),
        (Code::SemanticAnalysisPartial, Impact::Incomplete),
        (Code::CallBindingDispatchPartial, Impact::Incomplete),
        (Code::CallBindingSelectorRejected, Impact::Incomplete),
        (Code::SemanticBudgetExhausted, Impact::Incomplete),
        (Code::SemanticProviderFailed, Impact::Incomplete),
        (Code::ReceiverAnalysisPartial, Impact::Incomplete),
        (Code::ReceiverAnalysisFailed, Impact::Incomplete),
        (Code::CallRelationBudgetExhausted, Impact::Incomplete),
        (Code::CallRelationParseFailed, Impact::Incomplete),
        (Code::CallRelationCandidatesOmitted, Impact::Incomplete),
        (Code::CallRelationCandidateLimit, Impact::Incomplete),
        (Code::CallRelationTargetsAmbiguous, Impact::Advisory),
        (Code::CallRelationAnalysisFailed, Impact::Incomplete),
        (Code::ReferenceSourceBytesTruncated, Impact::Incomplete),
        (Code::ReferenceCandidateFilesTruncated, Impact::Incomplete),
        (Code::ReferenceCandidatesOmitted, Impact::Incomplete),
        (Code::ReferenceTargetsAmbiguous, Impact::Advisory),
        (Code::ReferenceCallsiteLimit, Impact::Incomplete),
        (Code::ReferenceAnalysisFailed, Impact::Incomplete),
        (Code::ReferenceKindUndecided, Impact::Incomplete),
        (Code::EnclosingPatternUndecided, Impact::Incomplete),
        (Code::IdenticalCapturesOpen, Impact::Incomplete),
        (Code::MemberFormUndecided, Impact::Incomplete),
        (Code::RowPredicateUndecided, Impact::Incomplete),
        (Code::UsesParserUnsupported, Impact::Incomplete),
        (Code::UsesCandidateLimit, Impact::Incomplete),
        (Code::UsesTargetsAmbiguous, Impact::Advisory),
        (Code::UsesCandidateUnavailable, Impact::Incomplete),
        (Code::UsesCandidateIncomplete, Impact::Incomplete),
        (Code::UsesCandidateUnresolved, Impact::Incomplete),
        (Code::UsesReferenceProjectionMissing, Impact::Incomplete),
        (Code::UsesDefinitionProjectionMissing, Impact::Incomplete),
        (Code::UsesInverseUnconfirmed, Impact::Incomplete),
        (Code::UsesIndexedSourceUnavailable, Impact::Incomplete),
        (Code::UsesTargetRangeUnavailable, Impact::Incomplete),
        (Code::ExecutionBudgetExhausted, Impact::Incomplete),
        (Code::PipelineBudgetExhausted, Impact::Incomplete),
        (Code::ImportGraphBudgetExhausted, Impact::Incomplete),
        (
            Code::PythonHierarchyDerivationIncomplete,
            Impact::Incomplete,
        ),
        (Code::ResultLimitReached, Impact::Incomplete),
        (Code::BroadQuery, Impact::Advisory),
    ];

    for (code, impact) in cases {
        let result = CodeQueryResult {
            depth_bound_status: None,
            session_subset: None,
            results: Vec::new(),
            truncated: false,
            diagnostics: vec![diagnostic(code, impact)].into(),
        };
        let serialized = serde_json::to_value(&result).expect("serialize query result");
        assert_eq!(serialized["diagnostics"][0]["code"], code.as_str());
        assert_eq!(serialized["diagnostics"][0]["impact"], impact.as_str());
        assert!(
            result
                .render_text()
                .contains(&format!("{} [{}]", impact.as_str(), code.as_str())),
            "code {code:?} did not retain its typed label in text output"
        );
        let expected = match (code, impact) {
            (Code::InvalidPlan, _) => CodeQueryCompletion::Invalid {
                codes: vec![Code::InvalidPlan],
            },
            (Code::Cancelled, _) => CodeQueryCompletion::Cancelled,
            (_, Impact::DeclaredNonExhaustive) => {
                CodeQueryCompletion::ProvenSubset { codes: vec![code] }
            }
            (_, Impact::Incomplete) => CodeQueryCompletion::Incomplete { codes: vec![code] },
            (_, Impact::Advisory) => CodeQueryCompletion::Complete,
            (_, Impact::Invalid) => unreachable!("only InvalidPlan is invalid"),
        };
        assert_eq!(result.completion(), expected, "code {code:?}");
    }
}

/// Unit coverage for the #2779 root terminal-cap backstop's decision logic:
/// `needs_root_terminal_cap_diagnostic` gates whether
/// `execute_internal_with_analysis_strategy` pushes a truncation diagnostic
/// for a truncated result that nothing else already explains. Exercised
/// directly (rather than only through a full query execution) because every
/// plan the RQL layer builds today always wraps its root in a `Limit`
/// operator that already reports the cap it enforces (see the execution
/// tests for that path); this pins the backstop's own conditions so it is
/// covered even though the currently reachable plan shapes never trip it.
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#2779: root cap truncation must not mask cancellation or another incompleteness"
)]
fn root_terminal_cap_backstop_fires_only_for_an_unexplained_cap_truncation() {
    // The fingerprint of a root-cap truncation: truncated, not cancelled, a
    // positive limit, the row count landing exactly on that limit, and no
    // diagnostic already carrying `Incomplete` impact.
    assert!(needs_root_terminal_cap_diagnostic(true, false, 5, 5, &[]));

    // Nothing to explain.
    assert!(!needs_root_terminal_cap_diagnostic(false, false, 5, 5, &[]));

    // A cancellation names itself with its own `Cancelled` diagnostic and can
    // leave any row count; it must never be relabeled as a cap truncation.
    assert!(!needs_root_terminal_cap_diagnostic(true, true, 5, 5, &[]));

    // A zero limit makes an empty result trivial, not evidence of a cut.
    assert!(!needs_root_terminal_cap_diagnostic(true, false, 0, 0, &[]));

    // A row count below the limit means a different, unrelated mechanism
    // (a budget lane, a stale-content retry, ...) stopped the query short;
    // that mechanism must name itself instead of being mislabeled as the cap.
    assert!(!needs_root_terminal_cap_diagnostic(true, false, 4, 5, &[]));

    // An existing `Incomplete`-impact diagnostic already explains the
    // truncation -- do not double- or mis-attribute it, whether or not it is
    // literally `ResultLimitReached`.
    assert!(!needs_root_terminal_cap_diagnostic(
        true,
        false,
        5,
        5,
        &[diagnostic(
            CodeQueryDiagnosticCode::ResultLimitReached,
            CodeQueryDiagnosticImpact::Incomplete,
        )]
    ));
    assert!(!needs_root_terminal_cap_diagnostic(
        true,
        false,
        5,
        5,
        &[diagnostic(
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            CodeQueryDiagnosticImpact::Incomplete,
        )]
    ));

    // An `Advisory`-impact diagnostic (e.g. `BroadQuery`) does not explain an
    // incompleteness, so the backstop must still fire alongside it.
    assert!(needs_root_terminal_cap_diagnostic(
        true,
        false,
        5,
        5,
        &[diagnostic(
            CodeQueryDiagnosticCode::BroadQuery,
            CodeQueryDiagnosticImpact::Advisory,
        )]
    ));
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#9230: native incoming memo hits omitted caller inventory diagnostics"
)]
fn call_cache_profile_uses_typed_diagnostics_for_completeness() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let analyzer =
        TypescriptAnalyzer::from_project(TestProject::new(root.clone(), Language::TypeScript));
    let unit = CodeUnit::new(
        ProjectFile::new(root, "src/missing.ts"),
        CodeUnitType::Function,
        "",
        "caller",
    );
    let mut cache = CallTraversalCache::default();
    let mut budget = CodeQueryExecutionBudget::default();
    let mut diagnostics = Vec::new();
    let mut profile = Some(QueryCacheProfile::default());

    let scope = AnalyzerQueryScope::new(&analyzer);
    let token = scope.token();
    let built = cached_call_relation(
        &analyzer,
        token,
        &unit,
        false,
        &mut cache,
        &mut budget,
        CodeQueryExecutionLimits::default(),
        None,
        &mut diagnostics,
        &mut profile,
    );
    assert!(!built.truncated);
    assert!(!built.cancelled);
    assert!(
        built
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == CallRelationDiagnosticCode::AnalysisFailed })
    );

    let replayed = cached_call_relation(
        &analyzer,
        token,
        &unit,
        false,
        &mut cache,
        &mut budget,
        CodeQueryExecutionLimits::default(),
        None,
        &mut diagnostics,
        &mut profile,
    );
    assert_eq!(replayed.sites.len(), built.sites.len());
    assert_eq!(replayed.diagnostics, built.diagnostics);
    assert_eq!(replayed.truncated, built.truncated);
    assert_eq!(replayed.cancelled, built.cancelled);

    cache
        .incoming
        .read_mut(&memo_attribution(&analyzer), |entries| {
            entries.insert(
                unit.clone(),
                CallRelationResult {
                    diagnostics: vec![CallRelationDiagnostic::new(CallRelationDiagnosticCode::ParseFailed, brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticPayload::Failure { reason: brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationFailure::Upstream { kind: "fixture".into() } }, "caller".to_string())],
                    ..CallRelationResult::default()
                },
            )
        });
    let incoming = cached_call_relation(
        &analyzer,
        token,
        &unit,
        true,
        &mut cache,
        &mut budget,
        CodeQueryExecutionLimits::default(),
        None,
        &mut diagnostics,
        &mut profile,
    );
    assert!(!incoming.truncated);
    assert!(!incoming.cancelled);

    let profile = profile.expect("cache profile");
    assert_eq!(profile.outgoing_call.lookups, 2);
    assert_eq!(profile.outgoing_call.misses, 1);
    assert_eq!(profile.outgoing_call.builds, 1);
    assert_eq!(profile.outgoing_call.incomplete_builds, 1);
    assert_eq!(profile.outgoing_call.complete_builds, 0);
    assert_eq!(profile.outgoing_call.hits, 1);
    assert_eq!(profile.outgoing_call.incomplete_hits, 1);
    assert_eq!(profile.outgoing_call.complete_hits, 0);
    assert_eq!(profile.incoming_call.lookups, 1);
    assert_eq!(profile.incoming_call.hits, 1);
    assert_eq!(profile.incoming_call.incomplete_hits, 1);
    assert_eq!(profile.incoming_call.complete_hits, 0);

    let advisory = CallRelationResult {
        diagnostics: vec![CallRelationDiagnostic::new(CallRelationDiagnosticCode::TargetsAmbiguous, brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticPayload::Failure { reason: brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationFailure::Upstream { kind: "fixture".into() } }, "caller".to_string())],
        ..CallRelationResult::default()
    };
    assert!(call_relation_result_complete(&advisory, true));

    cache.reporting.reported_incoming.clear();
    cache
        .incoming
        .read_mut(&memo_attribution(&analyzer), |entries| {
            entries.insert(
                unit.clone(),
                CallRelationResult {
                    proof_authority: UsageProofAuthority::Native,
                    caller_inventory: CallerInventoryCoverage::Incomplete,
                    ..CallRelationResult::default()
                },
            );
        });
    diagnostics.clear();
    let replayed = cached_call_relation(
        &analyzer,
        token,
        &unit,
        true,
        &mut cache,
        &mut budget,
        CodeQueryExecutionLimits::default(),
        None,
        &mut diagnostics,
        &mut None,
    );
    assert!(!call_relation_result_complete(&replayed, true));
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic.code == CodeQueryDiagnosticCode::SemanticResultsOmitted
            && diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
    }));

    cache.reporting.reported_incoming.clear();
    cache
        .incoming
        .read_mut(&memo_attribution(&analyzer), |entries| {
            entries.insert(
                unit.clone(),
                CallRelationResult {
                    proof_authority: UsageProofAuthority::Native,
                    caller_inventory: CallerInventoryCoverage::Incomplete,
                    truncated: true,
                    ..CallRelationResult::default()
                },
            );
        });
    diagnostics.clear();
    let truncated = cached_call_relation(
        &analyzer,
        token,
        &unit,
        true,
        &mut cache,
        &mut budget,
        CodeQueryExecutionLimits::default(),
        None,
        &mut diagnostics,
        &mut None,
    );
    assert!(!call_relation_result_complete(&truncated, true));
    assert!(diagnostics.iter().all(|diagnostic| {
        diagnostic.incompleteness != brokk_bifrost_rql::Incompleteness::Content
    }));
}

#[test]
fn outbound_uses_omission_codes_preserve_evidence_and_skip_certified_nonreferences() {
    let root = std::env::temp_dir().join("bifrost-outbound-lookup-completeness");
    let file = ProjectFile::new(root, "src/app.ts");
    let definition = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "target");
    let reference = ResolvedReferenceSite {
        path: "src/app.ts".to_string(),
        text: "target".to_string(),
        range: Range {
            start_byte: 10,
            end_byte: 16,
            start_line: 1,
            end_line: 1,
        },
        focus_start_byte: 10,
        focus_end_byte: 16,
    };
    let additional = [
        DefinitionLookupStatus::NotAReference,
        DefinitionLookupStatus::Unavailable,
        DefinitionLookupStatus::Incomplete,
        DefinitionLookupStatus::NoDefinition,
    ].map(|status| DefinitionLookupOutcome {
        selection_reason: None,
        selected_sites: Vec::new(),
        inventory_evidence: Some(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable),
        incomplete_evidence: Some(crate::analyzer::usages::get_definition::DefinitionLookupEvidence {
            completion: crate::analyzer::resolution::ResolutionCompletion::Complete,
            snapshot_stops: Vec::new(), frozen_reasons: Vec::new(),
            reasons: vec![crate::analyzer::usages::get_definition::DefinitionLookupReason::UnknownActivation],
        }),
        modeled_definitions: Vec::new(),
        status,
        reference: Some(reference.clone()),
        definitions: Vec::new(),
        lexical_definition: None,
        diagnostics: Vec::new(),
    });
    let mut outcomes = vec![
        DefinitionLookupOutcome {
            selection_reason: None,
            selected_sites: Vec::new(),
            inventory_evidence: None,
            incomplete_evidence: None,
            modeled_definitions: Vec::new(),
            status: DefinitionLookupStatus::Ambiguous,
            reference: None,
            definitions: vec![definition.clone()],
            lexical_definition: None,
            diagnostics: Vec::new(),
        },
        DefinitionLookupOutcome {
            selection_reason: None,
            selected_sites: Vec::new(),
            inventory_evidence: None,
            incomplete_evidence: None,
            modeled_definitions: Vec::new(),
            status: DefinitionLookupStatus::Ambiguous,
            reference: Some(reference),
            definitions: Vec::new(),
            lexical_definition: None,
            diagnostics: Vec::new(),
        },
    ];
    outcomes.extend(additional);
    let mut grouped = group_outbound_lookup_candidates(outcomes, &file, |_| None);

    assert_eq!(grouped.omitted_sites, 5);
    assert_eq!(grouped.ambiguous_sites, 2);
    assert!(!grouped.ambiguous_candidates_complete);
    for (code, evidence) in [
        (
            CodeQueryDiagnosticCode::UsesInverseUnconfirmed,
            UsesOmissionEvidence::InverseUnconfirmed {
                target: definition.clone(),
                range: (10, 16),
            },
        ),
        (
            CodeQueryDiagnosticCode::UsesIndexedSourceUnavailable,
            UsesOmissionEvidence::IndexedSourceUnavailable,
        ),
        (
            CodeQueryDiagnosticCode::UsesTargetRangeUnavailable,
            UsesOmissionEvidence::TargetRangeUnavailable,
        ),
    ] {
        grouped.omissions.insert(
            code,
            vec![UsesOmissionSite {
                range: Some((10, 16)),
                evidence,
            }],
        );
    }
    let mut diagnostics = Vec::new();
    append_outbound_lookup_diagnostics(
        &mut diagnostics,
        Language::TypeScript,
        &file,
        grouped.ambiguous_sites,
        grouped.ambiguous_candidates_complete,
        grouped.omissions,
    );
    assert_eq!(diagnostics.len(), 8);
    assert!(diagnostics.iter().all(|d| d.uses_omissions.len() == 1));
    assert!(matches!(&diagnostics[0].uses_omissions[0].evidence, UsesOmissionEvidence::Unavailable { inventory_evidence: Some(crate::analyzer::store::resolution_operation::ReferenceInventoryCompleteness::Unavailable) }));
    assert!(matches!(
        &diagnostics[1].uses_omissions[0].evidence,
        UsesOmissionEvidence::Incomplete { evidence: Some(evidence) } if matches!(evidence.reasons.as_slice(), [crate::analyzer::usages::get_definition::DefinitionLookupReason::UnknownActivation])
    ));
    assert!(matches!(
        &diagnostics[2].uses_omissions[0].evidence,
        UsesOmissionEvidence::Unresolved {
            status: DefinitionLookupStatus::NoDefinition
        }
    ));
    assert!(matches!(
        &diagnostics[3].uses_omissions[0].evidence,
        UsesOmissionEvidence::ReferenceProjectionMissing
    ));
    assert!(matches!(
        &diagnostics[4].uses_omissions[0].evidence,
        UsesOmissionEvidence::DefinitionProjectionMissing
    ));
    assert!(
        matches!(&diagnostics[5].uses_omissions[0].evidence, UsesOmissionEvidence::InverseUnconfirmed { target, range: (10, 16) } if target == &definition)
    );
    assert!(matches!(
        &diagnostics[6].uses_omissions[0].evidence,
        UsesOmissionEvidence::IndexedSourceUnavailable
    ));
    assert!(matches!(
        &diagnostics[7].uses_omissions[0].evidence,
        UsesOmissionEvidence::TargetRangeUnavailable
    ));
    assert_eq!(diagnostics[0].impact, CodeQueryDiagnosticImpact::Incomplete);
    assert!(matches!(
        CodeQueryResult {
            depth_bound_status: None,
            session_subset: None,
            results: Vec::new(),
            truncated: false,
            diagnostics: diagnostics.into(),
        }
        .completion(),
        CodeQueryCompletion::Incomplete { codes }
            if codes == vec![CodeQueryDiagnosticCode::UsesCandidateUnavailable, CodeQueryDiagnosticCode::UsesCandidateIncomplete, CodeQueryDiagnosticCode::UsesCandidateUnresolved, CodeQueryDiagnosticCode::UsesReferenceProjectionMissing, CodeQueryDiagnosticCode::UsesDefinitionProjectionMissing, CodeQueryDiagnosticCode::UsesInverseUnconfirmed, CodeQueryDiagnosticCode::UsesIndexedSourceUnavailable, CodeQueryDiagnosticCode::UsesTargetRangeUnavailable]
    ));
}

/// One file with a file scope over bytes 0..200, `outer` over 0..100, and
/// `outer.inner`, a nested declaration, over 40..80. Each lookup names a
/// one-byte reference and, when it resolved to one, a one-byte lexical binder.
struct LexicalOwnershipFixture {
    file: ProjectFile,
    owners: [(std::ops::Range<usize>, CodeUnit); 3],
}

impl LexicalOwnershipFixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join("bifrost-outbound-lexical-ownership");
        let file = ProjectFile::new(root, "src/App.cs");
        let owners = [
            (0..200, CodeUnit::file_scope(file.clone())),
            (
                0..100,
                CodeUnit::new(file.clone(), CodeUnitType::Function, "", "outer"),
            ),
            (
                40..80,
                CodeUnit::new(file.clone(), CodeUnitType::Function, "", "outer.inner"),
            ),
        ];
        Self { file, owners }
    }

    fn owner_of(&self, range: &Range) -> Option<CodeUnit> {
        self.owners
            .iter()
            .filter(|(span, _)| span.start <= range.start_byte && range.end_byte <= span.end)
            .min_by_key(|(span, _)| span.len())
            .map(|(_, unit)| unit.clone())
    }

    fn lookup(
        &self,
        status: DefinitionLookupStatus,
        reference: usize,
        binder: Option<(crate::analyzer::DeclarationKind, usize, Option<ProjectFile>)>,
    ) -> DefinitionLookupOutcome {
        let byte = |start: usize| Range {
            start_byte: start,
            end_byte: start + 1,
            start_line: 1,
            end_line: 1,
        };
        DefinitionLookupOutcome {
            selection_reason: None,
            selected_sites: Vec::new(),
            inventory_evidence: None,
            incomplete_evidence: None,
            modeled_definitions: Vec::new(),
            status,
            reference: Some(ResolvedReferenceSite {
                path: "src/App.cs".to_string(),
                text: "x".to_string(),
                range: byte(reference),
                focus_start_byte: reference,
                focus_end_byte: reference + 1,
            }),
            definitions: Vec::new(),
            lexical_definition: binder.map(|(kind, binder, source_file)| {
                crate::analyzer::resolution::lexical_definition::LexicalDefinition {
                    source_file,
                    identifier: "x".to_string(),
                    kind,
                    name_range: byte(binder),
                    declaration_range: byte(binder),
                }
            }),
            diagnostics: Vec::new(),
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12255: uses counted every parameter and local read as an omitted definition projection"
)]
fn outbound_uses_skip_parameters_and_locals_of_the_reference_declaration() {
    use crate::analyzer::DeclarationKind;
    let fixture = LexicalOwnershipFixture::new();
    let resolved = DefinitionLookupStatus::Resolved;
    let grouped = group_outbound_lookup_candidates(
        vec![
            // `outer` reads its own parameter, and `inner` its own local.
            fixture.lookup(resolved, 30, Some((DeclarationKind::Parameter, 10, None))),
            fixture.lookup(
                resolved,
                60,
                Some((DeclarationKind::LocalVariable, 50, None)),
            ),
            // A binder that names this file as its defining file is still local.
            fixture.lookup(
                resolved,
                31,
                Some((
                    DeclarationKind::LambdaParameter,
                    11,
                    Some(fixture.file.clone()),
                )),
            ),
            fixture.lookup(DefinitionLookupStatus::NotAReference, 32, None),
        ],
        &fixture.file,
        |range| fixture.owner_of(range),
    );

    assert_eq!(
        grouped.skipped,
        vec![
            OutboundSkippedSite {
                range: Some((30, 31)),
                reason: OutboundSkipReason::OwnLexicalBinding(DeclarationKind::Parameter),
            },
            OutboundSkippedSite {
                range: Some((60, 61)),
                reason: OutboundSkipReason::OwnLexicalBinding(DeclarationKind::LocalVariable),
            },
            OutboundSkippedSite {
                range: Some((31, 32)),
                reason: OutboundSkipReason::OwnLexicalBinding(DeclarationKind::LambdaParameter),
            },
            OutboundSkippedSite {
                range: Some((32, 33)),
                reason: OutboundSkipReason::NotAReference,
            },
        ]
    );
    assert_eq!(grouped.omitted_sites, 0);
    assert!(grouped.omissions.is_empty(), "{:?}", grouped.omissions);
    assert_eq!(grouped.ambiguous_sites, 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12255: only complete bindings of the reference's own declaration may leave the omissions"
)]
fn outbound_uses_keep_omissions_for_lexical_bindings_not_proven_internal() {
    use crate::analyzer::DeclarationKind;
    let fixture = LexicalOwnershipFixture::new();
    let other_file = ProjectFile::new(fixture.file.root().to_path_buf(), "src/Macros.h");
    let resolved = DefinitionLookupStatus::Resolved;
    let local = |binder| Some((DeclarationKind::LocalVariable, binder, None));
    let grouped = group_outbound_lookup_candidates(
        vec![
            // Ambiguous and incomplete lexical resolutions.
            fixture.lookup(DefinitionLookupStatus::Ambiguous, 30, local(10)),
            fixture.lookup(DefinitionLookupStatus::Incomplete, 31, local(11)),
            // A binder from another file: a macro parameter defined elsewhere.
            fixture.lookup(
                resolved,
                32,
                Some((DeclarationKind::Parameter, 12, Some(other_file))),
            ),
            // An import alias and a field are not parameters or locals.
            fixture.lookup(resolved, 33, Some((DeclarationKind::ImportAlias, 13, None))),
            fixture.lookup(resolved, 34, Some((DeclarationKind::Field, 14, None))),
            // `inner` reads a local of `outer`: a captured outer local.
            fixture.lookup(resolved, 60, local(15)),
            // A file-scope read of a file-scope local has no owning declaration.
            fixture.lookup(resolved, 150, local(120)),
        ],
        &fixture.file,
        |range| fixture.owner_of(range),
    );

    assert!(grouped.skipped.is_empty(), "{:?}", grouped.skipped);
    assert_eq!(grouped.omitted_sites, 7);
    assert_eq!(grouped.ambiguous_sites, 1);
    assert!(!grouped.ambiguous_candidates_complete);
    let ranges = |code| {
        grouped.omissions[&code]
            .iter()
            .map(|site| site.range)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        grouped.omissions.keys().copied().collect::<Vec<_>>(),
        vec![
            CodeQueryDiagnosticCode::UsesCandidateIncomplete,
            CodeQueryDiagnosticCode::UsesDefinitionProjectionMissing,
        ]
    );
    assert_eq!(
        ranges(CodeQueryDiagnosticCode::UsesCandidateIncomplete),
        vec![Some((31, 32))]
    );
    assert_eq!(
        ranges(CodeQueryDiagnosticCode::UsesDefinitionProjectionMissing),
        vec![
            Some((30, 31)),
            Some((32, 33)),
            Some((33, 34)),
            Some((34, 35)),
            Some((60, 61)),
            Some((150, 151)),
        ]
    );
    assert!(
        grouped.omissions[&CodeQueryDiagnosticCode::UsesDefinitionProjectionMissing]
            .iter()
            .all(|site| matches!(
                site.evidence,
                UsesOmissionEvidence::DefinitionProjectionMissing
            ))
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12255: only a resolved own binding with complete evidence may leave the omissions"
)]
fn outbound_uses_skip_own_binding_requires_complete_evidence() {
    use crate::analyzer::DeclarationKind;
    use crate::analyzer::resolution::{ResolutionCompletion, ResolutionIncompleteReason};
    use crate::analyzer::usages::get_definition::{
        DefinitionLookupEvidence, DefinitionLookupReason,
    };
    let fixture = LexicalOwnershipFixture::new();
    let resolved = DefinitionLookupStatus::Resolved;

    // A resolved own parameter carrying a complete, empty evidence receipt:
    // the shape Rust supplies for most own bindings.
    let mut complete = fixture.lookup(resolved, 30, Some((DeclarationKind::Parameter, 10, None)));
    complete.incomplete_evidence = Some(DefinitionLookupEvidence {
        completion: ResolutionCompletion::Complete,
        reasons: Vec::new(),
        snapshot_stops: Vec::new(),
        frozen_reasons: Vec::new(),
    });
    // The same own local with an incomplete completion keeps its omission.
    let mut incomplete = fixture.lookup(
        resolved,
        31,
        Some((DeclarationKind::LocalVariable, 11, None)),
    );
    incomplete.incomplete_evidence = Some(DefinitionLookupEvidence {
        completion: ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
        reasons: Vec::new(),
        snapshot_stops: Vec::new(),
        frozen_reasons: Vec::new(),
    });
    // A complete completion that still records a reason keeps its omission.
    let mut reasoned = fixture.lookup(
        resolved,
        32,
        Some((DeclarationKind::LocalVariable, 12, None)),
    );
    reasoned.incomplete_evidence = Some(DefinitionLookupEvidence {
        completion: ResolutionCompletion::Complete,
        reasons: vec![DefinitionLookupReason::UnknownActivation],
        snapshot_stops: Vec::new(),
        frozen_reasons: Vec::new(),
    });
    // A binding an activated semantic model also claims keeps its omission:
    // the lexical binding is not the only definition the resolution proved.
    let mut modeled = fixture.lookup(
        resolved,
        33,
        Some((DeclarationKind::LocalVariable, 13, None)),
    );
    modeled.modeled_definitions = vec![std::sync::Arc::new(
        brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::class(
            "Fixture.Modeled",
            "csharp",
        ),
    )];

    let grouped = group_outbound_lookup_candidates(
        vec![complete, incomplete, reasoned, modeled],
        &fixture.file,
        |range| fixture.owner_of(range),
    );

    assert_eq!(
        grouped.skipped,
        vec![OutboundSkippedSite {
            range: Some((30, 31)),
            reason: OutboundSkipReason::OwnLexicalBinding(DeclarationKind::Parameter),
        }]
    );
    assert_eq!(grouped.omitted_sites, 3);
    assert_eq!(
        grouped.omissions.keys().copied().collect::<Vec<_>>(),
        vec![CodeQueryDiagnosticCode::UsesDefinitionProjectionMissing]
    );
    assert_eq!(
        grouped.omissions[&CodeQueryDiagnosticCode::UsesDefinitionProjectionMissing]
            .iter()
            .map(|site| site.range)
            .collect::<Vec<_>>(),
        vec![Some((31, 32)), Some((32, 33)), Some((33, 34))]
    );
}

#[test]
fn outbound_uses_ambiguity_is_advisory_only_when_every_target_survives() {
    let root = std::env::temp_dir().join("bifrost-outbound-lookup-advisory");
    let file = ProjectFile::new(root, "src/app.ts");
    let mut diagnostics = Vec::new();
    append_outbound_lookup_diagnostics(
        &mut diagnostics,
        Language::TypeScript,
        &file,
        1,
        true,
        BTreeMap::new(),
    );

    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].code,
        CodeQueryDiagnosticCode::UsesTargetsAmbiguous
    );
    assert_eq!(diagnostics[0].impact, CodeQueryDiagnosticImpact::Advisory);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "dc6a9b891853: a second proven-only set operand lost cached ambiguous relation incompleteness"
)]
fn cached_ambiguity_keeps_the_second_proven_operand_unknown() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let analyzer =
        TypescriptAnalyzer::from_project(TestProject::new(root.clone(), Language::TypeScript));
    let file = ProjectFile::new(root, "app.ts");
    let caller = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "root");
    let target = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "target");
    let range = Range {
        start_byte: 0,
        end_byte: 1,
        start_line: 1,
        end_line: 1,
    };
    let declaration = DeclarationValue::new(caller.clone(), range);
    let relation = CallRelationResult {
        sites: vec![CallSite {
            file,
            range,
            callee_range: range,
            caller: caller.clone(),
            callee: target.clone(),
            kind: CallSyntaxKind::Function,
            proof: UsageProof::Unproven,
            receiver: None,
            arguments: Vec::new(),
        }],
        diagnostics: vec![CallRelationDiagnostic::new(CallRelationDiagnosticCode::TargetsAmbiguous, brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticPayload::Failure { reason: brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationFailure::Upstream { kind: "fixture".into() } }, "root".into())],
        ..Default::default()
    };
    let scope = AnalyzerQueryScope::new(&analyzer);
    let mut cache = CallTraversalCache::default();
    cache
        .outgoing
        .read_mut(&memo_attribution(&analyzer), |entries| {
            entries.insert(caller, relation);
        });
    let mut indexed = IndexedDeclarations::default();
    indexed
        .by_unit
        .read_mut(&memo_attribution(&analyzer), |entries| {
            entries.insert(target.clone(), Some(DeclarationValue::new(target, range)));
        });
    let query = CodeQuery::from_sexp(
        "(union (callees :depth 1 (enclosing-decl (language typescript (function :name \"root\")))) (callees :depth 1 :proof proven (enclosing-decl (language typescript (function :name \"root\")))))"
    ).unwrap();
    let CodeQueryPlanSource::Set { branches, .. } = &query.plan.source else {
        panic!("set")
    };
    for (index, branch) in branches.iter().enumerate() {
        let step = branch.steps.last().unwrap();
        let QueryStep::Callees(filter) = step else {
            panic!("callees")
        };
        let mut input = CallDepthProbeInput::default();
        let mut diagnostics = Vec::new();
        let mut budget = CodeQueryExecutionBudget::default();
        let (rows, exhausted) = call_declaration_expansions(
            &analyzer,
            scope.token(),
            &declaration,
            step,
            filter,
            &mut indexed,
            &mut cache,
            &mut budget,
            CodeQueryExecutionLimits::default(),
            8,
            None,
            &mut diagnostics,
            &mut None,
            &mut input,
            None,
        );
        assert!(!exhausted);
        if index == 0 {
            assert_eq!(rows.len(), 1);
            assert!(!input.undecided);
            assert_eq!(diagnostics.len(), 1);
        } else {
            // The shared relation has already emitted its advisory diagnostic.
            assert!(diagnostics.is_empty());
            assert!(rows.is_empty());
            assert_eq!(
                probe_call_depth_bound(
                    &analyzer,
                    scope.token(),
                    step,
                    filter,
                    &mut cache,
                    &mut budget,
                    CodeQueryExecutionLimits::default(),
                    None,
                    &mut input,
                ),
                DepthBoundStatus::Unknown
            );
        }
    }
}

#[test]
fn call_declaration_projection_reports_retained_file_scope_target_as_omitted() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let analyzer =
        TypescriptAnalyzer::from_project(TestProject::new(root.clone(), Language::TypeScript));
    let file = ProjectFile::new(root, "src/app.ts");
    let caller = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "caller");
    let unprojectable = CodeUnit::file_scope(file.clone());
    let range = Range {
        start_byte: 0,
        end_byte: 1,
        start_line: 1,
        end_line: 1,
    };
    let declaration = DeclarationValue::new(caller.clone(), range);
    let site = CallSite {
        file,
        range,
        callee_range: range,
        caller: caller.clone(),
        callee: unprojectable,
        kind: CallSyntaxKind::Function,
        proof: UsageProof::Unproven,
        receiver: None,
        arguments: Vec::new(),
    };
    let mut cache = CallTraversalCache::default();
    cache
        .outgoing
        .read_mut(&memo_attribution(&analyzer), |entries| {
            entries.insert(
                caller,
                CallRelationResult {
                    sites: vec![site],
                    diagnostics: vec![CallRelationDiagnostic::new(CallRelationDiagnosticCode::TargetsAmbiguous, brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticPayload::Failure { reason: brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationFailure::Upstream { kind: "fixture".into() } }, "caller".to_string())],
                    ..CallRelationResult::default()
                },
            )
        });
    let mut diagnostics = Vec::new();

    let scope = AnalyzerQueryScope::new(&analyzer);
    let token = scope.token();
    let (expansions, exhausted) = call_declaration_expansions(
        &analyzer,
        token,
        &declaration,
        &QueryStep::Callees(CallTraversalFilter::default()),
        &CallTraversalFilter::default(),
        &mut IndexedDeclarations::default(),
        &mut cache,
        &mut CodeQueryExecutionBudget::default(),
        CodeQueryExecutionLimits::default(),
        8,
        None,
        &mut diagnostics,
        &mut None,
        &mut CallDepthProbeInput::default(),
        None,
    );

    assert!(expansions.is_empty());
    assert!(exhausted);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].code,
        CodeQueryDiagnosticCode::CallRelationCandidatesOmitted
    );
    assert_eq!(diagnostics[0].impact, CodeQueryDiagnosticImpact::Incomplete);
}

#[test]
fn reference_proof_filter_records_only_unproven_omissions() {
    let file = ProjectFile::new(std::env::temp_dir(), "filtered-reference.ts");
    let unit = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "target");
    let mut hit = ReferenceHit {
        file,
        range: Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            end_line: 1,
        },
        enclosing_unit: unit.clone(),
        resolved: unit,
        kind: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(None),
        confidence: 1_000_000,
        spelling: brokk_bifrost_core::analyzer::usages::model::ReferenceSpelling::Spelled,
        usage_kind: UsageHitKind::Reference,
        proof: UsageProof::Unproven,
    };
    let mut filter = ReferenceTraversalFilter {
        proof: Some(UsageProof::Proven),
        ..Default::default()
    };
    let mut unknown = false;
    assert!(!relations::reference_hit_matches(
        &hit,
        &filter,
        &mut Vec::new(),
        Some(&mut unknown)
    ));
    assert!(unknown);
    hit.proof = UsageProof::Proven;
    filter.proof = Some(UsageProof::Unproven);
    unknown = false;
    assert!(!relations::reference_hit_matches(
        &hit,
        &filter,
        &mut Vec::new(),
        Some(&mut unknown)
    ));
    assert!(!unknown, "excluding a proven opposite proof is decisive");
}

#[test]
fn outbound_uses_projection_reports_unindexed_target_and_suppresses_advisory() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let analyzer =
        TypescriptAnalyzer::from_project(TestProject::new(root.clone(), Language::TypeScript));
    let file = ProjectFile::new(root, "src/app.ts");
    let caller = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "caller");
    let declaration = DeclarationValue::new(
        caller.clone(),
        Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            end_line: 1,
        },
    );
    let mut cache = ReferenceTraversalCache::default();
    cache
        .outbound
        .read_mut(&memo_attribution(&analyzer), |entries| {
            entries.insert(
                file.clone(),
                CachedReferenceScan {
                    hits: vec![ReferenceHit {
                        file,
                        range: declaration.range,
                        enclosing_unit: caller,
                        kind: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(
                            None,
                        ),
                        resolved: CodeUnit::file_scope(declaration.unit.source().clone()),
                        confidence: 1_000_000,
                        spelling:
                            brokk_bifrost_core::analyzer::usages::model::ReferenceSpelling::Spelled,
                        usage_kind: UsageHitKind::Reference,
                        proof: UsageProof::Unproven,
                    }],
                    ..Default::default()
                },
            )
        });
    let mut diagnostics = vec![diagnostic(
        CodeQueryDiagnosticCode::UsesTargetsAmbiguous,
        CodeQueryDiagnosticImpact::Advisory,
    )];

    let (expansions, exhausted) = outbound_reference_expansions(
        &analyzer,
        &declaration,
        &ReferenceTraversalFilter::default(),
        &mut IndexedDeclarations::default(),
        &mut cache,
        &mut CodeQueryExecutionBudget::default(),
        CodeQueryExecutionLimits::default(),
        8,
        None,
        &mut diagnostics,
        &mut None,
        None,
    );

    assert!(expansions.is_empty());
    assert!(exhausted);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].code,
        CodeQueryDiagnosticCode::UsesTargetRangeUnavailable
    );
    assert_eq!(diagnostics[0].impact, CodeQueryDiagnosticImpact::Incomplete);
}

fn formal_call_site_value(binding: CallBindingStatus) -> CallSiteValue {
    let root = std::env::temp_dir().join("bifrost-call-input-completeness");
    let file = ProjectFile::new(root, "src/app.ts");
    let caller = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "caller");
    let callee = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "callee");
    let range = Range {
        start_byte: 0,
        end_byte: 1,
        start_line: 1,
        end_line: 1,
    };
    CallSiteValue::new(
        CallSite {
            file,
            range,
            callee_range: range,
            caller,
            callee,
            kind: CallSyntaxKind::Function,
            proof: UsageProof::Proven,
            receiver: None,
            arguments: vec![CallArgument {
                range,
                name: None,
                position: Some(0),
                written_position: Some(0),
                formal_index: (binding == CallBindingStatus::Complete).then_some(0),
                formal_name: (binding == CallBindingStatus::Complete)
                    .then(|| "payload".to_string()),
                variadic: false,
                spread: false,
            }],
        },
        binding,
        None,
        CallSiteIdentityFacts::default(),
    )
}

#[test]
fn formal_call_input_with_unavailable_binding_is_incomplete() {
    let site = formal_call_site_value(CallBindingStatus::Unavailable);

    let (expansions, incomplete) =
        call_input_expansions(&site, &CallInputSelector::ParameterIndex(0));

    assert!(expansions.is_empty());
    assert!(incomplete);
}

#[test]
fn formal_call_input_with_known_nonmatching_binding_is_complete() {
    let site = formal_call_site_value(CallBindingStatus::Complete);

    let (missing, incomplete) = call_input_expansions(&site, &CallInputSelector::ParameterIndex(1));
    let (exact, exact_incomplete) = call_input_expansions(
        &site,
        &CallInputSelector::ParameterName("payload".to_string()),
    );

    assert!(missing.is_empty());
    assert!(!incomplete);
    assert_eq!(exact.len(), 1, "known exact bindings remain positive");
    assert!(!exact_incomplete);
}

#[test]
fn formal_call_input_with_spread_argument_is_incomplete() {
    let mut site = formal_call_site_value(CallBindingStatus::Complete);
    site.0.arguments[0].formal_index = None;
    site.0.arguments[0].formal_name = None;
    site.0.arguments[0].spread = true;

    let (expansions, incomplete) =
        call_input_expansions(&site, &CallInputSelector::ParameterIndex(0));

    assert!(expansions.is_empty());
    assert!(incomplete);
}

#[test]
fn m3_inbound_reference_distinguishes_missing_real_owner_from_file_scope() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let analyzer =
        TypescriptAnalyzer::from_project(TestProject::new(root.clone(), Language::TypeScript));
    let file = ProjectFile::new(root, "src/app.ts");
    let target = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "target");
    let missing_owner = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "caller");
    let range = Range {
        start_byte: 0,
        end_byte: 1,
        start_line: 1,
        end_line: 1,
    };
    let declaration = DeclarationValue::new(target.clone(), range);
    let reference_hit = |enclosing_unit| ReferenceHit {
        file: file.clone(),
        range,
        enclosing_unit,
        kind: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(None),
        resolved: target.clone(),
        confidence: 1_000_000,
        spelling: brokk_bifrost_core::analyzer::usages::model::ReferenceSpelling::Spelled,
        usage_kind: UsageHitKind::Reference,
        proof: UsageProof::Unproven,
    };
    let filter = ReferenceTraversalFilter::default();
    let step = QueryStep::UsedBy(filter.clone());

    let mut missing_cache = ReferenceTraversalCache::default();
    missing_cache
        .inbound
        .read_mut(&memo_attribution(&analyzer), |entries| {
            entries.insert(
                target.clone(),
                CachedReferenceScan {
                    hits: vec![reference_hit(missing_owner)],
                    ..Default::default()
                },
            )
        });
    let mut diagnostics = vec![diagnostic(
        CodeQueryDiagnosticCode::ReferenceTargetsAmbiguous,
        CodeQueryDiagnosticImpact::Advisory,
    )];
    let (expansions, exhausted) = inbound_reference_expansions(
        &analyzer,
        &declaration,
        &step,
        &filter,
        &mut IndexedDeclarations::default(),
        &mut missing_cache,
        &mut super::super::environment::EnvironmentTraversalCache::default(),
        &mut CodeQueryExecutionBudget::default(),
        CodeQueryExecutionLimits::default(),
        &mut diagnostics,
        8,
        None,
        &mut None,
        None,
    );

    assert!(expansions.is_empty());
    assert!(exhausted);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].code,
        CodeQueryDiagnosticCode::ReferenceCandidatesOmitted
    );
    assert_eq!(diagnostics[0].impact, CodeQueryDiagnosticImpact::Incomplete);

    let mut file_scope_cache = ReferenceTraversalCache::default();
    file_scope_cache
        .inbound
        .read_mut(&memo_attribution(&analyzer), |entries| {
            entries.insert(
                target.clone(),
                CachedReferenceScan {
                    hits: vec![reference_hit(CodeUnit::file_scope(file.clone()))],
                    ..Default::default()
                },
            )
        });
    let mut diagnostics = Vec::new();
    let (expansions, exhausted) = inbound_reference_expansions(
        &analyzer,
        &declaration,
        &step,
        &filter,
        &mut IndexedDeclarations::default(),
        &mut file_scope_cache,
        &mut super::super::environment::EnvironmentTraversalCache::default(),
        &mut CodeQueryExecutionBudget::default(),
        CodeQueryExecutionLimits::default(),
        &mut diagnostics,
        8,
        None,
        &mut None,
        None,
    );

    assert!(expansions.is_empty());
    assert!(!exhausted);
    assert!(diagnostics.is_empty());
}

#[test]
fn m3_inbound_reference_bounded_samples_remain_positive_and_incomplete() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let analyzer =
        TypescriptAnalyzer::from_project(TestProject::new(root.clone(), Language::TypeScript));
    let file = ProjectFile::new(root, "src/app.ts");
    let target = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "target");
    let caller = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "caller");
    let sample_hits = [
        UsageHit::new(file.clone(), 1, 0, 6, caller.clone(), 1.0, "target"),
        UsageHit::new(file, 2, 8, 14, caller, 1.0, "target"),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();

    let (hits, incomplete) = reference_hits_for_target(
        &analyzer,
        FuzzyResult::TooManyCallsites {
            short_name: "target".to_string(),
            total_callsites: 2,
            limit: 1,
            sample_hits,
        },
        &target,
    );

    assert!(incomplete);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].resolved, target);
    assert_eq!(hits[0].proof, UsageProof::Proven);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a1ec380c6493: missing declaration ranges were certified as content gaps"
)]
fn enclosing_declaration_index_retains_exact_owner_and_reports_missing_real_range() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let file = ProjectFile::new(root.clone(), "src/app.ts");
    let exact = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "exact");
    let missing = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "missing");
    let exact_range = Range {
        start_byte: 0,
        end_byte: 20,
        start_line: 1,
        end_line: 2,
    };
    let seed_range = Range {
        start_byte: 5,
        end_byte: 10,
        start_line: 1,
        end_line: 1,
    };
    let mut index = EnclosingDeclarationIndex::default();
    index.retain(exact.clone(), [exact_range]);
    index.retain(missing, std::iter::empty());
    index.sort();
    assert_eq!(
        index.enclosing(seed_range).expect("candidate owner").unit,
        exact
    );
    assert!(index.projection_omitted);
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let _scope = AnalyzerQueryScope::new(&analyzer);
    let (_, incompleteness) = enclosing_declaration_gap(&analyzer, &file, &index)
        .expect("missing ranges leave the owner unknown");
    assert_eq!(
        incompleteness,
        Incompleteness::Operational(DiagnosticExecutionCause::Provider)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a1ec380c6493: owner omissions duplicated per row, lost file scope and exceeded prose bounds"
)]
fn enclosing_declaration_omission_is_scoped_bounded_and_once_per_file() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let path = format!("{}app.ts", format!("{}/", "a".repeat(200)).repeat(20));
    let file = ProjectFile::new(root.clone(), &path);
    let range = Range {
        start_byte: 0,
        end_byte: 1,
        start_line: 1,
        end_line: 1,
    };
    let value = PipelineValue::ReferenceSite(Box::new(ReferenceSiteValue {
        file: file.clone(),
        range,
        target: DeclarationValue::new(
            CodeUnit::new(file, CodeUnitType::Function, "", "target"),
            range,
        ),
        enclosing: None,
        usage_kind: UsageHitKind::Reference,
        proof: UsageProof::Proven,
        reference_facets: brokk_bifrost_core::analyzer::usages::model::facets_from_classified(None),
    }));
    let analyzer = TypescriptAnalyzer::from_project(TestProject::new(root, Language::TypeScript));
    let _scope = AnalyzerQueryScope::new(&analyzer);
    let mut diagnostics = Vec::new();
    let mut declarations = HashMap::default();
    for _ in 0..3 {
        assert!(
            enclosing_declaration_of_located_row(
                &analyzer,
                &value,
                &mut declarations,
                &mut diagnostics,
            )
            .is_none()
        );
    }
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].withheld_rows_path.as_deref(),
        Some(path.as_str())
    );
    assert_eq!(
        diagnostics[0].incompleteness,
        Incompleteness::Operational(DiagnosticExecutionCause::Provider)
    );
    assert!(
        diagnostics[0].message.len()
            <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES
    );
}

#[test]
fn exact_candidates_scan_the_equal_width_band_and_deduplicate() {
    let file = ProjectFile::new(std::env::temp_dir(), "src/lib.rs");
    let unit = |name| CodeUnit::new(file.clone(), CodeUnitType::Function, "", name);
    let range = Range {
        start_byte: 10,
        end_byte: 20,
        start_line: 1,
        end_line: 1,
    };
    let other = Range {
        start_byte: 30,
        end_byte: 40,
        start_line: 1,
        end_line: 1,
    };
    let mut index = EnclosingDeclarationIndex::default();
    index.retain(unit("a"), [range, range]);
    index.retain(unit("b"), [other]);
    index.retain(unit("c"), [range]);
    index.sort();
    let candidates = index.exact_candidates(range);
    assert_eq!(candidates.len(), 2);
    assert!(candidates.iter().any(|value| value.unit == unit("a")));
    assert!(candidates.iter().any(|value| value.unit == unit("c")));
}

#[test]
fn enclosing_declaration_index_treats_file_scope_no_owner_as_complete() {
    let root = std::env::temp_dir().join("bifrost-enclosing-file-scope");
    let file = ProjectFile::new(root, "src/app.ts");
    let mut index = EnclosingDeclarationIndex::default();
    index.retain(CodeUnit::file_scope(file), std::iter::empty());

    assert!(index.exact.is_empty());
    assert!(!index.projection_omitted);
    assert!(
        index
            .enclosing(Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            })
            .is_none()
    );
}
#[test]
fn dependency_configuration_effective_result_schema_is_typed_and_canonical() {
    use super::super::results::CodeQueryCrossDomain;
    use brokk_bifrost_core::analyzer::configuration::*;

    let layer = ConfigurationLayerId::new("base.properties").expect("layer identity");
    let key = ConfigurationResolutionKey::default();
    let evidence = ConfigurationEvidenceIdentity::new(
        ConfigurationSourceId::new("base.properties#member").expect("source identity"),
        ConfigurationProviderId::new("bifrost.properties").expect("provider identity"),
        ConfigurationVersionId::new("immutable-content-id").expect("version identity"),
    );
    let input = ConfigurationResolutionInput::new(
        vec![ConfigurationLayer::new(layer.clone())],
        vec![ConfigurationContribution::new(
            layer,
            key.clone(),
            ConfigurationOpaqueValue::new("true"),
            evidence,
            ConfigurationSourceKind::AuthoredFile,
        )],
        Vec::new(),
    )
    .expect("valid input");
    let effective = resolve_effective_configuration(
        &ConfigurationResolutionRequest::new(key),
        &input,
        ConfigurationResolutionBounds::default(),
        &brokk_bifrost_core::CancellationToken::default(),
    );
    assert_eq!(
        serde_json::to_value(&effective).expect("canonical serialization"),
        json!({
            "key": {"selectors": []},
            "value": "true",
            "contributions": [{
                "layer": "base.properties",
                "key": {"selectors": []},
                "value": "true",
                "evidence": {
                    "source": "base.properties#member",
                    "provider": "bifrost.properties",
                    "version": "immutable-content-id"
                },
                "source_kind": "AuthoredFile"
            }],
            "precedence": [],
            "proof": {"Selected": {"layer": "base.properties"}},
            "completeness": "Complete"
        })
    );

    let schema = schemars::generate::SchemaSettings::draft2020_12()
        .for_serialize()
        .into_generator()
        .into_root_schema_for::<CodeQueryCrossDomain>();
    let schema = serde_json::to_value(schema).expect("result schema serialization");
    let mut pending = vec![&schema["properties"]["effective_configuration"]];
    let mut has_canonical_ref = false;
    while let Some(value) = pending.pop() {
        match value {
            serde_json::Value::Object(object) => {
                has_canonical_ref |= object.get("$ref").and_then(serde_json::Value::as_str)
                    == Some("#/$defs/ConfigurationResolutionResult");
                pending.extend(object.values());
            }
            serde_json::Value::Array(array) => pending.extend(array),
            _ => {}
        }
    }
    assert!(
        has_canonical_ref,
        "effective evidence must use the typed core contract"
    );
    let result_schema = code_query_result_json_schema();
    let definition = &result_schema["$defs"]["ConfigurationResolutionResult"];
    assert_eq!(definition["type"], "object");
    for field in [
        "key",
        "contributions",
        "precedence",
        "proof",
        "completeness",
    ] {
        assert!(
            definition["required"]
                .as_array()
                .expect("required result fields")
                .iter()
                .any(|required| required == field),
            "canonical evidence requires {field}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#2523: a drained caller-priced row lane must invalidate semantic limits"
)]
fn caller_priced_semantic_limits_reject_an_exhausted_dimension() {
    let defaults = CodeQuerySemanticLimits::default();
    assert!(
        CodeQuerySemanticLimits {
            rows_per_dimension: Some(CodeQuerySemanticRowLimits::from_rows(|_| 1)),
            ..defaults
        }
        .all_positive()
    );
    assert!(
        !CodeQuerySemanticLimits {
            rows_per_dimension: Some(CodeQuerySemanticRowLimits::from_rows(|dimension| {
                usize::from(dimension != SemanticBudgetDimension::NestedEntries)
            })),
            ..defaults
        }
        .all_positive()
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#3868: obligation provenance collided with flattened query provenance"
)]
fn call_result_obligation_keeps_model_and_query_provenance_distinct() {
    let item = CodeQueryResultItem {
        value: CodeQueryResultValue::CallResultObligation {
            value: Box::new(CodeQueryCallResultObligation {
                id: "obligation".into(),
                site_id: "site".into(),
                site_ast_id: "ast".into(),
                path: "main.go".into(),
                language: "go",
                range: CodeQueryRange {
                    start_line: 1,
                    start_column: 1,
                    end_line: 1,
                    end_column: 8,
                },
                result_ordinal: Some(0),
                obligation_kind: None,
                failure_predicate: None,
                provenance: Some("native"),
                obligation_basis: None,
                result_use: "discarded",
                result_use_detail: None,
                coverage: "exhaustive",
                reason: None,
                pack_id: None,
                model_id: None,
                summary_id: None,
                arm_count: 1,
                modeled_arm_count: 1,
                terminal: false,
            }),
        },
        provenance: vec![CodeQueryProvenance {
            branch: vec![0],
            seed: CodeQueryResultRef::File {
                path: "main.go".into(),
            },
            steps: Vec::new(),
        }],
        provenance_truncated: false,
        row_projection: Vec::new(),
    };
    let serialized = serde_json::to_string(&item).expect("serialize both provenance kinds");
    assert_eq!(serialized.matches("\"provenance\":").count(), 1);
    let json: serde_json::Value = serde_json::from_str(&serialized).expect("decode query item");
    assert_eq!(json["obligation_provenance"], "native");
    assert_eq!(json["provenance"][0]["seed"]["path"], "main.go");

    let schema = code_query_result_json_schema();
    let item_schema = &schema["$defs"]["CodeQueryResultItem"];
    assert_eq!(item_schema["properties"]["provenance"]["type"], "array");
    let obligation = item_schema["oneOf"]
        .as_array()
        .expect("typed result variants")
        .iter()
        .find(|variant| variant["properties"]["result_type"]["const"] == "call_result_obligation")
        .expect("obligation result schema");
    assert!(obligation["properties"]["provenance"].is_null());
    assert_eq!(
        obligation["properties"]["obligation_provenance"]["type"],
        serde_json::json!(["string", "null"])
    );
}

#[test]
fn member_family_direction_and_unread_ancestor_fields_have_public_schema() {
    let schema = super::super::results::code_query_result_json_schema();
    let family = schema["$defs"]["CodeQueryResultItem"]["oneOf"]
        .as_array()
        .expect("typed result variants")
        .iter()
        .find(|variant| variant["properties"]["result_type"]["const"] == "member_family")
        .expect("member family result schema");
    let required = family["required"]
        .as_array()
        .expect("family required fields");
    for field in [
        "unread_ancestors",
        "ancestor_coverage",
        "descendant_coverage",
    ] {
        assert!(required.contains(&json!(field)), "{family}");
    }
    assert_eq!(family["properties"]["unread_ancestors"]["type"], "array");
    assert_eq!(
        family["properties"]["unread_ancestors"]["items"]["type"],
        "string"
    );
    for field in ["ancestor_reason", "descendant_reason"] {
        assert!(!required.contains(&json!(field)), "{family}");
        assert!(family["properties"].get(field).is_some(), "{family}");
    }
    let query = crate::query::CodeQuery::from_json(&json!({
        "match": {"kind": "method"},
        "steps": [
            {"op": "enclosing_decl"},
            {"op": "member_family"},
            {"op": "project", "columns": [
                {"source": "unread_ancestors", "name": "unread"},
                {"source": "ancestor_coverage", "name": "forward"},
                {"source": "descendant_coverage", "name": "inverse"},
                {"source": "ancestor_reason", "name": "forward_reason"},
                {"source": "descendant_reason", "name": "inverse_reason"}
            ]}
        ]
    }))
    .expect("all directional fields are queryable");
    query.validate_steps().expect("family projection validates");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#7278: final RQL assembly repeated exact diagnostics while distinct evidence must survive"
)]
fn final_diagnostic_dedup_preserves_every_field_and_first_occurrence() {
    let base = diagnostic(
        CodeQueryDiagnosticCode::FlowStateAxisUnsupported,
        CodeQueryDiagnosticImpact::Incomplete,
    );
    let mut variants = Vec::new();
    let mut other = base.clone();
    other.code = CodeQueryDiagnosticCode::FlowStateDerivationIncomplete;
    variants.push(other);
    let mut other = base.clone();
    other.impact = CodeQueryDiagnosticImpact::Advisory;
    variants.push(other);
    let mut other = base.clone();
    other.branch = vec![1];
    variants.push(other);
    let mut other = base.clone();
    other.language = "java";
    variants.push(other);
    let mut other = base.clone();
    other.message = brokk_bifrost_core::bounded_prose!("{} distinct", other.message);
    variants.push(other);
    let source = CodeQuerySourceSpan {
        path: "src/a.js".to_string(),
        range: CodeQueryRange {
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 2,
        },
        start_byte: 0,
        end_byte: 1,
    };
    let mut other = base.clone();
    other.source = Some(source.clone());
    variants.push(other);
    let mut other = base.clone();
    other.related = vec![CodeQueryRelatedSource {
        source,
        label: "unsupported gap".to_string(),
    }];
    variants.push(other);
    let mut other = base.clone();
    other.exhausted_roots = vec![CodeQueryExhaustedRoot {
        path: "src/a.js".to_string(),
        procedure: None,
        lane: "rows".to_string(),
        stage: None,
        budget: None,
        charge: None,
        feedback_iteration: None,
    }];
    variants.push(other);
    let mut other = base.clone();
    other.withheld_rows_path = Some("src/a.js".to_string());
    variants.push(other);
    let expected = std::iter::once(base.clone())
        .chain(variants)
        .collect::<Vec<_>>();
    let input = expected
        .iter()
        .flat_map(|value| [value.clone(), base.clone(), value.clone()])
        .collect();
    assert_eq!(normalize_query_diagnostics(input), expected);
}

proptest::proptest! {
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#12107: diagnostic dedup kept only the first operational cause")]
    fn diagnostic_cause_inventory_is_order_independent_and_deduplicated(
        kinds in proptest::collection::vec(0usize..6, 0..64)
    ) {
        use brokk_bifrost_rql::{DiagnosticExecutionCause as Cause, Incompleteness as Inc};
        let causes = [Inc::Content, Inc::ConfiguredCap, Inc::Operational(Cause::Cancelled),
            Inc::Operational(Cause::Budget), Inc::Operational(Cause::Snapshot),
            Inc::Operational(Cause::Provider)];
        let input = kinds.iter().map(|&kind| {
            let mut row = diagnostic(CodeQueryDiagnosticCode::FlowStateAxisUnsupported,
                CodeQueryDiagnosticImpact::Incomplete);
            row.incompleteness = causes[kind];
            row
        }).collect::<Vec<_>>();
        let assemble = |rows: Vec<CodeQueryDiagnostic>| {
            let mut pushed = Vec::new();
            for row in rows {
                push_deduplicated_diagnostic(&mut pushed, row.code, row.incompleteness, row.message);
            }
            normalize_query_diagnostics(pushed)
        };
        let actual = assemble(input.clone());
        let reversed = assemble(input.iter().rev().cloned().collect());
        let duplicated = assemble(input.iter().chain(&input).cloned().collect());
        // Diagnostic PartialEq deliberately omits provenance: compare the
        // actual wire values so dropped or reordered causes cannot pass.
        proptest::prop_assert_eq!(serde_json::to_value(&actual).unwrap(), serde_json::to_value(&reversed).unwrap());
        proptest::prop_assert_eq!(serde_json::to_value(&actual).unwrap(), serde_json::to_value(&duplicated).unwrap());
        let mut wanted = kinds.into_iter().collect::<std::collections::BTreeSet<_>>();
        if wanted.iter().any(|kind| *kind != 0) { wanted.remove(&0); }
        let expected = wanted.into_iter().map(|kind| causes[kind]).collect::<Vec<_>>();
        proptest::prop_assert_eq!(actual.iter().map(|row| row.incompleteness).collect::<Vec<_>>(), expected);
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12410: native call-relation budget refusals were published as Provider"
)]
fn native_call_relation_budget_causes_survive_diagnostic_mapping() {
    use brokk_bifrost_analysis::analyzer::usages::call_relations::{
        CallRelationDiagnostic, CallRelationDiagnosticCode as Code,
        CallRelationDiagnosticPayload as Payload, CallRelationScanLimit,
    };
    let file = ProjectFile::new(std::env::temp_dir(), "frontier.go");
    let range = Range {
        start_byte: 0,
        end_byte: 1,
        start_line: 1,
        end_line: 1,
    };
    for (code, payload, cause) in [
        (
            Code::BudgetExhausted,
            Payload::BudgetOmitted {
                subject: "frontier".into(),
            },
            DiagnosticExecutionCause::Budget,
        ),
        (
            Code::CandidateLimit,
            Payload::RetainedCandidates {
                target: "frontier".into(),
                limit: 1,
            },
            DiagnosticExecutionCause::Budget,
        ),
        (
            Code::ScanGrantRefused(CallRelationScanLimit::Files),
            Payload::IncomingScanGrantRefused {
                target: "frontier".into(),
                path: "frontier.go".into(),
                limit: CallRelationScanLimit::Files,
            },
            DiagnosticExecutionCause::Budget,
        ),
        (
            Code::CandidatesOmitted,
            Payload::GoExternalReceiver {
                target: "net/http.Client.Do".into(),
            },
            DiagnosticExecutionCause::Provider,
        ),
    ] {
        let diagnostic = CallRelationDiagnostic::new(
            code,
            payload.at(&file, Some(range)),
            "typed frontier stop".into(),
        );
        let mapped = super::super::relations::map_call_relation_diagnostic("go", diagnostic);
        assert_eq!(
            mapped.incompleteness.execution_cause(),
            Some(cause),
            "{code:?}"
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14199: selected call diagnostics lost per-reason producer causes"
)]
fn native_call_read_causes_survive_public_identity_collapse() {
    let owner =
        brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete as Read;
    use brokk_bifrost_analysis::analyzer::resolution::{
        ResolutionCompletion, ResolutionIncompleteReason as Native, SemanticId,
    };
    use brokk_bifrost_analysis::analyzer::usages::call_relations::{
        CallRelationCanonicalTarget, CallRelationCompletion, CallRelationDiagnostic,
        CallRelationDiagnosticCode as Code, CallRelationDiagnosticPayload as Payload,
    };
    use brokk_bifrost_analysis::analyzer::usages::get_definition::resolution_completion_incomplete_reads;
    let file = ProjectFile::new(std::env::temp_dir(), "producer-causes.rs");
    let range = Range {
        start_byte: 0,
        end_byte: 1,
        start_line: 1,
        end_line: 1,
    };
    let certified = SemanticId::for_test("certified raw reason");
    let sibling = SemanticId::for_test("unclassified raw sibling");
    let completion = ResolutionCompletion::incomplete([
        Native::UnsupportedSemantic(certified),
        Native::UnsupportedSemantic(sibling),
    ]);
    let public = CallRelationCompletion::from_resolution(&completion, |_| {
        CallRelationCanonicalTarget::Unavailable
    });
    assert!(matches!(&public, CallRelationCompletion::Incomplete(reasons) if reasons.len() == 1));
    let diagnostic = CallRelationDiagnostic::analysis_failed(
        Payload::RustSelectedIncomplete {
            completion: public,
            receivers: Vec::new(),
        }
        .at(&file, Some(range)),
        "raw reason attribution".into(),
        "native_call_resolution_incomplete".into(),
    );
    let content = Read::SemanticEvidenceGap("audited producer inputs".into());
    let reads = resolution_completion_incomplete_reads(&completion, |id| {
        (id == certified).then(|| content.clone())
    });
    assert_eq!(reads.len(), 2);
    let mapped = super::super::relations::map_call_relation_diagnostic(
        "rust",
        diagnostic.clone().with_read_causes(reads.clone(), &owner),
    );
    assert_eq!(
        mapped.incompleteness,
        Incompleteness::Operational(DiagnosticExecutionCause::Provider)
    );
    let carried = mapped.call_relation_facts.as_ref().unwrap();
    assert_eq!(carried.facts, diagnostic.facts);
    assert_eq!(carried.incomplete_reads.len(), 2);
    assert!(reads.iter().all(|read| {
        carried
            .incomplete_reads
            .iter()
            .any(|record| record.as_ref() == read)
    }));
    assert!(mapped.message.contains("audited producer inputs"));
    assert!(mapped.message.contains("resolution_unsupported_semantic"));

    let mixed = diagnostic.clone().with_read_causes(
        vec![
            content.clone(),
            Read::Cancelled,
            Read::SemanticEvidenceUnavailable("provider has no certificate".into()),
            Read::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                    "receiver limit",
                ),
                scope: Read::GLOBAL_STOP,
            },
        ],
        &owner,
    );
    let normalized = super::super::normalize_query_diagnostics(vec![
        super::super::relations::map_call_relation_diagnostic("rust", mixed),
    ]);
    assert_eq!(normalized.len(), 3);
    assert_eq!(
        serde_json::to_value(super::super::normalize_query_diagnostics(
            normalized.clone()
        ))
        .unwrap(),
        serde_json::to_value(&normalized).unwrap(),
        "expanded cause copies must not inflate reads"
    );
    assert!(normalized.iter().all(|diagnostic| {
        diagnostic
            .call_relation_facts
            .as_ref()
            .unwrap()
            .incomplete_reads
            .len()
            == 4
    }));
    let public = serde_json::to_value(&normalized).unwrap();
    for cause in ["cancelled", "budget", "provider"] {
        assert!(
            public.as_array().unwrap().iter().any(|diagnostic| {
                diagnostic["incompleteness"] == json!({ "operational": cause })
            })
        );
    }

    let stale = Read::StoreFailure(
        brokk_bifrost_core::analyzer::store_error::StoreError::stale_resolution(
            "original stale selection",
        ),
    );
    for (read, expected) in [
        (content.clone(), Incompleteness::Content),
        (
            Read::Cancelled,
            Incompleteness::Operational(DiagnosticExecutionCause::Cancelled),
        ),
        (
            Read::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                    "work limit",
                ),
                scope: Read::GLOBAL_STOP,
            },
            Incompleteness::Operational(DiagnosticExecutionCause::Budget),
        ),
        (
            stale,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ),
        (
            Read::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                    "unaudited",
                ),
                scope: Read::GLOBAL_STOP,
            },
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
        ),
    ] {
        let mapped = super::super::relations::map_call_relation_diagnostic(
            "rust",
            diagnostic
                .clone()
                .with_read_causes(vec![read.clone()], &owner),
        );
        assert_eq!(mapped.incompleteness, expected);
        assert_eq!(
            mapped.call_relation_facts.unwrap().incomplete_reads,
            vec![read]
        );
    }
    let budget = CallRelationDiagnostic::new(
        Code::BudgetExhausted,
        Payload::BudgetOmitted {
            subject: "call frontier".into(),
        },
        "budget event".into(),
    )
    .with_read_causes(vec![content], &owner);
    assert_eq!(
        super::super::relations::map_call_relation_diagnostic("rust", budget).incompleteness,
        Incompleteness::Operational(DiagnosticExecutionCause::Budget)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14199: bounded diagnostic collisions dropped sibling read provenance"
)]
fn normalized_call_diagnostics_keep_omitted_read_provenance() {
    let owner =
        brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete as Read;
    use brokk_bifrost_analysis::analyzer::usages::call_relations::{
        CallRelationCompletion, CallRelationDiagnostic, CallRelationDiagnosticPayload as Payload,
    };
    let file = ProjectFile::new(std::env::temp_dir(), "same-producer.rs");
    let range = Range {
        start_byte: 0,
        end_byte: 1,
        start_line: 1,
        end_line: 1,
    };
    let producer = |detail: &str| {
        let diagnostic = CallRelationDiagnostic::analysis_failed(
            Payload::RustSelectedIncomplete {
                completion: CallRelationCompletion::Incomplete(Vec::new()),
                receivers: Vec::new(),
            }
            .at(&file, Some(range)),
            "same source and semantic facts".into(),
            "native_call_resolution_incomplete".into(),
        )
        .with_read_causes(
            vec![Read::SemanticEvidenceUnavailable(
                detail.repeat(5000).into(),
            )],
            &owner,
        );
        super::super::relations::map_call_relation_diagnostic("rust", diagnostic)
    };
    let first = producer("A");
    let second = producer("B");
    assert_eq!(
        first.message, second.message,
        "whole records exceed the same prose allowance"
    );
    assert!(first.message.contains("omitted_items=1"));
    let mut third = producer("C");
    third
        .call_relation_facts
        .as_mut()
        .unwrap()
        .incomplete_reads
        .push(
            brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationRead::new(
                Read::SemanticEvidenceUnavailable("D".repeat(5000).into()),
                &owner,
            ),
        );
    third.message = third.call_relation_facts.as_ref().unwrap().message();
    assert!(third.message.contains("omitted_items=2"));
    assert_ne!(first.message, third.message);
    let expected = [
        first.call_relation_facts.as_ref().unwrap().incomplete_reads[0].clone(),
        second
            .call_relation_facts
            .as_ref()
            .unwrap()
            .incomplete_reads[0]
            .clone(),
        third.call_relation_facts.as_ref().unwrap().incomplete_reads[0].clone(),
        third.call_relation_facts.as_ref().unwrap().incomplete_reads[1].clone(),
    ];
    let equal_text_distinct = producer("A");
    let replay = first.clone();
    let replay_pair = third.clone();
    let normalized = super::super::normalize_query_diagnostics(vec![
        first,
        second,
        third,
        replay,
        replay_pair,
        equal_text_distinct,
    ]);
    assert_eq!(normalized.len(), 1);
    let retained = &normalized[0]
        .call_relation_facts
        .as_ref()
        .unwrap()
        .incomplete_reads;
    assert_eq!(retained.len(), 5);
    assert!(expected.iter().all(|read| retained.contains(read)));
    assert_eq!(
        retained
            .iter()
            .filter(|read| read.as_ref() == expected[0].as_ref())
            .count(),
        2,
        "distinct equal-text observations must survive replay suppression"
    );
    let replayed = super::super::normalize_query_diagnostics(vec![normalized[0].clone(); 3]);
    assert_eq!(
        replayed[0]
            .call_relation_facts
            .as_ref()
            .unwrap()
            .incomplete_reads
            .len(),
        5
    );
    let serialized = serde_json::to_value(&normalized).unwrap();
    let message = serialized[0]["message"].as_str().unwrap();
    assert!(message.contains("total_items=5"), "{message}");
    assert!(message.contains("omitted_items=5"), "{message}");
    assert_eq!(
        normalized[0].incompleteness,
        Incompleteness::Operational(DiagnosticExecutionCause::Provider)
    );
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14199: certified call gaps panicked during query finalization as inherently operational"
)]
fn certified_call_gap_survives_query_finalization() {
    use brokk_bifrost_analysis::analyzer::QueryReadIncomplete as Read;
    use brokk_bifrost_analysis::analyzer::usages::call_relations::{
        CallRelationCompletion, CallRelationDiagnostic, CallRelationDiagnosticPayload as Payload,
    };

    // Real issuers remain unaudited. Supply a certified producer at the native
    // row boundary to exercise the query's full presentation/finalization path.
    struct CertifiedGap;
    impl QueryRowsFinalizer for CertifiedGap {
        type Output = DetailedCodeQueryResult;
        fn unexecuted(self, _: DetailedCodeQueryResult) -> Self::Output {
            panic!("fixture must execute")
        }
        fn finish(
            self,
            mut rows: ExecutedQueryRows<'_>,
            context: QueryFinalizationContext<'_, '_>,
        ) -> Self::Output {
            let diagnostic = CallRelationDiagnostic::analysis_failed(
                Payload::RustSelectedIncomplete {
                    completion: CallRelationCompletion::Incomplete(Vec::new()),
                    receivers: Vec::new(),
                }
                .at(
                    &ProjectFile::new(std::env::temp_dir(), "certified.rs"),
                    Some(Range {
                        start_byte: 0,
                        end_byte: 1,
                        start_line: 1,
                        end_line: 1,
                    }),
                ),
                "certified call gap".into(),
                "native_call_resolution_incomplete".into(),
            )
            .with_read_causes(
                vec![Read::SemanticEvidenceGap(
                    "complete snapshot certificate".into(),
                )],
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                    1024 * 1024,
                ),
            );
            rows.diagnostics
                .push(super::super::relations::map_call_relation_diagnostic(
                    "rust", diagnostic,
                ));
            PresentQueryRows.finish(rows, context)
        }
    }
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", "def run(): pass\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let query = CodeQuery::from_sexp("(language python (function))").unwrap();
    let scope = AnalyzerQueryScope::new(workspace.analyzer());
    let detailed = execute_query_rows_with_finalizer(
        workspace.analyzer(),
        scope.token(),
        None,
        Some(&workspace),
        Some((&brokk_bifrost_flow::FlowWorkspaceState::new()).into()),
        None,
        0,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        None,
        false,
        UnionExecutionStrategy::Auto,
        CODE_QUERY_SCHEDULER_WORKERS,
        eager_structural_access_mode(),
        OccurrenceDerivationOptions::IDENTITY_ONLY,
        None,
        None,
        None,
        CodeQueryExecutionScope::whole_workspace(),
        None,
        None,
        EdgeTraversalCache::default(),
        OwnerProofEligibility::QueryResult,
        CertifiedGap,
    );
    assert_eq!(detailed.result.results.len(), 1);
    assert_eq!(detailed.reuse, ReuseVerdict::Content);
    assert_eq!(detailed.result.diagnostics.len(), 1);
    let diagnostic = detailed.result.diagnostics.iter().next().unwrap();
    assert_eq!(diagnostic.incompleteness(), Incompleteness::Content);
    assert_eq!(diagnostic.incompleteness().execution_cause(), None);
    assert!(matches!(
        detailed.result.completion(),
        CodeQueryCompletion::Incomplete { .. }
    ));
    let serialized = serde_json::to_value(&detailed.result).unwrap();
    assert_eq!(serialized["diagnostics"][0]["incompleteness"], "content");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16074: a per-site resolution stop could outrank a global stop in the completion key"
)]
fn a_global_stop_keeps_its_code_beside_a_per_site_stop() {
    use brokk_bifrost_analysis::analyzer::{ProofStopScope, QueryReadIncomplete};
    let site = QueryReadIncomplete::ProofStopped {
        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget("exceeded"),
        scope: ProofStopScope::PerSiteResolutionLimit,
    };
    let globals = [
        (
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                    "exceeded",
                ),
                scope: ProofStopScope::Global,
            },
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
        ),
        (
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                    "syntax_preparation_deadline",
                ),
                scope: ProofStopScope::Global,
            },
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
        ),
        (
            QueryReadIncomplete::Cancelled,
            CodeQueryDiagnosticCode::Cancelled,
        ),
    ];
    for (global, expected) in globals {
        for order in [
            [site.clone(), global.clone()],
            [global.clone(), site.clone()],
        ] {
            let mut diagnostics = Vec::new();
            super::super::fold_query_read_incompleteness(&mut diagnostics, order);
            let codes = diagnostics
                .iter()
                .map(|diagnostic| diagnostic.code)
                .collect::<Vec<_>>();
            // The probe stops on any budget or cancellation diagnostic that is
            // not the per-site code.
            assert!(codes.contains(&expected), "{global:?}: {codes:?}");
            assert!(
                codes.contains(&CodeQueryDiagnosticCode::ResolutionBudgetExhausted),
                "{global:?}: {codes:?}"
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#19080: unowned Rust reverse caller was classified as a provider stop"
)]
fn rust_unowned_reverse_caller_is_content_and_other_causes_remain_operational() {
    use crate::analyzer::usages::call_relations::{
        CallRelationDiagnostic, CallRelationDiagnosticPayload as Payload,
        CallRelationInventoryReason as Reason,
    };
    use brokk_bifrost_rql::{DiagnosticExecutionCause, Incompleteness};
    let diagnostic = |reason| {
        CallRelationDiagnostic::analysis_failed(
            Payload::RustInventoryIncomplete {
                target: "probe.target".into(),
                reason,
            },
            "probe.target".into(),
            "inventory".into(),
        )
    };
    let content = super::super::relations::map_call_relation_diagnostic(
        "rust",
        diagnostic(Reason::RustUnownedReverseCaller),
    );
    let other = super::super::relations::map_call_relation_diagnostic(
        "rust",
        diagnostic(Reason::InverseIndexResolutionIncomplete),
    );
    assert_eq!(content.incompleteness, Incompleteness::Content);
    assert_eq!(
        other.incompleteness,
        Incompleteness::Operational(DiagnosticExecutionCause::Provider)
    );
}
