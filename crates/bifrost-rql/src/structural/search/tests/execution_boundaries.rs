use super::*;
use crate::cancellation::CancellationToken;
use brokk_bifrost_test_macros::hardwon;

#[test]
#[hardwon("#11321: execution refusal omitted the dimension and tested grant")]
fn public_request_honors_exact_file_budget() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("first.py", "def first():\n    pass\n")
        .file("second.py", "def second():\n    pass\n")
        .build();
    let analyzer = PythonAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({"match": {"kind": "function"}})).unwrap();
    // The caller explicitly admits one file, then both authored files.
    for maximum in [1, 2] {
        let response = execute_request_with_limits(
            &analyzer,
            &query,
            CodeQueryExecutionLimits {
                max_scanned_files: maximum,
                ..CodeQueryExecutionLimits::default()
            },
        );
        let result = response.result().unwrap();
        assert_eq!(result.results.len(), maximum, "{result:?}");
        assert_eq!(result.truncated, maximum == 1, "{result:?}");
        if maximum == 1 {
            let roots = result
                .diagnostics
                .iter()
                .flat_map(|diagnostic| &semantic_diagnostic(diagnostic).exhausted_roots)
                .collect::<Vec<_>>();
            assert!(
                roots.iter().any(|root| root.lane == "query/scanned_files"),
                "{roots:?}"
            );
            assert!(
                roots
                    .iter()
                    .filter_map(|root| root.charge)
                    .any(|charge| charge.limit == 1 && charge.attempted > charge.limit),
                "{roots:?}"
            );
        }
    }
}

#[test]
fn eager_execution_preserves_cancellation_and_exact_seed_scope() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("selected.py", "def selected():\n    pass\n")
        .file("sibling.py", "def sibling():\n    pass\n")
        .build();
    let analyzer = PythonAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({"match": {"kind": "function"}})).unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let files = [
        ProjectFile::new(project.root().to_path_buf(), PathBuf::from("selected.py")),
        ProjectFile::new(project.root().to_path_buf(), PathBuf::from("sibling.py")),
    ];
    let result = execute_code_query_detailed_eager_index_in_scope(
        &analyzer,
        &flow,
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files[..1], &files),
    )
    .result;
    assert_eq!(result.results.len(), 1, "{result:?}");
    assert!(result.render_text().contains("selected"));
    let token = CancellationToken::new();
    token.cancel();
    let result = execute_code_query_detailed_eager_index(
        &analyzer,
        &flow,
        &query,
        CodeQueryExecutionLimits::default(),
        Some(&token),
    )
    .result;
    assert!(result.results.is_empty(), "{result:?}");
    assert!(!result.diagnostics.is_empty(), "{result:?}");
    let mut session = CodeQueryRowFamilySession::default();
    let result = execute_code_query_detailed_eager_index_with_row_family_session_in_scope(
        &analyzer,
        &flow,
        &query,
        CodeQueryExecutionLimits::default(),
        Some(&token),
        &mut session,
        CodeQueryExecutionScope::whole_workspace(),
    )
    .result;
    assert!(result.results.is_empty(), "{result:?}");
    assert!(!result.diagnostics.is_empty(), "{result:?}");
}

#[test]
fn registered_workspace_request_preserves_cancellation() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def selected():\n    pass\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let query = CodeQuery::from_json(&json!({"match": {"kind": "function"}})).unwrap();
    for cancelled in [false, true] {
        let token = CancellationToken::new();
        if cancelled {
            token.cancel();
        }
        let response = execute_workspace_request_with_registrations_and_limits(
            &workspace,
            &flow,
            0,
            &ProtocolRegistrationSet::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            Some(&token),
        );
        let result = response.result().unwrap();
        assert_eq!(result.results.len(), usize::from(!cancelled), "{result:?}");
        assert_eq!(result.diagnostics.is_empty(), !cancelled, "{result:?}");
    }
}

#[test]
fn unmaterialized_receiver_family_is_invalid() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("main.py", "def target():\n    pass\ntarget()\n")
        .build();
    let analyzer = PythonAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({
        "match": {"kind": "call"},
        "steps": [{"op": "call_shape"}, {"op": "call_bindings"}, {
            "op": "resolved_call", "resolves_to": {"stable": "target"},
            "call_proof": "exact", "receiver_type": {
                "assignable_to": {"stable": "receiver"}, "resolved_identities": []
            }
        }]
    }))
    .unwrap();
    let response = execute_request(&analyzer, &query);
    let result = response.result().unwrap();
    assert!(result.results.is_empty(), "{result:?}");
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code() == CodeQueryDiagnosticCode::InvalidPlan),
        "{result:?}"
    );
}

/// The `member_targets` step charges each declaring file to the scan budget
/// once, however many rows reach it. Seventeen accesses touch seventeen
/// declaring files; then the query returns to the first for another member
/// and repeats a member. The smallest budget that completes the first visits
/// must complete the return trip as well.
#[test]
#[hardwon("#10229: a member-form file was parsed and charged again for every row that reached it")]
fn member_form_step_charges_each_declaring_file_once() {
    const FILES: usize = 17;
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().canonicalize().expect("canonical root");
    let mut parameters = Vec::new();
    let mut accesses = Vec::new();
    for index in 0..FILES {
        ProjectFile::new(root.clone(), format!("C{index}.cs"))
            .write(format!("public class C{index} {{ public int P {{ get; set; }} public int Q {{ get; set; }} }}\n"))
            .expect("write declaring file");
        parameters.push(format!("C{index} c{index}"));
        accesses.push(format!("_ = c{index}.P;"));
    }
    ProjectFile::new(root.clone(), "Use.cs")
        .write(format!(
            "public class Use {{ public void Run({}) {{ {} _ = c0.Q; _ = c0.P; }} }}\n",
            parameters.join(", "),
            accesses.join(" ")
        ))
        .expect("write usage");
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::CSharp)),
        AnalyzerConfig::default(),
    )
    .expect("ephemeral workspace should build");
    let completes = |names: &str, rows: usize, max_scanned_files: usize| {
        let query = CodeQuery::from_json(&json!({
            "languages": ["csharp"],
            "match": { "kind": "field_access", "field": { "name": { "regex": names } } },
            "steps": [{ "op": "member_targets", "member_form": ["property"] }]
        }))
        .unwrap();
        let result = execute_workspace_with_limits(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            &query,
            CodeQueryExecutionLimits {
                max_scanned_files,
                ..CodeQueryExecutionLimits::default()
            },
        );
        result.results.len() == rows && result.diagnostics.is_empty()
    };
    // More budget never completes less, so the smallest completing budget is a
    // partition point.
    let limits = (1..=4 * FILES).collect::<Vec<_>>();
    let first_visits = limits[limits.partition_point(|&limit| !completes("^P$", FILES + 1, limit))];
    // `^P$` already repeats `c0.P`; `^[PQ]$` adds a second member of the first
    // file, reached after sixteen other files evicted its syntax.
    assert!(completes("^[PQ]$", FILES + 2, first_visits));
}

#[test]
#[hardwon("#18684: member form scan refusal lost its budget cause")]
fn member_form_scan_limit_reports_budget_and_recovers() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    for index in 0..8 {
        ProjectFile::new(root.clone(), format!("C{index}.cs"))
            .write(format!(
                "public class C{index} {{ public int P {{ get; set; }} }}\n"
            ))
            .unwrap();
    }
    let parameters = (0..8)
        .map(|i| format!("C{i} c{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let accesses = (0..8)
        .map(|i| format!("_ = c{i}.P;"))
        .collect::<Vec<_>>()
        .join(" ");
    let use_file = ProjectFile::new(root.clone(), "Use.cs");
    use_file
        .write(format!(
            "public class Use {{ public void Run({parameters}) {{ {accesses} }} }}\n"
        ))
        .unwrap();
    let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
        Arc::new(TestProject::new(root, Language::CSharp)),
        AnalyzerConfig::default(),
    )
    .unwrap();
    let query = CodeQuery::from_json(&json!({
        "languages": ["csharp"],
        "match": { "kind": "field_access", "field": { "name": { "regex": "^P$" } } },
        "steps": [{ "op": "member_targets", "member_form": ["property"] }]
    }))
    .unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let run = |limit| {
        execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &flow,
            &query,
            CodeQueryExecutionLimits {
                max_scanned_files: limit,
                ..CodeQueryExecutionLimits::default()
            },
            None,
            CodeQueryExecutionScope::for_seed_files(
                std::slice::from_ref(&use_file),
                std::slice::from_ref(&use_file),
            ),
        )
    };
    let refused = (1..32)
        .map(run)
        .find(|result| {
            result.result.diagnostics.iter().any(|diagnostic| {
                let diagnostic = semantic_diagnostic(diagnostic);
                diagnostic
                    .message
                    .contains(brokk_bifrost_core::analyzer::derivation_cause::reason::WORK_LIMIT)
                    && diagnostic.incompleteness
                        == Incompleteness::Operational(DerivationExecutionCause::Budget)
            })
        })
        .expect("member-form path must report its own budget refusal");
    assert!(!refused.reuse.is_content(), "{refused:?}");
    let recovered = run(64);
    assert_eq!(recovered.result.results.len(), 8, "{recovered:?}");
    assert!(recovered.result.diagnostics.is_empty(), "{recovered:?}");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "2fd06a51df9c: registered request failures omitted requested depth completion"
)]
fn registered_failure_depth_status_obeys_consumer_gate() {
    let project = InlineTestProject::with_language(Language::Rust)
        .file("lib.rs", "fn root() {}")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    for direction in ["callers", "callees"] {
        let query = CodeQuery::from_sexp(&format!(
            "({direction} :depth 1 (enclosing-decl (language rust (function))))"
        ))
        .unwrap();
        let token = CancellationToken::new();
        token.cancel();
        let response = execute_workspace_request_with_registrations_and_limits(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            0,
            &ProtocolRegistrationSet::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            Some(&token),
        );
        assert_eq!(
            response.result().unwrap().depth_bound_status,
            Some(DepthBoundStatus::Unknown)
        );
        let invalid = CodeQuery::from_json(&json!({"union": [
            {"match": {"kind": "function"}, "steps": [{"op": "enclosing_decl"}, {"op": "callers", "depth": 1}]},
            {"match": {"kind": "function"}, "steps": [{"op": "procedure_of"}, {"op": "typestate", "protocol_ref": "test:missing"}]}
        ]})).unwrap();
        let response = execute_workspace_request_with_registrations_and_limits(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::new(),
            0,
            &ProtocolRegistrationSet::default(),
            &invalid,
            CodeQueryExecutionLimits::default(),
            None,
        );
        assert_eq!(
            response.result().unwrap().depth_bound_status,
            Some(DepthBoundStatus::Unknown)
        );
        assert!(
            response
                .result()
                .unwrap()
                .diagnostics
                .iter()
                .any(|d| d.code() == CodeQueryDiagnosticCode::UnresolvedProtocolReference)
        );
        for enabled in [false, true] {
            for error in [
                QueryAnalysisContextError::Cancelled,
                QueryAnalysisContextError::WorkspaceGenerationMismatch {
                    registered: 1,
                    current: 2,
                },
            ] {
                let result = unexecuted_depth_result(
                    query_analysis_context_error_result(None, error),
                    &query,
                    &CodeQueryExecutionScope::whole_workspace().with_depth_bound_status(enabled),
                );
                assert_eq!(
                    result.depth_bound_status,
                    enabled.then_some(DepthBoundStatus::Unknown)
                );
            }
        }
    }
}

#[test]
#[hardwon(
    "#11321: a spent file allowance was mislabeled as refused when source bytes refused the next file"
)]
fn budget_telemetry_distinguishes_spent_files_from_refused_bytes() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("first.py", "def first():\n    pass\n")
        .file("second.py", "def second():\n    pass\n")
        .build();
    let analyzer = PythonAnalyzer::from_project(project.project().clone());
    let query = CodeQuery::from_json(&json!({"match": {"kind": "function"}})).unwrap();
    let response = execute_request_with_limits(
        &analyzer,
        &query,
        CodeQueryExecutionLimits {
            max_scanned_files: 2,
            max_scanned_source_bytes: 32,
            ..CodeQueryExecutionLimits::default()
        },
    );
    let result = response.result().unwrap();
    assert!(result.truncated);
    let lanes = result
        .diagnostics
        .iter()
        .flat_map(|diagnostic| &semantic_diagnostic(diagnostic).exhausted_roots)
        .map(|root| root.lane.as_str())
        .collect::<Vec<_>>();
    assert_eq!(lanes, ["query/scanned_source_bytes"]);
    let root = &result
        .diagnostics
        .iter()
        .flat_map(|diagnostic| &semantic_diagnostic(diagnostic).exhausted_roots)
        .next()
        .unwrap();
    assert_eq!(
        root.budget.unwrap().consumed,
        "def first():\n    pass\n".len()
    );
    assert_eq!(root.budget.unwrap().limit, 32);
    assert!(root.stage.is_some());
}

#[test]
#[hardwon("#11321: repeated budget refusals must retain bounded witnesses and every refused lane")]
fn budget_telemetry_merges_skipped_unit_refusals() {
    let limits = CodeQueryExecutionLimits {
        max_fact_nodes: 1,
        ..CodeQueryExecutionLimits::default()
    };
    let work = CodeQueryExecutionWork {
        fact_nodes: 1,
        ..CodeQueryExecutionWork::default()
    };
    let mut diagnostics = Vec::new();
    for _ in 0..2 {
        push_unit_budget_diagnostic(
            &mut diagnostics,
            limits,
            &work,
            &CodeQueryBudgetedWork::default(),
        );
    }
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].exhausted_roots.len(), 1);

    // Each refused source file has a different charge, but only its lane's
    // first admission witness is needed. Preserve other refused lanes too.
    for attempted in 2..10_002 {
        super::super::render::push_call_relation_budget_diagnostics(
            &mut diagnostics,
            &CodeQueryExecutionBudget::default(),
            limits,
            &CodeQueryExecutionBudget::default(),
            &[
                CallRelationBudgetRefusal::SourceBytes {
                    consumed: 0,
                    attempted,
                    limit: 1,
                },
                CallRelationBudgetRefusal::Files {
                    consumed: 1,
                    limit: 1,
                },
            ],
        );
    }
    assert_eq!(diagnostics.len(), 1);
    let roots = &diagnostics[0].exhausted_roots;
    assert_eq!(
        roots
            .iter()
            .map(|root| root.lane.as_str())
            .collect::<Vec<_>>(),
        [
            "query/fact_nodes",
            "query/scanned_source_bytes",
            "query/scanned_files"
        ]
    );
    assert_eq!(roots[1].budget.unwrap().consumed, 0);
    assert_eq!(roots[1].charge.unwrap().attempted, 2);
    assert_eq!(roots[1].charge.unwrap().limit, 1);
}

#[test]
#[hardwon("#11321: relation-local refusal counts hid work already charged by the query")]
fn budget_telemetry_offsets_call_relation_refusals() {
    let limits = CodeQueryExecutionLimits {
        max_scanned_files: 10,
        max_scanned_source_bytes: 100,
        max_fact_nodes: 100,
        ..CodeQueryExecutionLimits::default()
    };
    let relation_start = CodeQueryExecutionBudget {
        scanned_files: 9,
        scanned_source_bytes: 90,
        fact_nodes: 70,
        examined_references: 20,
        ..CodeQueryExecutionBudget::default()
    };
    let charged = CodeQueryExecutionBudget {
        scanned_files: 10,
        scanned_source_bytes: 95,
        examined_references: 30,
        ..relation_start
    };
    let mut diagnostics = Vec::new();
    super::super::render::push_call_relation_budget_diagnostics(
        &mut diagnostics,
        &charged,
        limits,
        &relation_start,
        &[
            CallRelationBudgetRefusal::Files {
                consumed: 1,
                limit: 1,
            },
            CallRelationBudgetRefusal::SourceBytes {
                consumed: 5,
                attempted: 11,
                limit: 10,
            },
            CallRelationBudgetRefusal::Candidates {
                consumed: 10,
                limit: 10,
            },
        ],
    );
    assert_eq!(diagnostics.len(), 1);
    let roots = &diagnostics[0].exhausted_roots;
    assert_eq!(roots.len(), 3);
    for (root, lane, consumed, limit) in [
        (&roots[0], "query/scanned_files", 10, 10),
        (&roots[1], "query/scanned_source_bytes", 95, 100),
        (&roots[2], "query/fact_nodes", 100, 100),
    ] {
        assert_eq!(root.lane, lane);
        assert_eq!(root.stage.as_deref(), Some("call_relation"));
        assert_eq!(
            root.budget,
            Some(CodeQueryExhaustedBudget { consumed, limit })
        );
    }
    assert!(roots[0].charge.is_none());
    assert_eq!(
        roots[1].charge,
        Some(CodeQueryExhaustedCharge {
            attempted: 101,
            limit: 100,
        })
    );
    assert!(roots[2].charge.is_none());
}

#[test]
#[hardwon(
    "#15246: another file's selected call binding must not suppress rejected-selector evidence"
)]
fn call_binding_selector_rejection_is_independent_of_seed_files() {
    for (b_source, has_gap) in [
        // The reviewer's exact other-formal case is a complete clean miss.
        ("def take(other):\n    pass\ntake(1)\n", false),
        ("def run(target):\n    target(1)\n", true),
    ] {
        let project = InlineTestProject::with_language(Language::Python)
            .file("a.py", "def take(wanted):\n    pass\ntake(1)\n")
            .file("b.py", b_source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let files = [project.file("a.py"), project.file("b.py")];
        let query = CodeQuery::from_source(
            "(call-argument :formal-name \"wanted\" (call-bindings (call-shape (language python (call)))))",
        ).unwrap();
        let execute = |selected: &[ProjectFile]| {
            execute_code_query_detailed_eager_index_workspace_in_scope(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::for_seed_files(selected, &files),
            )
            .result
        };
        let whole = execute(&files);
        assert!(!whole.results.is_empty(), "{whole:#?}");
        assert_eq!(
            whole.completion() == CodeQueryCompletion::Complete,
            !has_gap,
            "{whole:#?}"
        );
        for file in &files {
            let path = rel_path_string(file);
            let selected = execute(std::slice::from_ref(file));
            let projected = whole.results.iter().filter(|row|
                matches!(&row.value, CodeQueryResultValue::CallBinding { value } if value.path == path)
            ).collect::<Vec<_>>();
            assert_eq!(
                serde_json::to_vec(&projected).unwrap(),
                serde_json::to_vec(&selected.results).unwrap()
            );
            let diagnostics_for_file = |result: &CodeQueryResult| {
                result
                    .diagnostics
                    .iter()
                    .filter(|diagnostic| {
                        let d = semantic_diagnostic(*diagnostic);
                        d.origin_paths
                            .matches_finding(&path, Some(Language::Python))
                            && d.withheld_rows_path.as_ref().is_none_or(|p| p == &path)
                    })
                    .map(|d| serde_json::to_value(semantic_diagnostic(d)).unwrap())
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                diagnostics_for_file(&whole),
                diagnostics_for_file(&selected),
                "{path}: whole_completion={:?} selected_completion={:?}; whole={whole:#?} selected={selected:#?}",
                whole.completion(),
                selected.completion()
            );
            assert_eq!(
                selected.completion(),
                if path == "a.py" {
                    CodeQueryCompletion::Complete
                } else {
                    whole.completion()
                }
            );
            if path == "b.py" && has_gap {
                assert!(
                    matches!(selected.completion(), CodeQueryCompletion::Incomplete { codes }
                    if codes.contains(&CodeQueryDiagnosticCode::CallBindingSelectorRejected))
                );
            }
        }
    }
}

#[test]
#[hardwon("#15952: a selected binding in the same file hid undecided call sites")]
fn call_argument_reports_each_undecided_actual_in_a_mixed_file() {
    let source = "def take(wanted):\n    pass\ndef other(different):\n    pass\ntake(1)\nother(3)\ndef run(target):\n    target(11, 22)\n";
    let project = InlineTestProject::with_language(Language::Python)
        .file("sample.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("sample.py");
    let files = [file.clone()];
    let query = CodeQuery::from_source(
        "(call-argument :formal-name \"wanted\" (call-bindings (call-shape (language python (call)))))",
    ).unwrap();
    let detailed = execute_code_query_detailed_eager_index_workspace_in_scope(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files),
    );
    // The unresolved target independently reports partial semantic analysis;
    // the terminal witnesses do not account for that upstream gap.
    assert!(
        detailed.terminal_event_certificate.is_none(),
        "{detailed:#?}"
    );
    let result = detailed.result;
    assert!(
        result
            .diagnostics
            .iter()
            .map(semantic_diagnostic)
            .any(|d| d.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial),
        "{result:#?}"
    );
    assert_eq!(result.results.len(), 1, "{result:#?}");
    let gaps = result
        .diagnostics
        .iter()
        .map(semantic_diagnostic)
        .filter(|d| d.code == CodeQueryDiagnosticCode::CallBindingSelectorRejected)
        .collect::<Vec<_>>();
    assert_eq!(gaps.len(), 1, "{result:#?}");
    let gap = gaps[0];
    assert_eq!(gap.withheld_rows_path.as_deref(), Some("sample.py"));
    assert!(!gap.undecided_call_sites.lost_sites);
    let sites = gap.undecided_call_sites.sites();
    let call_start = source.find("target(11, 22)").unwrap();
    let call_range = (call_start, call_start + "target(11, 22)".len());
    assert_eq!(sites.len(), 2, "{sites:#?}");
    for text in ["11", "22"] {
        let start = source.find(text).unwrap();
        assert!(
            sites.iter().any(|site| site.file == file
                && site.call_range == call_range
                && site.actual_range == Some((start, start + text.len()))
                && site.actual_id.is_some()),
            "{text}: {sites:#?}"
        );
    }
    // The exactly bound other(different) call is a proven nonmatch, not an
    // undecided site, even though it is present in this same selector input.
    let other_start = source.find("other(3)").unwrap();
    assert!(sites.iter().all(|site| site.call_range.0 != other_start));
}

#[test]
fn call_binding_gap_callables_survive_unit_json_replay() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("sample.py", "def run(target):\n    target(11, 22)\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("sample.py");
    let files = [file];
    let query = CodeQuery::from_source("(call-argument :formal-name \"wanted\" (call-bindings (call-shape (language python (call)))))").unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let unit = execute_code_query_unit(
        workspace.analyzer(),
        &flow,
        Some(&workspace),
        &query,
        Default::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files),
    );
    let replay: UnitExecutionResult =
        serde_json::from_slice(&serde_json::to_vec(&unit).unwrap()).unwrap();
    let cold = unit.gap_sites.select(32);
    assert_eq!(cold, replay.gap_sites.select(32));
    for code in [
        CodeQueryDiagnosticCode::CallBindingSelectorRejected,
        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
    ] {
        assert!(cold.0.iter().any(|item| item.group == code && matches!(&item.site, GapSite::Site { location: Some(location), .. } if location.callable.as_deref().is_some_and(|name| name.ends_with(".run")))), "{code:?}: {cold:#?}");
    }
}

#[test]
fn workspace_call_dispatch_only_has_separate_event_certificate() {
    use crate::query::{CallIdentity, ResolvedCallIdentity, ResolvedCallIdentityKind};

    // Reduced from #3181: all three calls bind to Base.familySink, with
    // exhaustive arguments, while runtime dispatch remains open.
    let project = InlineTestProject::with_language(Language::Java)
        .file("Base.java", "class Base { void familySink(String value) {} }\nclass Child extends Base { @Override void familySink(String value) {} }\n")
        .file("App.java", "class App {\n    static native String taintSource();\n    void first(Base receiver) { receiver.familySink(taintSource()); }\n    void second(Base receiver) { receiver.familySink(taintSource()); }\n    void third() { Base receiver = new Child(); receiver.familySink(taintSource()); }\n}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("Base.java");
    let target = workspace
        .analyzer()
        .get_declarations(&file)
        .into_iter()
        .find(|unit| unit.fq_name() == "Base.familySink")
        .expect("workspace method declaration");
    let mut query = CodeQuery::from_source(
        r#"(call-argument :formal-index 0 (resolved-call :resolves-to "Base.familySink" :proof exact (call-bindings (call-shape (language java (call :callee (name "familySink")))))))"#,
    ).unwrap();
    let filter = query
        .plan
        .steps
        .iter_mut()
        .find_map(|step| {
            if let QueryStep::ResolvedCall(filter) = step {
                Some(filter)
            } else {
                None
            }
        })
        .expect("resolved-call filter");
    let CallIdentity::Qualified { resolved, .. } = &mut filter.resolves_to else {
        panic!("workspace-qualified method");
    };
    *resolved = Some(ResolvedCallIdentity {
        kind: ResolvedCallIdentityKind::WorkspaceDeclaration,
        identity: target.declaration_id().to_string(),
        callable_name: Some("familySink".into()),
    });
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let run = |query: &CodeQuery, limits| {
        execute_code_query_detailed_eager_index_workspace(&workspace, &flow, query, limits, None)
    };
    let result = run(&query, CodeQueryExecutionLimits::default());
    assert_eq!(result.result.results.len(), 3, "{result:#?}");
    assert_eq!(
        result.result.completion(),
        CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::CallBindingDispatchPartial],
        },
        "{result:#?}"
    );
    assert!(result.dispatch_event_certificate.is_some(), "{result:#?}");
    assert!(result.terminal_event_certificate.is_none(), "{result:#?}");
    let diagnostic = result
        .result
        .diagnostics
        .semantic()
        .iter()
        .find(|d| d.code == CodeQueryDiagnosticCode::CallBindingDispatchPartial)
        .expect("dispatch gap");
    assert_eq!(diagnostic.related.len(), 2, "{result:#?}");

    // A configured execution limit cannot carry the exclusive proof.
    let limited = run(
        &query,
        CodeQueryExecutionLimits {
            max_pipeline_rows: 1,
            ..CodeQueryExecutionLimits::default()
        },
    );
    assert!(limited.dispatch_event_certificate.is_none(), "{limited:#?}");
}

#[test]
fn direct_exact_receiver_rejection_has_exhaustive_terminal_certificate() {
    use crate::query::{
        CallIdentity, ResolvedCallIdentity, ResolvedCallIdentityKind, ResolvedCallReceiverType,
    };

    // The call has an exact workspace target but no receiver. Requiring an
    // unrelated, real workspace receiver leaves the selector undecided; it
    // does not assert that this free function has the requested receiver.
    let source =
        "struct Owner;\nfn target(value: i32) { let _ = value; }\nfn run() { target(11); }\n";
    let project = InlineTestProject::with_language(Language::Rust)
        .file("src/lib.rs", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    crate::structural::search::tests::prepare_rust_resolution_for_test(&workspace);
    let file = project.file("src/lib.rs");
    let declarations = workspace.analyzer().get_declarations(&file);
    let identity = |name: &str| {
        declarations
            .iter()
            .find(|unit| unit.identifier() == name)
            .unwrap_or_else(|| panic!("missing workspace declaration {name}"))
            .declaration_id()
            .to_string()
    };
    let target_id = identity("target");
    let owner_id = identity("Owner");
    let mut query = CodeQuery::from_source(
        r#"(resolved-call :resolves-to "target" :proof exact :receiver-type "Owner" (call-bindings (call-shape (language rust (call :callee (name "target"))))))"#,
    )
    .unwrap();
    let QueryStep::ResolvedCall(filter) = query.plan.steps.last_mut().unwrap() else {
        panic!("expected terminal resolved-call");
    };
    let bind_workspace = |identity: &mut CallIdentity, stable: String, name: &str| {
        let CallIdentity::Qualified { resolved, .. } = identity else {
            panic!("expected qualified workspace locator");
        };
        *resolved = Some(ResolvedCallIdentity {
            kind: ResolvedCallIdentityKind::WorkspaceDeclaration,
            identity: stable,
            callable_name: Some(name.to_owned()),
        });
    };
    bind_workspace(&mut filter.resolves_to, target_id, "target");
    let Some(ResolvedCallReceiverType::Exact(receiver)) = &mut filter.receiver_type else {
        panic!("expected exact receiver locator");
    };
    bind_workspace(receiver, owner_id, "Owner");

    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let run = |query: &CodeQuery| {
        execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &flow,
            query,
            CodeQueryExecutionLimits::default(),
            None,
        )
    };
    // Establish the exact workspace target before adding the receiver gate.
    let mut control = query.clone();
    let QueryStep::ResolvedCall(filter) = control.plan.steps.last_mut().unwrap() else {
        unreachable!();
    };
    filter.receiver_type = None;
    let matched = run(&control);
    assert_eq!(
        matched.result.completion(),
        CodeQueryCompletion::Complete,
        "{matched:#?}"
    );
    assert_eq!(matched.result.results.len(), 1, "{matched:#?}");

    let rejected = run(&query);
    assert!(
        rejected.terminal_event_certificate.is_some(),
        "{rejected:#?}"
    );
    assert_eq!(rejected.result.results.len(), 0, "{rejected:#?}");
    assert_eq!(
        rejected.result.completion(),
        CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::CallBindingSelectorRejected],
        },
        "{rejected:#?}"
    );
    let gaps = rejected
        .result
        .diagnostics
        .semantic()
        .iter()
        .filter(|diagnostic| diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete)
        .collect::<Vec<_>>();
    assert_eq!(gaps.len(), 1, "{rejected:#?}");
    let gap = gaps[0];
    assert_eq!(
        gap.code,
        CodeQueryDiagnosticCode::CallBindingSelectorRejected
    );
    assert_eq!(gap.incompleteness, Incompleteness::Content);
    assert_eq!(gap.withheld_rows_path.as_deref(), Some("src/lib.rs"));
    assert!(!gap.undecided_call_sites.lost_sites);
    let call_start = source.find("target(11)").unwrap();
    let sites = gap.undecided_call_sites.sites();
    assert_eq!(sites.len(), 1, "{sites:#?}");
    let site = sites.first().unwrap();
    assert_eq!(site.file, file);
    assert_eq!(
        site.call_range,
        (call_start, call_start + "target(11)".len())
    );
    assert!(site.actual_id.is_none());
    assert!(site.actual_range.is_none());
}

#[test]
fn witness_byte_refusal_does_not_stop_later_union_operand() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "sample.py",
            "def run(target):\n    target(11, 22)\ndef keep():\n    pass\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("sample.py");
    let files = [file];
    let query = CodeQuery::from_source(
        "(union (call-argument :formal-name \"wanted\" (call-bindings (call-shape (language python (call))))) (language python (function :name \"keep\")))",
    ).unwrap();
    super::super::pipeline::REFUSE_NEXT_WITNESS_CHARGE.with(|flag| flag.set(true));
    let detailed = execute_code_query_detailed_eager_index_workspace_in_scope(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files),
    );
    super::super::pipeline::REFUSE_NEXT_WITNESS_CHARGE.with(|flag| flag.set(false));
    assert!(
        detailed.gap_receipt.is_unknown(),
        "{:?}",
        detailed.gap_receipt
    );
    let result = detailed.result;
    assert!(
        result.results.iter().any(|row| row
            .provenance
            .iter()
            .any(|trace| trace.branch.first() == Some(&1))),
        "{result:#?}"
    );
    assert!(
        result
            .diagnostics
            .iter()
            .map(semantic_diagnostic)
            .any(|d| d.undecided_call_sites.lost_sites
                && d.incompleteness
                    == Incompleteness::Operational(DerivationExecutionCause::Budget)),
        "{result:#?}"
    );
    assert!(
        result.diagnostics.iter().map(semantic_diagnostic).any(|d| d
            .exhausted_roots
            .iter()
            .any(|root| root.lane == "query/call_binding_witness_bytes")),
        "{result:#?}"
    );
}

#[test]
fn zero_actual_call_with_only_defaults_has_no_positive_binding_row() {
    let project = InlineTestProject::with_language(Language::Python)
        .file("sample.py", "def f(a=1, b=2):\n    pass\nf()\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("sample.py");
    let files = [file];
    let query =
        CodeQuery::from_source("(call-bindings (call-shape (language python (call))))").unwrap();
    let result = execute_code_query_detailed_eager_index_workspace_in_scope(
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::default(),
        &query,
        CodeQueryExecutionLimits::default(),
        None,
        CodeQueryExecutionScope::for_seed_files(&files, &files),
    )
    .result;
    assert_eq!(result.results.len(), 2, "{result:#?}");
    for row in &result.results {
        let CodeQueryResultValue::CallBinding { value } = &row.value else {
            panic!("expected a call-binding row");
        };
        assert_eq!(value.actual_count, 0);
        assert_eq!(value.bound_count, 0);
        assert_eq!(value.coverage, "exhaustive");
        assert_eq!(value.mapping, "exact");
        assert_eq!(value.binding_kind, Some("defaulted"));
        assert!(value.argument_id.is_none());
        assert!(!value.terminal);
    }
}

#[test]
fn terminal_binding_exposes_written_shape_arguments_as_undecided() {
    let source = "def run(target):\n    target(11, 22)\n    target()\n";
    let project = InlineTestProject::with_language(Language::Python)
        .file("sample.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("sample.py");
    let files = [file.clone()];
    let run = |source: &str| {
        let query = CodeQuery::from_source(source).unwrap();
        execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(&files, &files),
        )
        .result
    };
    let bindings = run("(call-bindings (call-shape (language python (call))))");
    assert_eq!(bindings.results.len(), 2, "{bindings:#?}");
    assert!(
        bindings.results.iter().all(|row| matches!(
            &row.value, CodeQueryResultValue::CallBinding { value }
                if value.terminal && value.argument_id.is_none()
        )),
        "{bindings:#?}"
    );
    let shape =
        run("(call-arguments (call-argument-groups (call-shape (language python (call)))))");
    let ids = shape
        .results
        .iter()
        .map(|row| match &row.value {
            CodeQueryResultValue::CallArgument { value } => value.id.clone(),
            _ => panic!("expected call shape argument"),
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 2, "{shape:#?}");
    let selected = run(
        "(call-argument :formal-name \"wanted\" (call-bindings (call-shape (language python (call)))))",
    );
    let sites = selected
        .diagnostics
        .iter()
        .map(semantic_diagnostic)
        .find(|d| d.code == CodeQueryDiagnosticCode::CallBindingSelectorRejected)
        .expect("terminal bindings are undecided")
        .undecided_call_sites
        .sites();
    let start = source.find("target(11, 22)").unwrap();
    let range = (start, start + "target(11, 22)".len());
    let actuals = sites
        .iter()
        .filter(|site| site.call_range == range)
        .collect::<Vec<_>>();
    assert_eq!(actuals.len(), 2, "{sites:#?}");
    assert_eq!(
        actuals
            .iter()
            .map(|site| site.actual_id.clone().unwrap())
            .collect::<std::collections::BTreeSet<_>>(),
        ids
    );
    for literal in ["11", "22"] {
        let start = source.find(literal).unwrap();
        assert!(
            actuals
                .iter()
                .any(|site| site.actual_range == Some((start, start + literal.len())))
        );
    }
    let empty_start = source.find("target()").unwrap();
    assert!(sites.iter().any(|site| site.call_range
        == (empty_start, empty_start + "target()".len())
        && site.actual_range.is_none()
        && site.actual_id.is_none()));
}

#[test]
#[hardwon("#15952: exact nonmatching formals must not become undecided sites")]
fn call_argument_exact_nonmatch_is_excluded_from_undecided_evidence() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "sample.py",
            "def take(wanted):\n    pass\ndef other(different):\n    pass\ntake(1)\nother(3)\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let files = [project.file("sample.py")];
    let run = |source| {
        let query = CodeQuery::from_source(source).unwrap();
        execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(&files, &files),
        )
        .result
    };
    let all = run("(call-bindings (call-shape (language python (call))))");
    assert_eq!(all.results.len(), 2, "{all:#?}");
    let filtered = run(
        "(call-argument :formal-name \"wanted\" (call-bindings (call-shape (language python (call)))))",
    );
    assert_eq!(filtered.results.len(), 1, "{filtered:#?}");
    assert_eq!(
        filtered.completion(),
        CodeQueryCompletion::Complete,
        "{filtered:#?}"
    );
    assert!(
        filtered
            .diagnostics
            .iter()
            .map(semantic_diagnostic)
            .all(
                |d| d.code != CodeQueryDiagnosticCode::CallBindingSelectorRejected
                    && d.undecided_call_sites.sites().is_empty()
                    && !d.undecided_call_sites.lost_sites
            ),
        "{filtered:#?}"
    );
}

#[test]
#[hardwon("#15952: bounded undecided call-site evidence must retain loss on overflow and merge")]
fn undecided_call_sites_bound_and_propagate_loss() {
    use brokk_bifrost_rql_api::structural::results::{UndecidedCallSite, UndecidedCallSites};

    let project = InlineTestProject::with_language(Language::Python)
        .file("sample.py", "def run(target):\n    target(1)\n")
        .build();
    let file = project.file("sample.py");
    let site = |offset| UndecidedCallSite {
        source_identity: None,
        file: file.clone(),
        call_range: (offset, offset + 1),
        actual_range: None,
        actual_id: None,
    };
    let budget = brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
    let freeze = |sites| {
        let reservation = budget.try_reserve(1).unwrap();
        UndecidedCallSites::freeze(sites, false, reservation, budget.clone())
    };
    let mut bounded = freeze((0..UndecidedCallSites::CAPACITY).map(site).collect());
    assert_eq!(bounded.sites().len(), UndecidedCallSites::CAPACITY);
    let duplicate = freeze([site(0)].into());
    bounded.merge(&duplicate);
    assert!(!bounded.lost_sites, "a duplicate is not a lost site");
    let extra = freeze([site(UndecidedCallSites::CAPACITY)].into());
    bounded.merge(&extra);
    assert_eq!(bounded.sites().len(), UndecidedCallSites::CAPACITY);
    assert!(bounded.lost_sites);
    let mut merged = UndecidedCallSites::default();
    merged.merge(&bounded);
    assert_eq!(merged.sites(), bounded.sites());
    assert!(merged.lost_sites, "merging must preserve prior loss");
}

#[test]
fn native_witness_real_query_capture_agrees_with_result_reuse() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred;
    let source = "def take(wanted):\n    pass\ntake(1)\ndef run(target):\n    target(11, 22)\n";
    let project = InlineTestProject::with_language(Language::Python)
        .file("sample.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let file = project.file("sample.py");
    let files = [file.clone()];
    let query = CodeQuery::from_source(
        "(call-argument :formal-name \"wanted\" (call-bindings (call-shape (language python (call)))))",
    ).unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let (detailed, reads) = capture_query_reads_deferred(workspace.analyzer(), || {
        execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace,
            &flow,
            &query,
            CodeQueryExecutionLimits::default(),
            None,
            CodeQueryExecutionScope::for_seed_files(&files, &files),
        )
    });
    let gap = detailed
        .result
        .diagnostics
        .iter()
        .map(semantic_diagnostic)
        .find(|d| d.code == CodeQueryDiagnosticCode::CallBindingSelectorRejected)
        .expect("real selector must retain the unresolved call witness");
    assert_eq!(gap.incompleteness, Incompleteness::Content);
    let call_start = source.find("target(11, 22)").unwrap();
    let actual_start = source.find("11").unwrap();
    assert!(
        gap.undecided_call_sites
            .sites()
            .iter()
            .any(|site| site.file == file
                && site.call_range == (call_start, call_start + "target(11, 22)".len())
                && site.actual_range == Some((actual_start, actual_start + 2))
                && site.actual_id.is_some())
    );
    assert!(!detailed.reuse.is_content());
    reads.join_verdict(detailed.reuse);
    let channels = reads.channels(); // includes the debug-profile ambient/explicit assertion
    assert!(channels.execution_dependences > 0, "{channels:?}");
    assert!(!reads.ambient_verdict().is_content());
    assert!(!reads.explicit_verdict().is_content());
    assert!(reads.publishable_keys().is_none());
}

#[test]
fn normalized_native_witness_capture_preserves_content_and_reuse_channels() {
    use brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads_deferred;
    use brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict;
    use brokk_bifrost_rql_api::structural::results::{UndecidedCallSite, UndecidedCallSites};
    let analyzer = MultiAnalyzer::default();
    for (case, expected_marks) in [("witness", 1), ("lost", 1), ("none", 0), ("operational", 1)] {
        let mut diagnostic = incomplete_diagnostic(
            CodeQueryDiagnosticCode::CallBindingSelectorRejected,
            if case == "operational" {
                Incompleteness::Operational(DerivationExecutionCause::Budget)
            } else {
                Incompleteness::Content
            },
            "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("test selector witness"),
            Vec::new(),
        );
        if case == "witness" {
            let site = UndecidedCallSite {
                file: ProjectFile::new(
                    brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                    "sample.py",
                ),
                source_identity: None,
                call_range: (10, 20),
                actual_range: Some((15, 16)),
                actual_id: Some("actual".into()),
            };
            let budget = ExecutionMemoryBudget::unlimited();
            let bytes =
                UndecidedCallSites::allocation_overhead() + UndecidedCallSites::site_bytes(&site);
            let grant = budget.try_reserve(bytes).unwrap();
            diagnostic.undecided_call_sites =
                UndecidedCallSites::freeze(BTreeSet::from([site]), false, grant, budget);
        }
        if case == "lost" || case == "operational" {
            diagnostic.undecided_call_sites.lost_sites = true;
        }
        let input = if case == "witness" {
            vec![diagnostic.clone(), diagnostic]
        } else {
            vec![diagnostic]
        };
        let ((normalized, final_reuse), reads) = capture_query_reads_deferred(&analyzer, || {
            let normalized = normalize_query_diagnostics(
                input
                    .into_iter()
                    .map(|d| QueryExecutionState::diagnostic(&analyzer, d, None))
                    .collect(),
            );
            let final_reuse = propagate_normalized_diagnostic_reuse(
                &analyzer,
                &normalized,
                case == "operational",
            );
            (normalized, final_reuse)
        });
        assert_eq!(normalized.len(), 1, "{case}: {normalized:?}");
        let diagnostic = &normalized[0];
        if case == "operational" {
            assert_eq!(
                diagnostic.incompleteness,
                Incompleteness::Operational(DerivationExecutionCause::Budget)
            );
        } else {
            assert_eq!(diagnostic.incompleteness, Incompleteness::Content, "{case}");
        }
        match case {
            "witness" => {
                assert_eq!(diagnostic.undecided_call_sites.sites().len(), 1);
                let site = diagnostic.undecided_call_sites.sites().first().unwrap();
                assert_eq!(
                    site.file,
                    ProjectFile::new(
                        brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                        "sample.py"
                    )
                );
                assert_eq!(site.call_range, (10, 20));
                assert_eq!(site.actual_range, Some((15, 16)));
                assert_eq!(site.actual_id.as_deref(), Some("actual"));
            }
            "lost" | "operational" => {
                assert!(diagnostic.undecided_call_sites.sites().is_empty());
                assert!(diagnostic.undecided_call_sites.lost_sites);
            }
            _ => {
                assert!(diagnostic.undecided_call_sites.sites().is_empty());
                assert!(!diagnostic.undecided_call_sites.lost_sites);
            }
        }
        let verdict = diagnostic.reuse_verdict();
        assert_eq!(verdict.is_content(), case == "none", "{case}");
        assert_eq!(final_reuse, verdict, "{case}");
        reads.join_verdict(final_reuse);
        let channels = reads.channels(); // exercises debug ambient/explicit agreement
        assert_eq!(
            channels.execution_dependences, expected_marks,
            "{case}: {channels:?}"
        );
        assert_eq!(
            reads.ambient_verdict().is_content(),
            case == "none",
            "{case}"
        );
        assert_eq!(
            reads.explicit_verdict().is_content(),
            case == "none",
            "{case}"
        );
        assert_eq!(reads.publishable_keys().is_some(), case == "none", "{case}");
    }
}
