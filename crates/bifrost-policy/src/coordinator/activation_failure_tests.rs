use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};

use super::{
    POLICY_EXIT_UNRELIABLE, PolicyEvaluationInput, PolicyHostActivationContext,
    PolicyReportDiagnosticCode, PolicySourceIdentity,
    evaluate_policy_inputs_with_analyzer_and_host_activation,
};
use crate::inline_project::InlineTestProject;

#[test]
fn failed_host_activation_makes_an_otherwise_complete_run_unreliable() {
    let project = InlineTestProject::with_language(Language::TypeScript)
        .file("app.ts", "export function target() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("policies/target.rqlp"),
        r#"(policy
  :schema-version 1
  :id "test.host-activation"
  :name "Host activation"
  :message "Avoid target"
  :severity warning
  :analysis (analysis :type match
    :selector (rql :schema-version 1
      (language typescript (function :name "target")))))"#,
    );
    let outcome = evaluate_policy_inputs_with_analyzer_and_host_activation(
        project.root(),
        &[input],
        &workspace,
        &brokk_bifrost_flow::FlowWorkspaceState::new(),
        &crate::test_support::evaluation_options("2026-07-27"),
        PolicyHostActivationContext::new(None, None, &[], Some("activation failed")),
        None,
        &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
    )
    .expect("failed activation has a canonical report");
    assert_eq!(outcome.exit_status(), POLICY_EXIT_UNRELIABLE);
    assert!(outcome.report().runs()[0].completion().is_complete());
    assert_eq!(outcome.report().runs()[0].findings().len(), 1);
    assert!(outcome.report().diagnostics().iter().any(|diagnostic| {
        diagnostic.code() == PolicyReportDiagnosticCode::PackActivationFailed
    }));
}

#[test]
fn go_stdlib_warning_respects_host_failure_and_effective_selected_roots() {
    use brokk_bifrost_analysis::analyzer::{
        DependencyPackEcosystem, semantic::WorkspaceRelativePath,
    };

    let project = InlineTestProject::with_language(Language::Go)
        .file("main.go", "package main\nfunc Target() {}\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("go.rqlp"),
        r#"(policy :schema-version 1 :id "test.go-scope" :name "Go" :message "Go" :severity warning :analysis (analysis :type match :selector (rql :schema-version 1 (language go (function :name "Target")))))"#,
    );
    let flow = brokk_bifrost_flow::FlowWorkspaceState::new();
    let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
    use brokk_bifrost_analysis::analyzer::packs_document::WorkspacePacksActivation;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelActivationRead, SemanticModelActivationReport, SemanticModelOverlayStatus,
        SemanticModelRuntimeOutcome,
    };
    let activation = WorkspacePacksActivation {
        activation_read: SemanticModelActivationRead::for_test(
            None,
            SemanticModelOverlayStatus::Partial {
                reasons: vec!["incomplete".to_owned()],
            },
        ),
        ecosystems: vec![DependencyPackEcosystem::Jvm],
        workspace_models: Vec::new(),
        registration_evidence: Vec::new(),
        release_selection: Default::default(),
        release_bundle_witness: None,
        outcome: brokk_bifrost_analysis::analyzer::DependencyPackActivationOutcome {
            ecosystems: Vec::new(),
            runtime: Some(SemanticModelRuntimeOutcome::Incomplete {
                usable: None,
                report: SemanticModelActivationReport::default(),
            }),
            diagnostic_refresh_required: false,
        },
    };
    // The coordinator-owned route uses the packs document as the same
    // attempted-ecosystem source as the host-owned route above.
    let config_project = InlineTestProject::new()
        .file("main.go", "package main\n")
        .file(
            ".bifrost/packs.json",
            r#"{"schema_version":1,"ecosystems":["jvm"]}"#,
        )
        .build();
    let root =
        brokk_bifrost_analysis::workspace_document::WorkspaceRoot::open(config_project.root())
            .unwrap();
    let config =
        brokk_bifrost_analysis::analyzer::packs_document::load_workspace_packs_config(&root)
            .unwrap()
            .unwrap();
    assert!(!super::runtime_failure_accounts_for_go(
        super::attempted_activation_accounts_for_go(None, Some(&config)),
        Some(&activation),
    ));
    assert!(super::runtime_failure_accounts_for_go(
        super::attempted_activation_accounts_for_go(None, None),
        Some(&activation),
    ));
    for (ecosystems, selected, incomplete, expected) in [
        (&[DependencyPackEcosystem::Jvm][..], false, false, true),
        (&[DependencyPackEcosystem::Go][..], false, false, false),
        (&[][..], false, false, false),
        (&[DependencyPackEcosystem::Jvm][..], true, false, false),
        (&[DependencyPackEcosystem::Jvm][..], false, true, true),
    ] {
        let mut options = crate::test_support::evaluation_options("2026-07-27");
        if selected {
            options = options.with_resident_selected_roots(Vec::<WorkspaceRelativePath>::new());
        }
        let outcome = evaluate_policy_inputs_with_analyzer_and_host_activation(
            project.root(),
            std::slice::from_ref(&input),
            &workspace,
            &flow,
            &options,
            PolicyHostActivationContext::new(
                None,
                incomplete.then_some(&activation),
                ecosystems,
                (!incomplete).then_some("activation failed"),
            ),
            None,
            &budget,
        )
        .expect("host activation report");
        assert_eq!(outcome.report().runs().len(), 1);
        if !incomplete {
            assert!(outcome.report().runs()[0].completion().is_complete());
        }
        assert_eq!(
            outcome.report().runs()[0].findings().len(),
            usize::from(!selected)
        );
        assert!(
            outcome
                .report()
                .diagnostics()
                .iter()
                .any(|d| d.code() == PolicyReportDiagnosticCode::PackActivationFailed)
        );
        assert_eq!(
            outcome
                .report()
                .diagnostics()
                .iter()
                .any(|d| d.code() == PolicyReportDiagnosticCode::StdlibModelsUnavailable),
            expected,
            "{:?}",
            outcome.report()
        );
    }
}
