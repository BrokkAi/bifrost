use super::*;
use crate::inline_project::InlineTestProject;
use brokk_bifrost_analysis::analyzer::semantic_model::{
    HostActivationContext, SemanticModelActivationEvidence, SemanticModelResolutionOutcome,
    SessionPackSource, SessionPackSourceKind, acquire_active_semantic_models_with_read,
    resolve_active_semantic_models,
};
use serde_json::json;

const MATCH: &str = r#"(policy
 :schema-version 1 :id "test.refused-model-match" :name "Refused model match"
 :message "Model call" :severity warning
 :analysis (analysis :type assertion
  (bind :name calls :query (rql :schema-version 1
   (resolved-call :resolves-to "external.Widget.create" :proof exact
    (call-bindings (call-shape (call :callee "create"))))))
  (group :name by-call :by (calls.id) (aggregate :name violations :op count))
  (assert :group by-call :value violations :cardinality (exactly 0))))"#;
const TAINT: &str = r#"(policy
 :schema-version 1 :id "test.refused-model-taint" :name "Refused model taint"
 :message "Flow" :severity warning
 :analysis (analysis :type taint :mode may
  :call-modeling (call-modeling :unmodeled optimistic)
  :sources (endpoint-set :entries [
   (source :id source :display-name "source" :categories [input.user]
    :selector (rql :schema-version 1 (language java (call :callee (name "raw"))))
    :bind return-value :labels [attacker-controlled])])
  :sinks (endpoint-set :entries [
   (sink :id sink :display-name "sink" :categories [data.sensitive]
    :selector (rql :schema-version 1 (language java (call :callee (name "sink"))))
    :dangerous-operand (argument :index 0) :accepts [attacker-controlled])])))"#;

fn fixture(
    id: &str,
    owner: &str,
) -> brokk_bifrost_analysis::analyzer::semantic_model::artifact::CompiledSemanticModelPack {
    let source = json!({
      "schema_version": 19, "pack_id":id, "version":"1.0.0",
      "producer":{"name":"test-only","version":"1.0.0"},
      "language":"java","ecosystem":"jvm","compatibility":{"toolchains":[]},
      "provenance":{"source":"test-only explicit selection refusal"},
      "license":"NOASSERTION","completeness":"complete",
      "safety":{"generated_code_only":false,"review_required":false},
      "shards":[{"id":"main","activation":[{}],"payload":{
        "kind":"declaration_facts",
        "types":[{"id":"widget","name":owner,"type_kind":"class","visibility":"public",
            "locator":{"kind":"artifact","path":"Widget.java","symbol":owner}}],
        "members":[{"id":"create","owner":"widget","name":"create","member_kind":"method",
            "visibility":"public","is_static":true,"callable_family_complete":true,
            "signature":{"parameters":[{"type":{"kind":"named","name":"int"},"passing_mode":"positional_only"}]},
            "locator":{"kind":"artifact","path":"Widget.java","symbol":"create(value)"}}],
        "relations":[]}}]
    });
    brokk_bifrost_analysis::test_support::compile_semantic_pack_fixture(
        serde_json::to_vec(&source).unwrap(),
    )
}

fn register(catalog: &SemanticPackCatalog, id: &str, owner: &str) {
    let pack = fixture(id, owner);
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: id.into(),
            },
        )
        .unwrap();
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14377: explicit failed policy activation exposed the previous catalog and erased its taint error"
)]
fn explicit_policy_failure_excludes_prior_models_and_retains_its_cause() {
    let mut failures = Vec::new();
    for incomplete in [false, true] {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "App.java",
                "import external.Widget; class App { static String raw() { return \"input\"; } static void sink(String value) {} static void run() { Widget.create(1); sink(raw()); } }",
            )
            .build();
        let workspace =
            project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
        let a = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        register(&a, "test.selected-a", "external.Widget");
        let mut request = SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: HostActivationContext::library_none(),
            bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
            evidence: vec![SemanticModelActivationEvidence {
                authored_block: None,
                language: "java".into(),
                ecosystem: "jvm".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: vec![],
            }],
            approximate_standard_libraries: vec![],
            controls: vec![],
            limits: Default::default(),
        };
        let inputs = [
            PolicyEvaluationInput::embedded(PolicySourceIdentity::new("match.rqlp"), MATCH),
            PolicyEvaluationInput::embedded(PolicySourceIdentity::new("taint.rqlp"), TAINT),
        ];
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let options = crate::test_support::evaluation_options("2026-10-26");
        let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
        let control = evaluate_policy_inputs_with_analyzer_and_semantic_models(
            project.root(),
            &inputs,
            &workspace,
            &flow,
            &options,
            PolicySemanticModelContext {
                catalog: &a,
                request: &request,
                persistence: None,
            },
            None,
            &budget,
        )
        .unwrap();
        let matching = control
            .report()
            .runs()
            .iter()
            .find(|run| run.policy_id().as_str() == "test.refused-model-match")
            .unwrap();
        assert_eq!(
            matching.findings().len(),
            1,
            "the control must prove that A supplies the modeled target: {:#?}",
            control.report()
        );
        let (_, captured_a) = acquire_active_semantic_models_with_read(
            workspace.analyzer(),
            &a,
            None,
            &request,
            &CancellationToken::default(),
        );
        assert!(captured_a.is_model_complete());
        let b = SemanticPackCatalog::open_ephemeral(Default::default()).unwrap();
        let incomplete_catalog;
        let selected_b = if incomplete {
            use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
                CatalogOpenMode, DurablePackSource, DurablePackSourceKind,
            };
            let pack = fixture("test.missing-object-b", "external.Other");
            b.install(
                &pack,
                &DurablePackSource {
                    kind: DurablePackSourceKind::Installed,
                    source_id: "test-only missing shard".into(),
                },
            )
            .unwrap();
            let digest = &pack.manifest.shards[0].stored_sha256;
            // Deliberate missing-object fixture, not a damaged build input.
            std::fs::remove_file(
                b.root()
                    .join("objects/sha256")
                    .join(&digest[..2])
                    .join(&digest[2..]),
            )
            .unwrap();
            incomplete_catalog =
                SemanticPackCatalog::open(b.root(), CatalogOpenMode::ReadOnly, Default::default())
                    .unwrap();
            &incomplete_catalog
        } else {
            register(&b, "test.b-one", "OtherOne");
            register(&b, "test.b-two", "OtherTwo");
            request.limits.max_catalog_candidates = 1;
            assert!(matches!(
                resolve_active_semantic_models(&b, &request, &CancellationToken::default()),
                SemanticModelResolutionOutcome::Unavailable(_)
            ));
            &b
        };
        let result = evaluate_policy_inputs_with_analyzer_and_semantic_models(
            project.root(),
            &inputs,
            &workspace,
            &flow,
            &options,
            PolicySemanticModelContext {
                catalog: selected_b,
                request: &request,
                persistence: None,
            },
            None,
            &budget,
        )
        .unwrap();
        let matching = result
            .report()
            .runs()
            .iter()
            .find(|run| run.policy_id().as_str() == "test.refused-model-match")
            .unwrap();
        if !matching.findings().is_empty() {
            failures.push(format!(
                "incomplete={incomplete}: A-backed match survived refused B"
            ));
        }
        let taint = result
            .report()
            .runs()
            .iter()
            .find(|run| run.policy_id().as_str() == "test.refused-model-taint")
            .unwrap();
        let rendered = serde_json::to_string(taint).unwrap();
        let cause = if incomplete {
            "semantic-model activation was incomplete"
        } else {
            "semantic-model activation was unavailable"
        };
        if !rendered.contains(cause) || rendered.contains("coordinator did not prepare") {
            failures.push(format!(
                "incomplete={incomplete}: actual taint activation cause was erased: {rendered}"
            ));
        }
        let _scope = AnalyzerQueryScope::with_new_outer_request_and_semantic_model_input(
            workspace.analyzer(),
            SemanticModelInput::Activation(captured_a),
        );
        assert!(matches!(workspace.analyzer().semantic_model_overlay_read(),
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayRead::Published(_)),
            "the separately captured successful A query remains valid");
    }
    assert!(
        failures.is_empty(),
        "explicit policy selection failed closed incorrectly: {failures:#?}"
    );
}
