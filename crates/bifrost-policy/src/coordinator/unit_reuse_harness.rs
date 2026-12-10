use super::*;
use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
use crate::units::{PolicyUnit, PolicyUnitKey, UnitPartition};
use brokk_bifrost_analysis::analyzer::semantic_model::{
    SemanticModelOverlay, SemanticModelOverlayStatus,
};
use brokk_bifrost_analysis::retention_budget::RetentionBudget;

const POLICY: &str = r#"(policy :schema-version 1 :id "test.reuse-models" :name "Reuse models" :message "Target" :severity warning :analysis (analysis :type assertion (bind :name calls :query (rql :schema-version 1 (resolved-call :resolves-to "Widget.create" :proof exact :receiver-type "Widget" (call-bindings (call-shape (call :callee "create")))))) (group :name by-call :by (calls.id) (aggregate :name violations :op count)) (assert :group by-call :value violations :cardinality (exactly 0))))"#;

struct PersistedPolicyHarness {
    project: BuiltInlineTestProject,
    workspace: WorkspaceAnalyzer,
    flow: brokk_bifrost_flow::FlowWorkspaceState,
    budget: RetentionBudget,
    options: PolicyEvaluationOptions,
}

impl PersistedPolicyHarness {
    fn new() -> Self {
        let project = InlineTestProject::with_language(Language::Java)
            .file("Example.java", "class Widget { int create(int value) { return value; } } class Caller { int run(Widget w) { return w.create(1); } }")
            .with_git().build();
        Self::from_project(project)
    }

    fn from_project(project: BuiltInlineTestProject) -> Self {
        let budget = RetentionBudget::for_tests();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            project.certified_project_dyn(),
            AnalyzerConfig::default(),
            &budget,
        )
        .unwrap();
        assert!(workspace.persisted_store_path().is_some());
        assert!(crate::units::workspace_snapshot(&workspace).is_some());
        Self {
            project,
            workspace,
            flow: brokk_bifrost_flow::FlowWorkspaceState::new(),
            budget,
            options: crate::test_support::evaluation_options("2026-11-24").with_incremental(true),
        }
    }

    fn evaluate(
        &self,
        inputs: &[PolicyEvaluationInput],
        models: Option<SemanticModelInput>,
    ) -> PolicyBatchOutcome {
        let _scope = models.map(|input| {
            AnalyzerQueryScope::with_semantic_model_input(self.workspace.analyzer(), input)
        });
        evaluate_policy_inputs_with_analyzer(
            self.project.root(),
            inputs,
            &self.workspace,
            &self.flow,
            &self.options,
            None,
            &self.budget,
        )
        .expect("policy evaluation")
    }

    fn twice_reusing(
        &self,
        inputs: &[PolicyEvaluationInput],
        models: Option<SemanticModelInput>,
    ) -> (PolicyBatchOutcome, PolicyBatchOutcome) {
        let cold = self.evaluate(inputs, models.clone());
        assert!(cold.report().runs()[0].completion().is_complete());
        let warm = self.evaluate(inputs, models);
        assert!(warm.report().runs()[0].completion().is_complete());
        let run = &warm.incremental().expect("incremental review").policies()[0];
        assert!(
            run.units_reused > 0 && run.units_recomputed == 0 && run.units_unbounded == 0,
            "{run:?}"
        );
        (cold, warm)
    }

    fn unit(
        &self,
        outcome: &PolicyBatchOutcome,
        snapshot: &Arc<ActiveSemanticModelSnapshot>,
    ) -> (PolicyUnitKey, PolicyUnit, StableDigest) {
        self.unit_for(outcome, snapshot, POLICY, Language::Java, "Example.java")
    }

    fn unit_for(
        &self,
        outcome: &PolicyBatchOutcome,
        snapshot: &Arc<ActiveSemanticModelSnapshot>,
        policy_source: &str,
        language: Language,
        path: &str,
    ) -> (PolicyUnitKey, PolicyUnit, StableDigest) {
        let catalogs = Arc::new(
            TaintCatalogRegistry::new_for_workspace(
                self.project.root().to_path_buf(),
                CatalogRegistryLimits::default(),
            )
            .unwrap(),
        );
        let mut registry = PolicyRegistry::new_for_workspace(
            self.project.root().to_path_buf(),
            catalogs,
            PolicyRegistryLimits::default(),
        )
        .unwrap();
        let _scope = AnalyzerQueryScope::with_semantic_model_input(
            self.workspace.analyzer(),
            activation(Arc::clone(snapshot), SemanticModelOverlayStatus::NoModels),
        );
        let policy = registry
            .register_policy_bytes_with_analyzer(
                PolicySourceIdentity::new("policies/reuse.rqlp"),
                policy_source.as_bytes(),
                self.workspace.analyzer(),
            )
            .unwrap();
        assert_eq!(
            policy.semantic_hash(),
            outcome.report().runs()[0].policy_hash()
        );
        let (_, query) = policy.resolved_selectors()[0].as_query().unwrap();
        let count = Some(
            brokk_bifrost_rql_api::structural::search::unit_results::unit_plan_node_count(query),
        );
        let inputs = WorkspaceUnitInputs::of(&self.workspace, Some(snapshot), None);
        let blob = ChangedFacts::between(&self.workspace, &self.workspace)
            .head_blob(language, path)
            .unwrap();
        let key = PolicyUnitKey {
            policy: outcome.report().runs()[0].policy_hash(),
            family: crate::PolicyAnalysisType::Assertion,
            partition: UnitPartition::Binding {
                binding: "calls".into(),
                language,
                rel_path: path.into(),
                blob,
            },
            configuration: inputs.configuration(),
            models: inputs.models(),
            epoch: inputs.epoch(),
        };
        let budget = crate::budget::PolicyBudget::default();
        let mut store = PersistedPolicyUnitStore::new(Arc::clone(self.workspace.store().unwrap()));
        store
            .prefetch(std::slice::from_ref(&key), &budget, count)
            .unwrap();
        let memory =
            crate::evaluator::policy_memory_budget(budget.query_limits().max_pipeline_bytes);
        let unit = store
            .load(&key, &budget, &memory, count)
            .unwrap()
            .expect("persisted unit");
        (key, unit, inputs.head_inputs(policy).models)
    }
}

fn policy_input() -> PolicyEvaluationInput {
    PolicyEvaluationInput::embedded(PolicySourceIdentity::new("policies/reuse.rqlp"), POLICY)
}

fn activation(
    snapshot: Arc<ActiveSemanticModelSnapshot>,
    status: SemanticModelOverlayStatus,
) -> SemanticModelInput {
    SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
        Some(snapshot),
        status,
    ))
}

fn models() -> Arc<ResolvedActiveSemanticModels> {
    Arc::new(ResolvedActiveSemanticModels::default())
}

#[test]
fn discovery_receipt_unchanged_warm_reuse_counts() {
    for (language, path, source) in [
        (
            Language::Rust,
            "lib.rs",
            "fn target(x: i32) -> i32 { x }\nfn run() -> i32 { target(1) }\n",
        ),
        (
            Language::Python,
            "app.py",
            "def target(x):\n    return x\n\ndef run():\n    return target(1)\n",
        ),
        (
            Language::JavaScript,
            "app.js",
            "function target(x) { return x; }\nfunction run() { return target(1); }\n",
        ),
        (
            Language::TypeScript,
            "app.ts",
            "function target(x: number) { return x; }\nfunction run() { return target(1); }\n",
        ),
    ] {
        let project = InlineTestProject::with_language(language)
            .file(path, source)
            .with_git()
            .build();
        let harness = PersistedPolicyHarness::from_project(project);
        let snapshot = ActiveSemanticModelSnapshot::for_test_with_active_models_only(models());
        let model_input = activation(snapshot, SemanticModelOverlayStatus::NoModels);
        let policy_source = r#"(policy :schema-version 1 :id "test.discovery-reuse" :name "Discovery reuse" :message "Target" :severity warning :analysis (analysis :type assertion (bind :name calls :query (rql :schema-version 1 (call-bindings (call-shape (call :callee "target"))))) (group :name by-call :by (calls.id) (aggregate :name violations :op count)) (assert :group by-call :value violations :cardinality (exactly 0))))"#;
        let input = PolicyEvaluationInput::embedded(
            PolicySourceIdentity::new("policies/reuse.rqlp"),
            policy_source,
        );
        let cold = harness.evaluate(std::slice::from_ref(&input), Some(model_input.clone()));
        let warm = harness.evaluate(std::slice::from_ref(&input), Some(model_input));
        assert!(cold.report().runs()[0].completion().is_complete());
        assert!(!cold.report().runs()[0].findings().is_empty());
        assert_eq!(
            cold.report().runs()[0].findings(),
            warm.report().runs()[0].findings()
        );
        let run = &warm.incremental().unwrap().policies()[0];
        assert_eq!(run.units_total, 1, "{language:?}: {run:?}");
        assert_eq!(run.units_reused, run.units_total, "{language:?}: {run:?}");
        assert_eq!(run.units_recomputed, 0, "{language:?}: {run:?}");
        assert_eq!(run.units_unbounded, 0, "{language:?}: {run:?}");
    }
}

#[test]
fn discovery_changed_same_tree_base_still_reuses() {
    let project = InlineTestProject::with_language(Language::JavaScript)
        .file(
            "app.js",
            "function target(x) { return x; }\nfunction run() { return target(1); }\n",
        )
        .with_git()
        .build();
    let mut harness = PersistedPolicyHarness::from_project(project);
    harness.options = harness.options.clone().with_diff_base("HEAD".to_owned());
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_active_models_only(models());
    let model_input = activation(snapshot, SemanticModelOverlayStatus::NoModels);
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("policies/reuse.rqlp"),
        r#"(policy :schema-version 1 :id "test.discovery-reuse" :name "Discovery reuse" :message "Target" :severity warning :analysis (analysis :type assertion (bind :name calls :query (rql :schema-version 1 (call-bindings (call-shape (call :callee "target"))))) (group :name by-call :by (calls.id) (aggregate :name violations :op count)) (assert :group by-call :value violations :cardinality (exactly 0))))"#,
    );
    let first = harness.evaluate(std::slice::from_ref(&input), Some(model_input.clone()));
    assert_eq!(
        first.incremental().unwrap().base(),
        IncrementalBaseState::Evaluated
    );
    let declared = brokk_bifrost_analysis::test_support::discovery_declaring(
        "javascript",
        &["example"],
        |_| Vec::new(),
    );
    harness
        .workspace
        .retain_dependency_discovery_evidence(&[Language::JavaScript], &declared);
    // #18441 tracks this known same-tree aggregate discovery gap.
    let second = harness.evaluate(std::slice::from_ref(&input), Some(model_input));
    assert_eq!(
        second.incremental().unwrap().base(),
        IncrementalBaseState::Reused
    );
}

#[test]
fn discovery_republication_invalidates_persisted_call_bindings() {
    use brokk_bifrost_analysis::analyzer::read_ledger::{
        FactSubject, LookupKind, LookupQuestion, WorkspaceFactFamily,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome;

    for (language, path, source) in [
        (
            Language::Python,
            "app.py",
            "def target(x):\n    return x\n\ndef run():\n    return target(1)\n",
        ),
        (
            Language::JavaScript,
            "app.js",
            "function target(x) { return x; }\nfunction run() { return target(1); }\n",
        ),
        (
            Language::TypeScript,
            "app.ts",
            "function target(x: number) { return x; }\nfunction run() { return target(1); }\n",
        ),
    ] {
        for initially_declared in [false, true] {
            let project = InlineTestProject::with_language(language)
                .file(path, source)
                .with_git()
                .build();
            let harness = PersistedPolicyHarness::from_project(project);
            let snapshot = ActiveSemanticModelSnapshot::for_test_with_active_models_only(models());
            let model_input =
                activation(Arc::clone(&snapshot), SemanticModelOverlayStatus::NoModels);
            let policy_source = r#"(policy :schema-version 1 :id "test.discovery-reuse" :name "Discovery reuse" :message "Target" :severity warning :analysis (analysis :type assertion (bind :name calls :query (rql :schema-version 1 (call-bindings (call-shape (call :callee "target"))))) (group :name by-call :by (calls.id) (aggregate :name violations :op count)) (assert :group by-call :value violations :cardinality (exactly 0))))"#;
            let input = PolicyEvaluationInput::embedded(
                PolicySourceIdentity::new("policies/reuse.rqlp"),
                policy_source,
            );
            let declared = brokk_bifrost_analysis::test_support::discovery_declaring(
                language.config_label(),
                &["example"],
                |_| Vec::new(),
            );
            if initially_declared {
                harness
                    .workspace
                    .retain_dependency_discovery_evidence(&[language], &declared);
            } else {
                assert!(
                    harness
                        .workspace
                        .analyzer()
                        .peek_dependency_discovery_evidence(language)
                        .is_none()
                );
            }
            let (cold, _) =
                harness.twice_reusing(std::slice::from_ref(&input), Some(model_input.clone()));
            assert!(!cold.report().runs()[0].findings().is_empty());
            let (_, unit, _) = harness.unit_for(&cold, &snapshot, policy_source, language, path);
            assert!(unit.reads().iter().any(|key| matches!(key, ReadKey::Lookup {
                kind: LookupKind::WorkspaceFact,
                question: LookupQuestion::WorkspaceFact { family: WorkspaceFactFamily::UnitDependencyDiscoveryEvidence, language: found, subject: FactSubject::Whole }, ..
            } if *found == language)), "missing {language:?} discovery receipt");
            let next = if initially_declared {
                DependencyDiscoveryOutcome::complete(Vec::new())
            } else {
                declared
            };
            harness
                .workspace
                .retain_dependency_discovery_evidence(&[language], &next);
            let changed = harness.evaluate(std::slice::from_ref(&input), Some(model_input.clone()));
            let run = &changed.incremental().unwrap().policies()[0];
            assert_eq!(run.units_reused, 0, "{language:?}: {run:?}");
            assert!(run.units_recomputed > 0, "{language:?}: {run:?}");
            let _scope = AnalyzerQueryScope::with_semantic_model_input(
                harness.workspace.analyzer(),
                model_input,
            );
            let fresh = evaluate_policy_inputs_with_analyzer(
                harness.project.root(),
                std::slice::from_ref(&input),
                &harness.workspace,
                &harness.flow,
                &harness.options.clone().with_incremental(false),
                None,
                &harness.budget,
            )
            .unwrap();
            assert_eq!(
                changed.report().runs()[0].findings(),
                fresh.report().runs()[0].findings()
            );
            assert_eq!(
                changed.report().runs()[0].completion(),
                fresh.report().runs()[0].completion()
            );
        }
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#16852: active models without an overlay recorded incompatible model keys and never reused a complete policy unit"
)]
fn active_models_without_overlay_reuse() {
    let harness = PersistedPolicyHarness::new();
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_active_models_only(models());
    let input = policy_input();
    let (cold, warm) = harness.twice_reusing(
        std::slice::from_ref(&input),
        Some(activation(
            Arc::clone(&snapshot),
            SemanticModelOverlayStatus::NoModels,
        )),
    );
    assert!(!cold.report().runs()[0].findings().is_empty());
    assert_eq!(
        cold.report().runs()[0].findings(),
        warm.report().runs()[0].findings()
    );
    let (_, unit, head) = harness.unit(&cold, &snapshot);
    let keys = unit
        .reads()
        .iter()
        .filter_map(|read| match read {
            ReadKey::Models(digest) => Some(*digest),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(keys, vec![head]);
}

#[test]
fn same_models_with_new_overlay_recompute() {
    let harness = PersistedPolicyHarness::new();
    let active = models();
    let absent = ActiveSemanticModelSnapshot::for_test_with_active_models_only(Arc::clone(&active));
    let overlay = Arc::new(
        SemanticModelOverlay::build(
            harness.workspace.analyzer(),
            &active,
            &CancellationToken::default(),
            u64::MAX,
            &harness.budget,
        )
        .unwrap(),
    );
    assert_eq!(
        overlay.active_model_set_hash(),
        active.active_model_set_hash()
    );
    let present = ActiveSemanticModelSnapshot::for_test_with_active_models(active, overlay);
    let without_overlay = WorkspaceUnitInputs::of(&harness.workspace, Some(&absent), None);
    let with_overlay = WorkspaceUnitInputs::of(&harness.workspace, Some(&present), None);
    assert_ne!(without_overlay.models(), with_overlay.models());
    let input = policy_input();
    let cold = harness.evaluate(
        std::slice::from_ref(&input),
        Some(activation(absent, SemanticModelOverlayStatus::NoModels)),
    );
    assert!(cold.report().runs()[0].completion().is_complete());
    assert!(!cold.report().runs()[0].findings().is_empty());
    let changed = harness.evaluate(
        std::slice::from_ref(&input),
        Some(activation(present, SemanticModelOverlayStatus::Ready)),
    );
    assert!(changed.report().runs()[0].completion().is_complete());
    assert!(!changed.report().runs()[0].findings().is_empty());
    let run = &changed.incremental().unwrap().policies()[0];
    assert_eq!(run.units_reused, 0, "{run:?}");
    assert!(run.units_recomputed > 0, "{run:?}");
}

#[test]
fn conflicting_persisted_model_reads_fail_closed() {
    let harness = PersistedPolicyHarness::new();
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_active_models_only(models());
    let models = activation(Arc::clone(&snapshot), SemanticModelOverlayStatus::NoModels);
    let input = policy_input();
    let cold = harness.evaluate(std::slice::from_ref(&input), Some(models.clone()));
    assert!(cold.report().runs()[0].completion().is_complete());
    let (key, unit, _) = harness.unit(&cold, &snapshot);
    let snapshots = unit.snapshots().to_vec();
    let mode = unit.budget_mode();
    let (product, mut reads) = unit.into_product_and_reads();
    let wrong = harness.workspace.analyzer().model_set_digest(None);
    assert!(
        reads
            .iter()
            .any(|read| matches!(read, ReadKey::Models(digest) if *digest != wrong))
    );
    reads.push(ReadKey::Models(wrong));
    let variant = harness
        .workspace
        .analyzer()
        .selected_parse_variant(&harness.project.file("Example.java"))
        .unwrap();
    let mut store = PersistedPolicyUnitStore::new(Arc::clone(harness.workspace.store().unwrap()));
    store.publish(PolicyUnit::new(
        key,
        Some(variant),
        product,
        reads,
        mode,
        snapshots,
    ));
    assert_eq!(store.flush().unwrap(), 1);
    let (_, stored, head) = harness.unit(&cold, &snapshot);
    assert!(stored.reads().contains(&ReadKey::Models(head)));
    assert!(stored.reads().contains(&ReadKey::Models(wrong)));
    let warm = harness.evaluate(std::slice::from_ref(&input), Some(models));
    assert!(warm.report().runs()[0].completion().is_complete());
    assert!(!warm.report().runs()[0].findings().is_empty());
    let review = &warm.incremental().unwrap().policies()[0];
    assert_eq!(review.units_reused, 0, "{review:?}");
    assert!(review.units_recomputed > 0, "{review:?}");
}

#[test]
fn declared_python_boundary_recomputes_when_discovery_is_empty() {
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "app.py",
            "import example\n\ndef run():\n    return example.fetch(1)\n",
        )
        .with_git()
        .build();
    let harness = PersistedPolicyHarness::from_project(project);
    let snapshot = ActiveSemanticModelSnapshot::for_test_with_active_models_only(models());
    let model_input = activation(snapshot, SemanticModelOverlayStatus::NoModels);
    let input = PolicyEvaluationInput::embedded(
        PolicySourceIdentity::new("policies/boundary.rqlp"),
        r#"(policy :schema-version 1 :id "test.boundary" :name "Boundary" :message "Boundary" :severity warning :analysis (analysis :type assertion (bind :name calls :query (rql :schema-version 1 (candidates-of :boundary external_declared_unindexed (occurrences-in :role member_position (identifier :text/regex "^fetch$"))))) (group :name by-call :by (calls.id) (aggregate :name violations :op count)) (assert :group by-call :value violations :cardinality (exactly 0))))"#,
    );
    let declared =
        brokk_bifrost_analysis::test_support::discovery_declaring("python", &["example"], |_| {
            Vec::new()
        });
    harness
        .workspace
        .retain_dependency_discovery_evidence(&[Language::Python], &declared);
    let cold = harness.evaluate(std::slice::from_ref(&input), Some(model_input.clone()));
    let warm = harness.evaluate(std::slice::from_ref(&input), Some(model_input.clone()));
    assert!(cold.report().runs()[0].completion().is_complete());
    assert_eq!(cold.report().runs()[0].findings().len(), 1);
    let warm_run = &warm.incremental().unwrap().policies()[0];
    assert!(warm_run.units_reused > 0, "{warm_run:?}");
    assert_eq!(warm_run.units_recomputed, 0, "{warm_run:?}");
    assert_eq!(warm_run.units_unbounded, 0, "{warm_run:?}");
    harness.workspace.retain_dependency_discovery_evidence(
        &[Language::Python],
        &brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome::complete(
            Vec::new(),
        ),
    );
    let changed = harness.evaluate(std::slice::from_ref(&input), Some(model_input.clone()));
    let _scope =
        AnalyzerQueryScope::with_semantic_model_input(harness.workspace.analyzer(), model_input);
    let fresh = evaluate_policy_inputs_with_analyzer(
        harness.project.root(),
        std::slice::from_ref(&input),
        &harness.workspace,
        &harness.flow,
        &harness.options.clone().with_incremental(false),
        None,
        &harness.budget,
    )
    .unwrap();
    assert!(changed.report().runs()[0].completion().is_complete());
    assert!(fresh.report().runs()[0].completion().is_complete());
    assert!(changed.report().runs()[0].findings().is_empty());
    let changed_run = &changed.incremental().unwrap().policies()[0];
    assert_eq!(changed_run.units_reused, 0, "{changed_run:?}");
    assert!(changed_run.units_recomputed > 0, "{changed_run:?}");
    assert_eq!(
        changed.report().runs()[0].findings(),
        fresh.report().runs()[0].findings()
    );
}
