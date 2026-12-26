//! Controlled resolved library target through the real composition provider.

use super::*;

#[test]
fn possible_summary_binding_wins_a_locator_collision() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        SemanticLanguage, StableDigest, UnmaterializedExternalTarget,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::UnmaterializedExternalSummaryCallShapeBinding;
    let target = UnmaterializedExternalTarget::new_modeled(
        "Foo",
        "bar",
        SemanticLanguage::Standard(Language::Ruby),
        1,
        true,
    )
    .unwrap();
    let exact = UnmaterializedExternalSummaryCallShapeBinding {
        actual_locator: target.locator().clone(),
        formal_locator: target.locator().clone(),
        actual_to_formal: None,
        receiver_binds_first_formal: false,
        model_id: "test#summary".into(),
        content: StableDigest::from_array([0; 32]),
        contract_version: 1,
        covers_overrides: false,
        possible_runtime_target: false,
    };
    for possible_first in [false, true] {
        let mut possible = exact.clone();
        possible.possible_runtime_target = true;
        let mut bindings = if possible_first {
            vec![("possible", possible), ("exact", exact.clone())]
        } else {
            vec![("exact", exact.clone()), ("possible", possible)]
        };
        brokk_bifrost_analysis::analyzer::store::active_models::dedup_call_shape_bindings(
            &mut bindings,
        )
        .unwrap();
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].0, "possible");
        assert!(bindings[0].1.possible_runtime_target);
    }
}

#[test]
fn selected_library_summary_yields_only_to_resolver_proven_exact_pop() {
    selected_library_summary_cases(&["ordinary", "exact", "exact-tainted", "unknown"]);
}

#[test]
#[hardwon(
    "#22050: (review round 5) a proven authored transfer on a possible target created a proven composition path"
)]
fn possible_proven_summary_remains_unproven_in_composition_path() {
    selected_library_summary_cases(&["possible"]);
}

#[test]
fn selected_library_summary_keeps_refused_call_ordinary() {
    selected_library_summary_cases(&[
        "unproven",
        "changed-shape",
        "open",
        "ambiguous-outcome",
        "unsupported-outcome",
    ]);
}

fn selected_library_summary_cases(cases: &[&str]) {
    use super::super::with_composition_taint_engine_for_test;
    use crate::registry::test_registry_for_workspace;
    use crate::taint_compose_provider::{CompositionMemo, PolicyCompositionProvider};
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort;
    use brokk_bifrost_analysis::analyzer::semantic::*;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelActivationEvidence, UnmaterializedExternalSummaryCallShapeBinding,
    };
    use brokk_bifrost_flow::dataflow::*;
    use brokk_bifrost_flow::taint::compose::{
        ClosedCallTransfer, CompositionBudget, CompositionProvider, compose_taint_batch,
    };
    use brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryShapeAuthority;

    for (argument, case) in ["", "0"]
        .into_iter()
        .flat_map(|argument| cases.iter().copied().map(move |case| (argument, case)))
    {
        let exact = !matches!(case, "ordinary" | "possible");
        let source = if case == "exact-tainted" {
            format!(
                "def observe(value):\n    pass\n\ndef run(param):\n    values = [param, param]\n    result = values.pop({argument})\n    observe(result)\n"
            )
        } else if exact {
            format!(
                "def observe(value):\n    pass\n\ndef run(param):\n    values = ['clean', 'clean']\n    result = values.pop({argument})\n    observe(result)\n"
            )
        } else {
            format!(
                "def observe(value):\n    pass\n\ndef run(values):\n    result = values.pop({argument})\n    observe(result)\n"
            )
        };
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let cancellation = CancellationToken::default();
        let mut semantic_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("app.py"),
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let row = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
            .unwrap();
        let root = artifact.procedure_handle(row.id()).unwrap();
        let site = root.semantics().call_sites().first().unwrap();
        assert_eq!(root.semantics().certified_call(site.id).is_some(), exact);
        let call = root.call_site_handle(site.id).unwrap();
        let evidence = SemanticModelActivationEvidence {
            authored_block: None,
            language: "python".into(),
            ecosystem: "python".into(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            verified_raw_artifacts: Vec::new(),
            production_input_digest: None,
        };
        let target = UnmaterializedExternalTarget::new_modeled(
            "builtins.list",
            "pop",
            SemanticLanguage::Standard(Language::Python),
            u32::try_from(site.arguments.len()).unwrap(),
            true,
        )
        .unwrap()
        .with_python_formal_shape_for_test(evidence, 1, 0)
        .with_python_mapping_for_test(Some(
            (0..u32::try_from(site.arguments.len()).unwrap()).collect(),
        ))
        .with_call_arguments(site.arguments.as_ref());
        let kind = DispatchBoundaryKind::External(Some(target.locator().clone()));
        let provenance = OracleRelationArena::new(
            OracleRelationOwner::Dispatch(call.clone()),
            vec![
                OracleRelationRecord::dispatch_boundary(
                    kind.clone(),
                    [root.evidence_handle(site.evidence).unwrap()],
                    OracleLimits::default(),
                )
                .unwrap(),
            ],
            OracleLimits::default(),
        )
        .unwrap()
        .handle(OracleRelationId::new(0))
        .unwrap();
        let boundary = DispatchBoundary {
            kind: kind.clone(),
            executed_external_target: None,
            from_import_boundary: false,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_external_target: Some(target.clone()),
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            partial_cause: None,
            provenance: vec![provenance].into_boxed_slice(),
        };
        let origin = ExternalSummaryOrigin::new(
            ExternalSummaryModelId::new("test.pop").unwrap(),
            ExternalSummaryContentHash::hash_bytes(b"pop"),
            1,
            true,
        )
        .unwrap();
        let formal_locator = target.formal_summary_locator(1);
        let internal = ExternalSummaryTarget::internal_summary_locator(
            &formal_locator,
            origin.model().as_str(),
        )
        .unwrap();
        let root_key = root.artifact().key();
        let artifact_key = SemanticArtifactKey::new(
            internal.mount(),
            internal.path().clone(),
            internal.language(),
            root_key.revision(),
            root_key.adapter().clone(),
            root_key.ir_version(),
            root_key.configuration(),
            root_key.dependencies(),
        );
        let schema = SummarySchemaVersion::CURRENT;
        let semantics = SummarySemanticsVersion::hash_bytes(b"test");
        let context = SummaryContextKey::hash_bytes(b"test");
        let behavior = SummaryBehaviorKey::hash_bytes(b"test");
        let identity = ProcedureSummaryIdentity::new(
            artifact_key,
            internal.declaration().clone(),
            schema,
            semantics,
            context,
            behavior,
            SummaryOrigin::External(origin.clone()),
        );
        let transfer = SummaryTransfer::try_new(
            SummaryPort::Receiver,
            SummaryExit::try_new(SummaryExitKind::Normal, SummaryPort::NormalReturn).unwrap(),
            SummaryEvidence::proven_complete(),
        )
        .unwrap();
        let coverage = [SummaryDimension::ValueTransfer, SummaryDimension::Effect]
            .into_iter()
            .map(|dimension| {
                SummaryDimensionClaim::new(dimension, SummaryDimensionStatus::Complete).unwrap()
            })
            .collect();
        let summary = SemanticProcedureSummary::try_new_with_coverage(
            ProcedureSummaryKey::try_new(identity, &[], None).unwrap(),
            vec![transfer],
            vec![],
            vec![],
            SummaryCompleteness::Complete,
            coverage,
        )
        .unwrap();
        let binding = UnmaterializedExternalSummaryCallShapeBinding {
            actual_locator: target.locator().clone(),
            formal_locator,
            actual_to_formal: Some((0..u32::try_from(site.arguments.len()).unwrap()).collect()),
            receiver_binds_first_formal: false,
            model_id: origin.model().as_str().into(),
            content: origin.content().digest(),
            contract_version: 1,
            covers_overrides: true,
            possible_runtime_target: case == "possible",
        };
        let compatibility = ExternalSummaryCompatibilityKey::new(
            schema,
            semantics,
            context,
            behavior,
            root_key.dependencies(),
            UnmodeledCallBehavior::RequireModel,
        );
        let models = ExternalSemanticSummarySet::try_new_with_call_authorized_unmaterialized_bindings(
            vec![],
            vec![summary],
            vec![brokk_bifrost_flow_api::dataflow::reusable_summary::CallAuthorizedUnmaterializedSummaryBinding::for_call(&call, brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryCallSlot::Declared, binding)],
            compatibility,
        )
        .unwrap();
        assert_eq!(
            models
                .summary_for_call_boundary(&call, &kind)
                .unwrap()
                .1
                .authority,
            if case == "possible" {
                ExternalSummaryShapeAuthority::PossibleRuntimeTarget
            } else {
                ExternalSummaryShapeAuthority::ResolverValidated
            }
        );
        let expected_summary = models
            .summary_for_call_boundary(&call, &kind)
            .unwrap()
            .0
            .key()
            .clone();
        // Same selected summary in every arm; only dispatch proof/shape changes.
        let mut actual_boundary = boundary;
        if matches!(case, "unproven" | "possible") {
            actual_boundary.proof = ProofStatus::Unproven("test unresolved target".into());
        }
        if case == "changed-shape" {
            actual_boundary
                .unmaterialized_external_target
                .as_mut()
                .unwrap()
                .resolver_owned_call_shape = false;
        }
        let dispatch = DispatchResult::new(
            &call,
            vec![],
            vec![actual_boundary],
            if matches!(case, "unproven" | "open" | "possible") {
                CandidateCoverage::Open
            } else {
                CandidateCoverage::Exhaustive
            },
            OracleLimits::default(),
        )
        .unwrap();
        let dispatch = match case {
            "unproven" | "open" | "possible" => SemanticOutcome::Unproven {
                partial: dispatch,
                work: SemanticWork::default(),
            },
            "unknown" => SemanticOutcome::Unknown {
                partial: Some(dispatch),
                work: SemanticWork::default(),
            },
            "ambiguous-outcome" => SemanticOutcome::Ambiguous {
                candidates: dispatch,
                work: SemanticWork::default(),
            },
            "unsupported-outcome" => SemanticOutcome::Unsupported {
                capability: SemanticCapability::Calls,
                partial: Some(dispatch),
                work: SemanticWork::default(),
            },
            _ => SemanticOutcome::Complete {
                value: dispatch,
                work: SemanticWork::default(),
            },
        };
        // Policy source/sink are authored observations, not substitutes for the
        // library summary. Keep the return-source and same-site receiver-sink
        // positive controls as separate runs using this same setup.
        let policy_text = if case == "exact-tainted" {
            r#"(policy :schema-version 1 :id "test.selected-pop" :name "selected pop" :message "observed" :severity warning
          :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled paranoid)
            :sources (endpoint-set :entries [(source :id input :display-name "parameter" :categories [input.test] :selector (rql :schema-version 1 (language python (parameter :name "param"))) :bind matched-value :labels [untrusted])])
            :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.test] :selector (rql :schema-version 1 (language python (call :callee (name "observe")))) :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#
        } else {
            r#"(policy :schema-version 1 :id "test.selected-pop" :name "selected pop" :message "observed" :severity warning
          :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled paranoid)
            :sources (endpoint-set :entries [(source :id input :display-name "receiver" :categories [input.test] :selector (rql :schema-version 1 (language python (call :callee (name "pop")))) :bind receiver :labels [untrusted])])
            :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.test] :selector (rql :schema-version 1 (language python (call :callee (name "observe")))) :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#
        };
        let mut registry = test_registry_for_workspace(project.root());
        let policy = registry
            .register_policy_bytes(
                PolicySourceIdentity::new("test:selected-pop.rqlp"),
                policy_text.as_bytes(),
            )
            .unwrap();
        let spec = policy.resolved_taint().unwrap();
        let state = brokk_bifrost_flow::FlowWorkspaceState::default();
        let compilation = with_composition_taint_engine_for_test(|| {
            TaintPolicyCompiler::new(
                &workspace,
                &state,
                None,
                CodeQueryExecutionLimits::default(),
                64,
                &cancellation,
            )
            .compile(policy, spec, None)
        })
        .unwrap_or_else(|failure| panic!("{:?}", failure.error));
        let TaintPolicyCompilation::Plans { roots, .. } = compilation else {
            panic!("expected plans")
        };
        let [policy_root] = roots.as_slice() else {
            panic!("expected one policy root")
        };
        assert_eq!(policy_root.engine, TaintEngine::Composition);
        let plan = policy_root.plan.analysis();
        let cache = DiscoveryMaterializationCache::default();
        let memo = CompositionMemo::default();
        let provider = PolicyCompositionProvider::new(
            &workspace,
            SemanticExecutionBudget::new(usize::MAX),
            &cache,
            plan,
            &policy_root.external_models,
            64,
            super::super::FrontierEndpointBinder::new(
                TaintPolicyCompiler::new(
                    &workspace,
                    &state,
                    None,
                    CodeQueryExecutionLimits::default(),
                    64,
                    &cancellation,
                ),
                policy,
                spec,
                plan.universe().clone(),
            ),
            &memo,
        )
        .with_test_call_inputs(call.durable_key(), dispatch, models);
        let outcome = compose_taint_batch(
            plan,
            &provider,
            CompositionBudget {
                max_procedures: 64,
                max_hops: 4096,
                max_callers_per_procedure: 64,
            },
            &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
        )
        .unwrap();
        assert!(
            provider.failure().is_none(),
            "provider failed: {:?}",
            provider.failure()
        );
        assert_eq!(
            outcome.report.findings().len(),
            usize::from(!matches!(case, "exact" | "unknown")),
            "{argument:?} {case}: {outcome:#?}"
        );
        if case == "exact-tainted" {
            let finding = &outcome.report.findings()[0];
            assert!(
                finding
                    .origins()
                    .evidence()
                    .iter()
                    .flat_map(|origin| origin.witnesses())
                    .any(|witness| {
                        witness
                            .steps()
                            .iter()
                            .any(|step| step.origin() == Some(&call))
                            && witness
                                .steps()
                                .iter()
                                .all(|step| step.summary() != Some(&expected_summary))
                    }),
                "scalar exact pop must have a real witness through that call without the selected coarse summary: {finding:#?}"
            );
        }
        if matches!(case, "ordinary" | "possible") {
            let (_, selected) = provider
                .dispatch(
                    &call.durable_key(),
                    &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                )
                .unwrap();
            let selected = selected.expect("ordinary call selects the actual library summary");
            assert_eq!(selected.summary.as_ref(), Some(&expected_summary));
            assert!(selected.transfers.iter().any(|transfer| {
                matches!(transfer.actual, PartialFlowPort::CallReceiver { .. })
                    && matches!(transfer.output, PartialFlowPort::CallResult { .. })
            }));
            if case == "possible" {
                assert!(
                    selected.transfers.iter().all(|transfer| !transfer.proven),
                    "possible summary transfer must not prove a hop"
                );
                assert!(!outcome.report.findings()[0].is_proven(), "{outcome:#?}");
            }
        } else {
            let flows = provider
                .partial_flows(
                    &root.durable_key(),
                    &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                )
                .unwrap();
            let decision = provider
                .resolve_closed_call(
                    &call.durable_key(),
                    &flows,
                    &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                )
                .unwrap();
            if matches!(case, "exact" | "exact-tainted" | "unknown") {
                assert!(matches!(decision.transfer, ClosedCallTransfer::Exact(_)));
                if case != "unknown" {
                    let model = decision
                        .model
                        .as_ref()
                        .expect("the selected model remains available to ordinary member paths");
                    assert_eq!(model.summary.as_ref(), Some(&expected_summary));
                }
            } else {
                assert!(
                    matches!(decision.transfer, ClosedCallTransfer::Ordinary),
                    "{case} must keep the ordinary path: {decision:?}"
                );
            }
        }
    }
}
// Test-only resolver and summary for a reached ordinary call in a certified procedure.
#[test]
fn selected_ordinary_heap_write_survives_a_certified_list_call() {
    let baseline = ordinary_heap_write_case(true, None, false);
    let certified = ordinary_heap_write_case(false, None, false);
    assert_eq!(
        baseline, certified,
        "unrelated certified calls must preserve ordinary writeback result, quality, and witness availability"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScalarWriteCase {
    Tainted,
    CleanOtherSlot,
    CleanOtherWitness,
    PriorOverwrite,
    OverwriteWitness,
}

#[test]
fn certified_scalar_then_modeled_writeback_reaches_field_sink() {
    ordinary_heap_write_case(false, Some(ScalarWriteCase::Tainted), false);
}

#[test]
fn certified_scalar_tainted_path_control() {
    ordinary_heap_write_case(false, Some(ScalarWriteCase::Tainted), true);
}

#[test]
fn certified_clean_other_slot_has_no_reported_modeled_flow() {
    ordinary_heap_write_case(false, Some(ScalarWriteCase::CleanOtherSlot), false);
}

#[test]
fn certified_other_slot_source_reaches_modeled_writeback() {
    ordinary_heap_write_case(false, Some(ScalarWriteCase::CleanOtherWitness), false);
}

#[test]
fn certified_scalar_other_slot_path_control() {
    ordinary_heap_write_case(false, Some(ScalarWriteCase::CleanOtherWitness), true);
}

#[test]
fn certified_prior_overwrite_has_no_reported_modeled_flow() {
    ordinary_heap_write_case(false, Some(ScalarWriteCase::PriorOverwrite), false);
}

#[test]
fn certified_overwrite_source_reaches_modeled_writeback() {
    ordinary_heap_write_case(false, Some(ScalarWriteCase::OverwriteWitness), false);
}

#[test]
fn certified_scalar_overwrite_path_control() {
    ordinary_heap_write_case(false, Some(ScalarWriteCase::OverwriteWitness), true);
}

fn ordinary_heap_write_case(
    no_cert: bool,
    scalar: Option<ScalarWriteCase>,
    scalar_sink: bool,
) -> impl std::fmt::Debug + PartialEq {
    use super::super::with_composition_taint_engine_for_test;
    use crate::registry::test_registry_for_workspace;
    use crate::taint_compose_provider::{CompositionMemo, PolicyCompositionProvider};
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::{HeapSelector, PartialFlowPort};
    use brokk_bifrost_analysis::analyzer::semantic::*;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelActivationEvidence, UnmaterializedExternalSummaryCallShapeBinding,
    };
    use brokk_bifrost_flow::dataflow::*;
    use brokk_bifrost_flow::taint::compose::{
        ClosedCallTransfer, CompositionBudget, CompositionProvider, Hop, InteriorObservation,
        InteriorSeed, InteriorTarget, compose_taint_batch, test_path_observer,
    };
    use brokk_bifrost_flow::value_flow::{ValueFlowPlanLimits, caller_storage_locations};
    use brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryShapeAuthority;

    let source = if scalar == Some(ScalarWriteCase::Tainted) {
        "def observe(value):\n    pass\n\ndef run(param, other):\n    values = []\n    values.append(param)\n    values.append(other)\n    removed = values.pop(0)\n    box = ['clean']\n    box.deposit(removed)\n    selected = box[0]\n    observe(selected)\n"
    } else if matches!(
        scalar,
        Some(ScalarWriteCase::CleanOtherSlot | ScalarWriteCase::CleanOtherWitness)
    ) {
        "def observe(value):\n    pass\n\ndef run(param, other):\n    values = []\n    values.append(param)\n    values.append(other)\n    removed = values.pop()\n    box = ['clean']\n    box.deposit(removed)\n    selected = box[0]\n    observe(selected)\n"
    } else if matches!(
        scalar,
        Some(ScalarWriteCase::PriorOverwrite | ScalarWriteCase::OverwriteWitness)
    ) {
        "def observe(value):\n    pass\n\ndef run(param, other):\n    values = []\n    values.append(param)\n    values[0] = other\n    removed = values.pop()\n    box = ['clean']\n    box.deposit(removed)\n    selected = box[0]\n    observe(selected)\n"
    } else if no_cert {
        "def observe(value):\n    pass\n\ndef run(param):\n    box = ['clean']\n    box.deposit(param)\n    selected = box[0]\n    observe(selected)\n"
    } else {
        "def observe(value):\n    pass\n\ndef run(param):\n    values = []\n    values.append('clean')\n    removed = values.pop()\n    box = ['clean']\n    box.deposit(param)\n    selected = box[0]\n    observe(selected)\n"
    };
    let source = if scalar.is_some() {
        let other_source = matches!(
            scalar,
            Some(ScalarWriteCase::CleanOtherWitness | ScalarWriteCase::OverwriteWitness)
        );
        let entry = if other_source {
            "def run():\n    marked = mark()\n    param = 'fixed'\n    other = marked\n"
        } else {
            "def run():\n    marked = mark()\n    param = marked\n    other = 'fixed'\n"
        };
        let source = source
            .replacen(
                "def observe(value):",
                "def mark():\n    return 'marked'\n\ndef scalar_observe(value):\n    pass\n\ndef observe(value):",
                1,
            )
            .replacen("def run(param, other):\n", entry, 1)
            .replacen(
                "    box = ['clean']\n",
                "    scalar_observe(removed)\n    box = ['clean']\n",
                1,
            );
        if scalar == Some(ScalarWriteCase::OverwriteWitness) {
            source.replacen("values[0] = other", "values[0] = marked", 1)
        } else if other_source {
            source.replacen("values.append(other)", "values.append(marked)", 1)
        } else {
            source.replacen("values.append(param)", "values.append(marked)", 1)
        }
    } else {
        source.to_owned()
    };
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let cancellation = CancellationToken::default();
    let mut semantic_budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("app.py"),
            &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    let row = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
        .unwrap();
    let root = artifact.procedure_handle(row.id()).unwrap();
    assert_eq!(
        root.semantics().certified_calls().len(),
        if no_cert {
            0
        } else if matches!(
            scalar,
            Some(
                ScalarWriteCase::Tainted
                    | ScalarWriteCase::CleanOtherSlot
                    | ScalarWriteCase::CleanOtherWitness
            )
        ) {
            3
        } else {
            2
        },
        "the stage's real append and pop calls must be certified"
    );
    // Controlled single unresolved arms are admitted by the existing exact
    // certificate contract. They are not named builtin resolution proofs and
    // carry no synthesized list summary.
    let mut list_inputs = Vec::new();
    let mut append_keys = Vec::new();
    let mut pop_key = None;
    if scalar.is_some() {
        for site in root.semantics().call_sites() {
            let Some(cert) = root.semantics().certified_call(site.id) else {
                continue;
            };
            let handle = root
                .call_site_handle(site.id)
                .expect("certified call handle");
            let kind = DispatchBoundaryKind::Unresolved;
            let provenance = OracleRelationArena::new(
                OracleRelationOwner::Dispatch(handle.clone()),
                vec![
                    OracleRelationRecord::dispatch_boundary(
                        kind.clone(),
                        [root.evidence_handle(site.evidence).unwrap()],
                        OracleLimits::default(),
                    )
                    .unwrap(),
                ],
                OracleLimits::default(),
            )
            .unwrap()
            .handle(OracleRelationId::new(0))
            .unwrap();
            let boundary = DispatchBoundary {
                kind,
                executed_external_target: None,
                from_import_boundary: false,
                external_callee_identity: None,
                exact_external_target: None,
                unmaterialized_external_target: None,
                proof: ProofStatus::Unproven("controlled unresolved arm".into()),
                completeness: EvidenceCompleteness::Partial("controlled unresolved arm".into()),
                partial_cause: None,
                provenance: vec![provenance].into_boxed_slice(),
            };
            let dispatch = DispatchResult::new(
                &handle,
                vec![],
                vec![boundary],
                CandidateCoverage::Open,
                OracleLimits::default(),
            )
            .unwrap();
            let key = handle.durable_key();
            match cert.form() {
                brokk_bifrost_analysis::analyzer::semantic::ir::ClosedCallTransferForm::StoreArgument { slot } => append_keys.push((slot, key.clone())),
                brokk_bifrost_analysis::analyzer::semantic::ir::ClosedCallTransferForm::RemoveSlot { slot, .. } => {
                    assert!(pop_key.replace((slot, key.clone())).is_none());
                }
            }
            list_inputs.push((
                key,
                SemanticOutcome::Unproven {
                    partial: dispatch,
                    work: SemanticWork::default(),
                },
            ));
        }
    }
    let site = root
        .semantics()
        .call_sites()
        .iter()
        .find(|site| {
            site.receiver.is_some()
                && site.arguments.len() == 1
                && root.semantics().certified_call(site.id).is_none()
        })
        .expect("ordinary deposit");
    assert!(root.semantics().certified_call(site.id).is_none());
    let call = root.call_site_handle(site.id).unwrap();
    let snapshot = workspace
        .semantic_oracle_provider()
        .procedure_relations(
            &root,
            &OracleCallContext::empty(),
            &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .expect("real caller relations");
    let actual = CallArgumentEndpoint::Value(root.value_handle(site.receiver.unwrap()).unwrap());
    let projected = caller_storage_locations(&actual, &snapshot, ValueFlowPlanLimits::default());
    assert!(
        projected.complete && !projected.locations.is_empty(),
        "caller storage must be real and complete: {projected:?}"
    );
    let evidence = SemanticModelActivationEvidence {
        authored_block: None,
        language: "python".into(),
        ecosystem: "python".into(),
        package: None,
        module: None,
        toolchain: None,
        target: None,
        configuration: None,
        verified_raw_artifacts: Vec::new(),
        production_input_digest: None,
    };
    let target = UnmaterializedExternalTarget::new_modeled(
        "test.Box",
        "deposit",
        SemanticLanguage::Standard(Language::Python),
        u32::try_from(site.arguments.len()).unwrap(),
        true,
    )
    .unwrap()
    .with_python_formal_shape_for_test(evidence, 1, 1)
    .with_python_mapping_for_test(Some(
        (0..u32::try_from(site.arguments.len()).unwrap()).collect(),
    ))
    .with_call_arguments(site.arguments.as_ref());
    let kind = DispatchBoundaryKind::External(Some(target.locator().clone()));
    let provenance = OracleRelationArena::new(
        OracleRelationOwner::Dispatch(call.clone()),
        vec![
            OracleRelationRecord::dispatch_boundary(
                kind.clone(),
                [root.evidence_handle(site.evidence).unwrap()],
                OracleLimits::default(),
            )
            .unwrap(),
        ],
        OracleLimits::default(),
    )
    .unwrap()
    .handle(OracleRelationId::new(0))
    .unwrap();
    let boundary = DispatchBoundary {
        kind: kind.clone(),
        executed_external_target: None,
        from_import_boundary: false,
        external_callee_identity: None,
        exact_external_target: None,
        unmaterialized_external_target: Some(target.clone()),
        proof: ProofStatus::Proven,
        completeness: EvidenceCompleteness::Complete,
        partial_cause: None,
        provenance: vec![provenance].into_boxed_slice(),
    };
    let origin = ExternalSummaryOrigin::new(
        ExternalSummaryModelId::new("test.deposit").unwrap(),
        ExternalSummaryContentHash::hash_bytes(b"deposit"),
        1,
        true,
    )
    .unwrap();
    let formal_locator = target.formal_summary_locator(1);
    let internal =
        ExternalSummaryTarget::internal_summary_locator(&formal_locator, origin.model().as_str())
            .unwrap();
    let root_key = root.artifact().key();
    let artifact_key = SemanticArtifactKey::new(
        internal.mount(),
        internal.path().clone(),
        internal.language(),
        root_key.revision(),
        root_key.adapter().clone(),
        root_key.ir_version(),
        root_key.configuration(),
        root_key.dependencies(),
    );
    let schema = SummarySchemaVersion::CURRENT;
    let semantics = SummarySemanticsVersion::hash_bytes(b"test");
    let context = SummaryContextKey::hash_bytes(b"test");
    let behavior = SummaryBehaviorKey::hash_bytes(b"test");
    let identity = ProcedureSummaryIdentity::new(
        artifact_key,
        internal.declaration().clone(),
        schema,
        semantics,
        context,
        behavior,
        SummaryOrigin::External(origin.clone()),
    );
    let transfer = SummaryTransfer::try_new(
        SummaryPort::Parameter(0),
        SummaryExit::try_new(SummaryExitKind::Normal, SummaryPort::Receiver).unwrap(),
        SummaryEvidence::proven_complete(),
    )
    .unwrap();
    let coverage = [SummaryDimension::ValueTransfer, SummaryDimension::Effect]
        .into_iter()
        .map(|dimension| {
            SummaryDimensionClaim::new(dimension, SummaryDimensionStatus::Complete).unwrap()
        })
        .collect();
    let summary = SemanticProcedureSummary::try_new_with_coverage(
        ProcedureSummaryKey::try_new(identity, &[], None).unwrap(),
        vec![transfer],
        vec![],
        vec![],
        SummaryCompleteness::Complete,
        coverage,
    )
    .unwrap();
    let binding = UnmaterializedExternalSummaryCallShapeBinding {
        actual_locator: target.locator().clone(),
        formal_locator,
        actual_to_formal: Some((0..u32::try_from(site.arguments.len()).unwrap()).collect()),
        receiver_binds_first_formal: false,
        model_id: origin.model().as_str().into(),
        content: origin.content().digest(),
        contract_version: 1,
        covers_overrides: true,
        possible_runtime_target: false,
    };
    let compatibility = ExternalSummaryCompatibilityKey::new(
        schema,
        semantics,
        context,
        behavior,
        root_key.dependencies(),
        UnmodeledCallBehavior::RequireModel,
    );
    let models = ExternalSemanticSummarySet::try_new_with_call_authorized_unmaterialized_bindings(
        vec![], vec![summary], vec![brokk_bifrost_flow_api::dataflow::reusable_summary::CallAuthorizedUnmaterializedSummaryBinding::for_call(&call, brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryCallSlot::Declared, binding)],
        compatibility,
    )
    .unwrap();
    assert_eq!(
        models
            .summary_for_call_boundary(&call, &kind)
            .unwrap()
            .1
            .authority,
        ExternalSummaryShapeAuthority::ResolverValidated
    );
    let expected_summary = models
        .summary_for_call_boundary(&call, &kind)
        .unwrap()
        .0
        .key()
        .clone();

    let dispatch = SemanticOutcome::Complete {
        value: DispatchResult::new(
            &call,
            vec![],
            vec![boundary],
            CandidateCoverage::Exhaustive,
            OracleLimits::default(),
        )
        .unwrap(),
        work: SemanticWork::default(),
    };
    let policy_text = if scalar.is_some() {
        let sink_name = if scalar_sink {
            "scalar_observe"
        } else {
            "observe"
        };
        format!(
            r#"(policy :schema-version 1 :id "test.ordinary-write" :name "ordinary write" :message "observed" :severity warning
      :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled require-model)
       :sources (endpoint-set :entries [(source :id input :display-name "input" :categories [input.test] :selector (rql :schema-version 1 (language python (call :callee (name "mark")))) :bind return-value :labels [untrusted])])
       :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.test] :selector (rql :schema-version 1 (language python (call :callee (name "{sink_name}")))) :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#
        )
    } else {
        r#"(policy :schema-version 1 :id "test.ordinary-write" :name "ordinary write" :message "observed" :severity warning
      :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled require-model)
       :sources (endpoint-set :entries [(source :id input :display-name "input" :categories [input.test] :selector (rql :schema-version 1 (language python (call :callee (name "deposit")))) :bind (argument :index 0) :labels [untrusted])])
       :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.test] :selector (rql :schema-version 1 (language python (call :callee (name "observe")))) :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#.to_owned()
    };
    let mut registry = test_registry_for_workspace(project.root());
    let policy = registry
        .register_policy_bytes(
            PolicySourceIdentity::new("test:ordinary-write.rqlp"),
            policy_text.as_bytes(),
        )
        .unwrap();
    let spec = policy.resolved_taint().unwrap();
    let state = brokk_bifrost_flow::FlowWorkspaceState::default();
    let compilation = with_composition_taint_engine_for_test(|| {
        TaintPolicyCompiler::new(
            &workspace,
            &state,
            None,
            CodeQueryExecutionLimits::default(),
            64,
            &cancellation,
        )
        .compile(policy, spec, None)
    })
    .unwrap_or_else(|failure| panic!("{:?}", failure.error));
    let TaintPolicyCompilation::Plans { roots, .. } = compilation else {
        panic!("expected plans")
    };
    let [policy_root] = roots.as_slice() else {
        panic!("expected one root")
    };
    assert_eq!(policy_root.engine, TaintEngine::Composition);
    let plan = policy_root.plan.analysis();
    let mut positive = None;
    let mut ordinary_control_reasons: Option<
        std::collections::HashSet<brokk_bifrost_flow::taint::compose::Incompleteness>,
    > = None;
    let mut legacy_report = None;
    let mut legacy_gaps = None;
    for (with_model, legacy_empty, force_ordinary) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        if (force_ordinary || legacy_empty) && !no_cert {
            continue;
        }
        if scalar_sink && with_model {
            continue;
        }
        let cache = DiscoveryMaterializationCache::default();
        let memo = CompositionMemo::default();
        let mut provider = PolicyCompositionProvider::new(
            &workspace,
            SemanticExecutionBudget::new(usize::MAX),
            &cache,
            plan,
            &policy_root.external_models,
            64,
            super::super::FrontierEndpointBinder::new(
                TaintPolicyCompiler::new(
                    &workspace,
                    &state,
                    None,
                    CodeQueryExecutionLimits::default(),
                    64,
                    &cancellation,
                ),
                policy,
                spec,
                plan.universe().clone(),
            ),
            &memo,
        )
        .with_test_call_inputs(
            call.durable_key(),
            dispatch.clone(),
            if with_model {
                models.clone()
            } else {
                ExternalSemanticSummarySet::default()
            },
        );
        for (key, answer) in &list_inputs {
            provider = provider.with_test_call_answer(key.clone(), answer.clone());
        }
        if force_ordinary {
            provider = provider.with_test_force_ordinary();
        } else if legacy_empty {
            provider = provider.with_test_legacy_empty_inventory();
        } else if no_cert {
            let inventory = provider
                .closed_call_candidates(
                    &root.durable_key(),
                    &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                )
                .expect("selected zero-certificate inventory");
            let brokk_bifrost_flow::taint::compose::ClosedCallCandidates::SelectedEmpty(identity) =
                inventory
            else {
                panic!("selected zero-certificate body must have an authoritative empty inventory");
            };
            assert_eq!(identity, root.exact_identity());
            let other = artifact
                .procedures()
                .iter()
                .find(|p| p.id() != row.id())
                .expect("a distinct procedure");
            let wrong_identity = artifact
                .procedure_handle(other.id())
                .unwrap()
                .exact_identity();
            assert!(
                matches!(
                    provider.selected_empty_partial_flows(
                        &root.durable_key(),
                        wrong_identity,
                        &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                    ),
                    Ok(None)
                ),
                "a different selected procedure cannot certify empty projections"
            );
        }
        // The all-ordinary test seam recomputes both products. Check that its
        // extra open-partition diagnostic comes from distinct allocations.
        if no_cert && with_model && force_ordinary {
            let diagnostic_cache = DiscoveryMaterializationCache::default();
            let diagnostic_memo = CompositionMemo::default();
            let mut diagnostic = PolicyCompositionProvider::new(
                &workspace,
                SemanticExecutionBudget::new(usize::MAX),
                &diagnostic_cache,
                plan,
                &policy_root.external_models,
                64,
                super::super::FrontierEndpointBinder::new(
                    TaintPolicyCompiler::new(
                        &workspace,
                        &state,
                        None,
                        CodeQueryExecutionLimits::default(),
                        64,
                        &cancellation,
                    ),
                    policy,
                    spec,
                    plan.universe().clone(),
                ),
                &diagnostic_memo,
            )
            .with_test_call_inputs(
                call.durable_key(),
                dispatch.clone(),
                models.clone(),
            );
            diagnostic = diagnostic.with_test_force_ordinary();
            for _ in 0..2 {
                let mut diagnostic_budget = SemanticBudget::default();
                let mut request = SemanticRequest::new(&mut diagnostic_budget, &cancellation);
                let head = diagnostic
                    .partial_flows(&root.durable_key(), &mut request)
                    .unwrap();
                let partitions = diagnostic
                    .projected_partial_flows(&root.durable_key(), &mut request)
                    .unwrap();
                let [(_, partition, _, _)] = partitions.as_slice() else {
                    panic!("one unlabelled partition is expected");
                };
                assert!(!std::sync::Arc::ptr_eq(&head, partition));
                assert_eq!(head.as_ref(), partition.as_ref());
                assert!(!head.relations_proven() && head.has_undischarged_gap());
            }
        }
        assert_eq!(provider.test_call_consults(), 0, "injection must be lazy");
        let (outcome, accepted_paths) = test_path_observer::observe(|| {
            compose_taint_batch(
                plan,
                &provider,
                CompositionBudget {
                    max_procedures: 64,
                    max_hops: 4096,
                    max_callers_per_procedure: 64,
                },
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
        });
        let outcome = outcome.unwrap();
        if no_cert && with_model {
            let warm = compose_taint_batch(
                plan,
                &provider,
                CompositionBudget {
                    max_procedures: 64,
                    max_hops: 4096,
                    max_callers_per_procedure: 64,
                },
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .unwrap();
            let cold_gaps = outcome
                .incompleteness
                .iter()
                .cloned()
                .collect::<std::collections::HashSet<_>>();
            let warm_gaps = warm
                .incompleteness
                .iter()
                .cloned()
                .collect::<std::collections::HashSet<_>>();
            assert_eq!(outcome.report, warm.report, "cold/warm full report parity");
            assert_eq!(cold_gaps, warm_gaps, "cold/warm all incompleteness parity");
            if legacy_empty {
                assert_eq!(
                    legacy_report.as_ref(),
                    Some(&outcome.report),
                    "legacy vs selected full report and provenance"
                );
                assert_eq!(
                    legacy_gaps.as_ref(),
                    Some(&cold_gaps),
                    "legacy vs selected incompleteness"
                );
            } else if !force_ordinary {
                legacy_report = Some(outcome.report.clone());
                legacy_gaps = Some(cold_gaps);
            }
        }
        eprintln!(
            "R10_CONTROL scalar={scalar:?} scalar_sink={scalar_sink} with_model={with_model} report_complete={} findings={} incomplete_count={} qualities={:?}",
            outcome.report.is_complete(),
            outcome.report.findings().len(),
            outcome.incompleteness.len(),
            outcome
                .report
                .findings()
                .iter()
                .map(|finding| (
                    finding.is_proven(),
                    finding.is_complete(),
                    finding.path_qualities(),
                    finding.origins().witness_unavailable()
                ))
                .collect::<Vec<_>>()
        );
        assert!(
            provider.failure().is_none(),
            "provider failure: {:?}",
            provider.failure()
        );
        let reaches = scalar.is_none_or(|case| {
            matches!(
                case,
                ScalarWriteCase::Tainted
                    | ScalarWriteCase::CleanOtherWitness
                    | ScalarWriteCase::OverwriteWitness
            )
        });
        if !reaches {
            assert!(
                outcome.incompleteness.iter().all(|reason| matches!(
                    reason.cause(),
                    brokk_bifrost_flow::taint::compose::IncompleteCause::Content
                )),
                "a budget, cancellation or provider stop cannot mask the negative observation: {:?}",
                outcome.incompleteness
            );
            if !outcome.report.is_complete() {
                eprintln!(
                    "R10_NEGATIVE_INCOMPLETE scalar={scalar:?}: no reported flow is not a complete absence proof"
                );
            }
        }
        if reaches && !scalar_sink {
            assert!(
                provider.test_call_consults_for(&call.durable_key()) > 0,
                "reached deposit must actually dispatch"
            );
        }
        if scalar.is_some() {
            if (with_model || scalar_sink) && reaches {
                let pop = &pop_key.as_ref().expect("certified pop").1;
                assert!(
                    provider.test_call_consults_for(pop) > 0,
                    "search must consult the controlled pop occurrence"
                );
                let expected_append = match scalar {
                    Some(ScalarWriteCase::Tainted) => Some(0),
                    Some(ScalarWriteCase::CleanOtherWitness) => Some(1),
                    Some(ScalarWriteCase::OverwriteWitness) => None,
                    _ => unreachable!(),
                };
                if let Some(slot) = expected_append {
                    let key = &append_keys
                        .iter()
                        .find(|(candidate, _)| *candidate == slot)
                        .expect("relevant append")
                        .1;
                    assert!(
                        provider.test_call_consults_for(key) > 0,
                        "search must consult the controlled append occurrence"
                    );
                }
            }
            let head = provider
                .partial_flows(
                    &root.durable_key(),
                    &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                )
                .unwrap();
            for (key, _) in &list_inputs {
                let decision = provider
                    .resolve_closed_call(
                        key,
                        &head,
                        &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                    )
                    .unwrap();
                assert!(
                    matches!(decision.transfer, ClosedCallTransfer::Exact(_)),
                    "controlled unresolved arm must be exact eligible: {key:?} {decision:?}"
                );
                assert!(
                    decision.model.is_none(),
                    "no compatible list summary was supplied"
                );
            }
            if (with_model || scalar_sink) && reaches {
                let pop = &pop_key.as_ref().expect("certified pop").1;
                let expected_append = match scalar {
                    Some(ScalarWriteCase::Tainted) => Some(0),
                    Some(ScalarWriteCase::CleanOtherWitness) => Some(1),
                    Some(ScalarWriteCase::OverwriteWitness) => None,
                    _ => unreachable!(),
                };
                let has = |path: &Vec<Hop>, key| {
                    path.iter()
                        .any(|hop| matches!(hop, Hop::ClosedCall { call, .. } if call == key))
                };
                assert!(
                    accepted_paths.iter().any(|path| {
                        has(path, pop)
                            && expected_append.is_none_or(|slot| {
                                let key = &append_keys
                                    .iter()
                                    .find(|(candidate, _)| *candidate == slot)
                                    .expect("relevant append")
                                    .1;
                                has(path, key)
                            })
                            && (scalar_sink || path.iter().any(|hop| matches!(
                                hop, Hop::Model { call: model_call, .. } if model_call == &call.durable_key()
                            )))
                    }),
                    "the accepted finding must traverse the selected append/pop transfers and, for a field sink, the selected deposit model: {accepted_paths:#?}"
                );
            }
        }
        assert_eq!(
            outcome.report.findings().len(),
            usize::from((with_model || scalar_sink) && reaches),
            "scalar={scalar:?} with_model={with_model}: {outcome:#?}"
        );
        if scalar_sink {
            continue;
        }
        let (_, selected) = provider
            .dispatch(
                &call.durable_key(),
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .unwrap();
        if with_model {
            if !reaches {
                let selected =
                    selected.expect("the controlled model is selected at this occurrence");
                assert_eq!(selected.summary.as_ref(), Some(&expected_summary));
                continue;
            }
            let finding = &outcome.report.findings()[0];
            let witnesses = finding
                .origins()
                .evidence()
                .iter()
                .flat_map(|origin| origin.witnesses())
                .collect::<Vec<_>>();
            if witnesses.is_empty() {
                assert!(
                    finding.origins().witness_unavailable(),
                    "missing evidence must stay explicit"
                );
                // The Python member projection currently has no recorded
                // receiver-slot-to-sink row. Do not invent a witness; accept a
                // real one when that projection gains recorded evidence.
                let (_, sink) = plan.value_flow().sinks().next().expect("one sink");
                let seed = InteriorSeed::Port(PartialFlowPort::Heap {
                    root: Box::new(PartialFlowPort::CallReceiver { call: call.id() }),
                    selectors: vec![HeapSelector::ConstantIndex("0".into())].into_boxed_slice(),
                    tail: AccessPathTail::Exact,
                });
                let observation = InteriorObservation::Sink {
                    point: sink.point().id(),
                    phase: sink.phase(),
                    carrier: sink.carrier().clone(),
                };
                let mut replay_budget = SemanticBudget::default();
                let projections = provider
                    .projected_interior_flows(
                        &root.durable_key(),
                        &[seed],
                        &[observation],
                        true,
                        &mut SemanticRequest::new(&mut replay_budget, &cancellation),
                    )
                    .expect("replay actual caller member to sink");
                assert!(
                    !projections.is_empty(),
                    "the caller member replay must produce a projection"
                );
                assert!(
                    projections
                        .iter()
                        .all(|(_, flows)| !flows.flows.iter().any(|flow| {
                            flow.seed == 0
                                && flow.target == InteriorTarget::Observation(0)
                                && flow.witness.is_some()
                        })),
                    "an existing recorded final row must not be silently discarded: {projections:#?}"
                );
            } else {
                for witness in &witnesses {
                    assert!(
                        !witness.steps().is_empty(),
                        "retained witness needs real steps"
                    );
                    let quality = witness.quality();
                    assert!(!quality.is_proven() || finding.path_qualities().has_proven_path());
                    assert!(!quality.is_complete() || finding.path_qualities().has_complete_path());
                    for step in witness
                        .steps()
                        .iter()
                        .filter(|step| step.origin() == Some(&call))
                    {
                        if let Some(summary) = step.summary() {
                            assert_eq!(summary, &expected_summary, "recorded call provenance");
                        }
                    }
                }
            }
            let observed = (
                outcome.report.is_complete(),
                finding.is_proven(),
                finding.is_complete(),
                finding.path_qualities(),
                !witnesses.is_empty(),
                finding.origins().witness_unavailable(),
            );
            if no_cert {
                let reasons = outcome
                    .incompleteness
                    .iter()
                    .filter(|gap| {
                        matches!(
                            gap.cause(),
                            brokk_bifrost_flow::taint::compose::IncompleteCause::Operational(_)
                        )
                    })
                    .cloned()
                    .collect::<std::collections::HashSet<_>>();
                if force_ordinary || legacy_empty {
                    assert_eq!(
                        positive.as_ref(),
                        Some(&observed),
                        "empty inventory must preserve the ordinary result and witness quality"
                    );
                    let baseline = ordinary_control_reasons
                        .as_ref()
                        .expect("selected-empty control");
                    if force_ordinary {
                        assert!(baseline.is_subset(&reasons));
                        let added = reasons.difference(baseline).collect::<Vec<_>>();
                        assert!(
                            matches!(added.as_slice(), [brokk_bifrost_flow::taint::compose::Incompleteness::Interior { cause: brokk_bifrost_flow::taint::compose::IncompleteCause::Operational(brokk_bifrost_flow::taint::compose::OperationalCause::Provider), reason, .. }] if reason.as_ref() == "a label-group projection has open relations"),
                            "recomputed open partition must preserve its operational reason: {added:#?}"
                        );
                    } else {
                        assert_eq!(
                            baseline, &reasons,
                            "legacy empty must preserve operational incompleteness"
                        );
                    }
                } else {
                    ordinary_control_reasons = Some(reasons);
                }
            }
            positive = Some(observed);
            let selected = selected.expect("the actual summary must be selected");
            assert_eq!(selected.summary.as_ref(), Some(&expected_summary));
            assert!(selected.transfers.iter().any(|t| matches!(
                t.actual,
                PartialFlowPort::CallArgument { ordinal: 0, .. }
            ) && matches!(
                t.output,
                PartialFlowPort::CallReceiver { .. }
            )));
            assert!(
                selected.writeback.iter().any(|b| matches!(
                    b.actual,
                    PartialFlowPort::CallReceiver { .. }
                ) && b.proven
                    && b.complete
                    && b.storage.iter().any(|actual| projected
                        .locations
                        .iter()
                        .any(|origin| origin.proven_complete && &origin.location == actual))),
                "writeback must bind independently projected caller storage: {selected:#?}"
            );
        } else {
            assert!(selected.is_none());
        }
    }
    positive
}

#[test]
#[hardwon("#22050: a possible singleton summary's sanitizer removed a possible flow")]
fn possible_singleton_summary_keeps_composition_abstention() {
    use crate::registry::test_registry_for_workspace;
    use crate::taint_compose_provider::{CompositionMemo, PolicyCompositionProvider};
    use brokk_bifrost_analysis::analyzer::semantic::SemanticExecutionBudget;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        SemanticModelActivationControl, SemanticModelControlAction, SemanticModelControlScope,
        SemanticModelPackSelector, SemanticModelRuntimeOutcome, acquire_active_semantic_models,
    };
    use brokk_bifrost_flow::taint::compose::{CompositionBudget, compose_taint_batch};

    let mut source: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../bifrost-analysis/testdata/semantic-model-packs/ruby-member-domains.json"
    ))
    .unwrap();
    source["shards"][0]["payload"]["members"]
        .as_array_mut()
        .unwrap()
        .retain(|m| m["is_static"] == true);
    let summaries = source["shards"][1]["payload"]["summaries"]
        .as_array_mut()
        .unwrap();
    summaries.retain(|s| s["id"] == "summary.mustache-class-render");
    summaries[0]["target"]["symbol"] = serde_json::json!("Mustache.render");
    summaries[0]["target"]["formals"] = serde_json::json!([]);
    summaries[0]["transfers"] = serde_json::json!([{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}]);
    summaries[0]["effects"] = serde_json::json!([{"kind":"sanitize","input":{"kind":"parameter","ordinal":0},"output":{"kind":"normal_return"},"removes":["attacker-controlled"]}]);
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let project = InlineTestProject::with_language(Language::Ruby)
        .file("app.rb", "def source\n 'x'\nend\ndef sink(x)\nend\ndef run\n sink(Mustache.render(source(), user: {}))\nend\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    crate::test_support::ensure_test_semantic_ir(&workspace);
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    catalog
        .register_session_pack(
            &pack,
            &SessionPackSource {
                kind: SessionPackSourceKind::Embedded,
                source_id: "test:22050".into(),
            },
        )
        .unwrap();
    let cancellation = CancellationToken::default();
    let SemanticModelRuntimeOutcome::Ready { active, snapshot, .. } = acquire_active_semantic_models(
        workspace.analyzer(), &catalog, None,
        &SemanticModelActivationRequest {
            release_selection: Default::default(),
            host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
            approximate_standard_libraries: Vec::new(),
            bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
            evidence: vec![SemanticModelActivationEvidence { authored_block: None, language: "ruby".into(), ecosystem: "rubygems".into(), package: None, module: None, toolchain: None, target: None, configuration: None, production_input_digest: None, verified_raw_artifacts: Vec::new() }],
            controls: vec![SemanticModelActivationControl { scope: SemanticModelControlScope::Workspace, action: SemanticModelControlAction::Enable, selector: SemanticModelPackSelector { pack_id: "test.ruby.issue-17742".into(), version: None, manifest_digest: None } }],
            limits: Default::default(),
        }, &cancellation,
    ) else { panic!("Ruby model activates") };
    let mut registry = test_registry_for_workspace(project.root());
    let policy_text = COMPOSED_POLICY
        .replace("language rust", "language ruby")
        .replace("unmodeled optimistic", "unmodeled require-model");
    let policy = registry
        .register_policy_bytes(
            PolicySourceIdentity::new("test:22050.rqlp"),
            policy_text.as_bytes(),
        )
        .unwrap();
    let spec = policy.resolved_taint().unwrap();
    let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
    let compilation = super::super::with_composition_taint_engine_for_test(|| {
        TaintPolicyCompiler::new(
            &workspace,
            &flow,
            Some(active),
            CodeQueryExecutionLimits::default(),
            64,
            &cancellation,
        )
        .with_semantic_model_input(SemanticModelInput::Activation(
            SemanticModelActivationRead::for_test(
                Some(Arc::clone(&snapshot)),
                SemanticModelOverlayStatus::Ready,
            ),
        ))
        .compile(policy, spec, None)
        .unwrap_or_else(|failure| panic!("{:?}", failure.error))
    });
    let TaintPolicyCompilation::Plans { roots, .. } = compilation else {
        panic!("plans")
    };
    let [root] = roots.as_slice() else {
        panic!("expected one root, got {}", roots.len())
    };
    assert_eq!(root.engine, TaintEngine::Composition);
    let plan = root.plan.analysis();
    let cache = DiscoveryMaterializationCache::default();
    let memo = CompositionMemo::default();
    let provider = PolicyCompositionProvider::new(
        &workspace,
        SemanticExecutionBudget::new(usize::MAX),
        &cache,
        plan,
        &root.external_models,
        64,
        super::super::FrontierEndpointBinder::new(
            TaintPolicyCompiler::new(
                &workspace,
                &flow,
                None,
                CodeQueryExecutionLimits::default(),
                64,
                &cancellation,
            )
            .with_semantic_model_input(SemanticModelInput::Activation(
                SemanticModelActivationRead::for_test(
                    Some(Arc::clone(&snapshot)),
                    SemanticModelOverlayStatus::Ready,
                ),
            )),
            policy,
            spec,
            plan.universe().clone(),
        ),
        &memo,
    );
    let mut budget = SemanticBudget::default();
    let outcome = compose_taint_batch(
        plan,
        &provider,
        CompositionBudget {
            max_procedures: 64,
            max_hops: 4096,
            max_callers_per_procedure: 64,
        },
        &mut SemanticRequest::new(&mut budget, &cancellation),
    )
    .unwrap();
    assert!(provider.failure().is_none(), "{:?}", provider.failure());
    let findings = outcome.report.findings();
    assert_eq!(findings.len(), 1, "{outcome:#?}");
    assert!(
        !findings[0].is_proven() && !findings[0].is_complete(),
        "{outcome:#?}"
    );
    let procedure = plan.value_flow().root();
    let render = procedure
        .semantics()
        .call_sites()
        .iter()
        .find(|site| site.arguments.len() == 2)
        .expect("the Ruby singleton has two written actual arguments");
    let render_key = procedure.call_site_handle(render.id).unwrap().durable_key();
    assert!(
        outcome.abstained.contains(&render_key),
        "the possible singleton retains require-model's abstention: {outcome:#?}"
    );
}

#[test]
#[hardwon(
    "#22120: distinct formal locators selecting one authored summary must retain every call authorization"
)]
fn issue_22120_same_locator_policy_binding_and_composition_are_call_scoped() {
    use crate::registry::test_registry_for_workspace;
    use crate::taint_compose_provider::{CompositionMemo, PolicyCompositionProvider};
    use brokk_bifrost_analysis::analyzer::semantic::*;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogPackSourceKind, CompilerOptions, SemanticModelActivationEvidence, SourceFormat,
        compile_source, test_snapshot_from_compiled_pack_with_evidences,
    };
    use brokk_bifrost_flow::dataflow::{ExternalSummaryCallSlot, UnmodeledCallBehavior};
    use brokk_bifrost_flow::taint::compose::{
        CompositionBudget, CompositionProvider, Hop, compose_taint_batch, test_path_observer,
    };
    use brokk_bifrost_flow_lib::semantic_summary::UnmaterializedExternalCallOccurrence;

    let source = br#"{
      "schema_version":16,"pack_id":"test.22120.policy","version":"1.0.0",
      "producer":{"name":"test","version":"1.0.0"},"language":"go","ecosystem":"go",
      "compatibility":{"toolchains":[]},"provenance":{"source":"test"},"license":"NOASSERTION",
      "completeness":"complete","safety":{"generated_code_only":false,"review_required":false},
      "shards":[{"id":"s","activation":[{}],"payload":{"kind":"procedure_summaries","summaries":[{
        "id":"s.fetch","target":{"path":"fixture.go","symbol":"test.Owner.fetch(value)","has_receiver":false,"parameter_count":1},
        "completeness":"complete","transfers":[{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}],"effects":[]
      }]}}] }"#;
    let pack = compile_source(SourceFormat::Json, source, &CompilerOptions::default()).unwrap();
    let snapshot = test_snapshot_from_compiled_pack_with_evidences(
        pack,
        vec![SemanticModelActivationEvidence {
            authored_block: None,
            language: "go".into(),
            ecosystem: "go".into(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        }],
        CatalogPackSourceKind::EphemeralWorkspace,
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", "def observe(value):\n    pass\n\ndef run(param):\n    first = fetch(param)\n    second = fetch(param)\n    observe(first)\n    observe(second)\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let cancellation = CancellationToken::default();
    let mut semantic_budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("app.py"),
            &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    let row = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
        .unwrap();
    let root = artifact.procedure_handle(row.id()).unwrap();
    let calls = root
        .semantics()
        .call_sites()
        .iter()
        .take(2)
        .map(|site| root.call_site_handle(site.id).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(calls.len(), 2);
    let target = UnmaterializedExternalTarget::new_modeled(
        "test.Owner",
        "fetch",
        SemanticLanguage::Standard(Language::Go),
        1,
        false,
    )
    .unwrap();
    let locator = target.locator().clone();
    let target = UnmaterializedExternalTarget::new_for_resolver_owned_call(
        "test.Owner",
        "fetch",
        1,
        false,
        None,
        locator.clone(),
    );
    let a = UnmaterializedExternalCallOccurrence::for_call(
        &calls[0],
        ExternalSummaryCallSlot::Declared,
        target.clone().with_target_identity_only(),
    );
    let b = UnmaterializedExternalCallOccurrence::for_call(
        &calls[1],
        ExternalSummaryCallSlot::Declared,
        target.clone(),
    );
    let state = brokk_bifrost_flow::FlowWorkspaceState::default();
    let compiler = TaintPolicyCompiler::new(
        &workspace,
        &state,
        Some(Arc::clone(snapshot.active_models())),
        CodeQueryExecutionLimits::default(),
        64,
        &cancellation,
    )
    .with_semantic_model_input(SemanticModelInput::Activation(
        SemanticModelActivationRead::for_test(
            Some(Arc::clone(&snapshot)),
            SemanticModelOverlayStatus::Ready,
        ),
    ));
    let bind = |occurrences: &[UnmaterializedExternalCallOccurrence]| {
        compiler
            .bind_external_summaries(
                &[],
                occurrences,
                root.artifact().key(),
                UnmodeledCallBehavior::RequireModel,
                &mut super::super::StaleSummaryTargets::default(),
            )
            .unwrap()
            .unwrap()
    };
    let ab = bind(&[a.clone(), b.clone()]);
    let ba = bind(&[b, a]);
    let only = bind(&[UnmaterializedExternalCallOccurrence::for_call(
        &calls[1],
        ExternalSummaryCallSlot::Declared,
        target.clone(),
    )]);
    assert_eq!(ab.fingerprint(), ba.fingerprint());
    assert_eq!(ab.fingerprint(), only.fingerprint());
    assert_eq!(
        ab.summary_for_call_target(&calls[1], ExternalSummaryCallSlot::Declared, &locator),
        only.summary_for_call_target(&calls[1], ExternalSummaryCallSlot::Declared, &locator)
    );
    assert!(
        ab.summary_for_call_target(&calls[0], ExternalSummaryCallSlot::Declared, &locator)
            .is_none()
    );
    assert!(ab.summary_for(&locator).is_none());
    let position = SourcePosition::new(1, 0, 1);
    let anchor = SourceAnchor::new(SourceSpan::new(position, position).unwrap(), 0);
    let other_locator = SemanticLocator::new(
        locator.mount(),
        locator.path().clone(),
        locator.language(),
        locator.declaration().clone(),
        locator.role(),
        anchor,
    );
    let other_target = UnmaterializedExternalTarget::new_for_resolver_owned_call(
        "test.Owner",
        "fetch",
        1,
        false,
        None,
        other_locator.clone(),
    );
    let first_occurrence = UnmaterializedExternalCallOccurrence::for_call(
        &calls[0],
        ExternalSummaryCallSlot::Declared,
        target.clone(),
    );
    let second_occurrence = UnmaterializedExternalCallOccurrence::for_call(
        &calls[1],
        ExternalSummaryCallSlot::Declared,
        other_target,
    );
    let both = bind(&[first_occurrence.clone(), second_occurrence.clone()]);
    let reverse = bind(&[second_occurrence.clone(), first_occurrence.clone()]);
    let first_only = bind(std::slice::from_ref(&first_occurrence));
    let second_only = bind(std::slice::from_ref(&second_occurrence));
    assert_eq!(both.fingerprint(), reverse.fingerprint());
    assert_eq!(
        both.summary_for_call_target(&calls[0], ExternalSummaryCallSlot::Declared, &locator),
        first_only.summary_for_call_target(&calls[0], ExternalSummaryCallSlot::Declared, &locator)
    );
    assert_eq!(
        both.summary_for_call_target(&calls[1], ExternalSummaryCallSlot::Declared, &other_locator),
        second_only.summary_for_call_target(
            &calls[1],
            ExternalSummaryCallSlot::Declared,
            &other_locator
        )
    );
    assert!(
        both.summary_for_call_target(&calls[0], ExternalSummaryCallSlot::Declared, &locator)
            .is_some()
    );
    assert!(
        both.summary_for_call_target(&calls[1], ExternalSummaryCallSlot::Declared, &other_locator)
            .is_some()
    );
    let make_dispatch = |call: &CallSiteHandle, selected: UnmaterializedExternalTarget| {
        let kind = DispatchBoundaryKind::External(Some(locator.clone()));
        let row = call.procedure().semantics().call_site(call.id()).unwrap();
        let record = OracleRelationRecord::dispatch_boundary(
            kind.clone(),
            [root.evidence_handle(row.evidence).unwrap()],
            OracleLimits::default(),
        )
        .unwrap();
        let arena = OracleRelationArena::new(
            OracleRelationOwner::Dispatch(call.clone()),
            vec![record],
            OracleLimits::default(),
        )
        .unwrap();
        let boundary = DispatchBoundary {
            kind,
            from_import_boundary: false,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_external_target: Some(selected),
            executed_external_target: None,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            partial_cause: None,
            provenance: vec![arena.handle(OracleRelationId::new(0)).unwrap()].into_boxed_slice(),
        };
        SemanticOutcome::Complete {
            value: DispatchResult::new(
                call,
                vec![],
                vec![boundary],
                CandidateCoverage::Exhaustive,
                OracleLimits::default(),
            )
            .unwrap(),
            work: SemanticWork::default(),
        }
    };
    let dispatch_a = make_dispatch(&calls[0], target.clone().with_target_identity_only());
    let dispatch_b = make_dispatch(&calls[1], target);
    // An unobserved dependent body remains partial even when its target is proven.
    let SemanticOutcome::Complete {
        value: complete, ..
    } = &dispatch_b
    else {
        panic!("complete dispatch")
    };
    assert!(matches!(
        brokk_bifrost_flow_lib::composition::dispatch_completeness(&dispatch_b, complete),
        brokk_bifrost_flow_lib::taint::compose::Completeness::Complete
    ));
    let mut partial_boundary = complete.boundaries()[0].clone();
    partial_boundary.completeness = EvidenceCompleteness::Partial("external body".into());
    partial_boundary.partial_cause = Some(DispatchBoundaryPartialCause::ExternalBodyUnavailable);
    let partial = DispatchResult::new(
        &calls[1],
        vec![],
        vec![partial_boundary],
        CandidateCoverage::Exhaustive,
        OracleLimits::default(),
    )
    .unwrap();
    let partial_answer = SemanticOutcome::Complete {
        value: partial.clone(),
        work: SemanticWork::default(),
    };
    assert!(!matches!(
        brokk_bifrost_flow_lib::composition::dispatch_completeness(&partial_answer, &partial),
        brokk_bifrost_flow_lib::taint::compose::Completeness::Complete
    ));
    let policy_text = r#"(policy :schema-version 1 :id "test.22120" :name "call scope" :message "observed" :severity warning
      :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled require-model)
        :sources (endpoint-set :entries [(source :id input :display-name "parameter" :categories [input.test] :selector (rql :schema-version 1 (language python (parameter :name "param"))) :bind matched-value :labels [untrusted])])
        :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.test] :selector (rql :schema-version 1 (language python (call :callee (name "observe")))) :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#;
    let mut registry = test_registry_for_workspace(project.root());
    let policy = registry
        .register_policy_bytes(
            PolicySourceIdentity::new("test:22120.rqlp"),
            policy_text.as_bytes(),
        )
        .unwrap();
    let spec = policy.resolved_taint().unwrap();
    let compilation = super::super::with_composition_taint_engine_for_test(|| {
        TaintPolicyCompiler::new(
            &workspace,
            &state,
            None,
            CodeQueryExecutionLimits::default(),
            64,
            &cancellation,
        )
        .compile(policy, spec, None)
    })
    .unwrap_or_else(|failure| panic!("{:?}", failure.error));
    let TaintPolicyCompilation::Plans { roots, .. } = compilation else {
        panic!("expected plans")
    };
    let [policy_root] = roots.as_slice() else {
        panic!("one root")
    };
    assert_eq!(policy_root.engine, TaintEngine::Composition);
    let plan = policy_root.plan.analysis();
    for (reverse, summaries) in [(false, ab), (true, ba)] {
        let cache = DiscoveryMaterializationCache::default();
        let memo = CompositionMemo::default();
        let provider = PolicyCompositionProvider::new(
            &workspace,
            SemanticExecutionBudget::new(usize::MAX),
            &cache,
            plan,
            &policy_root.external_models,
            64,
            super::super::FrontierEndpointBinder::new(
                TaintPolicyCompiler::new(
                    &workspace,
                    &state,
                    None,
                    CodeQueryExecutionLimits::default(),
                    64,
                    &cancellation,
                ),
                policy,
                spec,
                plan.universe().clone(),
            ),
            &memo,
        );
        let provider = if reverse {
            provider
                .with_test_call_inputs(
                    calls[1].durable_key(),
                    dispatch_b.clone(),
                    summaries.clone(),
                )
                .with_test_call_inputs(calls[0].durable_key(), dispatch_a.clone(), summaries)
        } else {
            provider
                .with_test_call_inputs(
                    calls[0].durable_key(),
                    dispatch_a.clone(),
                    summaries.clone(),
                )
                .with_test_call_inputs(calls[1].durable_key(), dispatch_b.clone(), summaries)
        };
        let SemanticOutcome::Complete {
            value: a_dispatch, ..
        } = &dispatch_a
        else {
            panic!("complete dispatch")
        };
        let mut a_boundary = a_dispatch.boundaries()[0].clone();
        a_boundary.completeness = EvidenceCompleteness::Partial("external body".into());
        a_boundary.partial_cause = Some(DispatchBoundaryPartialCause::ExternalBodyUnavailable);
        let a_partial = SemanticOutcome::Complete {
            value: DispatchResult::new(
                &calls[0],
                vec![],
                vec![a_boundary],
                CandidateCoverage::Exhaustive,
                OracleLimits::default(),
            )
            .unwrap(),
            work: SemanticWork::default(),
        };
        let decision = brokk_bifrost_flow_lib::composition::CallModelSource::dispatch_model(
            &provider,
            &calls[0],
            &a_partial,
            &[],
        )
        .unwrap();
        assert_ne!(
            decision.continuation,
            brokk_bifrost_flow_lib::taint::compose::HopQuality::CERTAIN
        );
        let (outcome, accepted_paths) = test_path_observer::observe(|| {
            compose_taint_batch(
                plan,
                &provider,
                CompositionBudget {
                    max_procedures: 64,
                    max_hops: 4096,
                    max_callers_per_procedure: 64,
                },
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
        });
        let outcome = outcome.unwrap();
        assert!(provider.failure().is_none(), "{:?}", provider.failure());
        let (_, first) = provider
            .dispatch(
                &calls[0].durable_key(),
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .unwrap();
        let (_, second) = provider
            .dispatch(
                &calls[1].durable_key(),
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .unwrap();
        assert!(first.is_none());
        assert!(
            second
                .as_ref()
                .is_some_and(|model| !model.transfers.is_empty()),
            "{second:?}"
        );
        assert!(
            accepted_paths.iter().any(|path| path.iter().any(
                |hop| matches!(hop, Hop::Model { call, .. } if call == &calls[1].durable_key())
            )),
            "the accepted path must traverse the selected summary: {accepted_paths:#?}"
        );
        assert!(provider.test_call_consults_for(&calls[0].durable_key()) > 0);
        assert!(provider.test_call_consults_for(&calls[1].durable_key()) > 0);
        assert!(
            outcome.abstained.contains(&calls[0].durable_key()),
            "{outcome:#?}"
        );
        assert!(
            !outcome.abstained.contains(&calls[1].durable_key()),
            "{outcome:#?}"
        );
    }
}

#[test]
#[hardwon(
    "#22120: unavailable summary dependency must withhold only dependent roots and preserve independent sibling roots"
)]
fn issue_22120_policy_unavailable_dependencies_prune_only_dependent_roots() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        SemanticLanguage, StableDigest, UnmaterializedExternalTarget,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogPackSourceKind, CompilerOptions, SemanticModelActivationEvidence, SourceFormat,
        compile_source, test_snapshot_from_compiled_pack_with_evidences,
    };
    use brokk_bifrost_flow::dataflow::{
        ExternalSummaryCallIdentity, ExternalSummaryCallSlot, UnmodeledCallBehavior,
    };
    use brokk_bifrost_flow_lib::semantic_summary::UnmaterializedExternalCallOccurrence;
    use serde_json::json;

    let records = [
        ("wrapper", json!([{"kind":"call","event":"e.wrapper","callee":"s.missing"}])),
        ("ambiguous", json!([{"kind":"ambiguous_call","event":"e.ambiguous","input":{"kind":"parameter","ordinal":0},"candidates":["s.good","s.missing"]}])),
        ("cycle_a", json!([{"kind":"call","event":"e.a","callee":"s.cycle_b"}])),
        ("cycle_b", json!([{"kind":"call","event":"e.b1","callee":"s.cycle_a"},{"kind":"call","event":"e.b2","callee":"s.missing"}])),
        ("missing", json!([])), ("good", json!([])), ("independent", json!([])),
    ].into_iter().map(|(name,effects)| json!({"id":format!("s.{name}"),"target":{"path":"fixture.go","symbol":format!("test.Owner.{name}(value)"),"has_receiver":false,"parameter_count":1},"completeness":"complete","transfers":[{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}],"effects":effects})).collect::<Vec<_>>();
    let source = json!({"schema_version":16,"pack_id":"test.22120.dependencies","version":"1.0.0","producer":{"name":"test","version":"1.0.0"},"language":"go","ecosystem":"go","compatibility":{"toolchains":[]},"provenance":{"source":"test"},"license":"NOASSERTION","completeness":"complete","safety":{"generated_code_only":false,"review_required":false},"shards":[{"id":"s","activation":[{}],"payload":{"kind":"procedure_summaries","summaries":records}}]});
    let pack = compile_source(
        SourceFormat::Json,
        &serde_json::to_vec(&source).unwrap(),
        &CompilerOptions::default(),
    )
    .unwrap();
    let snapshot = test_snapshot_from_compiled_pack_with_evidences(
        pack,
        vec![SemanticModelActivationEvidence {
            authored_block: None,
            language: "go".into(),
            ecosystem: "go".into(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        }],
        CatalogPackSourceKind::EphemeralWorkspace,
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", "def run(value):\n    return value\n")
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("app.py"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .unwrap()
        .available_value()
        .cloned()
        .unwrap();
    let row = artifact
        .procedures()
        .iter()
        .find(|procedure| procedure.locator().declaration().last_segment_name() == Some("run"))
        .unwrap();
    let root = artifact.procedure_handle(row.id()).unwrap();
    let names = [
        "wrapper",
        "ambiguous",
        "cycle_a",
        "cycle_b",
        "good",
        "independent",
    ];
    let occurrences = names
        .iter()
        .map(|name| {
            UnmaterializedExternalCallOccurrence::for_identity(
                ExternalSummaryCallIdentity::from_digest(StableDigest::sha256(name.as_bytes())),
                ExternalSummaryCallSlot::Declared,
                UnmaterializedExternalTarget::new_modeled(
                    "test.Owner",
                    *name,
                    SemanticLanguage::Standard(Language::Go),
                    1,
                    false,
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let state = brokk_bifrost_flow::FlowWorkspaceState::default();
    let compiler = TaintPolicyCompiler::new(
        &workspace,
        &state,
        Some(Arc::clone(snapshot.active_models())),
        CodeQueryExecutionLimits::default(),
        64,
        &cancellation,
    )
    .with_semantic_model_input(SemanticModelInput::Activation(
        SemanticModelActivationRead::for_test(
            Some(Arc::clone(&snapshot)),
            SemanticModelOverlayStatus::Ready,
        ),
    ));
    let bind = |occurrences: &[UnmaterializedExternalCallOccurrence]| {
        compiler
            .bind_external_summaries(
                &[],
                occurrences,
                root.artifact().key(),
                UnmodeledCallBehavior::RequireModel,
                &mut super::super::StaleSummaryTargets::default(),
            )
            .unwrap()
            .unwrap()
    };
    let both = bind(&occurrences);
    for (index, occurrence) in occurrences.iter().enumerate() {
        assert_eq!(
            both.summary_for_call_identity_target(
                occurrence.call,
                occurrence.slot,
                occurrence.target.locator()
            )
            .is_some(),
            index >= 4,
            "{}",
            names[index]
        );
    }
    let independent = bind(&occurrences[5..]);
    assert_eq!(
        both.summary_for_call_identity_target(
            occurrences[5].call,
            occurrences[5].slot,
            occurrences[5].target.locator()
        ),
        independent.summary_for_call_identity_target(
            occurrences[5].call,
            occurrences[5].slot,
            occurrences[5].target.locator()
        )
    );
}

#[test]
#[hardwon(
    "#22120: a partial Python constructor closes only after its own dependency-complete summary binds"
)]
fn issue_22120_exact_python_constructor_requires_its_own_bound_summary() {
    use super::super::exact_python_external_resolution_calls;
    use brokk_bifrost_analysis::analyzer::semantic::*;
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogPackSourceKind, CompilerOptions, SemanticModelActivationEvidence, SourceFormat,
        compile_source, test_snapshot_from_compiled_pack_with_evidences,
    };
    use brokk_bifrost_flow::dataflow::{ExternalSummaryCallSlot, UnmodeledCallBehavior};
    use brokk_bifrost_flow_api::dataflow::input::SemanticInputStatus;
    use brokk_bifrost_flow_api::value_flow::discovery::CallSiteCoverage;
    use brokk_bifrost_flow_lib::semantic_summary::UnmaterializedExternalCallOccurrence;
    use std::collections::HashMap;

    let source = br#"{
      "schema_version":16,"pack_id":"test.22120.python.constructor","version":"1.0.0",
      "producer":{"name":"test","version":"1.0.0"},"language":"python","ecosystem":"python",
      "compatibility":{"toolchains":[]},"provenance":{"source":"test"},"license":"NOASSERTION",
      "completeness":"complete","safety":{"generated_code_only":false,"review_required":false},
      "shards":[{"id":"s","activation":[{}],"payload":{"kind":"procedure_summaries","summaries":[
        {"id":"s.init","target":{"path":"fixture.pyi","symbol":"test.Owner.__init__(value)","has_receiver":true,"parameter_count":1},
         "completeness":"complete","transfers":[{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"receiver"}}],
         "effects":[{"kind":"call","event":"e.init","callee":"s.helper"}]},
        {"id":"s.helper","target":{"path":"fixture.pyi","symbol":"test.Owner.helper(value)","has_receiver":true,"parameter_count":1},
         "completeness":"complete","transfers":[],"effects":[]}
      ]}}]}"#;
    let pack = compile_source(SourceFormat::Json, source, &CompilerOptions::default()).unwrap();
    let snapshot = test_snapshot_from_compiled_pack_with_evidences(
        pack,
        vec![SemanticModelActivationEvidence {
            authored_block: None,
            language: "python".into(),
            ecosystem: "python".into(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: None,
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        }],
        CatalogPackSourceKind::EphemeralWorkspace,
    );
    let project = InlineTestProject::with_language(Language::Python)
        .file(
            "app.py",
            "def run(x):\n    a = Owner(x)\n    b = Owner(x)\n    helper(x)\n",
        )
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    let cancellation = CancellationToken::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("app.py"),
            &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
        )
        .unwrap()
        .available_value()
        .unwrap()
        .clone();
    let row = artifact
        .procedures()
        .iter()
        .find(|p| p.locator().declaration().last_segment_name() == Some("run"))
        .unwrap();
    let root = artifact.procedure_handle(row.id()).unwrap();
    let calls = root
        .semantics()
        .call_sites()
        .iter()
        .map(|site| root.call_site_handle(site.id).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(calls.len(), 3);
    let modeled = |member: &str| {
        let target = UnmaterializedExternalTarget::new_modeled(
            "test.Owner",
            member,
            SemanticLanguage::Standard(Language::Python),
            1,
            true,
        )
        .unwrap();
        UnmaterializedExternalTarget::new_for_resolver_owned_call(
            "test.Owner",
            member,
            1,
            true,
            None,
            target.locator().clone(),
        )
    };
    let target = modeled("__init__");
    let helper = modeled("helper");
    let occurrence = |index, target| {
        UnmaterializedExternalCallOccurrence::for_call(
            &calls[index],
            ExternalSummaryCallSlot::Declared,
            target,
        )
    };
    let state = brokk_bifrost_flow::FlowWorkspaceState::default();
    let compiler = TaintPolicyCompiler::new(
        &workspace,
        &state,
        Some(Arc::clone(snapshot.active_models())),
        CodeQueryExecutionLimits::default(),
        64,
        &cancellation,
    )
    .with_semantic_model_input(SemanticModelInput::Activation(
        SemanticModelActivationRead::for_test(
            Some(Arc::clone(&snapshot)),
            SemanticModelOverlayStatus::Ready,
        ),
    ));
    let bind = |occurrences: &[UnmaterializedExternalCallOccurrence]| {
        compiler
            .bind_external_summaries(
                &[],
                occurrences,
                root.artifact().key(),
                UnmodeledCallBehavior::RequireModel,
                &mut super::super::StaleSummaryTargets::default(),
            )
            .unwrap()
    };
    let unbound = bind(&[occurrence(0, target.clone()), occurrence(1, target.clone())]);
    assert!(unbound.as_ref().is_none_or(|set| {
        set.summary_for_call_target(
            &calls[1],
            ExternalSummaryCallSlot::Declared,
            target.locator(),
        )
        .is_none()
    }));
    let bound = bind(&[
        occurrence(0, target.clone().with_target_identity_only()),
        occurrence(1, target.clone()),
        occurrence(2, helper),
    ])
    .unwrap();
    assert!(
        bound
            .summary_for_call_target(
                &calls[1],
                ExternalSummaryCallSlot::Declared,
                target.locator()
            )
            .is_some()
    );
    assert!(
        bound
            .summary_for_call_target(
                &calls[0],
                ExternalSummaryCallSlot::Declared,
                target.locator()
            )
            .is_none()
    );

    let make_boundary = |call: &CallSiteHandle, complete: bool| {
        let kind = DispatchBoundaryKind::External(Some(target.locator().clone()));
        let site = call.procedure().semantics().call_site(call.id()).unwrap();
        let record = OracleRelationRecord::dispatch_boundary(
            kind.clone(),
            [root.evidence_handle(site.evidence).unwrap()],
            OracleLimits::default(),
        )
        .unwrap();
        let arena = OracleRelationArena::new(
            OracleRelationOwner::Dispatch(call.clone()),
            vec![record],
            OracleLimits::default(),
        )
        .unwrap();
        DispatchBoundary {
            kind,
            from_import_boundary: false,
            external_callee_identity: Some(ResolverOwnedExternalCalleeIdentity::new(
                Language::Python,
                "test",
                "Owner",
            )),
            exact_external_target: None,
            unmaterialized_external_target: Some(target.clone()),
            executed_external_target: None,
            proof: ProofStatus::Proven,
            completeness: if complete {
                EvidenceCompleteness::Complete
            } else {
                EvidenceCompleteness::Partial("body unavailable".into())
            },
            partial_cause: (!complete)
                .then_some(DispatchBoundaryPartialCause::ExternalBodyUnavailable),
            provenance: vec![arena.handle(OracleRelationId::new(0)).unwrap()].into_boxed_slice(),
        }
    };
    let boundaries = vec![
        make_boundary(&calls[0], false),
        make_boundary(&calls[1], false),
    ];
    let mut coverage = HashMap::new();
    for (call, boundary) in calls.iter().zip(&boundaries) {
        let dispatch = DispatchResult::new(
            call,
            vec![],
            vec![boundary.clone()],
            CandidateCoverage::Exhaustive,
            OracleLimits::default(),
        )
        .unwrap();
        coverage.insert(
            call.durable_key(),
            CallSiteCoverage::from_dispatch(SemanticInputStatus::Complete, &dispatch),
        );
    }
    assert!(
        exact_python_external_resolution_calls(&coverage, &boundaries, unbound.as_ref()).is_empty()
    );
    let resolved = exact_python_external_resolution_calls(&coverage, &boundaries, Some(&bound));
    assert_eq!(resolved, vec![calls[1].clone()]);
    let complete = make_boundary(&calls[0], true);
    let dispatch = DispatchResult::new(
        &calls[0],
        vec![],
        vec![complete.clone()],
        CandidateCoverage::Exhaustive,
        OracleLimits::default(),
    )
    .unwrap();
    coverage.insert(
        calls[0].durable_key(),
        CallSiteCoverage::from_dispatch(SemanticInputStatus::Complete, &dispatch),
    );
    assert_eq!(
        exact_python_external_resolution_calls(&coverage, &[complete], None),
        vec![calls[0].clone()]
    );
}
